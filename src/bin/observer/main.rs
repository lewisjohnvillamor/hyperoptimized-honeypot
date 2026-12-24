//! Low-interaction TCP/HTTP honeypot sensor.
//!
//! Single-threaded epoll loop. Memory is fixed at startup: a session table, one
//! shared scratch buffer, a rate-limit table and one journal buffer. Nothing is
//! allocated per connection. When the table is full the oldest session is
//! evicted, so silent connections can never stop new ones from being observed.
//!
//! The process never opens outbound connections, never executes or interprets
//! what it receives beyond classifying the first bytes, and drops privileges
//! before it reads a single byte from the network.
mod config;
mod crypto;
mod forward;
mod journal;
mod limiter;
mod persona;
mod smb2;
mod ssh;

use config::{Capture, Command, Config};
use crypto::SigningKey;
use persona::{Context, Next, Persona, State, MAX_STEPS};
use std::cell::Cell;
use std::cmp::Reverse;
use forward::{Fields, Forwarder};
use journal::Journal;
use limiter::{Admit, Limiter};
use sentinelpot::escape_into;
use std::collections::{BinaryHeap, VecDeque};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::os::fd::{AsRawFd, RawFd};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BACKLOG: libc::c_int = 4096;
const ACCEPT_BURST: usize = 256;
const EVENT_BATCH: usize = 256;
/// Large enough that an ordinary request is consumed whole, so closing does not reset the peer.
const SCRATCH: usize = 16 * 1024;
/// epoll tokens at or above this value identify listeners rather than sessions.
const LISTENER_BASE: u64 = u64::MAX - 0xffff;
const UNPRIVILEGED: (u32, u32) = (65534, 65534);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Http,
    Tls,
    Ssh,
    Tcp,
    Silent,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Tls => "tls",
            Kind::Ssh => "ssh",
            Kind::Tcp => "tcp",
            Kind::Silent => "silent",
        }
    }
}

fn classify(buf: &[u8]) -> Kind {
    if persona::is_http(buf) {
        Kind::Http
    } else if buf.starts_with(b"SSH-") {
        Kind::Ssh
    } else if buf.len() >= 3 && buf[0] == 0x16 && buf[1] == 0x03 {
        Kind::Tls
    } else {
        Kind::Tcp
    }
}

fn first_line(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&b| b == b'\r' || b == b'\n').unwrap_or(buf.len());
    &buf[..end]
}

fn user_agent(buf: &[u8]) -> &[u8] {
    const NAME: &[u8] = b"\nuser-agent:";
    let Some(at) = buf.windows(NAME.len()).position(|w| w.eq_ignore_ascii_case(NAME)) else { return b"" };
    first_line(&buf[at + NAME.len()..]).trim_ascii()
}

/// Everything needed to turn an observation into a journal line.
struct Log {
    journal: Journal,
    limiter: Limiter,
    capture: Capture,
    forwarder: Option<Forwarder>,
    line: Vec<u8>,
    dropped: u64,
    last_complaint: u64,
    last_forward_complaint: u64,
}

struct Peer {
    address: IpAddr,
    port: u16,
    local_port: u16,
}

impl Log {
    fn record(&mut self, stamp: u64, peer: &Peer, kind: Kind, data: &[u8]) {
        let (detail, agent): (&[u8], &[u8]) = match (self.capture, kind) {
            (Capture::None, _) => (b"", b""),
            (_, Kind::Http) => (first_line(data), user_agent(data)),
            (_, Kind::Ssh) => (first_line(data), b""),
            (Capture::Prefix, _) => (data, b""),
            (Capture::Summary, _) => (b"", b""),
        };
        self.write(stamp, peer, kind.name(), data.len(), (detail, if kind == Kind::Http { 256 } else { 64 }), agent);
    }

    /// Journal and forward one record, within the source's budget. `detail` comes with its length limit.
    fn write(&mut self, stamp: u64, peer: &Peer, name: &str, bytes: usize, detail: (&[u8], usize), agent: &[u8]) {
        let (name, bytes, detail, agent) = match self.limiter.admit(peer.address, name == "login", stamp / 60) {
            Admit::Yes => (name, bytes, detail, agent),
            Admit::Marker => ("ratelimited", 0, (&b""[..], 0), &b""[..]),
            Admit::No => return,
        };
        self.line.clear();
        let _ = write!(self.line, "{stamp}\t{}\t{}\t{}\t{name}\t{bytes}\t", peer.address, peer.port, peer.local_port);
        let detail_at = self.line.len();
        escape_into(&mut self.line, detail.0, detail.1);
        let agent_at = self.line.len() + 1;
        self.line.push(b'\t');
        escape_into(&mut self.line, agent, 160);
        self.line.push(b'\n');
        if let Err(error) = self.journal.append(&self.line) {
            self.complain(stamp, &error);
        }
        // Forward the same escaped fields, after the per-source budget, so the
        // sensor cannot be driven to flood its collector.
        if let Some(forwarder) = &mut self.forwarder {
            let fields = Fields {
                stamp,
                source: peer.address,
                source_port: peer.port,
                local_port: peer.local_port,
                kind: name,
                bytes,
                detail: &self.line[detail_at..agent_at - 1],
                user_agent: &self.line[agent_at..self.line.len() - 1],
            };
            if !forwarder.send(&fields) && stamp >= self.last_forward_complaint + 60 {
                self.last_forward_complaint = stamp;
                eprintln!("observer: forwarding failed ({} records not sent so far); the journal is unaffected", forwarder.dropped);
            }
        }
    }

    fn flush(&mut self, stamp: u64) {
        if let Err(error) = self.journal.flush() {
            self.complain(stamp, &error);
        }
    }

    /// A full disk must not take the sensor down; keep serving and say so, at most once a minute.
    fn complain(&mut self, stamp: u64, error: &io::Error) {
        self.dropped += 1;
        if stamp >= self.last_complaint + 60 {
            self.last_complaint = stamp;
            eprintln!("observer: journal write failed: {error} ({} failures so far)", self.dropped);
        }
    }
}

/// Connections that say nothing are journaled after this long, not when they end,
/// so that an alert does not wait for a patient scanner.
const QUIET: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq)]
enum Recorded {
    No,
    AsSilent,
    Yes,
}

/// One tracked connection. `fd < 0` marks a free slot.
#[derive(Clone, Copy)]
struct Session {
    fd: RawFd,
    generation: u32,
    /// Client messages answered so far.
    step: u8,
    recorded: Recorded,
    /// When the connection is closed for inactivity.
    deadline: Option<Instant>,
    listener: u16,
    port: u16,
    address: IpAddr,
}

const FREE: Session = Session { fd: -1, generation: 0, step: 0, recorded: Recorded::No, deadline: None, listener: 0, port: 0, address: IpAddr::V4(Ipv4Addr::UNSPECIFIED) };

struct Bound {
    socket: TcpListener,
    port: u16,
    persona: Persona,
}

/// What makes this installation itself: kept across restarts, different on every machine.
struct Identity {
    seed: [u8; 32],
    host_key: SigningKey,
}

impl Identity {
    /// Read the seed beside the journal, or make one. Without a place to keep it
    /// the sensor still works, but shows a new SSH host key after each restart.
    fn load(journal: &std::path::Path) -> Self {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let path = journal.with_file_name("identity.key");
        let mut seed = [0u8; 32];
        let known = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path).and_then(|mut f| f.read_exact(&mut seed)).is_ok();
        if !known {
            let made = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).and_then(|()| {
                let _ = std::fs::remove_file(&path);
                std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?.write_all(&seed)
            });
            if let Err(e) = made {
                eprintln!("observer: cannot keep an identity in {}: {e}; the SSH host key will change at every start", path.display());
            }
        }
        Self { seed, host_key: SigningKey::new(&sentinelpot::sha256(&[&seed, b"ssh host key"])) }
    }
}

struct Observer {
    epoll: RawFd,
    listeners: Vec<Bound>,
    sessions: Vec<Session>,
    free: Vec<u32>,
    /// Per slot, what the persona remembers of the conversation.
    states: Vec<State>,
    /// Every pause until a deadline is equally long, so the order of entry is deadline order.
    /// Activity adds a new entry; older ones for the same session no longer match its deadline.
    deadlines: VecDeque<(u32, u32, Instant)>,
    /// Sessions that have sent nothing, and when to journal that.
    quiet: VecDeque<(u32, u32, Instant)>,
    /// Answers held back for a pause: when, slot, generation, whether to close after.
    paused: BinaryHeap<Reverse<(Instant, u32, u32, bool)>>,
    identity: Identity,
    exchanges: Cell<u32>,
    timeout: Duration,
    log: Log,
    scratch: Box<[u8; SCRATCH]>,
    /// Reused buffer for the reply being built.
    answer: Vec<u8>,
    host: String,
    /// Randomly keyed; source of per-connection challenge values.
    keys: std::collections::hash_map::RandomState,
    accepted: u64,
    stamp: u64,
    /// Interval between signs of life sent to the collector, and when the next is due.
    heartbeat: Option<(Duration, Instant)>,
}

enum Step {
    Keep,
    Close,
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn token(slot: u32, generation: u32) -> u64 {
    (generation as u64) << 32 | slot as u64
}

/// Hand a small reply to the kernel in one go. Replies are far smaller than a
/// socket's send buffer, so a short or refused send means the peer is not
/// reading; the caller closes rather than wait on it.
fn send_all(fd: RawFd, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    // SAFETY: `bytes` is a live slice.
    let n = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
    n == bytes.len() as isize
}

fn unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn peer_of(storage: &libc::sockaddr_storage) -> (IpAddr, u16) {
    let storage: *const libc::sockaddr_storage = storage;
    match unsafe { (*storage).ss_family } as libc::c_int {
        libc::AF_INET => {
            // SAFETY: the kernel filled a sockaddr_in for AF_INET; sockaddr_storage is large and aligned enough.
            let v4 = unsafe { &*storage.cast::<libc::sockaddr_in>() };
            (IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr))), u16::from_be(v4.sin_port))
        }
        libc::AF_INET6 => {
            // SAFETY: as above, for sockaddr_in6.
            let v6 = unsafe { &*storage.cast::<libc::sockaddr_in6>() };
            let address = Ipv6Addr::from(v6.sin6_addr.s6_addr);
            // Dual-stack listeners report IPv4 peers as ::ffff:a.b.c.d; journal them as IPv4.
            (address.to_ipv4_mapped().map_or(IpAddr::V6(address), IpAddr::V4), u16::from_be(v6.sin6_port))
        }
        _ => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    }
}

impl Observer {
    fn new(listeners: Vec<Bound>, log: Log, capacity: usize, timeout: Duration, host: String, heartbeat: Duration, identity: Identity) -> io::Result<Self> {
        // SAFETY: plain syscall, result checked below.
        let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll < 0 {
            return Err(io::Error::last_os_error());
        }
        let log_forwards = log.forwarder.is_some();
        Ok(Self {
            epoll,
            listeners,
            sessions: vec![FREE; capacity],
            free: (0..capacity as u32).rev().collect(),
            states: (0..capacity).map(|_| State::default()).collect(),
            deadlines: VecDeque::with_capacity(capacity * 2),
            quiet: VecDeque::with_capacity(capacity * 2),
            paused: BinaryHeap::new(),
            identity,
            exchanges: Cell::new(0),
            timeout,
            log,
            scratch: Box::new([0; SCRATCH]),
            answer: Vec::with_capacity(1024),
            host,
            keys: std::collections::hash_map::RandomState::new(),
            accepted: 0,
            stamp: unix_seconds(),
            heartbeat: (log_forwards && !heartbeat.is_zero()).then(|| (heartbeat, Instant::now())),
        })
    }

    fn control(&self, op: libc::c_int, fd: RawFd, events: u32, data: u64) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: data };
        // SAFETY: `event` is valid for the duration of the call.
        if unsafe { libc::epoll_ctl(self.epoll, op, fd, &mut event) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn peer(&self, slot: u32) -> Peer {
        let session = &self.sessions[slot as usize];
        Peer { address: session.address, port: session.port, local_port: self.listeners[session.listener as usize].port }
    }

    /// Close a session. One that never sent anything is journaled as `silent`.
    fn finish(&mut self, slot: u32) {
        let session = self.sessions[slot as usize];
        if session.fd < 0 {
            return;
        }
        if session.recorded == Recorded::No {
            let peer = self.peer(slot);
            self.log.record(self.stamp, &peer, Kind::Silent, &[]);
        }
        // SAFETY: the slot owns this descriptor; closing also removes it from epoll.
        unsafe { libc::close(session.fd) };
        let session = &mut self.sessions[slot as usize];
        session.fd = -1;
        session.generation = session.generation.wrapping_add(1);
        self.states[slot as usize] = State::default();
        self.free.push(slot);
    }

    /// Read whatever has arrived, journal it and, for HTTP, answer it. Never blocks.
    fn read_request(&mut self, slot: u32) -> Step {
        let fd = self.sessions[slot as usize].fd;
        // SAFETY: scratch is a live buffer of SCRATCH bytes.
        let n = unsafe { libc::recv(fd, self.scratch.as_mut_ptr().cast(), SCRATCH, 0) };
        if n < 0 {
            return match errno() {
                libc::EAGAIN | libc::EINTR => Step::Keep,
                _ => Step::Close,
            };
        }
        if n == 0 {
            return Step::Close;
        }
        let peer = self.peer(slot);
        let data = &self.scratch[..n as usize];
        let session = &mut self.sessions[slot as usize];
        let state = &mut self.states[slot as usize];
        let persona = self.listeners[session.listener as usize].persona;
        let web = matches!(persona, Persona::Http | Persona::WebLogin | Persona::Raw);
        if session.recorded != Recorded::Yes || web && persona::is_http(data) {
            // Only a connection's first message is journaled, since later ones may be
            // passwords; but web clients send several requests over one connection.
            self.log.record(self.stamp, &peer, classify(data), data);
            session.recorded = Recorded::Yes;
        }
        if let Some(who) = persona::identity(persona, data) {
            state.logins.push(who);
        }
        let nonce = std::hash::BuildHasher::hash_one(&self.keys, (self.accepted, slot, session.step));
        let context = Context {
            host: &self.host, peer: peer.address, unix_seconds: self.stamp, nonce, connection: self.accepted as u32,
            seed: &self.identity.seed, host_key: &self.identity.host_key, exchanges: &self.exchanges,
        };
        self.answer.clear();
        let next = persona::reply(persona, state, data, &context, &mut self.answer);
        for who in state.logins.drain(..) {
            if self.log.capture != Capture::None {
                self.log.write(self.stamp, &peer, "login", data.len(), (who.as_bytes(), 400), b"");
            }
        }
        session.step += 1;
        if !send_all(session.fd, &self.answer) || next == Next::Close || session.step >= MAX_STEPS {
            return Step::Close;
        }
        if matches!(next, Next::Later | Next::LaterClose) {
            // Around the two to three seconds PAM takes, and never quite the same.
            let when = Instant::now() + Duration::from_millis(1900 + nonce % 1200);
            self.paused.push(Reverse((when, slot, session.generation, next == Next::LaterClose)));
            // Stop listening meanwhile. If the socket is not registered yet, accept_burst does this.
            let (fd, data) = (session.fd, token(slot, session.generation));
            let _ = self.control(libc::EPOLL_CTL_MOD, fd, 0, data);
        }
        self.touch(slot);
        Step::Keep
    }

    /// Start the inactivity clock again.
    fn touch(&mut self, slot: u32) {
        let deadline = Instant::now() + self.timeout;
        let session = &mut self.sessions[slot as usize];
        session.deadline = Some(deadline);
        self.deadlines.push_back((slot, session.generation, deadline));
    }

    fn current(sessions: &[Session], slot: u32, generation: u32) -> bool {
        sessions[slot as usize].fd >= 0 && sessions[slot as usize].generation == generation
    }

    /// Send the answers whose pause is over.
    fn resume(&mut self, now: Instant) {
        while let Some(&Reverse((when, slot, generation, close))) = self.paused.peek() {
            if when > now {
                break;
            }
            self.paused.pop();
            if !Self::current(&self.sessions, slot, generation) {
                continue;
            }
            let fd = self.sessions[slot as usize].fd;
            let answer = std::mem::take(&mut self.states[slot as usize].later);
            let listening = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
            if !send_all(fd, &answer) || close || self.control(libc::EPOLL_CTL_MOD, fd, listening, token(slot, generation)).is_err() {
                self.finish(slot);
            } else {
                self.touch(slot);
            }
        }
    }

    /// Journal the connections that have been silent for a while.
    fn note_quiet(&mut self, now: Instant) {
        while let Some(&(slot, generation, when)) = self.quiet.front() {
            let waiting = Self::current(&self.sessions, slot, generation) && self.sessions[slot as usize].recorded == Recorded::No;
            if waiting && when > now {
                break;
            }
            self.quiet.pop_front();
            if waiting {
                let peer = self.peer(slot);
                self.log.record(self.stamp, &peer, Kind::Silent, &[]);
                self.sessions[slot as usize].recorded = Recorded::AsSilent;
            }
        }
        if self.quiet.len() >= self.sessions.len() * 2 {
            let sessions = &self.sessions;
            self.quiet.retain(|&(slot, generation, _)| Self::current(sessions, slot, generation) && sessions[slot as usize].recorded == Recorded::No);
        }
    }

    fn evict_oldest(&mut self) {
        while let Some((slot, generation, deadline)) = self.deadlines.pop_front() {
            let session = self.sessions[slot as usize];
            if session.fd >= 0 && session.generation == generation && session.deadline == Some(deadline) {
                self.finish(slot);
                return;
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(slot, generation, deadline)) = self.deadlines.front() {
            let session = self.sessions[slot as usize];
            let live = session.fd >= 0 && session.generation == generation && session.deadline == Some(deadline);
            if live && deadline > now {
                break;
            }
            self.deadlines.pop_front();
            if live {
                self.finish(slot);
            }
        }
        // Entries for sessions that already closed are skipped lazily above; under
        // sustained fast traffic they would pile up behind one slow session.
        if self.deadlines.len() >= self.sessions.len() * 2 {
            let sessions = &self.sessions;
            self.deadlines.retain(|&(slot, generation, deadline)| {
                let session = sessions[slot as usize];
                session.fd >= 0 && session.generation == generation && session.deadline == Some(deadline)
            });
        }
    }

    fn accept_burst(&mut self, index: usize) {
        let (listener, persona) = (self.listeners[index].socket.as_raw_fd(), self.listeners[index].persona);
        for _ in 0..ACCEPT_BURST {
            // SAFETY: all-zero is a valid sockaddr_storage.
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            // SAFETY: storage and length describe a writable buffer of that size.
            let fd = unsafe { libc::accept4(listener, (&raw mut storage).cast(), &mut length, libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
            if fd < 0 {
                match errno() {
                    libc::EAGAIN => break,
                    // Out of descriptors or memory: shed the oldest session and retry later.
                    libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM => {
                        self.evict_oldest();
                        break;
                    }
                    // Per-connection failures (peer already gone, etc.) are not fatal.
                    _ => continue,
                }
            }
            if self.free.is_empty() {
                self.evict_oldest();
            }
            let Some(slot) = self.free.pop() else {
                // SAFETY: fd was just returned by accept4 and is owned here.
                unsafe { libc::close(fd) };
                continue;
            };
            let generation = self.sessions[slot as usize].generation;
            let (address, port) = peer_of(&storage);
            self.sessions[slot as usize] = Session { fd, generation, step: 0, recorded: Recorded::No, deadline: None, listener: index as u16, port, address };
            self.accepted = self.accepted.wrapping_add(1);
            let nonce = std::hash::BuildHasher::hash_one(&self.keys, self.accepted);
            let context = Context {
                host: &self.host, peer: address, unix_seconds: self.stamp, nonce, connection: self.accepted as u32,
                seed: &self.identity.seed, host_key: &self.identity.host_key, exchanges: &self.exchanges,
            };
            self.answer.clear();
            persona::greet(persona, &context, &mut self.answer);
            if !send_all(fd, &self.answer) {
                self.finish(slot);
                continue;
            }
            // The request has usually arrived with the handshake; try before registering.
            if let Step::Close = self.read_request(slot) {
                self.finish(slot);
                continue;
            }
            // An answer already waiting for its pause? Then listen only afterwards.
            let interest = if self.states[slot as usize].later.is_empty() { (libc::EPOLLIN | libc::EPOLLRDHUP) as u32 } else { 0 };
            if self.control(libc::EPOLL_CTL_ADD, fd, interest, token(slot, generation)).is_err() {
                self.finish(slot);
                continue;
            }
            if self.sessions[slot as usize].recorded == Recorded::No {
                self.touch(slot);
                self.quiet.push_back((slot, generation, Instant::now() + QUIET));
            }
        }
    }

    fn run(&mut self) -> io::Result<()> {
        for (index, bound) in self.listeners.iter().enumerate() {
            self.control(libc::EPOLL_CTL_ADD, bound.socket.as_raw_fd(), libc::EPOLLIN as u32, LISTENER_BASE + index as u64)?;
        }
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EVENT_BATCH];
        let mut pending: Vec<usize> = Vec::with_capacity(self.listeners.len());
        loop {
            self.log.flush(self.stamp);
            if let (Some((interval, due)), Some(forwarder)) = (&mut self.heartbeat, &mut self.log.forwarder) {
                let now = Instant::now();
                if now >= *due {
                    *due = now + *interval;
                    let detail = concat!("version=", env!("CARGO_PKG_VERSION"));
                    let nobody = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                    forwarder.send(&Fields { stamp: unix_seconds(), source: nobody, source_port: 0, local_port: 0, kind: "heartbeat", bytes: 0, detail: detail.as_bytes(), user_agent: b"-" });
                }
            }
            let wake = [self.deadlines.front().map(|d| d.2), self.quiet.front().map(|d| d.2), self.paused.peek().map(|p| p.0 .0), self.heartbeat.map(|h| h.1)].into_iter().flatten().min();
            let timeout = match wake {
                Some(deadline) => deadline.saturating_duration_since(Instant::now()).as_millis().min(3_600_000) as i32 + 1,
                None => -1,
            };
            // SAFETY: `events` is valid for EVENT_BATCH entries.
            let ready = unsafe { libc::epoll_wait(self.epoll, events.as_mut_ptr(), EVENT_BATCH as i32, timeout) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            let second = unix_seconds();
            if second != self.stamp {
                self.exchanges.set(0);
            }
            self.stamp = second;
            pending.clear();
            for event in &events[..ready as usize] {
                let (data, flags) = (event.u64, event.events);
                if data >= LISTENER_BASE {
                    pending.push((data - LISTENER_BASE) as usize);
                    continue;
                }
                let (slot, generation) = (data as u32, (data >> 32) as u32);
                let session = self.sessions[slot as usize];
                if session.fd < 0 || session.generation != generation {
                    continue;
                }
                let step = if flags & libc::EPOLLERR as u32 != 0 {
                    Step::Close
                } else {
                    // On hangup this still reads first, so data sent just before a close is journaled.
                    self.read_request(slot)
                };
                if let Step::Close = step {
                    self.finish(slot);
                }
            }
            let now = Instant::now();
            self.resume(now);
            self.note_quiet(now);
            self.expire(now);
            // Accept last so slots freed above are reused within the same iteration.
            for &index in &pending {
                self.accept_burst(index);
            }
        }
    }
}

/// This machine's short host name, reduced to what is safe in a banner or a syslog header.
fn machine_name() -> String {
    let mut buffer = [0u8; 256];
    // SAFETY: the buffer is writable for the length given; the result is NUL-terminated or truncated.
    let ok = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len() - 1) } == 0;
    let name: String = buffer.iter().take_while(|&&b| b != 0 && b != b'.').filter(|b| b.is_ascii_alphanumeric() || **b == b'-').map(|&b| b as char).take(15).collect();
    if ok && !name.is_empty() { name } else { "localhost".into() }
}

/// Raise the soft descriptor limit to the hard limit and return it.
fn descriptor_limit() -> usize {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a valid in/out pointer for both calls.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return 1024;
        }
        if limit.rlim_cur < limit.rlim_max {
            let raised = libc::rlimit { rlim_cur: limit.rlim_max, rlim_max: limit.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                limit = raised;
            }
        }
    }
    limit.rlim_cur.min(1 << 30) as usize
}

/// Give up root for good. Called after binding and before any network input is read.
fn drop_privileges(run_as: Option<(u32, u32)>) -> io::Result<()> {
    // SAFETY: plain syscalls with checked results; no pointers other than the null group list.
    unsafe {
        if libc::geteuid() == 0 {
            let (uid, gid) = run_as.unwrap_or(UNPRIVILEGED);
            if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(0) == 0 || libc::geteuid() == 0 {
                return Err(io::Error::other("privileges could not be dropped"));
            }
        }
        // From here on no exec can regain privileges either.
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn serve(config: Config) -> Result<(), String> {
    let mut listeners = Vec::with_capacity(config.listen.len());
    for listen in &config.listen {
        let socket = TcpListener::bind(listen.addr).map_err(|e| format!("cannot listen on {}: {e}", listen.addr))?;
        socket.set_nonblocking(true).map_err(|e| e.to_string())?;
        // std binds with a short accept queue; a scan burst would overflow it and stall on SYN retries.
        // SAFETY: re-issuing listen on a listening socket only updates its backlog.
        if unsafe { libc::listen(socket.as_raw_fd(), BACKLOG) } < 0 {
            return Err(format!("listen on {}: {}", listen.addr, io::Error::last_os_error()));
        }
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();
        listeners.push(Bound { socket, port, persona: listen.persona });
    }
    // SAFETY: getter without arguments.
    let started_as_root = unsafe { libc::geteuid() } == 0;
    // Read while still privileged, so the key file can be root-only.
    let forward_key = match &config.forward_key_file {
        Some(path) => {
            // Root-only on disk. Under systemd the service is unprivileged and reads the
            // copy systemd provides as a credential of the same name instead.
            let credential = std::env::var_os("CREDENTIALS_DIRECTORY").zip(path.file_name()).map(|(dir, name)| std::path::Path::new(&dir).join(name));
            let raw = std::fs::read(path)
                .or_else(|first| credential.map_or(Err(()), |copy| std::fs::read(copy).map_err(|_| ())).map_err(|()| first))
                .map_err(|e| format!("cannot read forward_key_file {}: {e}", path.display()))?;
            let key = raw.trim_ascii().to_vec();
            if !(32..=4096).contains(&key.len()) {
                return Err(format!("forward_key_file {} must hold 32 to 4096 characters, found {}", path.display(), key.len()));
            }
            Some(key)
        }
        None => None,
    };
    drop_privileges(config.run_as).map_err(|e| format!("cannot drop privileges: {e}"))?;
    // Opened only after the drop, so a journal the service identity cannot write fails here, loudly.
    // SAFETY: getters without arguments.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let journal = Journal::open(config.journal.clone(), config.journal_max_bytes).map_err(|e| {
        let hint = if started_as_root && e.kind() == io::ErrorKind::PermissionDenied {
            format!(" (started as root, the observer switched to uid {uid} gid {gid}; make the journal directory writable by it or set run_as)")
        } else {
            String::new()
        };
        format!("cannot open journal {}: {e}{hint}", config.journal.display())
    })?;
    let identity = Identity::load(&config.journal);
    // Reserve descriptors for stdio, listeners, epoll, the journal and its rotation.
    let capacity = config.max_sessions.min(descriptor_limit().saturating_sub(16 + listeners.len())).max(16);
    for listen in &config.listen {
        eprintln!("observer: listening on {} ({})", listen.addr, listen.persona.name());
    }
    eprintln!("observer: journal {} | {capacity} sessions | capture {} | uid {uid} gid {gid}", config.journal.display(), config.capture.name());
    if capacity < config.max_sessions {
        eprintln!("observer: max_sessions reduced from {} to {capacity} by the open-file limit", config.max_sessions);
    }
    let host = config.hostname.clone().unwrap_or_else(machine_name);
    let forwarder = match config.forward {
        Some(target) => {
            eprintln!("observer: forwarding records to {target} (syslog over UDP, {})", if forward_key.is_some() { "signed" } else { "unsigned" });
            Some(Forwarder::new(target, forward_key, host.clone()).map_err(|e| format!("cannot set up forwarding to {target}: {e}"))?)
        }
        None => None,
    };
    let log = Log {
        journal,
        limiter: Limiter::new(config.rate_limit_per_minute),
        capture: config.capture,
        forwarder,
        line: Vec::with_capacity(2048),
        dropped: 0,
        last_complaint: 0,
        last_forward_complaint: 0,
    };
    let mut observer = Observer::new(listeners, log, capacity, config.timeout, host, config.heartbeat, identity).map_err(|e| e.to_string())?;
    observer.run().map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    let command = config::from_args(std::env::args().skip(1), |path| std::fs::read_to_string(path));
    let outcome = match command {
        Ok(Command::Help) => {
            print!("{}", config::HELP);
            Ok(())
        }
        Ok(Command::Version) => {
            println!("observer {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Ok(Command::Check(config)) => {
            print!("{}", config.describe());
            Ok(())
        }
        Ok(Command::Run(config)) => serve(config),
        Err(error) => Err(error),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("observer: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(classify(b"GET / HTTP/1.1"), Kind::Http);
        assert_eq!(classify(b"PROPFIND / HTTP/1.1"), Kind::Http);
        assert_eq!(classify(b"GETX"), Kind::Tcp);
        assert_eq!(classify(b"SSH-2.0-libssh_0.9.6\r\n"), Kind::Ssh);
        assert_eq!(classify(b"\x16\x03\x01\x02\x00"), Kind::Tls);
        assert_eq!(classify(b"\x16"), Kind::Tcp);
        assert_eq!(classify(b""), Kind::Tcp);
    }

    #[test]
    fn request_summary() {
        let request = b"GET /.env HTTP/1.1\r\nHost: x\r\nUSER-AGENT:  zgrab/0.x \r\nAuthorization: Basic c2VjcmV0\r\n\r\n";
        assert_eq!(first_line(request), b"GET /.env HTTP/1.1");
        assert_eq!(user_agent(request), b"zgrab/0.x");
        assert_eq!(user_agent(b"GET / HTTP/1.1\r\n\r\n"), b"");
        assert_eq!(user_agent(b"GET /?user-agent: HTTP/1.1\r\n\r\n"), b"");
    }

    #[test]
    fn peers_are_decoded_and_v4_mapped_addresses_unwrapped() {
        // SAFETY: all-zero is a valid sockaddr_storage; the casts stay within it.
        unsafe {
            let mut storage: libc::sockaddr_storage = std::mem::zeroed();
            let v6 = &mut *(&raw mut storage).cast::<libc::sockaddr_in6>();
            v6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            v6.sin6_port = 4242u16.to_be();
            v6.sin6_addr.s6_addr = "::ffff:203.0.113.7".parse::<Ipv6Addr>().unwrap().octets();
            assert_eq!(peer_of(&storage), ("203.0.113.7".parse().unwrap(), 4242));
            v6.sin6_addr.s6_addr = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
            assert_eq!(peer_of(&storage), ("2001:db8::1".parse().unwrap(), 4242));
        }
    }
}
