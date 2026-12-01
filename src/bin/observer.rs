//! Bounded defensive TCP/HTTP observation service. No credentials or payloads retained.
//!
//! Single-threaded epoll loop. Memory is fixed at startup: a session slab, one
//! shared scratch buffer and one journal buffer. Nothing is allocated per
//! connection. When the slab is full the oldest session is evicted, so silent
//! connections can never stop new ones from being observed.
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Upper bound on concurrently tracked connections (also clamped by RLIMIT_NOFILE).
const MAX_SESSIONS: usize = 4096;
const SESSION_TIMEOUT: Duration = Duration::from_secs(5);
const JOURNAL_LIMIT: u64 = 8 * 1024 * 1024;
const BACKLOG: libc::c_int = 4096;
const ACCEPT_BURST: usize = 256;
const EVENT_BATCH: usize = 256;
/// Large enough that an ordinary request is consumed whole, so closing does not reset the peer.
const SCRATCH: usize = 16 * 1024;
const RESPONSE: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const LISTENER: u64 = u64::MAX;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Http,
    Tcp,
}

fn classify(buf: &[u8]) -> Kind {
    const METHODS: [&[u8]; 4] = [b"GET ", b"POST ", b"HEAD ", b"OPTIONS "];
    if METHODS.iter().any(|p| buf.starts_with(p)) { Kind::Http } else { Kind::Tcp }
}

struct Journal {
    file: BufWriter<File>,
    path: PathBuf,
    size: u64,
    limit: u64,
    stamp: u64,
    /// "<unix seconds> " rendered once per second rather than once per record.
    prefix: Vec<u8>,
}

impl Journal {
    fn open(path: PathBuf, limit: u64) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self { file: BufWriter::with_capacity(64 * 1024, file), path, size, limit, stamp: u64::MAX, prefix: Vec::with_capacity(24) })
    }

    fn record(&mut self, kind: Kind, stamp: u64) -> io::Result<()> {
        if stamp != self.stamp {
            self.stamp = stamp;
            self.prefix.clear();
            write!(self.prefix, "{stamp} ")?;
        }
        let word: &[u8] = match kind {
            Kind::Http => b"http\n",
            Kind::Tcp => b"tcp\n",
        };
        let len = (self.prefix.len() + word.len()) as u64;
        if self.size + len > self.limit {
            self.file.flush()?;
            self.file.get_ref().sync_data()?;
            std::fs::rename(&self.path, self.path.with_extension("previous"))?;
            let file = OpenOptions::new().create_new(true).append(true).open(&self.path)?;
            self.file = BufWriter::with_capacity(64 * 1024, file);
            self.size = 0;
        }
        self.file.write_all(&self.prefix)?;
        self.file.write_all(word)?;
        self.size += len;
        Ok(())
    }
}

/// One tracked connection. `fd < 0` marks a free slot.
#[derive(Clone, Copy)]
struct Session {
    fd: RawFd,
    generation: u32,
    sent: u16,
    responding: bool,
}

struct Observer {
    epoll: RawFd,
    sessions: Vec<Session>,
    free: Vec<u32>,
    /// Every session has the same lifetime, so arrival order is deadline order.
    deadlines: VecDeque<(u32, u32, Instant)>,
    journal: Journal,
    scratch: Box<[u8; SCRATCH]>,
    stamp: u64,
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

impl Observer {
    fn new(journal: Journal, capacity: usize) -> io::Result<Self> {
        // SAFETY: plain syscall, result checked below.
        let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            epoll,
            sessions: vec![Session { fd: -1, generation: 0, sent: 0, responding: false }; capacity],
            free: (0..capacity as u32).rev().collect(),
            deadlines: VecDeque::with_capacity(capacity * 2),
            journal,
            scratch: Box::new([0; SCRATCH]),
            stamp: 0,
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

    fn release(&mut self, slot: u32) {
        let session = &mut self.sessions[slot as usize];
        if session.fd >= 0 {
            // SAFETY: the slot owns this descriptor; closing also removes it from epoll.
            unsafe { libc::close(session.fd) };
            session.fd = -1;
            session.generation = session.generation.wrapping_add(1);
            self.free.push(slot);
        }
    }

    /// Read whatever has arrived and, for HTTP, answer it. Never blocks.
    fn read_request(&mut self, slot: u32) -> io::Result<Step> {
        let fd = self.sessions[slot as usize].fd;
        // SAFETY: scratch is a live buffer of SCRATCH bytes.
        let n = unsafe { libc::recv(fd, self.scratch.as_mut_ptr().cast(), SCRATCH, 0) };
        if n < 0 {
            return Ok(match errno() {
                libc::EAGAIN | libc::EINTR => Step::Keep,
                _ => Step::Close,
            });
        }
        if n == 0 {
            return Ok(Step::Close);
        }
        let kind = classify(&self.scratch[..n as usize]);
        self.journal.record(kind, self.stamp)?;
        match kind {
            Kind::Tcp => Ok(Step::Close),
            Kind::Http => self.respond(slot),
        }
    }

    fn respond(&mut self, slot: u32) -> io::Result<Step> {
        let session = &mut self.sessions[slot as usize];
        let rest = &RESPONSE[session.sent as usize..];
        // SAFETY: `rest` is a live slice.
        let n = unsafe { libc::send(session.fd, rest.as_ptr().cast(), rest.len(), libc::MSG_NOSIGNAL) };
        if n < 0 && !matches!(errno(), libc::EAGAIN | libc::EINTR) {
            return Ok(Step::Close);
        }
        session.sent += n.max(0) as u16;
        if session.sent as usize == RESPONSE.len() {
            return Ok(Step::Close);
        }
        // Send buffer full (practically unreachable for one small response): wait for space.
        session.responding = true;
        let (fd, data) = (session.fd, token(slot, session.generation));
        let add = self.control(libc::EPOLL_CTL_ADD, fd, libc::EPOLLOUT as u32, data);
        match add {
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => self.control(libc::EPOLL_CTL_MOD, fd, libc::EPOLLOUT as u32, data)?,
            other => other?,
        }
        Ok(Step::Keep)
    }

    fn evict_oldest(&mut self) {
        while let Some((slot, generation, _)) = self.deadlines.pop_front() {
            let session = self.sessions[slot as usize];
            if session.fd >= 0 && session.generation == generation {
                self.release(slot);
                return;
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(slot, generation, deadline)) = self.deadlines.front() {
            let session = self.sessions[slot as usize];
            let live = session.fd >= 0 && session.generation == generation;
            if live && deadline > now {
                break;
            }
            self.deadlines.pop_front();
            if live {
                self.release(slot);
            }
        }
        // Entries for sessions that already closed are skipped lazily above; under
        // sustained fast traffic they would pile up behind one slow session.
        if self.deadlines.len() >= self.sessions.len() * 2 {
            let sessions = &self.sessions;
            self.deadlines.retain(|&(slot, generation, _)| {
                let session = sessions[slot as usize];
                session.fd >= 0 && session.generation == generation
            });
        }
    }

    fn accept_burst(&mut self, listener: RawFd) -> io::Result<()> {
        for _ in 0..ACCEPT_BURST {
            // SAFETY: no address buffer is requested.
            let fd = unsafe { libc::accept4(listener, std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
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
            self.sessions[slot as usize] = Session { fd, generation, sent: 0, responding: false };
            // The request has usually arrived with the handshake; try before registering.
            match self.read_request(slot)? {
                Step::Close => {
                    self.release(slot);
                    continue;
                }
                Step::Keep => {}
            }
            if !self.sessions[slot as usize].responding {
                let interest = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
                if self.control(libc::EPOLL_CTL_ADD, fd, interest, token(slot, generation)).is_err() {
                    self.release(slot);
                    continue;
                }
            }
            self.deadlines.push_back((slot, generation, Instant::now() + SESSION_TIMEOUT));
        }
        Ok(())
    }

    fn run(&mut self, listener: &TcpListener) -> io::Result<()> {
        let listener = listener.as_raw_fd();
        self.control(libc::EPOLL_CTL_ADD, listener, libc::EPOLLIN as u32, LISTENER)?;
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EVENT_BATCH];
        loop {
            self.journal.file.flush()?;
            let timeout = match self.deadlines.front() {
                Some(&(_, _, deadline)) => deadline.saturating_duration_since(Instant::now()).as_millis() as i32 + 1,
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
            self.stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            let mut accept = false;
            for event in &events[..ready as usize] {
                let (data, flags) = (event.u64, event.events);
                if data == LISTENER {
                    accept = true;
                    continue;
                }
                let (slot, generation) = (data as u32, (data >> 32) as u32);
                let session = self.sessions[slot as usize];
                if session.fd < 0 || session.generation != generation {
                    continue;
                }
                let step = if flags & libc::EPOLLERR as u32 != 0 {
                    Step::Close
                } else if session.responding {
                    self.respond(slot)?
                } else {
                    // On hangup this still reads first, so data sent just before a close is journaled.
                    self.read_request(slot)?
                };
                if matches!(step, Step::Close) {
                    self.release(slot);
                }
            }
            self.expire(Instant::now());
            // Accept last so slots freed above are reused within the same iteration.
            if accept {
                self.accept_burst(listener)?;
            }
        }
    }
}

fn session_capacity() -> usize {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a valid out-pointer.
    let known = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0;
    let descriptors = if known { limit.rlim_cur.min(usize::MAX as libc::rlim_t) as usize } else { 1024 };
    // Reserve room for stdio, listener, epoll, journal and its rotation.
    MAX_SESSIONS.min(descriptors.saturating_sub(16)).max(16)
}

fn main() -> io::Result<()> {
    let addr = std::env::args().nth(1).unwrap_or_else(|| "127.0.0.1:8089".into());
    let path = std::env::args().nth(2).unwrap_or_else(|| "events.log".into());
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    // std binds with a short accept queue; a scan burst would overflow it and stall on SYN retries.
    // SAFETY: re-issuing listen on a listening socket only updates its backlog.
    if unsafe { libc::listen(listener.as_raw_fd(), BACKLOG) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let journal = Journal::open(path.into(), JOURNAL_LIMIT)?;
    Observer::new(journal, session_capacity())?.run(&listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(classify(b"GET / HTTP/1.1"), Kind::Http);
        assert_eq!(classify(b"OPTIONS * HTTP/1.1"), Kind::Http);
        assert_eq!(classify(b"GETX"), Kind::Tcp);
        assert_eq!(classify(b"\xff"), Kind::Tcp);
        assert_eq!(classify(b""), Kind::Tcp);
    }

    #[test]
    fn journal_rotates_within_limit() {
        let dir = std::env::temp_dir().join(format!("observer-journal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.log");
        let _ = std::fs::remove_file(&path);
        let mut journal = Journal::open(path.clone(), 64).unwrap();
        for i in 0..20 {
            journal.record(if i % 2 == 0 { Kind::Http } else { Kind::Tcp }, 1_700_000_000 + i / 7).unwrap();
        }
        journal.file.flush().unwrap();
        let current = std::fs::read_to_string(&path).unwrap();
        let previous = std::fs::read_to_string(path.with_extension("previous")).unwrap();
        assert!(current.len() <= 64 && previous.len() <= 64);
        assert_eq!(journal.size as usize, current.len());
        for line in current.lines().chain(previous.lines()) {
            let (stamp, kind) = line.split_once(' ').unwrap();
            assert!(stamp.parse::<u64>().is_ok() && matches!(kind, "http" | "tcp"), "{line:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
