//! The server side of SSH up to the point of refusing every login: the reward is
//! the account names being tried. Passwords arrive decrypted and are dropped
//! unread. Follows what OpenSSH 9.6 on Ubuntu 24.04 sends.
//!
//! The one deliberate difference in what is offered: no post-quantum key exchange
//! (clients would prefer it, and it is not implemented) and only an Ed25519 host
//! key, as on a server whose administrator removed the others.
use crate::crypto::{chacha20, hmac_sha512, poly1305, x25519, Aes};
use crate::persona::{Context, Next, State};
use sentinelpot::{hmac_sha256, sha256};

pub const BANNER: &[u8] = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n";
const KEX: &str = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com";
const CIPHERS: &str = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com";
const MACS: &str = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1";
const SIGNATURES: &str = "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256";
/// Longest packet accepted. Nothing before a login needs more.
const LONGEST: usize = 8 * 1024;
const MAX_TRIES: u8 = 6;

enum Cipher {
    None,
    ChaCha { body: [u8; 32], length: [u8; 32] },
    Ctr { aes: Aes, counter: u128, mac: Vec<u8>, wide: bool, etm: bool },
    Gcm { aes: Aes, iv: u128 },
}

impl Cipher {
    fn block(&self) -> usize {
        if matches!(self, Cipher::Ctr { .. } | Cipher::Gcm { .. }) { 16 } else { 8 }
    }
    /// Whether the length field is left out when padding to the block size.
    fn length_apart(&self) -> bool {
        matches!(self, Cipher::ChaCha { .. } | Cipher::Gcm { .. } | Cipher::Ctr { etm: true, .. })
    }
    fn tag(&self) -> usize {
        match self {
            Cipher::None => 0,
            Cipher::Ctr { wide, .. } => if *wide { 64 } else { 32 },
            _ => 16,
        }
    }
}

fn mac(key: &[u8], wide: bool, sequence: u32, data: &[u8]) -> Vec<u8> {
    let message = [&sequence.to_be_bytes(), data].concat();
    if wide { hmac_sha512(key, &message).to_vec() } else { hmac_sha256(key, &message).to_vec() }
}

fn chacha_tag(body: &[u8; 32], sequence: u64, sealed: &[u8]) -> [u8; 16] {
    let mut key = [0; 32];
    chacha20(body, sequence, 0, &mut key);
    poly1305(&key, sealed)
}

/// What both sides agreed on.
struct Choice {
    ciphers: [String; 2],
    macs: [String; 2],
    strict: bool,
    extensions: bool,
}

#[derive(PartialEq, Clone, Copy)]
enum Phase {
    Version,
    Offer,
    Exchange,
    NewKeys,
    Service,
    Login,
}

pub struct Ssh {
    phase: Phase,
    input: Vec<u8>,
    /// Bytes at the start of `input` whose length field is already decrypted, for aes-ctr.
    opened: bool,
    client_version: Vec<u8>,
    client_offer: Vec<u8>,
    our_offer: Vec<u8>,
    choice: Option<Choice>,
    skip_guess: bool,
    receive: Cipher,
    next_receive: Option<Cipher>,
    send: Cipher,
    sequence: [u32; 2], // receive, send
    users: Vec<String>,
    tries: u8,
}

fn put(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn put_integer(out: &mut Vec<u8>, big_endian: &[u8]) {
    let start = big_endian.iter().position(|&b| b != 0).unwrap_or(big_endian.len());
    let digits = &big_endian[start..];
    let sign = usize::from(digits.first().is_some_and(|b| b & 0x80 != 0));
    out.extend_from_slice(&((digits.len() + sign) as u32).to_be_bytes());
    out.resize(out.len() + sign, 0);
    out.extend_from_slice(digits);
}

fn take<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let value = data.get(4..4usize.checked_add(length)?)?;
    *data = &data[4 + length..];
    Some(value)
}

/// The client's first choice that the server also has.
fn agree(client: &str, server: &str) -> Option<String> {
    client.split(',').find(|name| server.split(',').any(|s| s == *name)).map(str::to_string)
}

impl Ssh {
    pub fn new() -> Self {
        Self {
            phase: Phase::Version, input: Vec::new(), opened: false, client_version: Vec::new(), client_offer: Vec::new(), our_offer: Vec::new(), choice: None,
            skip_guess: false, receive: Cipher::None, next_receive: None, send: Cipher::None, sequence: [0, 0], users: Vec::new(), tries: 0,
        }
    }

    fn write(&mut self, payload: &[u8], out: &mut Vec<u8>) {
        let sequence = self.sequence[1];
        self.sequence[1] = sequence.wrapping_add(1);
        let block = self.send.block();
        let counted = payload.len() + 1 + if self.send.length_apart() { 0 } else { 4 };
        let mut padding = block - counted % block;
        if padding < 4 {
            padding += block;
        }
        let start = out.len();
        out.extend_from_slice(&((payload.len() + 1 + padding) as u32).to_be_bytes());
        out.push(padding as u8);
        out.extend_from_slice(payload);
        out.resize(out.len() + padding, 0);
        let packet = &mut out[start..];
        let tag = match &mut self.send {
            Cipher::None => return,
            Cipher::ChaCha { body, length } => {
                let (head, rest) = packet.split_at_mut(4);
                chacha20(length, sequence.into(), 0, head);
                chacha20(body, sequence.into(), 1, rest);
                chacha_tag(body, sequence.into(), packet).to_vec()
            }
            Cipher::Gcm { aes, iv } => {
                let (head, rest) = packet.split_at_mut(4);
                aes.ctr(*iv + 1, rest);
                let tag = aes.gcm_tag(*iv, head, rest);
                advance(iv);
                tag.to_vec()
            }
            Cipher::Ctr { aes, counter, mac: key, wide, etm } => {
                let plain = (!*etm).then(|| mac(key, *wide, sequence, packet));
                let sealed = if *etm { &mut packet[4..] } else { &mut packet[..] };
                aes.ctr(*counter, sealed);
                *counter = counter.wrapping_add(sealed.len() as u128 / 16);
                plain.unwrap_or_else(|| mac(key, *wide, sequence, packet))
            }
        };
        out.extend_from_slice(&tag);
    }

    /// Take one whole packet off the input. `Ok(None)` if more is needed, `Err` if it is not valid.
    fn read(&mut self) -> Result<Option<Vec<u8>>, ()> {
        let need = if matches!(self.receive, Cipher::Ctr { etm: false, .. }) { 16 } else { 4 };
        if self.input.len() < need {
            return Ok(None);
        }
        let sequence = self.sequence[0];
        let mut head: [u8; 4] = self.input[..4].try_into().map_err(|_| ())?;
        match &self.receive {
            Cipher::ChaCha { length, .. } => chacha20(length, sequence.into(), 0, &mut head),
            Cipher::Ctr { aes, counter, etm: false, .. } if !self.opened => {
                aes.ctr(*counter, &mut self.input[..16]);
                self.opened = true;
                head.copy_from_slice(&self.input[..4]);
            }
            _ => {}
        }
        let length = u32::from_be_bytes(head) as usize;
        let (block, apart) = (self.receive.block(), self.receive.length_apart());
        if !(5..=LONGEST).contains(&length) || !(length + if apart { 0 } else { 4 }).is_multiple_of(block) {
            return Err(());
        }
        let end = 4 + length;
        if self.input.len() < end + self.receive.tag() {
            return Ok(None);
        }
        let mut packet: Vec<u8> = self.input.drain(..end + self.receive.tag()).collect();
        let tag = packet.split_off(end);
        let good = match &mut self.receive {
            Cipher::None => true,
            Cipher::ChaCha { body, .. } => {
                let good = chacha_tag(body, sequence.into(), &packet)[..] == tag;
                chacha20(body, sequence.into(), 1, &mut packet[4..]);
                good
            }
            Cipher::Gcm { aes, iv } => {
                let good = aes.gcm_tag(*iv, &packet[..4], &packet[4..])[..] == tag;
                aes.ctr(*iv + 1, &mut packet[4..]);
                advance(iv);
                good
            }
            Cipher::Ctr { aes, counter, mac: key, wide, etm } => {
                let sealed = *etm && mac(key, *wide, sequence, &packet) == tag;
                let from = if *etm { 4 } else { 16 };
                aes.ctr(counter.wrapping_add(u128::from(!*etm)), &mut packet[from..]);
                *counter = counter.wrapping_add((end - if *etm { 4 } else { 0 }) as u128 / 16);
                self.opened = false;
                if *etm { sealed } else { mac(key, *wide, sequence, &packet) == tag }
            }
        };
        self.sequence[0] = sequence.wrapping_add(1);
        let padding = packet[4] as usize;
        if !good || padding + 1 >= length {
            return Err(());
        }
        packet.truncate(end - padding);
        packet.drain(..5);
        Ok(Some(packet))
    }

    /// Handle whatever arrived. New account names go to `logins`.
    pub fn feed(&mut self, data: &[u8], cx: &Context, logins: &mut Vec<String>, out: &mut Vec<u8>, later: &mut Vec<u8>) -> Next {
        self.input.extend_from_slice(data);
        if self.phase == Phase::Version {
            let Some(end) = self.input.iter().position(|&b| b == b'\n') else {
                return if self.input.len() > 255 { Next::Close } else { Next::Stay };
            };
            let mut line: Vec<u8> = self.input.drain(..=end).collect();
            line.truncate(line.trim_ascii_end().len());
            if !line.starts_with(b"SSH-") {
                out.extend_from_slice(b"Invalid SSH identification string.\r\n");
                return Next::Close;
            }
            if !line.starts_with(b"SSH-2.0-") && !line.starts_with(b"SSH-1.99-") {
                out.extend_from_slice(b"Protocol major versions differ.\r\n");
                return Next::Close;
            }
            self.client_version = line;
            let mut offer = vec![20];
            offer.extend_from_slice(&cx.secret(b"cookie")[..16]);
            for list in [KEX, "ssh-ed25519", CIPHERS, CIPHERS, MACS, MACS, "none,zlib@openssh.com", "none,zlib@openssh.com", "", ""] {
                put(&mut offer, list.as_bytes());
            }
            offer.extend_from_slice(&[0; 5]);
            self.write(&offer, out);
            self.our_offer = offer;
            self.phase = Phase::Offer;
        }
        loop {
            match self.read() {
                Err(()) => return Next::Close,
                Ok(None) => return if self.input.len() > LONGEST + 128 { Next::Close } else { Next::Stay },
                Ok(Some(packet)) => {
                    let before = out.len();
                    match self.handle(&packet, cx, logins, out) {
                        Next::Stay => {}
                        Next::Close => return Next::Close,
                        paused => {
                            *later = out.split_off(before);
                            return paused;
                        }
                    }
                }
            }
        }
    }

    fn handle(&mut self, packet: &[u8], cx: &Context, logins: &mut Vec<String>, out: &mut Vec<u8>) -> Next {
        let Some((&kind, mut body)) = packet.split_first() else { return Next::Close };
        match (kind, self.phase) {
            (1, _) => return Next::Close,
            (2 | 4 | 7, _) => {} // ignore, debug, extension info
            (20, Phase::Offer) => {
                if self.negotiate(packet).is_none() {
                    return Next::Close;
                }
                self.client_offer = packet.to_vec();
                self.phase = Phase::Exchange;
            }
            (30, Phase::Exchange) => {
                if std::mem::take(&mut self.skip_guess) {
                    return Next::Stay;
                }
                let key = take(&mut body).and_then(|k| <[u8; 32]>::try_from(k).ok());
                if !cx.may_exchange() || key.is_none_or(|key| self.exchange(&key, cx, out).is_none()) {
                    return Next::Close;
                }
                self.phase = Phase::NewKeys;
            }
            (21, Phase::NewKeys) => {
                self.receive = self.next_receive.take().unwrap_or(Cipher::None);
                if self.choice.as_ref().is_some_and(|c| c.strict) {
                    self.sequence[0] = 0;
                }
                self.phase = Phase::Service;
            }
            (5, Phase::Service | Phase::Login) if body.ends_with(b"ssh-userauth") => {
                let mut reply = vec![6];
                put(&mut reply, b"ssh-userauth");
                self.write(&reply, out);
                self.phase = Phase::Login;
            }
            (50, Phase::Login) => {
                let (Some(user), Some(_service), Some(method)) = (take(&mut body), take(&mut body), take(&mut body)) else { return Next::Close };
                let user = String::from_utf8_lossy(user).into_owned();
                if !self.users.contains(&user) {
                    if self.users.len() >= 8 {
                        return Next::Close;
                    }
                    let client = String::from_utf8_lossy(&self.client_version[8.min(self.client_version.len())..]).into_owned();
                    logins.push(crate::persona::describe(vec![("user", user.clone()), ("client", client)]));
                    self.users.push(user);
                }
                // `body` now starts with the password or key. It goes no further.
                if method != b"none" {
                    self.tries += 1;
                }
                if self.tries >= MAX_TRIES {
                    let mut goodbye = vec![1, 0, 0, 0, 2];
                    put(&mut goodbye, b"Too many authentication failures");
                    put(&mut goodbye, b"");
                    self.write(&goodbye, out);
                    return Next::LaterClose;
                }
                let mut refusal = vec![51];
                put(&mut refusal, b"publickey,password");
                refusal.push(0);
                self.write(&refusal, out);
                if method == b"password" {
                    return Next::Later;
                }
            }
            (0..=49, Phase::Login | Phase::Service) => {
                let mut reply = vec![3];
                reply.extend_from_slice(&self.sequence[0].wrapping_sub(1).to_be_bytes());
                self.write(&reply, out);
            }
            _ => return Next::Close,
        }
        Next::Stay
    }

    fn negotiate(&mut self, packet: &[u8]) -> Option<()> {
        let mut rest = packet.get(17..)?;
        let mut lists = Vec::with_capacity(10);
        for _ in 0..10 {
            lists.push(std::str::from_utf8(take(&mut rest)?).ok()?);
        }
        let kex = agree(lists[0], KEX)?;
        // Only the X25519 exchange is implemented.
        if !kex.starts_with("curve25519") || agree(lists[1], "ssh-ed25519").is_none() || agree(lists[6], "none").is_none() || agree(lists[7], "none").is_none() {
            return None;
        }
        self.skip_guess = *rest.first()? != 0 && (lists[0].split(',').next() != Some(&kex) || !lists[1].starts_with("ssh-ed25519"));
        self.choice = Some(Choice {
            ciphers: [agree(lists[2], CIPHERS)?, agree(lists[3], CIPHERS)?],
            macs: [agree(lists[4], MACS).unwrap_or_default(), agree(lists[5], MACS).unwrap_or_default()],
            strict: lists[0].split(',').any(|n| n == "kex-strict-c-v00@openssh.com"),
            extensions: lists[0].split(',').any(|n| n == "ext-info-c"),
        });
        Some(())
    }

    fn exchange(&mut self, client: &[u8; 32], cx: &Context, out: &mut Vec<u8>) -> Option<()> {
        let mut base = [0; 32];
        base[0] = 9;
        let private = cx.secret(b"exchange");
        let public = x25519(&private, &base);
        let shared = x25519(&private, client);
        if shared == [0; 32] {
            return None;
        }
        let mut host = Vec::new();
        put(&mut host, b"ssh-ed25519");
        put(&mut host, &cx.host_key.public);
        let mut secret = Vec::new();
        put_integer(&mut secret, &shared);
        let mut transcript = Vec::new();
        for part in [&self.client_version[..], BANNER.trim_ascii_end(), &self.client_offer, &self.our_offer, &host, client, &public] {
            put(&mut transcript, part);
        }
        transcript.extend_from_slice(&secret);
        let hash = sha256(&[&transcript]);
        let mut signature = Vec::new();
        put(&mut signature, b"ssh-ed25519");
        put(&mut signature, &cx.host_key.sign(&hash));
        let mut reply = vec![31];
        put(&mut reply, &host);
        put(&mut reply, &public);
        put(&mut reply, &signature);
        self.write(&reply, out);
        self.write(&[21], out);

        let choice = self.choice.take()?;
        let derive = |letter: u8| -> [u8; 64] {
            let first = sha256(&[&secret, &hash, &[letter], &hash]);
            let second = sha256(&[&secret, &hash, &first]);
            let mut key = [0; 64];
            key[..32].copy_from_slice(&first);
            key[32..].copy_from_slice(&second);
            key
        };
        let make = |way: usize| -> Option<Cipher> {
            let (iv, key, mac_key) = (derive(b'A' + way as u8), derive(b'C' + way as u8), derive(b'E' + way as u8));
            let (name, mac_name) = (choice.ciphers[way].as_str(), choice.macs[way].as_str());
            if name.starts_with("chacha20") {
                return Some(Cipher::ChaCha { body: key[..32].try_into().ok()?, length: key[32..].try_into().ok()? });
            }
            let aes = Aes::new(&key[..name.get(3..6)?.parse::<usize>().ok()? / 8]);
            if name.contains("gcm") {
                let mut block = [0; 16];
                block[..12].copy_from_slice(&iv[..12]);
                block[15] = 1;
                return Some(Cipher::Gcm { aes, iv: u128::from_be_bytes(block) });
            }
            let wide = mac_name.starts_with("hmac-sha2-512");
            if !wide && !mac_name.starts_with("hmac-sha2-256") {
                return None; // UMAC and SHA-1 are offered, as the real one does, but not implemented
            }
            Some(Cipher::Ctr { aes, counter: u128::from_be_bytes(iv[..16].try_into().ok()?), mac: mac_key[..if wide { 64 } else { 32 }].to_vec(), wide, etm: mac_name.contains("-etm") })
        };
        self.next_receive = Some(make(0)?);
        self.send = make(1)?;
        if choice.strict {
            self.sequence[1] = 0;
        }
        if choice.extensions {
            let mut info = vec![7, 0, 0, 0, 3];
            for (name, value) in [("server-sig-algs", SIGNATURES), ("publickey-hostbound@openssh.com", "0"), ("ping@openssh.com", "0")] {
                put(&mut info, name.as_bytes());
                put(&mut info, value.as_bytes());
            }
            self.write(&info, out);
        }
        self.choice = Some(choice);
        (self.client_offer, self.our_offer) = (Vec::new(), Vec::new());
        Some(())
    }
}

/// The GCM packet counter: the middle 64 bits of the counter block.
fn advance(iv: &mut u128) {
    let count = ((*iv >> 32) as u64).wrapping_add(1);
    *iv = *iv & !(u128::from(u64::MAX) << 32) | u128::from(count) << 32;
}

pub fn feed(state: &mut State, data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    let mut ssh = state.ssh.take().unwrap_or_else(|| Box::new(Ssh::new()));
    let next = ssh.feed(data, cx, &mut state.logins, out, &mut state.later);
    state.ssh = Some(ssh);
    next
}
