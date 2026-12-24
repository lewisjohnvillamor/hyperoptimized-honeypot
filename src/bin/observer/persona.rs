//! What each persona says. Pure functions from input bytes to reply bytes:
//! nothing here touches a socket, allocates per connection, or interprets input
//! beyond fixed-offset reads that are bounds-checked.
//!
//! Every persona is low-interaction: it holds the conversation a real client has
//! up to the login, refuses it, and lets the client try again as the real
//! service would. Wording, order, pauses and limits follow the genuine programs
//! of Ubuntu 24.04 (OpenSSH 9.6, vsftpd 3.0.5, nginx 1.24, MySQL 8.0, PostgreSQL
//! 16, Redis 7.0, BusyBox telnetd), so that one sensor tells one story.
//! tools/compare_real.py puts them side by side with the originals.
use crate::crypto::SigningKey;
use crate::{smb2, ssh};
use sentinelpot::sha256;
use std::cell::Cell;
use std::io::Write;
use std::net::IpAddr;

/// Messages handled on one connection before it is closed regardless.
pub const MAX_STEPS: u8 = 100;
/// Unfinished input kept for one connection.
const MAX_INPUT: usize = 8 * 1024;
/// SSH key exchanges per second, all connections together. Each costs a fraction of a millisecond.
const MAX_EXCHANGES: u32 = 200;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Persona {
    /// A freshly installed nginx.
    Http,
    /// OpenSSH: completes the key exchange, then refuses every login.
    Ssh,
    /// A sign-in page that refuses every account.
    WebLogin,
    /// Prompts for a login and a password, then refuses them.
    Telnet,
    /// Sends nothing unprompted; still answers HTTP.
    Raw,
    /// vsftpd banner; asks for a password, then refuses it.
    Ftp,
    /// MySQL 8.0; refuses the login.
    Mysql,
    /// PostgreSQL 16; asks for a password, then refuses it.
    Postgres,
    /// Redis that requires a password.
    Redis,
    /// Remote Desktop: agrees on network-level login; no TLS follows.
    Rdp,
    /// Windows file sharing, SMB1 to SMB3: challenges the client, then refuses the login.
    Smb,
    /// Microsoft SQL Server 2019: pre-login, then refuses the login.
    Mssql,
}

pub const ALL: [(Persona, &str); 12] = [
    (Persona::Http, "http"),
    (Persona::WebLogin, "weblogin"),
    (Persona::Ssh, "ssh"),
    (Persona::Telnet, "telnet"),
    (Persona::Raw, "raw"),
    (Persona::Ftp, "ftp"),
    (Persona::Mysql, "mysql"),
    (Persona::Postgres, "postgres"),
    (Persona::Redis, "redis"),
    (Persona::Rdp, "rdp"),
    (Persona::Smb, "smb"),
    (Persona::Mssql, "mssql"),
];

impl Persona {
    pub fn name(self) -> &'static str {
        ALL.iter().find(|(p, _)| *p == self).map_or("?", |(_, n)| n)
    }
    pub fn parse(name: &str) -> Option<Self> {
        ALL.iter().find(|(_, n)| *n == name).map(|(p, _)| *p)
    }
}

/// Per-connection facts a reply may use.
pub struct Context<'a> {
    /// Name this sensor presents (letters, digits, hyphens; at most 15 characters).
    pub host: &'a str,
    pub peer: IpAddr,
    pub unix_seconds: u64,
    /// Unpredictable per-message value for challenges and salts.
    pub nonce: u64,
    /// Running number of this connection.
    pub connection: u32,
    /// Secret and constant for this installation: what makes one sensor differ from the next.
    pub seed: &'a [u8; 32],
    pub host_key: &'a SigningKey,
    /// SSH key exchanges done in the current second.
    pub exchanges: &'a Cell<u32>,
}

impl Context<'_> {
    /// Fresh secret bytes for this message.
    pub fn secret(&self, purpose: &[u8]) -> [u8; 32] {
        sha256(&[self.seed, &self.nonce.to_le_bytes(), &self.connection.to_le_bytes(), purpose])
    }
    /// Bytes that stay the same for this installation.
    pub fn constant(&self, purpose: &[u8]) -> [u8; 32] {
        sha256(&[self.seed, purpose])
    }
    /// Count one key exchange. False if there have been too many this second.
    pub fn may_exchange(&self) -> bool {
        self.exchanges.set(self.exchanges.get() + 1);
        self.exchanges.get() <= MAX_EXCHANGES
    }
}

/// Where one connection's conversation stands. Allocates only when a persona needs it.
#[derive(Default)]
pub struct State {
    stage: u8,
    tries: u8,
    /// Input that is not complete yet.
    input: Vec<u8>,
    pub ssh: Option<Box<ssh::Ssh>>,
    /// Login attempts found in the last message, for the journal.
    pub logins: Vec<String>,
    /// What to say after the pause, with `Next::Later`.
    pub later: Vec<u8>,
}

#[derive(PartialEq, Debug)]
pub enum Next {
    Close,
    Stay,
    /// Say `State::later` after a pause, as programs do that slow down guessing.
    Later,
    /// The same, then close.
    LaterClose,
}

const HTTP_METHODS: [&[u8]; 10] = [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ", b"PROPFIND "];

pub fn is_http(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|m| data.starts_with(m))
}

fn starts_with_ignore_case(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && data[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Twenty salt bytes: as MySQL, seven-bit without NUL and `$`.
fn salt(cx: &Context) -> [u8; 20] {
    let random = cx.secret(b"salt");
    std::array::from_fn(|i| match random[i] & 0x7f {
        0 | b'$' => b'1',
        byte => byte,
    })
}

/// The BusyBox telnet daemon's opening: take over echoing, ask for the window size.
const TELNET_HELLO: &[u8] = b"\xff\xfd\x01\xff\xfd\x1f\xff\xfb\x01\xff\xfb\x03\r\r\nUbuntu 24.04.5 LTS\r\n";

/// What the persona says as soon as a client connects. Appends to `out`.
pub fn greet(persona: Persona, cx: &Context, out: &mut Vec<u8>) {
    match persona {
        Persona::Ssh => out.extend_from_slice(ssh::BANNER),
        Persona::Telnet => {
            out.extend_from_slice(TELNET_HELLO);
            let _ = write!(out, "\r{} login: ", cx.host);
        }
        Persona::Ftp => out.extend_from_slice(b"220 (vsFTPd 3.0.5)\r\n"),
        Persona::Mysql => {
            let salt = salt(cx);
            let start = out.len();
            out.extend_from_slice(&[0, 0, 0, 0]); // length, filled in below; sequence 0
            out.push(10); // protocol version
            out.extend_from_slice(b"8.0.46-0ubuntu0.24.04.6\0");
            out.extend_from_slice(&cx.connection.wrapping_add(8).to_le_bytes()); // connection id
            out.extend_from_slice(&salt[..8]);
            out.push(0);
            out.extend_from_slice(&[0xff, 0xf7]); // capabilities, low half: all but TLS
            out.push(0xff); // utf8mb4_0900_ai_ci
            out.extend_from_slice(&[0x02, 0x00]); // autocommit
            out.extend_from_slice(&[0xff, 0xdf]); // capabilities, high half
            out.push(21); // length of the full salt plus terminator
            out.extend_from_slice(&[0; 10]);
            out.extend_from_slice(&salt[8..]);
            out.push(0);
            out.extend_from_slice(b"caching_sha2_password\0");
            let length = (out.len() - start - 4) as u32;
            out[start..start + 3].copy_from_slice(&length.to_le_bytes()[..3]);
        }
        _ => {}
    }
}

pub fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..at.checked_add(2)?).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

pub fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    data.get(at..at.checked_add(4)?).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len()).position(|w| w == needle)
}

pub fn from_utf16(raw: &[u8]) -> String {
    char::decode_utf16(raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]))).map(|c| c.unwrap_or('?')).collect()
}

/// Host, user and application name from a SQL Server LOGIN7 packet.
fn login7(data: &[u8]) -> Option<[String; 3]> {
    let body = data.get(8..).filter(|_| data[0] == 0x10)?;
    let field = |at: usize| -> Option<String> {
        let start = u16_at(body, at)? as usize;
        Some(from_utf16(body.get(start..start + (u16_at(body, at + 2)? as usize).min(128) * 2)?))
    };
    Some([field(36)?, field(40)?, field(48)?])
}

/// The account name from a submitted sign-in form.
fn form_user(body: &[u8]) -> Option<String> {
    for pair in body.split(|&b| b == b'&') {
        let Some(at) = pair.iter().position(|&b| b == b'=') else { continue };
        let known: [&[u8]; 7] = [b"username", b"user", b"login", b"email", b"log", b"user_login", b"name"];
        if !known.iter().any(|n| pair[..at].eq_ignore_ascii_case(n)) {
            continue;
        }
        let (raw, mut text, mut i) = (&pair[at + 1..], Vec::new(), 0);
        while i < raw.len() {
            let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
            match (raw[i], hex(raw.get(i + 1)), hex(raw.get(i + 2))) {
                (b'%', Some(high), Some(low)) => {
                    text.push((high * 16 + low) as u8);
                    i += 2;
                }
                (b'+', ..) => text.push(b' '),
                (byte, ..) => text.push(byte),
            }
            i += 1;
        }
        return Some(String::from_utf8_lossy(&text).into_owned());
    }
    None
}

/// Who the client says it is, when this message carries a login. Personas that
/// have to follow a conversation to know (SSH, telnet, the sign-in page) report
/// through `State::logins` instead. The client's own domain, machine or program name where the protocol
/// sends one. Passwords and password hashes are never looked at.
pub fn identity(persona: Persona, data: &[u8]) -> Option<String> {
    let text = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
    let until = |raw: &[u8], stop: &[u8]| text(&raw[..raw.iter().position(|b| stop.contains(b)).unwrap_or(raw.len())]);
    let fields: Vec<(&str, String)> = match persona {
        Persona::Ftp if starts_with_ignore_case(data, b"USER ") => vec![("user", until(&data[5..], b"\r\n"))],
        Persona::Mysql => {
            // Only a packet with a true length and the right sequence number is a login.
            if u32_at(data, 0)? != 0x0100_0000 | (data.len() as u32 - 4) {
                return None;
            }
            vec![("user", text(mysql_user(data)?))]
        }
        Persona::Rdp => vec![("user", until(&data[find(data, b"mstshash=")? + 9..], b"\r\n"))],
        Persona::Postgres if data.get(4..8) == Some(&[0, 3, 0, 0]) => {
            let mut values = data[8..].split(|&b| b == 0);
            let mut fields = Vec::new();
            while let (Some(key), Some(value)) = (values.next(), values.next()) {
                match key {
                    b"user" => fields.insert(0, ("user", text(value))),
                    b"database" => fields.push(("database", text(value))),
                    b"application_name" => fields.push(("app", text(value))),
                    _ => {}
                }
            }
            fields
        }
        Persona::Mssql => {
            let [host, user, app] = login7(data)?;
            vec![("user", user), ("host", host), ("app", app)]
        }
        Persona::Smb => {
            let [user, domain, host] = smb2::ntlm_identity(data)?;
            vec![("user", user), ("domain", domain), ("host", host)]
        }
        _ => return None,
    };
    let line = describe(fields);
    (!line.is_empty()).then_some(line)
}

/// `user="..."` and whatever else is known, in the form the journal keeps.
pub fn describe(fields: Vec<(&str, String)>) -> String {
    let mut out = String::new();
    for (key, value) in fields {
        // A quote inside a value must not be able to fake the next field.
        let value: String = value.chars().take(64).map(|c| if c == '"' { '\'' } else { c }).collect();
        if key == "user" || !value.is_empty() {
            out += &format!("{}{key}=\"{value}\"", if out.is_empty() { "" } else { " " });
        }
    }
    out
}

/// The user name in a MySQL HandshakeResponse41: 4-byte packet header, 32 bytes of flags, then the name.
fn mysql_user(data: &[u8]) -> Option<&[u8]> {
    let rest = data.get(36..)?;
    Some(&rest[..rest.iter().position(|&b| b == 0)?.min(32)])
}

/// Seconds since 1970 the way HTTP writes them.
fn http_date(seconds: u64) -> String {
    let text = sentinelpot::rfc3339(seconds);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(seconds / 86_400 % 7) as usize];
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][text[5..7].parse::<usize>().unwrap_or(1) - 1];
    format!("{weekday}, {} {month} {} {} GMT", &text[8..10], &text[..4], &text[11..19])
}

/// nginx's default page. Copyright Igor Sysoev and Nginx, Inc.; see NOTICE.
const WELCOME: &str = include_str!("nginx-welcome.html");

/// Whether a path holds a `%` that does not start a valid escape, or an escaped NUL.
fn bad_escape(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or("");
    path.split('%').skip(1).any(|rest| rest.get(..2).is_none_or(|hex| hex == "00" || !hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

/// nginx as Ubuntu installs it, or in front of a sign-in page.
fn http(login: bool, state: &mut State, data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    let mut send = |status: &str, extra: &str, kind: &str, body: &str, keep: bool, head: bool| {
        let _ = write!(
            out,
            "HTTP/1.1 {status}\r\nServer: nginx/1.24.0 (Ubuntu)\r\nDate: {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n{}Connection: {}\r\n{}\r\n",
            http_date(cx.unix_seconds),
            body.len(),
            extra.split_once("|").map_or("", |(before, _)| before),
            if keep { "keep-alive" } else { "close" },
            extra.split_once("|").map_or("", |(_, after)| after),
        );
        if !head {
            out.extend_from_slice(body.as_bytes());
        }
        if keep { Next::Stay } else { Next::Close }
    };
    let page = |status: &str| format!("<html>\r\n<head><title>{status}</title></head>\r\n<body>\r\n<center><h1>{status}</h1></center>\r\n<hr><center>nginx/1.24.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n");
    const BAD: &str = "400 Bad Request";
    if state.input.len() + data.len() > MAX_INPUT {
        return send(BAD, "", "text/html", &page(BAD), false, false);
    }
    state.input.extend_from_slice(data);
    let start = state.input.iter().position(|b| !matches!(b, b'\r' | b'\n')).unwrap_or(state.input.len());
    let input = &state.input[start..];
    // nginx gives up at the first byte that cannot be part of a method.
    let method_end = input.iter().position(|&b| b == b' ').unwrap_or(input.len());
    if !input[..method_end].iter().all(|b| b.is_ascii_uppercase() || matches!(b, b'_' | b'-')) {
        return send(BAD, "", "text/html", &page(BAD), false, false);
    }
    let Some(line_end) = input.iter().position(|&b| b == b'\n') else { return Next::Stay };
    let line = String::from_utf8_lossy(&input[..line_end]).trim_end().to_string();
    let parts: Vec<&str> = line.split(' ').filter(|p| !p.is_empty()).collect();
    let ([method, target, version], true) = (parts[..].try_into().unwrap_or([""; 3]), parts.len() == 3) else {
        return send(BAD, "", "text/html", &page(BAD), false, false);
    };
    if !version.starts_with("HTTP/1.") || target.bytes().any(|b| b < 0x20 || b == 0x7f) || bad_escape(target) || method == "CONNECT" || !(target.starts_with('/') || target.starts_with("http") || target == "*") {
        return send(BAD, "", "text/html", &page(BAD), false, false);
    }
    let Some(head_end) = find(input, b"\r\n\r\n").map(|n| n + 4).or_else(|| find(input, b"\n\n").map(|n| n + 2)) else { return Next::Stay };
    let headers = String::from_utf8_lossy(&input[line_end..head_end]).into_owned();
    let header = |name: &str| headers.lines().filter_map(|l| l.split_once(':')).find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_ascii_lowercase());
    let modern = version != "HTTP/1.0";
    if modern && header("host").is_none() {
        return send(BAD, "", "text/html", &page(BAD), false, false);
    }
    let length = header("content-length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
    let body = &input[head_end..];
    let complete = body.len() >= length;
    if login && method == "POST" && !complete && length < MAX_INPUT - head_end {
        return Next::Stay;
    }
    let connection = header("connection").unwrap_or_default();
    let keep = complete && method != "TRACE" && if modern { !connection.contains("close") } else { connection.contains("keep-alive") };
    let head = method == "HEAD";
    let path = target.strip_prefix("http://").map_or(target, |rest| rest.find('/').map_or("/", |at| &rest[at..]));
    let path = path.split('?').next().unwrap_or("/").to_string();
    let user = (login && method == "POST").then(|| form_user(body)).flatten();
    let (method, form) = (method.to_string(), ["/", "/login", "/signin", "/admin", "/admin/", "/index.html", "/index.php"].contains(&path.as_str()));
    state.input = Vec::new();
    if login && (method == "POST" || form && matches!(method.as_str(), "GET" | "HEAD")) {
        state.logins.extend(user.map(|user| describe(vec![("user", user)])));
        let (status, notice) = if method == "POST" { ("401 Unauthorized", "<p class=e>Incorrect username or password.</p>") } else { ("200 OK", "") };
        let session: String = cx.secret(b"session")[..16].iter().map(|b| format!("{b:02x}")).collect();
        let body = format!(
            "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>{host} - Sign in</title><style>body{{font:15px sans-serif;background:#eef1f4;margin:0}}form{{background:#fff;width:300px;margin:12vh auto;padding:28px;border:1px solid #ccd3da}}h1{{font-size:19px;margin:0 0 18px}}input{{width:100%;box-sizing:border-box;padding:8px;margin:4px 0 14px}}button{{padding:8px 18px}}.e{{color:#a40000}}</style></head><body><form method=post action=/login><h1>{host} administration</h1>{notice}<label>Username<input name=username autofocus></label><label>Password<input name=password type=password></label><button>Sign in</button></form></body></html>\n",
            host = cx.host
        );
        return send(status, &format!("|Cache-Control: no-store\r\nSet-Cookie: session={session}; Path=/; HttpOnly; SameSite=Lax\r\n"), "text/html; charset=utf-8", &body, keep, head);
    }
    if !login && (path == "/" || path == "/index.nginx-debian.html") {
        if method == "GET" || head {
            // The page has the date the package was installed, which differs from host to host.
            let written = 1_790_000_000 - u64::from(u32::from_le_bytes(cx.constant(b"installed")[..4].try_into().unwrap_or_default())) % 25_000_000;
            let extra = format!("Last-Modified: {}\r\n|ETag: \"{written:x}-{:x}\"\r\nAccept-Ranges: bytes\r\n", http_date(written), WELCOME.len());
            return send("200 OK", &extra, "text/html", WELCOME, keep, head);
        }
        return send("405 Not Allowed", "", "text/html", &page("405 Not Allowed"), keep, false);
    }
    let status = if method == "TRACE" { "405 Not Allowed" } else { "404 Not Found" };
    send(status, "", "text/html", &page(status), keep, head)
}

/// A telnet login: echoes what is typed, asks for a password, pauses, refuses.
fn telnet(state: &mut State, data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    let mut at = 0;
    while at < data.len() {
        let byte = data[at];
        at += 1;
        match byte {
            0xff => {
                at += match data.get(at) {
                    Some(0xfa) => find(&data[at..], &[0xff, 0xf0]).map_or(data.len(), |n| n + 2),
                    Some(0xfb..=0xfe) => 2,
                    _ => 1,
                }
            }
            b'\r' | b'\n' => {
                if byte == b'\r' && matches!(data.get(at), Some(b'\n' | 0)) {
                    at += 1;
                }
                let line = std::mem::take(&mut state.input);
                out.extend_from_slice(b"\r\n");
                if state.stage == 0 {
                    // Scanners speak HTTP, TLS or SSH to every port; that is not someone logging in.
                    if !line.is_empty() && !is_http(&line) && !line.starts_with(b"SSH-") && line.iter().all(|&b| b >= 0x20) {
                        state.logins.push(describe(vec![("user", String::from_utf8_lossy(&line).into_owned())]));
                    }
                    out.extend_from_slice(b"Password: ");
                    state.stage = 1;
                    continue;
                }
                // `line` was the password. It is dropped here.
                state.stage = 0;
                state.tries += 1;
                state.later = b"\r\nLogin incorrect\r\n".to_vec();
                if state.tries >= 5 {
                    state.later = b"\r\nLogin incorrect\r\nMaximum number of tries exceeded (5)\r\n".to_vec();
                    return Next::LaterClose;
                }
                let _ = write!(state.later, "{} login: ", cx.host);
                return Next::Later;
            }
            8 | 0x7f if state.stage == 0 => {
                if state.input.pop().is_some() {
                    out.extend_from_slice(b"\x08 \x08");
                }
            }
            _ => {
                if state.input.len() < 128 {
                    state.input.push(byte);
                    if state.stage == 0 {
                        out.push(byte);
                    }
                }
            }
        }
    }
    Next::Stay
}

fn ftp(state: &mut State, data: &[u8], out: &mut Vec<u8>) -> Next {
    let line = data.split(|&b| b == b'\n').next().unwrap_or(b"").trim_ascii();
    let verb = line.split(|&b| b == b' ').next().unwrap_or(b"").to_ascii_uppercase();
    let answer: &[u8] = match &verb[..] {
        b"USER" => {
            state.stage = 1;
            b"331 Please specify the password.\r\n"
        }
        b"PASS" if state.stage == 0 => b"503 Login with USER first.\r\n",
        b"PASS" => {
            state.stage = 0;
            state.tries += 1;
            state.later = b"530 Login incorrect.\r\n".to_vec();
            return if state.tries >= 3 { Next::LaterClose } else { Next::Later };
        }
        b"QUIT" => {
            out.extend_from_slice(b"221 Goodbye.\r\n");
            return Next::Close;
        }
        b"FEAT" => b"211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n211 End\r\n",
        _ if is_http(data) => {
            out.extend_from_slice(b"500 HTTP protocol commands not allowed.\r\n");
            return Next::Close;
        }
        _ => b"530 Please login with USER and PASS.\r\n",
    };
    out.extend_from_slice(answer);
    Next::Stay
}

/// One Redis command, inline or in the request protocol. `None` if there is none, `Err` with the parser's complaint.
fn redis_command(data: &[u8]) -> Result<Option<Vec<Vec<u8>>>, &'static [u8]> {
    if data.first() != Some(&b'*') {
        let line = data.split(|&b| b == b'\n').next().unwrap_or(b"").trim_ascii();
        let words: Vec<Vec<u8>> = line.split(|b| b.is_ascii_whitespace()).filter(|w| !w.is_empty()).map(<[u8]>::to_vec).collect();
        return Ok((!words.is_empty()).then_some(words));
    }
    let mut lines = data[1..].split(|&b| b == b'\n').map(<[u8]>::trim_ascii);
    let number = |line: Option<&[u8]>| line.and_then(|l| std::str::from_utf8(l).ok()?.parse::<i64>().ok());
    let Some(count) = number(lines.next()).filter(|n| *n <= 1024 * 1024) else { return Err(b"-ERR Protocol error: invalid multibulk length\r\n") };
    let mut words = Vec::new();
    for _ in 0..count.clamp(0, 16) {
        match lines.next() {
            Some([b'$', rest @ ..]) if number(Some(rest)).is_some() => words.push(lines.next().unwrap_or(b"").to_vec()),
            Some([b'$', ..]) => return Err(b"-ERR Protocol error: invalid bulk length\r\n"),
            _ => break,
        }
    }
    Ok((!words.is_empty()).then_some(words))
}

fn redis(data: &[u8], out: &mut Vec<u8>) -> Next {
    // Commands Redis 7 knows, with the fewest arguments each takes.
    const KNOWN: [(&str, usize); 58] = [
        ("ping", 0), ("info", 0), ("get", 1), ("set", 2), ("del", 1), ("keys", 1), ("config", 1), ("client", 1), ("command", 0), ("select", 1), ("dbsize", 0), ("flushall", 0),
        ("flushdb", 0), ("save", 0), ("bgsave", 0), ("bgrewriteaof", 0), ("slaveof", 2), ("replicaof", 2), ("module", 1), ("eval", 2), ("evalsha", 2), ("script", 1), ("exists", 1), ("expire", 2),
        ("ttl", 1), ("type", 1), ("scan", 1), ("hget", 2), ("hset", 3), ("hgetall", 1), ("lpush", 2), ("rpush", 2), ("lrange", 3), ("sadd", 2), ("smembers", 1), ("zadd", 3),
        ("incr", 1), ("decr", 1), ("append", 2), ("mget", 1), ("mset", 2), ("echo", 1), ("time", 0), ("role", 0), ("acl", 1), ("monitor", 0), ("debug", 1), ("shutdown", 0),
        ("cluster", 1), ("publish", 2), ("subscribe", 1), ("multi", 0), ("exec", 0), ("psync", 2), ("replconf", 0), ("memory", 1), ("slowlog", 1), ("lastsave", 0),
    ];
    let words = match redis_command(data) {
        Ok(Some(words)) => words,
        Ok(None) => return Next::Stay,
        Err(complaint) => {
            out.extend_from_slice(complaint);
            return Next::Close;
        }
    };
    let name = String::from_utf8_lossy(&words[0]).to_ascii_lowercase();
    let few = |out: &mut Vec<u8>| {
        let _ = write!(out, "-ERR wrong number of arguments for '{name}' command\r\n");
    };
    match name.as_str() {
        // Redis drops these at once: they mean a browser was tricked into connecting.
        "post" | "host:" => return Next::Close,
        "quit" => {
            out.extend_from_slice(b"+OK\r\n");
            return Next::Close;
        }
        "auth" if words.len() == 1 => few(out),
        "auth" if words.len() > 3 => out.extend_from_slice(b"-ERR syntax error\r\n"),
        "auth" => out.extend_from_slice(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"),
        "hello" => out.extend_from_slice(b"-NOAUTH HELLO must be called with the client already authenticated, otherwise the HELLO AUTH <user> <pass> option can be used to authenticate the client and select the RESP protocol version at the same time\r\n"),
        _ => match KNOWN.iter().find(|(known, _)| *known == name) {
            Some((_, least)) if words.len() - 1 < *least => few(out),
            // GET takes exactly one; this is also what an HTTP request line runs into.
            Some(("get", _)) if words.len() != 2 => {
                if data.windows(5).any(|w| w.eq_ignore_ascii_case(b"host:")) {
                    return Next::Close;
                }
                few(out);
            }
            Some(_) => out.extend_from_slice(b"-NOAUTH Authentication required.\r\n"),
            None => {
                let text = |w: &[u8]| String::from_utf8_lossy(&w[..w.len().min(128)]).replace(['\r', '\n'], " ");
                let _ = write!(out, "-ERR unknown command '{}', with args beginning with: ", text(&words[0]));
                for word in words.iter().skip(1).take(8) {
                    let _ = write!(out, "'{}' ", text(word));
                }
                out.extend_from_slice(b"\r\n");
            }
        },
    }
    Next::Stay
}

fn pg_message(kind: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    out.extend_from_slice(body);
}

fn pg_refusal(code: &str, message: &str, file: &str, line: u32, routine: &str, out: &mut Vec<u8>) {
    let body = format!("SFATAL\0VFATAL\0C{code}\0M{message}\0F{file}\0L{line}\0R{routine}\0\0");
    pg_message(b'E', body.as_bytes(), out);
}

fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    data.chunks(3)
        .flat_map(|c| {
            let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
            std::array::from_fn::<char, 4, _>(|i| if i > c.len() { '=' } else { DIGITS[(n >> (18 - 6 * i) & 63) as usize] as char })
        })
        .collect()
}

/// PostgreSQL 16 with password logins: the whole SCRAM exchange, then "password authentication failed".
fn postgres(state: &mut State, data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    let big = |at: usize| data.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    match state.stage {
        0 => {
            let (Some(length), Some(code)) = (big(0), big(4)) else { return Next::Close };
            if !(8..=10_000).contains(&length) {
                return Next::Close;
            }
            match (code >> 16, code & 0xffff) {
                // TLS and Kerberos encryption requests: decline, and the client carries on in the clear.
                (1234, 5679 | 5680) => out.push(b'N'),
                (1234, 5678) => return Next::Close,
                (3, minor) => {
                    let mut values = data[8..].split(|&b| b == 0);
                    while let (Some(key), Some(value)) = (values.next(), values.next()) {
                        if key == b"user" {
                            state.input = value[..value.len().min(63)].to_vec();
                        }
                    }
                    if state.input.is_empty() {
                        pg_refusal("28000", "no PostgreSQL user name specified in startup packet", "postmaster.c", 2294, "ProcessStartupPacket", out);
                        return Next::Close;
                    }
                    if minor > 0 {
                        pg_message(b'v', &[0, 3, 0, 0, 0, 0, 0, 0], out);
                    }
                    pg_message(b'R', b"\0\0\0\x0aSCRAM-SHA-256\0\0", out);
                    state.stage = 1;
                }
                (major, minor) => {
                    let message = format!("unsupported frontend protocol {major}.{minor}: server supports 3.0 to 3.0");
                    if major < 3 {
                        let _ = write!(out, "EFATAL:  {message}\n\0"); // the old format, for old clients
                    } else {
                        pg_refusal("0A000", &message, "postmaster.c", 2169, "ProcessStartupPacket", out);
                    }
                    return Next::Close;
                }
            }
            Next::Stay
        }
        1 if data.first() == Some(&b'p') => {
            let nonce = find(data, b",r=").map(|at| &data[at + 3..]).unwrap_or(b"");
            let nonce = String::from_utf8_lossy(&nonce[..nonce.iter().position(|&b| b == b',').unwrap_or(nonce.len()).min(64)]).into_owned();
            // As the real one does for unknown users, the salt depends on the name but is not random.
            let salt = cx.constant(&[b"scram", &state.input[..]].concat());
            let reply = format!("\0\0\0\x0br={nonce}{},s={},i=4096", base64(&cx.secret(b"scram")[..18]), base64(&salt[..16]));
            pg_message(b'R', reply.as_bytes(), out);
            state.stage = 2;
            Next::Stay
        }
        2 if data.first() == Some(&b'p') => {
            let user = String::from_utf8_lossy(&state.input).into_owned();
            pg_refusal("28P01", &format!("password authentication failed for user \"{user}\""), "auth.c", 331, "auth_failed", out);
            Next::Close
        }
        _ => Next::Close,
    }
}

fn mysql_error(sequence: u8, code: u16, message: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(&(message.len() as u32 + 3).to_le_bytes()[..3]);
    out.push(sequence);
    out.push(0xff);
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(message.as_bytes());
}

fn mysql(state: &mut State, data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    let refuse = |user: &[u8], sequence: u8, password: bool, out: &mut Vec<u8>| {
        let user = String::from_utf8_lossy(user);
        mysql_error(sequence, 1045, &format!("#28000Access denied for user '{user}'@'{}' (using password: {})", cx.peer, if password { "YES" } else { "NO" }), out);
        Next::Close
    };
    let whole = |sequence: u32, least: usize| data.len() >= 4 + least && u32_at(data, 0) == Some(sequence << 24 | (data.len() as u32 - 4));
    if state.stage == 0 {
        if !whole(1, 32) {
            mysql_error(1, 1156, "#08S01Got packets out of order", out);
            return Next::Close;
        }
        let user = mysql_user(data).unwrap_or(b"").to_vec();
        if user == b"root" {
            // Ubuntu lets root in through the local socket only.
            mysql_error(2, 1698, &format!("#28000Access denied for user 'root'@'{}'", cx.peer), out);
            return Next::Close;
        }
        // For accounts it does not know, MySQL plays along: it asks for another login method first.
        let mut body = b"\xfemysql_native_password\0".to_vec();
        body.extend_from_slice(&salt(cx));
        body.push(0);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
        out.push(2);
        out.extend_from_slice(&body);
        state.input = user;
        state.stage = 1;
        return Next::Stay;
    }
    match data.len().wrapping_sub(4) {
        length @ (0 | 20) if whole(3, 0) => refuse(&state.input, 4, length > 0, out),
        _ => {
            mysql_error(4, 1043, "#08S01Bad handshake", out);
            Next::Close
        }
    }
}

/// The persona's answer to one message. Appends to `out` (possibly nothing)
/// and says what happens to the connection.
pub fn reply(persona: Persona, state: &mut State, data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    match persona {
        Persona::Http => http(false, state, data, cx, out),
        Persona::WebLogin => http(true, state, data, cx, out),
        Persona::Raw if state.input.is_empty() && !is_http(data) => Next::Close,
        Persona::Raw => http(false, state, data, cx, out),
        Persona::Ssh => ssh::feed(state, data, cx, out),
        Persona::Telnet => telnet(state, data, cx, out),
        Persona::Ftp => ftp(state, data, out),
        Persona::Mysql => mysql(state, data, cx, out),
        Persona::Postgres => postgres(state, data, cx, out),
        Persona::Redis => redis(data, out),
        Persona::Rdp => {
            // TPKT header, then an X.224 connection request (0xe0).
            if state.stage > 0 || data.len() < 11 || data[0] != 3 || data[5] != 0xe0 {
                return Next::Close;
            }
            state.stage = 1;
            // The security the client offers, in the last eight bytes: 1 is TLS, 2 adds network-level login.
            let offer = data.len().checked_sub(8).map(|at| &data[at..]).filter(|n| n[0] == 1 && n[2] == 8).and_then(|n| u32_at(n, 4));
            let (kind, flags, value) = match offer {
                Some(offer) if offer & 2 != 0 => (2, 0x1f, 2),
                Some(_) => (3, 0, 5), // refused: network-level login is required
                None => {
                    out.extend_from_slice(&[3, 0, 0, 0x0b, 6, 0xd0, 0, 0, 0x12, 0x34, 0]);
                    return Next::Close;
                }
            };
            out.extend_from_slice(&[3, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, kind, flags, 8, 0, value, 0, 0, 0]);
            Next::Stay
        }
        Persona::Smb => {
            if data.get(4..8) == Some(b"\xfeSMB") {
                return smb2::reply(data, cx, out);
            }
            // An SMB1 greeting that offers to move on to SMB2. SMB1 itself is off, as on any
            // current Windows, which then just closes the connection.
            if data.get(4..9) == Some(b"\xffSMB\x72") {
                for (offer, dialect) in [(&b"\x02SMB 2.???\0"[..], 0x02ff), (b"\x02SMB 2.002\0", 0x0202)] {
                    if find(data, offer).is_some() {
                        smb2::negotiate_response(None, dialect, false, cx, out);
                        return Next::Stay;
                    }
                }
            }
            Next::Close
        }
        Persona::Mssql => {
            // TDS pre-login (type 0x12). Reply: version 15.0.2000 (SQL Server 2019), encryption not supported.
            if state.stage == 0 && data.len() >= 8 && data[0] == 0x12 {
                state.stage = 1;
                out.extend_from_slice(&[0x04, 0x01, 0x00, 0x25, 0x00, 0x00, 0x01, 0x00]);
                out.extend_from_slice(&[0x00, 0x00, 0x15, 0x00, 0x06, 0x01, 0x00, 0x1b, 0x00, 0x01, 0x02, 0x00, 0x1c, 0x00, 0x01, 0x03, 0x00, 0x1d, 0x00, 0x00, 0xff]);
                out.extend_from_slice(&[0x0f, 0x00, 0x07, 0xd0, 0x00, 0x00, 0x02, 0x00]);
                return Next::Stay;
            }
            if let Some([_, user, _]) = login7(data) {
                mssql_refusal(&user, cx, out);
            }
            Next::Close
        }
    }
}

/// SQL Server error 18456 followed by the end-of-response token.
fn mssql_refusal(user: &str, cx: &Context, out: &mut Vec<u8>) {
    let wide = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let user: String = user.chars().filter(|c| !c.is_control()).take(128).collect();
    let message = wide(&format!("Login failed for user '{user}'."));
    let mut token = 18456u32.to_le_bytes().to_vec();
    token.extend_from_slice(&[1, 14]); // state, severity
    token.extend_from_slice(&((message.len() / 2) as u16).to_le_bytes());
    token.extend_from_slice(&message);
    token.push(cx.host.len() as u8);
    token.extend_from_slice(&wide(&cx.host.to_ascii_uppercase()));
    token.push(0); // no procedure
    token.extend_from_slice(&1u32.to_le_bytes()); // line
    out.extend_from_slice(&[0x04, 0x01]);
    out.extend_from_slice(&((8 + 3 + token.len() + 13) as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0x34, 1, 0, 0xaa]);
    out.extend_from_slice(&(token.len() as u16).to_le_bytes());
    out.extend_from_slice(&token);
    out.extend_from_slice(&[0xfd, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One connection, driven message by message.
    struct Talk {
        persona: Persona,
        state: State,
        key: SigningKey,
        exchanges: Cell<u32>,
        nonce: u64,
    }

    impl Talk {
        fn new(persona: Persona) -> Self {
            Self { persona, state: State::default(), key: SigningKey::new(&[7; 32]), exchanges: Cell::new(0), nonce: 1 }
        }
        fn context(&self) -> Context<'_> {
            Context { host: "fs02", peer: "10.0.4.17".parse().unwrap(), unix_seconds: 1_798_133_889, nonce: self.nonce, connection: 3, seed: &[7; 32], host_key: &self.key, exchanges: &self.exchanges }
        }
        fn hello(&self) -> Vec<u8> {
            let mut out = Vec::new();
            greet(self.persona, &self.context(), &mut out);
            out
        }
        /// The answer, with what follows a pause appended.
        fn say(&mut self, data: &[u8]) -> (String, Next) {
            self.nonce += 1;
            let mut state = std::mem::take(&mut self.state);
            let mut out = Vec::new();
            let next = reply(self.persona, &mut state, data, &self.context(), &mut out);
            out.append(&mut state.later);
            self.state = state;
            (out.iter().map(|&b| b as char).collect(), next)
        }
    }

    #[test]
    fn names_round_trip() {
        for (persona, name) in ALL {
            assert_eq!(Persona::parse(name), Some(persona));
            assert_eq!(persona.name(), name);
        }
        assert_eq!(Persona::parse("gopher"), None);
    }

    #[test]
    fn logins_name_the_account_and_never_the_password() {
        let who = |p, data: &[u8]| identity(p, data);
        assert_eq!(who(Persona::Ftp, b"USER bob\r\nPASS hunter2\r\n").unwrap(), "user=\"bob\"");
        assert_eq!(who(Persona::Ftp, b"PASS hunter2\r\n"), None);
        assert_eq!(who(Persona::Rdp, b"\x03\0\0*%\xe0\0\0\0\0\0Cookie: mstshash=CORP\\amy\r\n\x01").unwrap(), "user=\"CORP\\amy\"");
        for stray in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"\x16\x03\x01\x02\0\x01\0", b"SSH-2.0-Go\r\n", b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaa\r\n\0"] {
            assert_eq!(who(Persona::Mysql, stray), None, "a scan is not a login");
            let mut telnet = Talk::new(Persona::Telnet);
            telnet.say(stray);
            assert!(telnet.state.logins.is_empty());
        }
        assert_eq!(who(Persona::Postgres, b"\0\0\0\x20\0\x03\0\0user\0eve\0database\0hr\0\0").unwrap(), "user=\"eve\" database=\"hr\"");
        assert_eq!(who(Persona::Ftp, b"USER x\" host=\"y\r\n").unwrap(), "user=\"x' host='y\"", "a value cannot fake another field");
    }

    /// A panic would take the sensor down, so no input may cause one. Mutates
    /// realistic messages and cuts them at every length.
    #[test]
    fn hostile_input_never_panics() {
        let mut smb = b"\0\0\0\xc0\xfeSMB\x40\0".to_vec();
        smb.resize(4 + 64, 0);
        smb.extend_from_slice(&[0x24, 0, 5, 0]);
        smb.resize(4 + 100, 0);
        smb.extend_from_slice(&[2, 2, 0x10, 2, 0, 3, 2, 3, 0x11, 3]);
        let mut setup = smb[..68].to_vec();
        setup[16] = 1;
        setup.resize(4 + 88, 0);
        setup.extend_from_slice(b"NTLMSSP\0\x03\0\0\0");
        setup.resize(260, 4);
        let mut login = vec![0x10, 1, 0, 200, 0, 0, 1, 0];
        login.resize(200, 7);
        let seeds: Vec<Vec<u8>> = vec![smb, setup, login, b"\0\0\0\x55\xffSMB\x72\0\0\0\0\x18\x01\x28\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x31\0\x02NT LM 0.12\0\x02SMB 2.???\0".to_vec(),
            b"POST /login HTTP/1.1\r\n\r\nusername=%4".to_vec(), b"\xff\xfa\x18\0xterm\xff\xf0root\r\n".to_vec(), b"\0\0\0\x20\0\x03\0\0user\0eve\0\0".to_vec(),
            b"\x03\0\0*%\xe0\0\0\0\0\0Cookie: mstshash=n\r\n".to_vec(), vec![0xff; 40], vec![0; 64],
            b"SSH-2.0-x\r\n\0\0\0\x1c\x04\x14aaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(), b"*2\r\n$4\r\nAUTH\r\n$1\r\nx\r\n".to_vec(), b"p\0\0\0\x20SCRAM-SHA-256\0\0\0\0\x08n,,n=,r=abc".to_vec(), b"USER a\r\n".to_vec(), b"PASS a\r\n".to_vec()];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as usize
        };
        let mut talks: Vec<Talk> = ALL.iter().map(|(p, _)| Talk::new(*p)).collect();
        let mut turn = 0;
        let mut run = |data: &[u8]| {
            turn += 1;
            for talk in &mut talks {
                identity(talk.persona, data);
                let (out, next) = talk.say(data);
                assert!(out.len() < 40_000 && talk.state.input.len() <= MAX_INPUT);
                // Let conversations run on for a while, so that later stages are reached too.
                if turn % 5 == 0 || matches!(next, Next::Close | Next::LaterClose) {
                    talk.state = State::default();
                }
            }
        };
        for seed in &seeds {
            for length in 0..=seed.len() {
                run(&seed[..length]);
            }
            for _ in 0..3000 {
                let mut data = seed.clone();
                for _ in 0..1 + random() % 6 {
                    let at = random() % data.len();
                    data[at] = [0, 1, 0x7f, 0x80, 0xff, random() as u8][random() % 6];
                }
                run(&data);
            }
        }
    }


    #[test]
    fn telnet_follows_a_login() {
        let mut t = Talk::new(Persona::Telnet);
        assert!(t.hello().ends_with(b"Ubuntu 24.04.5 LTS\r\n\rfs02 login: "));
        assert_eq!(t.say(b"\xff\xfd\x01\xff\xfb\x1f\xff\xfa\x1f\0\x50\0\x18\xff\xf0"), (String::new(), Next::Stay));
        assert_eq!(t.say(b"ro").0, "ro", "typed one character at a time, and echoed");
        assert_eq!(t.say(b"ox\x7ft\r\0").0, "ox\x08 \x08t\r\nPassword: ");
        assert_eq!(t.state.logins, ["user=\"root\""]);
        assert_eq!(t.say(b"hunter2").0, "", "a password is not echoed");
        assert_eq!(t.say(b"\r\n"), ("\r\n\r\nLogin incorrect\r\nfs02 login: ".into(), Next::Later));
        for _ in 0..3 {
            t.say(b"a\r\n");
            t.say(b"b\r\n");
        }
        t.say(b"a\r\n");
        assert_eq!(t.say(b"b\r\n").1, Next::LaterClose);
        assert!(!t.state.logins.concat().contains("hunter2"));
    }

    #[test]
    fn web_requests_arrive_in_pieces_and_in_sequence() {
        let mut t = Talk::new(Persona::Http);
        assert_eq!(t.say(b"GET /a HT").0, "");
        assert_eq!(t.say(b"TP/1.1\r\nHost: x\r\n").0, "");
        let (answer, next) = t.say(b"\r\n");
        assert!(answer.starts_with("HTTP/1.1 404 Not Found\r\nServer: nginx/1.24.0 (Ubuntu)\r\nDate: Thu, 24 Dec 2026 17:38:09 GMT\r\n") && next == Next::Stay, "{answer}");
        assert!(t.say(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").1 == Next::Close);
        let mut t = Talk::new(Persona::WebLogin);
        assert_eq!(t.say(b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 34\r\n\r\n").0, "");
        assert_eq!(t.say(b"password=hunter2&").0, "");
        assert!(t.say(b"username=a%40b.c ").0.starts_with("HTTP/1.1 401"));
        assert_eq!(t.state.logins, ["user=\"a@b.c \""]);
        assert!(t.say(&vec![b'A'; MAX_INPUT + 1]).0.starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn windows_services_answer_as_a_current_server() {
        let rdp = |data: &[u8]| Talk::new(Persona::Rdp).say(data).0.bytes().count();
        let offer = |protocols: u8| [&b"\x03\0\0\x13\x0e\xe0\0\0\0\0\0\x01\0\x08\0"[..], &[protocols, 0, 0, 0]].concat();
        let answer = |p| Talk::new(Persona::Rdp).say(&offer(p)).0.chars().map(|c| c as u8).skip(11).collect::<Vec<u8>>();
        assert_eq!(answer(3), [2, 0x1f, 8, 0, 2, 0, 0, 0]);
        assert_eq!(answer(1), [3, 0, 8, 0, 5, 0, 0, 0], "network-level login is required");
        assert_eq!((rdp(b"GET / HTTP/1.1"), rdp(b"")), (0, 0));
        let old = b"\0\0\0\x55\xffSMB\x72\0\0\0\0\x18\x01\x28\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x31\0\x02NT LM 0.12\0";
        assert_eq!(Talk::new(Persona::Smb).say(old), (String::new(), Next::Close), "SMB1 is off");
        assert!(!Talk::new(Persona::Smb).say(&[&old[..], b"\x02SMB 2.???\0"].concat()).0.is_empty());
    }

    #[test]
    fn handshakes_are_rationed() {
        let t = Talk::new(Persona::Ssh);
        assert!((0..MAX_EXCHANGES).all(|_| t.context().may_exchange()) && !t.context().may_exchange());
    }
}
