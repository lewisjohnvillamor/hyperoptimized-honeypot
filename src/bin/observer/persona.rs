//! What each persona says. Pure functions from input bytes to reply bytes:
//! nothing here touches a socket, allocates per connection, or interprets input
//! beyond fixed-offset reads that are bounds-checked.
//!
//! Every persona is low-interaction. It says enough to be recognised as the
//! service by a scanner or a real client, refuses the login, and stops.
use crate::smb2;
use std::io::Write;
use std::net::IpAddr;

/// Exchanges allowed on one connection before it is closed regardless.
pub const MAX_STEPS: u8 = 6;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Persona {
    /// Answers HTTP requests with an empty 404.
    Http,
    /// Sends an OpenSSH banner so clients reveal their identification string.
    Ssh,
    /// A sign-in page that refuses every account.
    WebLogin,
    /// Prompts for a login and a password, then refuses them.
    Telnet,
    /// Sends nothing unprompted; still answers HTTP.
    Raw,
    /// vsftpd banner; asks for a password, then refuses it.
    Ftp,
    /// MySQL 5.7 handshake; refuses the login.
    Mysql,
    /// PostgreSQL: declines TLS, then reports the server as full.
    Postgres,
    /// Redis that requires a password.
    Redis,
    /// Remote Desktop: confirms the connection request.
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
    /// Unpredictable per-connection value for challenges and salts.
    pub nonce: u64,
}

#[derive(PartialEq, Debug)]
pub enum Next {
    Close,
    /// Stay open and move to the next stage of the conversation.
    Continue,
    /// Stay open at the same stage: the message carried nothing to act on.
    Stay,
}

const HTTP_404: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_METHODS: [&[u8]; 10] = [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ", b"PROPFIND "];

pub fn is_http(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|m| data.starts_with(m))
}

fn starts_with_ignore_case(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && data[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Twenty printable salt bytes, as MySQL sends them.
fn salt(nonce: u64) -> [u8; 20] {
    let mut state = nonce | 1;
    std::array::from_fn(|_| {
        // xorshift64: unpredictability comes from the nonce, this only spreads it.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        b'0' + (state % 75) as u8
    })
}

/// What the persona says as soon as a client connects. Appends to `out`.
pub fn greet(persona: Persona, cx: &Context, out: &mut Vec<u8>) {
    match persona {
        Persona::Ssh => out.extend_from_slice(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"),
        Persona::Telnet => out.extend_from_slice(b"\r\nlogin: "),
        Persona::Ftp => out.extend_from_slice(b"220 (vsFTPd 3.0.5)\r\n"),
        Persona::Mysql => {
            let salt = salt(cx.nonce);
            let start = out.len();
            out.extend_from_slice(&[0, 0, 0, 0]); // length, filled in below; sequence 0
            out.push(10); // protocol version
            out.extend_from_slice(b"5.7.42-0ubuntu0.18.04.1\0");
            out.extend_from_slice(&((cx.nonce >> 40) as u32 % 90_000 + 10).to_le_bytes()); // connection id
            out.extend_from_slice(&salt[..8]);
            out.push(0);
            out.extend_from_slice(&[0xff, 0xf7]); // capabilities, low half
            out.push(0x08); // latin1_swedish_ci
            out.extend_from_slice(&[0x02, 0x00]); // autocommit
            out.extend_from_slice(&[0xff, 0x81]); // capabilities, high half
            out.push(21); // length of the full salt plus terminator
            out.extend_from_slice(&[0; 10]);
            out.extend_from_slice(&salt[8..]);
            out.push(0);
            out.extend_from_slice(b"mysql_native_password\0");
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

/// The first line of what a telnet client typed, without option negotiation. `None` if it only negotiated.
fn telnet_line(data: &[u8]) -> Option<Vec<u8>> {
    let (mut line, mut at) = (Vec::new(), 0);
    while at < data.len() {
        match data[at] {
            0xff if data.get(at + 1) == Some(&0xfa) => at += find(&data[at..], &[0xff, 0xf0]).map_or(data.len(), |n| n + 2),
            0xff => at += if matches!(data.get(at + 1), Some(0xfb..=0xfe)) { 3 } else { 2 },
            b'\r' | b'\n' => return Some(line),
            byte => {
                line.push(byte);
                at += 1;
            }
        }
    }
    if line.is_empty() { None } else { Some(line) }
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

/// The body that arrived with an HTTP request's headers. `None` if this is not a complete header.
fn http_body(data: &[u8]) -> Option<&[u8]> {
    Some(&data[find(data, b"\r\n\r\n")? + 4..])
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

/// Who the client says it is, when this message carries a login: `user="..."`,
/// plus the client's own domain, machine or program name where the protocol
/// sends one. Passwords and password hashes are never looked at.
pub fn identity(persona: Persona, stage: u8, data: &[u8]) -> Option<String> {
    let text = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
    let until = |raw: &[u8], stop: &[u8]| text(&raw[..raw.iter().position(|b| stop.contains(b)).unwrap_or(raw.len())]);
    let fields: Vec<(&str, String)> = match persona {
        Persona::Ftp if starts_with_ignore_case(data, b"USER ") => vec![("user", until(&data[5..], b"\r\n"))],
        Persona::Telnet if stage == 0 => {
            // Scanners speak HTTP, TLS or SSH to every port; that is not someone logging in.
            let line = telnet_line(data)?;
            if is_http(&line) || line.starts_with(b"SSH-") || line.iter().any(|&b| b < 0x20) {
                return None;
            }
            vec![("user", text(&line))]
        }
        Persona::Mysql => {
            // Only a packet with a true length and the right sequence number is a login.
            if u32_at(data, 0)? != 0x0100_0000 | (data.len() as u32 - 4) {
                return None;
            }
            vec![("user", text(mysql_user(data)?))]
        }
        Persona::Rdp => vec![("user", until(&data[find(data, b"mstshash=")? + 9..], b"\r\n"))],
        Persona::WebLogin if stage > 0 => vec![("user", form_user(data)?)],
        Persona::WebLogin if data.starts_with(b"POST ") => vec![("user", form_user(http_body(data)?)?)],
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
    let mut out = String::new();
    for (key, value) in fields {
        // A quote inside a value must not be able to fake the next field.
        let value: String = value.chars().take(64).map(|c| if c == '"' { '\'' } else { c }).collect();
        if key == "user" || !value.is_empty() {
            out += &format!("{}{key}=\"{value}\"", if out.is_empty() { "" } else { " " });
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The user name in a MySQL HandshakeResponse41: 4-byte packet header, 32 bytes of flags, then the name.
fn mysql_user(data: &[u8]) -> Option<&[u8]> {
    let rest = data.get(36..)?;
    Some(&rest[..rest.iter().position(|&b| b == 0)?.min(32)])
}

fn web_login(data: &[u8], stage: u8, cx: &Context, out: &mut Vec<u8>) {
    let path = data.split(|&b| b == b' ').nth(1).unwrap_or(b"");
    let post = stage > 0 || data.starts_with(b"POST ");
    let page = [&b"/login"[..], b"/admin", b"/index", b"/signin", b"/?"].iter().any(|p| path.starts_with(p)) || path == b"/";
    if !post && !page {
        out.extend_from_slice(b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    }
    let (status, notice) = if post { ("401 Unauthorized", "<p class=e>Incorrect username or password.</p>") } else { ("200 OK", "") };
    let body = format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><title>{host} - Sign in</title><style>body{{font:15px sans-serif;background:#eef1f4;margin:0}}form{{background:#fff;width:300px;margin:12vh auto;padding:28px;border:1px solid #ccd3da}}h1{{font-size:19px;margin:0 0 18px}}input{{width:100%;box-sizing:border-box;padding:8px;margin:4px 0 14px}}button{{padding:8px 18px}}.e{{color:#a40000}}</style></head><body><form method=post action=/login><h1>{host} administration</h1>{notice}<label>Username<input name=username autofocus></label><label>Password<input name=password type=password></label><button>Sign in</button></form></body></html>\n",
        host = cx.host
    );
    let _ = write!(out, "HTTP/1.1 {status}\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", body.len());
    if !data.starts_with(b"HEAD ") {
        out.extend_from_slice(body.as_bytes());
    }
}

/// The persona's answer to the client's message at `step`, the stage of the conversation. Appends to `out`
/// (possibly nothing) and says whether the connection stays open.
pub fn reply(persona: Persona, step: u8, data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    match persona {
        Persona::Http | Persona::Raw => {
            if is_http(data) {
                out.extend_from_slice(HTTP_404);
            }
            Next::Close
        }
        Persona::WebLogin => {
            // Many clients send a form's headers and its body separately: wait for the body.
            if step == 0 && data.starts_with(b"POST ") && http_body(data).is_none_or(|body| body.is_empty()) {
                return Next::Continue;
            }
            if step > 0 || is_http(data) {
                web_login(data, step, cx, out);
            }
            Next::Close
        }
        Persona::Ssh => Next::Close,
        Persona::Telnet => {
            if telnet_line(data).is_none() {
                return Next::Stay;
            }
            if step == 0 {
                out.extend_from_slice(b"Password: ");
                return Next::Continue;
            }
            out.extend_from_slice(b"\r\nLogin incorrect\r\n");
            Next::Close
        }
        Persona::Ftp => {
            if starts_with_ignore_case(data, b"USER ") {
                out.extend_from_slice(b"331 Please specify the password.\r\n");
                Next::Continue
            } else if starts_with_ignore_case(data, b"PASS ") {
                out.extend_from_slice(b"530 Login incorrect.\r\n");
                Next::Close
            } else if starts_with_ignore_case(data, b"QUIT") {
                out.extend_from_slice(b"221 Goodbye.\r\n");
                Next::Close
            } else {
                out.extend_from_slice(b"530 Please login with USER and PASS.\r\n");
                Next::Continue
            }
        }
        Persona::Mysql => {
            let user = mysql_user(data).unwrap_or(b"");
            let user: String = user.iter().filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')).map(|&b| b as char).collect();
            let start = out.len();
            out.extend_from_slice(&[0, 0, 0, data.get(3).map_or(2, |seq| seq.wrapping_add(1))]);
            out.extend_from_slice(&[0xff, 0x15, 0x04]); // ERR, code 1045
            let _ = write!(out, "#28000Access denied for user '{user}'@'{}' (using password: YES)", cx.peer);
            let length = (out.len() - start - 4) as u32;
            out[start..start + 3].copy_from_slice(&length.to_le_bytes()[..3]);
            Next::Close
        }
        Persona::Postgres => {
            // A startup packet begins with its own length. A real server rejects impossible
            // lengths before it looks at anything else, which is what stray bytes produce.
            let Some(length) = data.get(..4).map(|l| u32::from_be_bytes([l[0], l[1], l[2], l[3]])) else { return Next::Close };
            let code = data.get(4..8).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).filter(|_| (8..=10_000).contains(&length));
            let fields: &[(u8, &str)] = match code {
                // SSLRequest and GSSENCRequest: decline, and the client carries on in the clear.
                Some(80877103) | Some(80877104) if step + 1 < MAX_STEPS => {
                    out.push(b'N');
                    return Next::Continue;
                }
                // A version 3 startup packet: a real server that is simply full says this.
                Some(196608) => &[(b'S', "FATAL"), (b'V', "FATAL"), (b'C', "53300"), (b'M', "sorry, too many clients already"), (b'F', "proc.c"), (b'L', "359"), (b'R', "InitProcess")],
                None => &[(b'S', "FATAL"), (b'V', "FATAL"), (b'C', "08P01"), (b'M', "invalid length of startup packet"), (b'F', "postmaster.c"), (b'L', "1983"), (b'R', "ProcessStartupPacket")],
                Some(_) => &[],
            };
            let start = out.len();
            out.extend_from_slice(&[b'E', 0, 0, 0, 0]);
            if fields.is_empty() {
                let (major, minor) = code.map_or((0, 0), |c| (c >> 16, c & 0xffff));
                let _ = write!(out, "SFATAL\0VFATAL\0C0A000\0Munsupported frontend protocol {major}.{minor}: server supports 3.0 to 3.0\0Fpostmaster.c\0L2138\0RProcessStartupPacket\0");
            }
            for (tag, text) in fields {
                out.push(*tag);
                out.extend_from_slice(text.as_bytes());
                out.push(0);
            }
            out.push(0);
            let length = (out.len() - start - 1) as u32;
            out[start + 1..start + 5].copy_from_slice(&length.to_be_bytes());
            Next::Close
        }
        Persona::Redis => {
            let auth = starts_with_ignore_case(data, b"AUTH ") || data.windows(6).take(16).any(|w| w.eq_ignore_ascii_case(b"\r\nAUTH"));
            out.extend_from_slice(if auth { b"-WRONGPASS invalid username-password pair or user is disabled.\r\n" } else { &b"-NOAUTH Authentication required.\r\n"[..] });
            Next::Continue
        }
        Persona::Rdp => {
            // TPKT header, then an X.224 connection request (0xe0).
            if data.len() >= 11 && data[0] == 3 && data[5] == 0xe0 {
                // Connection confirm with an RDP negotiation response selecting TLS.
                out.extend_from_slice(&[0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]);
            }
            Next::Close
        }
        Persona::Smb => {
            if data.get(4..8) == Some(b"\xfeSMB") {
                return smb2::reply(data, cx, out);
            }
            // An SMB1 greeting may offer to move to SMB2, which a current server prefers.
            if data.get(4..9) == Some(b"\xffSMB\x72") {
                for (offer, dialect) in [(&b"\x02SMB 2.???\0"[..], 0x02ff), (b"\x02SMB 2.002\0", 0x0202)] {
                    if find(data, offer).is_some() {
                        smb2::negotiate_response(None, dialect, cx, out);
                        return Next::Continue;
                    }
                }
            }
            smb1_negotiate(data, cx, out);
            Next::Close
        }
        Persona::Mssql => {
            // TDS pre-login (type 0x12). Reply: version 15.0.2000 (SQL Server 2019), encryption not supported.
            if step == 0 && data.len() >= 8 && data[0] == 0x12 {
                out.extend_from_slice(&[0x04, 0x01, 0x00, 0x25, 0x00, 0x00, 0x01, 0x00]);
                out.extend_from_slice(&[0x00, 0x00, 0x15, 0x00, 0x06, 0x01, 0x00, 0x1b, 0x00, 0x01, 0x02, 0x00, 0x1c, 0x00, 0x01, 0x03, 0x00, 0x1d, 0x00, 0x00, 0xff]);
                out.extend_from_slice(&[0x0f, 0x00, 0x07, 0xd0, 0x00, 0x00, 0x02, 0x00]);
                return Next::Continue;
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

/// Answer an SMB1 negotiate request that offers "NT LM 0.12", the way an older
/// Windows workgroup server without extended security does. Anything else,
/// including SMB2-only clients, gets no reply.
fn smb1_negotiate(data: &[u8], cx: &Context, out: &mut Vec<u8>) {
    // 4-byte NetBIOS session header, 32-byte SMB header, word count, byte count, dialects.
    if data.len() < 39 || &data[4..8] != b"\xffSMB" || data[8] != 0x72 || data[36] != 0 {
        return;
    }
    let dialects = &data[39..];
    let Some(index) = dialects.split(|&b| b == 0).position(|d| d == b"\x02NT LM 0.12") else { return };
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0]); // NetBIOS length, filled in below
    out.extend_from_slice(b"\xffSMB\x72");
    out.extend_from_slice(&[0, 0, 0, 0]); // status: success
    out.extend_from_slice(&[0x88, 0x01, 0x40]); // reply; long names, unicode
    out.extend_from_slice(&[0; 14]); // pid high, signature, reserved, tree id
    out.extend_from_slice(&data[30..36]); // process id, user id, multiplex id: echoed
    out.push(17); // word count
    out.extend_from_slice(&(index as u16).to_le_bytes());
    out.push(0x03); // user-level security, encrypted passwords
    out.extend_from_slice(&[0x0a, 0x00, 0x01, 0x00]); // max multiplexed requests, max sessions
    out.extend_from_slice(&[0x04, 0x11, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00]); // buffer and raw sizes
    out.extend_from_slice(&[0; 4]); // session key
    out.extend_from_slice(&[0xfc, 0xe3, 0x01, 0x00]); // capabilities
    out.extend_from_slice(&smb2::windows_time(cx.unix_seconds)); // Windows time
    out.extend_from_slice(&[0, 0]); // time zone
    out.push(8); // challenge length
    let bytes_at = out.len();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&cx.nonce.to_le_bytes()); // challenge
    for unit in "WORKGROUP".encode_utf16().chain([0]).chain(cx.host.to_ascii_uppercase().encode_utf16()).chain([0]) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    let bytes = (out.len() - bytes_at - 2) as u16;
    out[bytes_at..bytes_at + 2].copy_from_slice(&bytes.to_le_bytes());
    let length = (out.len() - start - 4) as u32;
    out[start..start + 4].copy_from_slice(&length.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx() -> Context<'static> {
        Context { host: "fs02", peer: "10.0.4.17".parse().unwrap(), unix_seconds: 1_796_152_474, nonce: 0x0123_4567_89ab_cdef }
    }

    fn say(persona: Persona, step: u8, data: &[u8]) -> (Vec<u8>, Next) {
        let mut out = Vec::new();
        let next = reply(persona, step, data, &cx(), &mut out);
        (out, next)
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
    fn mysql_handshake_and_refusal_are_well_formed() {
        let mut hello = Vec::new();
        greet(Persona::Mysql, &cx(), &mut hello);
        assert_eq!(u32::from_le_bytes([hello[0], hello[1], hello[2], 0]) as usize, hello.len() - 4);
        assert_eq!((hello[3], hello[4]), (0, 10));
        assert!(hello.ends_with(b"mysql_native_password\0"));
        assert!(hello[5..].starts_with(b"5.7.42"));
        let mut login = vec![0u8; 36];
        login[3] = 1;
        login.extend_from_slice(b"ro'ot;\0rest");
        let (out, next) = say(Persona::Mysql, 0, &login);
        assert_eq!(next, Next::Close);
        assert_eq!(u32::from_le_bytes([out[0], out[1], out[2], 0]) as usize, out.len() - 4);
        assert_eq!(&out[3..7], &[2, 0xff, 0x15, 0x04]);
        assert_eq!(&out[7..], b"#28000Access denied for user 'root'@'10.0.4.17' (using password: YES)");
        assert_eq!(say(Persona::Mysql, 0, b"").1, Next::Close, "short input must not panic");
    }

    #[test]
    fn postgres_declines_tls_then_refuses() {
        assert_eq!(say(Persona::Postgres, 0, &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]), (b"N".to_vec(), Next::Continue));
        let (out, next) = say(Persona::Postgres, 1, &[0, 0, 0, 20, 0, 3, 0, 0, b'u', b's', b'e', b'r', 0, b'x', 0, 0]);
        assert_eq!(next, Next::Close);
        assert_eq!(out[0], b'E');
        assert_eq!(u32::from_be_bytes([out[1], out[2], out[3], out[4]]) as usize, out.len() - 1);
        assert!(out.windows(6).any(|w| w == b"C53300") && out.ends_with(b"RInitProcess\0\0"));
        let (other_protocol, _) = say(Persona::Postgres, 0, b"\0\0\0\xa4\xffSMBr");
        assert!(other_protocol.windows(40).any(|w| w == b"unsupported frontend protocol 65363.1977"));
        for stray in [&b"\r\n\r\n"[..], b"GET / HTTP/1.0\r\n\r\n", b"\0\0\0\x04"] {
            let (out, next) = say(Persona::Postgres, 0, stray);
            assert!(out.windows(32).any(|w| w == b"invalid length of startup packet") && next == Next::Close);
            assert_eq!(u32::from_be_bytes([out[1], out[2], out[3], out[4]]) as usize, out.len() - 1);
        }
        assert!(say(Persona::Postgres, 0, b"\0\0").0.is_empty());
        // A client that keeps asking for TLS cannot hold the connection open forever.
        assert_eq!(say(Persona::Postgres, MAX_STEPS - 1, &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]).1, Next::Close);
        assert_eq!(say(Persona::Postgres, 0, b"").1, Next::Close);
    }

    #[test]
    fn smb_answers_with_the_right_dialect_and_echoes_ids() {
        let mut request = b"\0\0\0\0\xffSMB\x72\0\0\0\0\x08\x01\x40".to_vec();
        request.extend_from_slice(&[0; 14]);
        request.extend_from_slice(&[0x40, 0x06, 0x00, 0x00, 0x01, 0x00]); // pid, uid, mid
        request.extend_from_slice(&[0, 0x22, 0]);
        request.extend_from_slice(b"\x02LANMAN1.0\0\x02LM1.2X002\0\x02NT LM 0.12\0\x02Samba\0");
        let (out, next) = say(Persona::Smb, 0, &request);
        assert_eq!(next, Next::Close);
        assert_eq!(u32::from_be_bytes([out[0], out[1], out[2], out[3]]) as usize, out.len() - 4);
        assert_eq!(&out[4..9], b"\xffSMB\x72");
        assert_eq!(&out[30..36], &[0x40, 0x06, 0x00, 0x00, 0x01, 0x00]);
        assert_eq!((out[36], &out[37..39]), (17, &[2u8, 0][..]), "NT LM 0.12 is the third dialect offered");
        let names: Vec<u8> = "WORKGROUP\0FS02\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(out.ends_with(&names));
        for unanswered in [&b"\0\0\0\x04\xfeSMB"[..], b"", b"\0\0\0\0\xffSMB\x72", &request[..45]] {
            assert!(say(Persona::Smb, 0, unanswered).0.is_empty());
        }
    }

    #[test]
    fn logins_name_the_account_and_never_the_password() {
        let who = |p, stage, data: &[u8]| identity(p, stage, data);
        assert_eq!(who(Persona::Ftp, 0, b"USER bob\r\nPASS hunter2\r\n").unwrap(), "user=\"bob\"");
        assert_eq!(who(Persona::Ftp, 1, b"PASS hunter2\r\n"), None);
        assert_eq!(who(Persona::Telnet, 0, b"\xff\xfb\x18root\r\n").unwrap(), "user=\"root\"");
        assert_eq!(who(Persona::Telnet, 1, b"hunter2\r\n"), None);
        assert_eq!(who(Persona::Rdp, 0, b"\x03\0\0*%\xe0\0\0\0\0\0Cookie: mstshash=CORP\\amy\r\n\x01").unwrap(), "user=\"CORP\\amy\"");
        assert_eq!(who(Persona::WebLogin, 0, b"POST /login HTTP/1.1\r\n\r\npassword=hunter2&username=a%40b.c+d").unwrap(), "user=\"a@b.c d\"");
        assert_eq!(who(Persona::WebLogin, 1, b"password=hunter2&user=jo").unwrap(), "user=\"jo\"");
        for stray in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"\x16\x03\x01\x02\0\x01\0", b"SSH-2.0-Go\r\n", b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaa\r\n\0"] {
            assert_eq!((who(Persona::Telnet, 0, stray), who(Persona::Mysql, 0, stray)), (None, None), "a scan is not a login");
        }
        assert_eq!(who(Persona::Postgres, 1, b"\0\0\0\x20\0\x03\0\0user\0eve\0database\0hr\0\0").unwrap(), "user=\"eve\" database=\"hr\"");
        assert_eq!(who(Persona::Ftp, 0, b"USER x\" host=\"y\r\n").unwrap(), "user=\"x' host='y\"", "a value cannot fake another field");
    }

    #[test]
    fn telnet_negotiation_does_not_shift_the_password_into_the_user_name() {
        assert_eq!(say(Persona::Telnet, 0, b"\xff\xfd\x01\xff\xfb\x1f").1, Next::Stay);
        assert_eq!(say(Persona::Telnet, 0, b"root\r\n"), (b"Password: ".to_vec(), Next::Continue));
        assert_eq!(say(Persona::Telnet, 1, b"x\r\n"), (b"\r\nLogin incorrect\r\n".to_vec(), Next::Close));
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
            b"\x03\0\0*%\xe0\0\0\0\0\0Cookie: mstshash=n\r\n".to_vec(), vec![0xff; 40], vec![0; 64]];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as usize
        };
        let run = |data: &[u8]| {
            for (persona, _) in ALL {
                for stage in 0..MAX_STEPS {
                    let mut out = Vec::new();
                    reply(persona, stage, data, &cx(), &mut out);
                    identity(persona, stage, data);
                    assert!(out.len() < 4096);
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
    fn simple_personas() {
        assert_eq!(say(Persona::Http, 0, b"GET / HTTP/1.1\r\n\r\n").0, HTTP_404);
        assert!(say(Persona::Raw, 0, b"\x16\x03\x01").0.is_empty());
        assert_eq!(say(Persona::Ftp, 0, b"user anonymous\r\n"), (b"331 Please specify the password.\r\n".to_vec(), Next::Continue));
        assert_eq!(say(Persona::Ftp, 1, b"PASS x\r\n"), (b"530 Login incorrect.\r\n".to_vec(), Next::Close));
        assert!(say(Persona::Redis, 0, b"*1\r\n$4\r\nPING\r\n").0.starts_with(b"-NOAUTH"));
        assert!(say(Persona::Redis, 1, b"*2\r\n$4\r\nAUTH\r\n$3\r\nabc\r\n").0.starts_with(b"-WRONGPASS"));
        assert!(say(Persona::Redis, 1, b"auth hunter2\r\n").0.starts_with(b"-WRONGPASS"));
        assert_eq!(say(Persona::Rdp, 0, b"\x03\0\0\x13\x0e\xe0\0\0\0\0\0\x01\0\x08\0\x03\0\0\0").0.len(), 19);
        assert!(say(Persona::Rdp, 0, b"GET / HTTP/1.1").0.is_empty());
        let (prelogin, next) = say(Persona::Mssql, 0, &[0x12, 1, 0, 0x2f, 0, 0, 1, 0, 0, 0]);
        assert_eq!((prelogin.len(), prelogin[3] as usize, next), (37, 37, Next::Continue));
        assert_eq!(say(Persona::Mssql, 1, &[0x10, 1, 0, 0x2f, 0, 0, 1, 0]).1, Next::Close);
        let mut hello = Vec::new();
        greet(Persona::Ftp, &cx(), &mut hello);
        assert_eq!(hello, b"220 (vsFTPd 3.0.5)\r\n");
    }
}
