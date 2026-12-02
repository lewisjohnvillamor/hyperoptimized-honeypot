//! What each persona says. Pure functions from input bytes to reply bytes:
//! nothing here touches a socket, allocates per connection, or interprets input
//! beyond fixed-offset reads that are bounds-checked.
//!
//! Every persona is low-interaction. It says enough to be recognised as the
//! service by a scanner or a real client, refuses the login, and stops.
use std::io::Write;
use std::net::IpAddr;

/// Exchanges allowed on one connection before it is closed regardless.
pub const MAX_STEPS: u8 = 4;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Persona {
    /// Answers HTTP requests with an empty 404.
    Http,
    /// Sends an OpenSSH banner so clients reveal their identification string.
    Ssh,
    /// Sends a login prompt.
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
    /// Windows file sharing: answers an SMB1 negotiate as a workgroup server.
    Smb,
    /// Microsoft SQL Server 2019 pre-login response.
    Mssql,
}

pub const ALL: [(Persona, &str); 11] = [
    (Persona::Http, "http"),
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
    Continue,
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

/// The persona's answer to the client's `step`-th message. Appends to `out`
/// (possibly nothing) and says whether the connection stays open.
pub fn reply(persona: Persona, step: u8, data: &[u8], cx: &Context, out: &mut Vec<u8>) -> Next {
    match persona {
        Persona::Http | Persona::Raw => {
            if is_http(data) {
                out.extend_from_slice(HTTP_404);
            }
            Next::Close
        }
        Persona::Ssh | Persona::Telnet => Next::Close,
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
            // HandshakeResponse41: 4-byte packet header, 32 bytes of flags, then the user name.
            let user = data.get(36..).map_or(&b""[..], |rest| &rest[..rest.iter().position(|&b| b == 0).unwrap_or(0).min(32)]);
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
            Next::Close
        }
    }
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
    out.extend_from_slice(&((cx.unix_seconds + 11_644_473_600) * 10_000_000).to_le_bytes()); // Windows time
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
        request.extend_from_slice(b"\x02LANMAN1.0\0\x02LM1.2X002\0\x02NT LM 0.12\0\x02SMB 2.002\0");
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
