//! Journal record format shared by the observer and the status tool.
//!
//! One record per line, eight tab-separated fields:
//!
//! ```text
//! unix_seconds  source_ip  source_port  local_port  kind  bytes  detail  user_agent
//! ```
//!
//! `detail` and `user_agent` hold attacker-controlled bytes. They are escaped so
//! a record can never contain a tab, a newline or a terminal control sequence;
//! an empty field is written as `-`.

/// Record kinds the observer writes.
pub const KINDS: [&str; 6] = ["http", "tls", "ssh", "tcp", "silent", "ratelimited"];

/// Append `bytes` (at most `max` of them) to `out` as printable ASCII.
/// Everything outside `0x20..=0x7e`, and the backslash itself, becomes `\xNN`.
pub fn escape_into(out: &mut Vec<u8>, bytes: &[u8], max: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = &bytes[..bytes.len().min(max)];
    if bytes.is_empty() {
        out.push(b'-');
        return;
    }
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) && b != b'\\' {
            out.push(b);
        } else {
            out.extend_from_slice(&[b'\\', b'x', HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
        }
    }
}

/// A parsed journal line. Fields borrow from the line.
#[derive(Debug, PartialEq)]
pub struct Record<'a> {
    pub time: u64,
    pub source: &'a str,
    pub source_port: u16,
    pub local_port: u16,
    pub kind: &'a str,
    pub bytes: u64,
    pub detail: &'a str,
    pub user_agent: &'a str,
}

/// Parse one journal line; `None` if it is not a well-formed record.
pub fn parse_line(line: &str) -> Option<Record<'_>> {
    let mut f = line.split('\t');
    let record = Record {
        time: f.next()?.parse().ok()?,
        source: f.next().filter(|s| s.parse::<std::net::IpAddr>().is_ok())?,
        source_port: f.next()?.parse().ok()?,
        local_port: f.next()?.parse().ok()?,
        kind: f.next().filter(|k| KINDS.contains(k))?,
        bytes: f.next()?.parse().ok()?,
        detail: f.next()?,
        user_agent: f.next()?,
    };
    f.next().is_none().then_some(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_neutralises_control_bytes() {
        let mut out = Vec::new();
        escape_into(&mut out, b"GET /a\tb\r\n\x1b[2J\\ \xff", 64);
        assert_eq!(out, b"GET /a\\x09b\\x0d\\x0a\\x1b[2J\\x5c \\xff");
        out.clear();
        escape_into(&mut out, b"abcdef", 3);
        assert_eq!(out, b"abc");
        out.clear();
        escape_into(&mut out, b"", 3);
        assert_eq!(out, b"-");
    }

    #[test]
    fn parses_only_well_formed_lines() {
        let r = parse_line("1700000000\t203.0.113.9\t51234\t80\thttp\t78\tGET / HTTP/1.1\tcurl/8").unwrap();
        assert_eq!((r.source, r.local_port, r.kind, r.detail), ("203.0.113.9", 80, "http", "GET / HTTP/1.1"));
        assert!(parse_line("1700000000\t::1\t1\t22\tsilent\t0\t-\t-").is_some());
        assert!(parse_line("1700000000 http").is_none());
        assert!(parse_line("1700000000\tnot-an-ip\t1\t22\tsilent\t0\t-\t-").is_none());
        assert!(parse_line("1700000000\t::1\t1\t22\tbogus\t0\t-\t-").is_none());
        assert!(parse_line("1700000000\t::1\t1\t22\tsilent\t0\t-\t-\textra").is_none());
    }
}
