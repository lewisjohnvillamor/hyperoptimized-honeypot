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
pub const KINDS: [&str; 7] = ["http", "tls", "ssh", "tcp", "silent", "login", "ratelimited"];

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

/// Unix seconds as an RFC 3339 UTC timestamp, `YYYY-MM-DDThh:mm:ssZ`.
pub fn rfc3339(seconds: u64) -> String {
    // Days-to-civil conversion for the proleptic Gregorian calendar.
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Append an already-escaped journal field to `out` as the body of a JSON string.
/// The field is printable ASCII, so only `"` and `\` need attention; `-` (empty) becomes nothing.
pub fn json_field_into(out: &mut Vec<u8>, field: &[u8]) {
    if field == b"-" {
        return;
    }
    for &b in field {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
}

/// SHA-256 (FIPS 180-4). Used only to authenticate forwarded records.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
        0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
        0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
        0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
        0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut state: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut compress = |block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = h.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    };
    let (mut block, mut filled, mut total) = ([0u8; 64], 0usize, 0u64);
    for part in parts {
        total += part.len() as u64;
        for &byte in *part {
            block[filled] = byte;
            filled += 1;
            if filled == 64 {
                compress(&block);
                filled = 0;
            }
        }
    }
    // Padding: 0x80, zeros, then the message length in bits as a big-endian u64.
    block[filled] = 0x80;
    block[filled + 1..].fill(0);
    if filled >= 56 {
        compress(&block);
        block.fill(0);
    }
    block[56..].copy_from_slice(&(total * 8).to_be_bytes());
    compress(&block);
    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_exact_mut(4).zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut padded = [0u8; 64];
    if key.len() > 64 {
        padded[..32].copy_from_slice(&sha256(&[key]));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let inner = sha256(&[&padded.map(|b| b ^ 0x36), message]);
    sha256(&[&padded.map(|b| b ^ 0x5c), &inner])
}

/// Append `bytes` to `out` as lowercase hexadecimal.
pub fn hex_into(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        out.extend_from_slice(&[HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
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
    fn timestamps_and_json_fields() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_796_152_474), "2026-12-01T19:14:34Z");
        let mut out = Vec::new();
        json_field_into(&mut out, br#"GET /"a"\x09 HTTP/1.1"#);
        assert_eq!(out, br#"GET /\"a\"\\x09 HTTP/1.1"#);
        out.clear();
        json_field_into(&mut out, b"-");
        assert!(out.is_empty());
    }

    fn hex(bytes: &[u8]) -> String {
        let mut out = Vec::new();
        hex_into(&mut out, bytes);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn sha256_matches_published_vectors() {
        assert_eq!(hex(&sha256(&[b""])), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(&[b"abc"])), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let two_blocks = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(hex(&sha256(&[two_blocks])), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        // Splitting the input across parts and block boundaries must not change the digest.
        assert_eq!(sha256(&[&two_blocks[..3], &two_blocks[3..]]), sha256(&[two_blocks]));
        assert_eq!(hex(&sha256(&[&[b'a'; 1_000_000]])), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
        for length in 54..=66 {
            let data = vec![0x61u8; length];
            assert_eq!(sha256(&[&data[..length / 2], &data[length / 2..]]), sha256(&[&data]), "length {length}");
        }
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        assert_eq!(hex(&hmac_sha256(&[0x0b; 20], b"Hi There")), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assert_eq!(hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(hex(&hmac_sha256(&[0xaa; 20], &[0xdd; 50])), "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
        let long_key = [0xaa; 131];
        assert_eq!(hex(&hmac_sha256(&long_key, b"Test Using Larger Than Block-Size Key - Hash Key First")), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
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
