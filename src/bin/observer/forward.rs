//! Optional copy of every journal record to a syslog collector over UDP.
//!
//! UDP is deliberate. It needs no `connect()`, which the service sandbox forbids,
//! and a send can never block the event loop: if the collector is slow or gone,
//! datagrams are dropped and the local journal remains the record of truth.
//!
//! UDP sender addresses can be forged, so a receiver that acts on these records
//! needs proof of origin. With a key, every message carries an HMAC-SHA256 of
//! its JSON body as RFC 5424 structured data: `[sentinelpot@32473 mac="<hex>"]`.
//! The body includes the record time, which lets the receiver reject replays.
use sentinelpot::{hex_into, hmac_sha256, json_field_into, rfc3339};
use std::io::{self, Write};
use std::net::{SocketAddr, UdpSocket};

/// local0.info
const PRIORITY: u8 = 16 * 8 + 6;

pub struct Fields<'a> {
    pub stamp: u64,
    pub source: std::net::IpAddr,
    pub source_port: u16,
    pub local_port: u16,
    pub kind: &'a str,
    pub bytes: usize,
    /// Already escaped to printable ASCII by the journal writer.
    pub detail: &'a [u8],
    pub user_agent: &'a [u8],
}

pub struct Forwarder {
    socket: UdpSocket,
    target: SocketAddr,
    host: String,
    packet: Vec<u8>,
    body: Vec<u8>,
    key: Option<Vec<u8>>,
    stamp: u64,
    time: String,
    pub dropped: u64,
}

fn hostname() -> String {
    let mut buffer = [0u8; 256];
    // SAFETY: the buffer is writable for its full length; the result is NUL-terminated or truncated.
    let ok = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len() - 1) } == 0;
    // Letters, digits, dot and hyphen only: nothing that could be mistaken for syslog structure.
    let name: String = buffer.iter().take_while(|&&b| b != 0).filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')).map(|&b| b as char).take(255).collect();
    if ok && !name.is_empty() { name } else { "-".into() }
}

impl Forwarder {
    pub fn new(target: SocketAddr, key: Option<Vec<u8>>) -> io::Result<Self> {
        let local = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = UdpSocket::bind(local)?;
        socket.set_nonblocking(true)?;
        Ok(Self { socket, target, host: hostname(), packet: Vec::with_capacity(2048), body: Vec::with_capacity(2048), key, stamp: u64::MAX, time: String::new(), dropped: 0 })
    }

    /// Build one RFC 5424 message with a JSON body. Split out so it can be tested without a socket.
    fn render(&mut self, f: &Fields) -> &[u8] {
        if f.stamp != self.stamp {
            self.stamp = f.stamp;
            self.time = rfc3339(f.stamp);
        }
        self.body.clear();
        let _ = write!(
            self.body,
            "{{\"time\":{},\"src\":\"{}\",\"src_port\":{},\"dst_port\":{},\"kind\":\"{}\",\"bytes\":{},\"detail\":\"",
            f.stamp, f.source, f.source_port, f.local_port, f.kind, f.bytes
        );
        json_field_into(&mut self.body, f.detail);
        self.body.extend_from_slice(b"\",\"user_agent\":\"");
        json_field_into(&mut self.body, f.user_agent);
        self.body.extend_from_slice(b"\"}");

        self.packet.clear();
        let _ = write!(self.packet, "<{PRIORITY}>1 {} {} sentinelpot - - ", self.time, self.host);
        match &self.key {
            Some(key) => {
                self.packet.extend_from_slice(b"[sentinelpot@32473 mac=\"");
                hex_into(&mut self.packet, &hmac_sha256(key, &self.body));
                self.packet.extend_from_slice(b"\"] ");
            }
            None => self.packet.extend_from_slice(b"- "),
        }
        self.packet.extend_from_slice(&self.body);
        &self.packet
    }

    /// Send one record. Returns false when the datagram could not be handed to the kernel.
    pub fn send(&mut self, f: &Fields) -> bool {
        self.render(f);
        let sent = self.socket.send_to(&self.packet, self.target).is_ok();
        self.dropped += u64::from(!sent);
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_syslog_with_json_body() {
        let mut forwarder = Forwarder::new("127.0.0.1:9".parse().unwrap(), None).unwrap();
        forwarder.host = "sensor1".into();
        let fields = Fields { stamp: 1_796_152_474, source: "203.0.113.9".parse().unwrap(), source_port: 51234, local_port: 80, kind: "http", bytes: 78,
            detail: br#"GET /"x"\x09 HTTP/1.1"#, user_agent: b"-" };
        let text = String::from_utf8(forwarder.render(&fields).to_vec()).unwrap();
        assert_eq!(text, r#"<134>1 2026-12-01T19:14:34Z sensor1 sentinelpot - - - {"time":1796152474,"src":"203.0.113.9","src_port":51234,"dst_port":80,"kind":"http","bytes":78,"detail":"GET /\"x\"\\x09 HTTP/1.1","user_agent":""}"#);

        forwarder.key = Some(b"0123456789abcdef0123456789abcdef".to_vec());
        let signed = String::from_utf8(forwarder.render(&fields).to_vec()).unwrap();
        let (header, body) = signed.split_once("\"] ").unwrap();
        assert_eq!(body, text.split_once(" - - - ").unwrap().1, "signing must not change the body");
        let mac = header.split_once("[sentinelpot@32473 mac=\"").unwrap().1;
        let mut expected = Vec::new();
        hex_into(&mut expected, &hmac_sha256(b"0123456789abcdef0123456789abcdef", body.as_bytes()));
        assert_eq!(mac.as_bytes(), expected);
    }
}
