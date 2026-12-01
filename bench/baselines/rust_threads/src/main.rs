//! Baseline: textbook std::net thread-per-connection server doing the observer's job.
use std::{fs::OpenOptions, io::{Read, Write}, net::TcpListener, sync::{Arc, Mutex}, time::{Duration, SystemTime, UNIX_EPOCH}};
const RESPONSE: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
fn main() -> std::io::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let log = Arc::new(Mutex::new(OpenOptions::new().create(true).append(true).open(&a[2])?));
    for s in TcpListener::bind(&a[1])?.incoming() {
        let (mut s, log) = (s?, log.clone());
        std::thread::spawn(move || {
            s.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut b = [0u8; 1024];
            if let Ok(n) = s.read(&mut b) {
                if n == 0 { return; }
                let http = [b"GET ".as_slice(), b"POST ", b"HEAD ", b"OPTIONS "].iter().any(|p| b[..n].starts_with(p));
                let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                let peer = s.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                let line = if http { b[..n].split(|&c| c == b'\r').next().unwrap_or(b"") } else { b"-" };
                writeln!(log.lock().unwrap(), "{t}\t{peer}\t{}\t{n}\t{:?}", if http { "http" } else { "tcp" }, String::from_utf8_lossy(line)).ok();
                if http { s.write_all(RESPONSE).ok(); }
            }
        });
    }
    Ok(())
}
