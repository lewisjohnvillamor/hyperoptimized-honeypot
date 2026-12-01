//! Loopback load generator for the observer benchmarks. One short-lived
//! connection per request, because that is what scanners send a honeypot.
//!
//! usage: loadgen ADDR MODE THREADS SECONDS [HOLD]
//!   MODE  http  send a GET, expect a response, read to EOF
//!         tcp   send non-HTTP bytes, read to EOF
//!   HOLD  number of extra connections opened first that never send a byte
//!         (banner-grab / slowloris pressure); reopened as the server drops them
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

const REQ: &[u8] = b"GET /admin HTTP/1.1\r\nHost: target\r\nUser-Agent: scan/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n";

fn one(addr: &SocketAddr, http: bool, buf: &mut [u8]) -> Result<(), ()> {
    let mut s = TcpStream::connect_timeout(addr, Duration::from_secs(10)).map_err(|_| ())?;
    s.set_nodelay(true).ok();
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    s.write_all(if http { REQ } else { b"\x16\x03\x01\x00\x05hello" }).map_err(|_| ())?;
    let mut got = 0;
    loop {
        let at = got.min(buf.len() - 1);
        match s.read(&mut buf[at..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) => return Err(()),
        }
    }
    if http && !buf[..got.min(buf.len())].starts_with(b"HTTP/1.") { return Err(()); }
    Ok(())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 5 { eprintln!("usage: loadgen ADDR MODE THREADS SECONDS [HOLD]"); std::process::exit(2); }
    let addr: SocketAddr = a[1].parse().expect("addr");
    let http = a[2] == "http";
    let threads: usize = a[3].parse().expect("threads");
    let secs: f64 = a[4].parse().expect("seconds");
    let hold: usize = a.get(5).map(|s| s.parse().expect("hold")).unwrap_or(0);
    let stop = Arc::new(AtomicBool::new(false));
    let errors = Arc::new(AtomicU64::new(0));

    // Idle holders: keep `hold` silent connections open for the whole run.
    let holder = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut conns: Vec<TcpStream> = Vec::new();
            let mut b = [0u8; 16];
            while !stop.load(Relaxed) {
                conns.retain_mut(|c| matches!(c.read(&mut b), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock));
                while conns.len() < hold {
                    match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                        Ok(c) => { c.set_nonblocking(true).ok(); conns.push(c) }
                        Err(_) => break,
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    if hold > 0 { std::thread::sleep(Duration::from_millis(500)); }

    let start = Instant::now();
    let handles: Vec<_> = (0..threads).map(|_| {
        let (stop, errors) = (stop.clone(), errors.clone());
        std::thread::spawn(move || {
            let mut lat: Vec<u32> = Vec::with_capacity(1 << 16);
            let mut buf = [0u8; 4096];
            while !stop.load(Relaxed) {
                let t = Instant::now();
                match one(&addr, http, &mut buf) {
                    Ok(()) => lat.push(t.elapsed().as_micros().min(u32::MAX as u128) as u32),
                    Err(()) => { errors.fetch_add(1, Relaxed); }
                }
            }
            lat
        })
    }).collect();
    std::thread::sleep(Duration::from_secs_f64(secs));
    stop.store(true, Relaxed);
    let mut lat: Vec<u32> = Vec::new();
    for h in handles { lat.extend(h.join().unwrap()); }
    let elapsed = start.elapsed().as_secs_f64();
    holder.join().unwrap();
    lat.sort_unstable();
    let q = |p: f64| if lat.is_empty() { 0 } else { lat[((lat.len() - 1) as f64 * p) as usize] };
    println!("{{\"ok\":{},\"errors\":{},\"rps\":{:.0},\"p50_us\":{},\"p99_us\":{},\"p999_us\":{},\"max_us\":{}}}",
        lat.len(), errors.load(Relaxed), lat.len() as f64 / elapsed, q(0.5), q(0.99), q(0.999), q(1.0));
}
