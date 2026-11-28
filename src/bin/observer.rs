//! Bounded defensive TCP/HTTP observation service. No credentials or payloads retained.
use std::{io::{self,Read,Write,BufWriter},net::{TcpListener,TcpStream},time::{Instant,Duration},fs::{File,OpenOptions},path::PathBuf};
use std::os::fd::AsRawFd;
use sentinelpot_uring::previous_journal_path;
const MAX:usize=128;
const LIMIT:u64=8*1024*1024;
const METHOD_PREFIX_BYTES: usize = 8;
const RESPONSE:&[u8]=b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
struct Session {stream:TcpStream, deadline:Instant, sent:usize, responding:bool, method_prefix: [u8; METHOD_PREFIX_BYTES], prefix_len: usize, received_data: bool}
const HEALTH_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Health {
    accepted: u64,
    observed: u64,
    closed_without_data: u64,
    timed_out: u64,
    at_capacity: Duration,
}

impl Health {
    fn log(&self, active: usize) {
        eprintln!(
            "observer_health accepted={} observed={} closed_without_data={} timed_out={} active={} capacity_ms={}",
            self.accepted, self.observed, self.closed_without_data, self.timed_out,
            active, self.at_capacity.as_millis(),
        );
    }
}

fn journal_error(error: io::Error) -> io::Error {
    eprintln!("observer_journal_error {error}");
    error
}

struct Journal {file:BufWriter<File>,path:PathBuf,size:u64}
impl Journal {
 fn open(path:PathBuf)->io::Result<Self>{let file=OpenOptions::new().create(true).append(true).open(&path)?;let size=file.metadata()?.len();Ok(Self{file:BufWriter::with_capacity(16384,file),path,size})}
 fn record(&mut self,kind:&str)->io::Result<()> {
  let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
  let len=if kind=="http"{5}else{4};
  let digits=stamp.checked_ilog10().unwrap_or(0) as u64+1;
  let record_len=digits+1+len;
  if self.size+record_len>LIMIT {
   self.file.flush()?;
   self.file.get_ref().sync_data()?;
   std::fs::rename(&self.path,previous_journal_path(&self.path))?;
   self.file=BufWriter::with_capacity(16384,OpenOptions::new().create_new(true).append(true).open(&self.path)?);
   self.size=0;
  }
  writeln!(self.file,"{stamp} {kind}")?;self.size+=record_len;Ok(())
 }
}
// None means the bytes could still be the start of a supported HTTP method.
fn classify(prefix: &[u8]) -> Option<&'static str> {
    let methods = [
        b"GET ".as_slice(), b"HEAD ", b"POST ", b"PUT ", b"DELETE ",
        b"CONNECT ", b"OPTIONS ", b"TRACE ", b"PATCH ",
    ];
    if methods.iter().any(|method| prefix.starts_with(method)) {
        Some("http")
    } else if methods.iter().any(|method| method.starts_with(prefix)) {
        None
    } else {
        Some("tcp")
    }
}
fn main()->io::Result<()> {
 let addr=std::env::args().nth(1).unwrap_or_else(||"127.0.0.1:8089".into());
 let path=std::env::args().nth(2).unwrap_or_else(||"events.log".into());
 let listener=TcpListener::bind(addr)?;listener.set_nonblocking(true)?;
 let mut journal=Journal::open(path.into()).map_err(journal_error)?;
 let mut sessions:Vec<Session>=Vec::with_capacity(MAX);
 let mut polls:Vec<libc::pollfd>=Vec::with_capacity(MAX+1);
 let mut buffer=[0u8;1024];
 let mut health = Health::default();
 let mut next_health = Instant::now();
 loop {
  journal.file.flush().map_err(journal_error)?;
  let now = Instant::now();
  if now >= next_health {
   health.log(sessions.len());
   next_health = now + HEALTH_INTERVAL;
  }
  polls.clear();
  polls.push(libc::pollfd{fd:listener.as_raw_fd(),events:if sessions.len()<MAX {libc::POLLIN}else{0},revents:0});
  for s in &sessions {polls.push(libc::pollfd{fd:s.stream.as_raw_fd(),events:if s.responding{libc::POLLOUT}else{libc::POLLIN},revents:0});}
  let poll_start = Instant::now();
  let wake_at = sessions.iter().map(|session| session.deadline)
      .min().unwrap_or(next_health).min(next_health);
  let timeout = wake_at.saturating_duration_since(poll_start);
  let timeout_ms = timeout.as_nanos().div_ceil(1_000_000) as i32;
  // SAFETY: poll array remains allocated and exclusively borrowed for syscall duration.
  let rc=unsafe{libc::poll(polls.as_mut_ptr(),polls.len() as libc::nfds_t,timeout_ms)};
  if sessions.len() == MAX {
   health.at_capacity += poll_start.elapsed();
  }
  if rc<0 {let e=io::Error::last_os_error();if e.kind()==io::ErrorKind::Interrupted{continue}return Err(e)}
  for i in (0..sessions.len()).rev() {
   let s=&mut sessions[i];let ready=polls[i+1].revents;
   let expired = Instant::now() >= s.deadline;
   let mut close=expired || ready&(libc::POLLERR|libc::POLLNVAL)!=0;
   if !close && !s.responding && ready&libc::POLLIN!=0 {
    match s.stream.read(&mut buffer) {
     Ok(0) => {
      close = true;
     }
     Ok(n) => {
      s.received_data = true;
      let copied = n.min(METHOD_PREFIX_BYTES - s.prefix_len);
      let end = s.prefix_len + copied;
      s.method_prefix[s.prefix_len..end].copy_from_slice(&buffer[..copied]);
      s.prefix_len = end;
      if let Some(kind) = classify(&s.method_prefix[..end]) {
       journal.record(kind).map_err(journal_error)?;
       health.observed += 1;
       s.prefix_len = 0;
       s.responding = kind == "http";
       close = !s.responding;
      }
     }
     Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{},
     Err(_)=>close=true
    }
   }
   if !close && s.responding && ready&libc::POLLOUT!=0 {
    match s.stream.write(&RESPONSE[s.sent..]) {
     Ok(n)=>{s.sent+=n;close=n==0||s.sent==RESPONSE.len()},
     Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{},
     Err(_)=>close=true
    }
   }
   if ready&libc::POLLHUP!=0 {close=true}
   if close {
    if expired {
     health.timed_out += 1;
    }
    if s.prefix_len > 0 {
     journal.record("tcp").map_err(journal_error)?;
     health.observed += 1;
    } else if !s.received_data {
     health.closed_without_data += 1;
    }
    sessions.swap_remove(i);
   }
  }
  if polls[0].revents&libc::POLLIN!=0 {
   for _ in 0..32 {
    if sessions.len()>=MAX{break}
    match listener.accept(){
     Ok((stream,_))=>{stream.set_nonblocking(true)?;sessions.push(Session{stream,deadline:Instant::now()+Duration::from_secs(5),sent:0,responding:false,method_prefix:[0; METHOD_PREFIX_BYTES],prefix_len:0,received_data:false}); health.accepted += 1;},
     Err(e) if e.kind()==io::ErrorKind::WouldBlock=>break,
     Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
     Err(e)=>return Err(e)
    }
   }
  }
 }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(classify(b"GET / HT"), Some("http"));
        assert_eq!(classify(b"OPTIONS "), Some("http"));
        assert_eq!(classify(b"PATCH / "), Some("http"));
        assert_eq!(classify(b"OPTI"), None);
        assert_eq!(classify(b"OPTX"), Some("tcp"));
        assert_eq!(classify(b"\xff"), Some("tcp"));
    }
}
