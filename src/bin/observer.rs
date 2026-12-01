//! Bounded defensive TCP/HTTP observation service. No credentials or payloads retained.
use std::{io::{self,Read,Write,BufWriter},net::{TcpListener,TcpStream},time::{Instant,Duration},fs::{File,OpenOptions},path::PathBuf};
use std::os::fd::AsRawFd;
const MAX:usize=128;
const LIMIT:u64=8*1024*1024;
const RESPONSE:&[u8]=b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
struct Session {stream:TcpStream, deadline:Instant, sent:usize, responding:bool}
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
   std::fs::rename(&self.path,self.path.with_extension("previous"))?;
   self.file=BufWriter::with_capacity(16384,OpenOptions::new().create_new(true).append(true).open(&self.path)?);
   self.size=0;
  }
  writeln!(self.file,"{stamp} {kind}")?;self.size+=record_len;Ok(())
 }
}
fn classify(buf:&[u8])->&'static str {
 if [b"GET ".as_slice(),b"POST ",b"HEAD ",b"OPTIONS "].iter().any(|p|buf.starts_with(p)) {"http"} else {"tcp"}
}
fn main()->io::Result<()> {
 let addr=std::env::args().nth(1).unwrap_or_else(||"127.0.0.1:8089".into());
 let path=std::env::args().nth(2).unwrap_or_else(||"events.log".into());
 let listener=TcpListener::bind(addr)?;listener.set_nonblocking(true)?;
 let mut journal=Journal::open(path.into())?;
 let mut sessions:Vec<Session>=Vec::with_capacity(MAX);
 let mut polls:Vec<libc::pollfd>=Vec::with_capacity(MAX+1);
 let mut closing:Vec<Session>=Vec::with_capacity(MAX);
 let mut buffer=[0u8;1024];
 loop {
  polls.clear();
  polls.push(libc::pollfd{fd:listener.as_raw_fd(),events:if sessions.len()<MAX {libc::POLLIN}else{0},revents:0});
  for s in &sessions {polls.push(libc::pollfd{fd:s.stream.as_raw_fd(),events:if s.responding{libc::POLLOUT}else{libc::POLLIN},revents:0});}
  let timeout=sessions.iter().map(|s|s.deadline.saturating_duration_since(Instant::now()).as_millis().min(5000) as i32).min().unwrap_or(-1);
  // SAFETY: poll array remains allocated and exclusively borrowed for syscall duration.
  let rc=unsafe{libc::poll(polls.as_mut_ptr(),polls.len() as libc::nfds_t,timeout)};
  if rc<0 {let e=io::Error::last_os_error();if e.kind()==io::ErrorKind::Interrupted{continue}return Err(e)}
  for i in (0..sessions.len()).rev() {
   let s=&mut sessions[i];let ready=polls[i+1].revents;
   let mut close=Instant::now()>=s.deadline || ready&(libc::POLLERR|libc::POLLNVAL)!=0;
   if !close && !s.responding && ready&libc::POLLIN!=0 {
    match s.stream.read(&mut buffer) {
     Ok(0)=>close=true,
     Ok(n)=>{let kind=classify(&buffer[..n]);journal.record(kind)?;if kind=="http"{s.responding=true}else{close=true}},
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
   if close {closing.push(sessions.swap_remove(i));}
  }
  // One flush per iteration, before any peer can observe its close: a record is on disk by then.
  journal.file.flush()?;
  closing.clear();
  if polls[0].revents&libc::POLLIN!=0 {
   for _ in 0..32 {
    if sessions.len()>=MAX{break}
    match listener.accept(){
     Ok((stream,_))=>{stream.set_nonblocking(true)?;sessions.push(Session{stream,deadline:Instant::now()+Duration::from_secs(5),sent:0,responding:false});},
     Err(e) if e.kind()==io::ErrorKind::WouldBlock=>break,
     Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
     Err(e)=>return Err(e)
    }
   }
  }
 }
}
#[cfg(test)] mod tests {use super::*;#[test]fn classification(){assert_eq!(classify(b"GET / HTTP/1.1"),"http");assert_eq!(classify(b"\xff"),"tcp");assert_eq!(classify(b""),"tcp");}}
