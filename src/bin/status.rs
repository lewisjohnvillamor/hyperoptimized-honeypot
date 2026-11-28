//! Local, offline summary of the bounded metadata journal.
use std::{fs::File,io::{self,BufRead,BufReader,Read},path::Path};
use sentinelpot_uring::previous_journal_path;
const MAX_BYTES:u64=8*1024*1024;
#[derive(Default)]
struct Counts {http:u64,tcp:u64,invalid:u64}
fn count(path:&Path,c:&mut Counts)->io::Result<()> {
 let f=match File::open(path){Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e)};
 for line in BufReader::new(f.take(MAX_BYTES)).split(b'\n'){
  let line=line?;
  let valid=std::str::from_utf8(&line).ok().and_then(|s|s.split_once(' ')).filter(|(t,_)|t.parse::<u64>().is_ok());
  match valid.map(|(_,k)|k){Some("http")=>c.http+=1,Some("tcp")=>c.tcp+=1,_=>c.invalid+=1}
 }
 Ok(())
}
fn main()->io::Result<()>{
 let path=std::env::args().nth(1).unwrap_or_else(||"events.log".into());
 let path=Path::new(&path);let mut c=Counts::default();
 count(&previous_journal_path(path),&mut c)?;count(path,&mut c)?;
 println!("{{\"http\":{},\"tcp\":{},\"invalid\":{}}}",c.http,c.tcp,c.invalid);Ok(())
}
