//! Passive connection sensor; no remote command execution.
use io_uring::{cqueue, opcode, types, IoUring};
use std::{io, net::TcpListener, os::fd::{AsRawFd, FromRawFd, OwnedFd}, time::Instant};
const ACCEPT:u64=1;
const TICK:u64=2;
fn push(r:&mut IoUring,e:io_uring::squeue::Entry)->io::Result<()> {
    // SAFETY: timeout storage outlives ring; accept uses no address buffer.
    unsafe {r.submission().push(&e)}.map_err(|_|io::Error::other("submission queue full"))
}
fn accept(r:&mut IoUring,l:&TcpListener,multi:bool)->io::Result<()> {
    let fd=types::Fd(l.as_raw_fd());
    let flags=libc::SOCK_CLOEXEC|libc::SOCK_NONBLOCK;
    let e=if multi {opcode::AcceptMulti::new(fd).flags(flags).build()} else {
        opcode::Accept::new(fd,std::ptr::null_mut(),std::ptr::null_mut()).flags(flags).build()
    };
    push(r,e.user_data(ACCEPT))
}
fn tick(r:&mut IoUring,t:&types::Timespec)->io::Result<()> {
    push(r,opcode::Timeout::new(t).build().user_data(TICK))
}
fn run(l:&TcpListener,mut multi:bool)->io::Result<()> {
    let interval=types::Timespec::new().sec(10);
    let mut r=IoUring::new(256)?;
    accept(&mut r,l,multi)?;
    tick(&mut r,&interval)?;
    let mut total=0u64;
    let mut previous=0u64;
    let mut started=Instant::now();
    loop {
        match r.submit_and_wait(1) {
            Ok(_)=>{}, Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue, Err(e)=>return Err(e)
        }
        let mut reaccept=false;
        let mut retick=false;
        let mut failure=None;
        for c in r.completion() {
            let n=c.result();
            match c.user_data() {
                ACCEPT if n>=0=>{
                    // SAFETY: successful accept transfers ownership of descriptor.
                    drop(unsafe{OwnedFd::from_raw_fd(n)});
                    total=total.saturating_add(1);
                    reaccept|=!cqueue::more(c.flags());
                },
                ACCEPT if multi && n == -libc::EINVAL && !cqueue::more(c.flags())=>{
                    multi=false; reaccept=true; eprintln!("using single-shot");
                },
                // Per-connection or resource-pressure accept errors must not stop the sensor.
                ACCEPT if matches!(-n,libc::ECONNABORTED|libc::EMFILE|libc::ENFILE|libc::ENOBUFS|libc::ENOMEM|libc::EINTR|libc::EAGAIN|libc::EPROTO)=>{
                    reaccept|=!cqueue::more(c.flags());
                },
                TICK if n == -libc::ETIME=>retick=true,
                _=>failure=Some(io::Error::from_raw_os_error(-n)),
            }
        }
        if let Some(e)=failure{return Err(e);}
        if reaccept {accept(&mut r,l,multi)?;}
        if retick {
            if total!=previous {println!("connections_total={total} interval_connections={} interval_ms={}",total-previous,started.elapsed().as_millis());}
            previous=total; started=Instant::now(); tick(&mut r,&interval)?;
        }
    }
}
fn main()->io::Result<()> {
    let addr=std::env::args().nth(1).unwrap_or_else(||"127.0.0.1:8088".into());
    let l=TcpListener::bind(addr)?;
    eprintln!("passive sensor listening on {}",l.local_addr()?);
    run(&l,std::env::args().nth(2).as_deref()!=Some("single"))
}
