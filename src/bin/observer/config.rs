//! Configuration: a small `key = value` file plus command-line overrides.
//! Unknown keys and malformed values are errors, never silently ignored.
use crate::persona::{Persona, ALL};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

pub const HELP: &str = "\
observer - lightweight low-interaction TCP/HTTP honeypot sensor

USAGE:
    observer [--config FILE] [--check] [ADDR [JOURNAL]]

    ADDR      listen address, replaces every `listen` line (default 127.0.0.1:8089)
    JOURNAL   journal path, replaces `journal`              (default events.log)

OPTIONS:
    -c, --config FILE   read settings from FILE
        --check         validate the configuration, print it and exit
    -h, --help          show this text
    -V, --version       show the version

CONFIG FILE (one `key = value` per line, `#` starts a comment):
    listen = ADDR [PERSONA]               repeatable; persona defaults to http. Personas:
                                          http weblogin ssh telnet raw ftp mysql postgres redis
                                          rdp smb mssql
    hostname = NAME                       name the sensor presents (default: the machine's)
    journal = PATH
    journal_max_bytes = 8M                rotated once; disk use is at most twice this
    max_sessions = 4096                   concurrent connections tracked
    timeout_seconds = 30                  close a connection idle this long
    capture = summary                     none | summary | prefix
    rate_limit_per_minute = 120           journal records per source address; 0 = unlimited
    forward = IP:PORT                     also send each record there as syslog over UDP
    forward_key_file = PATH               sign forwarded records with the secret in this file
    heartbeat_seconds = 60                tell the receiver of forwarded records that this
                                          sensor is alive; 0 disables
    run_as = UID:GID                      identity to drop to when started as root
";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Capture {
    /// Addresses, ports, kind and byte count only.
    None,
    /// Plus the HTTP request line and User-Agent, or the SSH identification string.
    Summary,
    /// Plus the first 64 bytes of anything else. May include credentials typed at a prompt.
    Prefix,
}

impl Capture {
    pub fn name(self) -> &'static str {
        match self {
            Capture::None => "none",
            Capture::Summary => "summary",
            Capture::Prefix => "prefix",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Listen {
    pub addr: SocketAddr,
    pub persona: Persona,
}

#[derive(Debug, PartialEq)]
pub struct Config {
    pub listen: Vec<Listen>,
    pub journal: PathBuf,
    pub journal_max_bytes: u64,
    pub max_sessions: usize,
    pub timeout: Duration,
    pub capture: Capture,
    pub rate_limit_per_minute: u32,
    pub hostname: Option<String>,
    pub forward: Option<SocketAddr>,
    pub forward_key_file: Option<PathBuf>,
    pub heartbeat: Duration,
    pub run_as: Option<(u32, u32)>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: Vec::new(),
            journal: "events.log".into(),
            journal_max_bytes: 8 * 1024 * 1024,
            max_sessions: 4096,
            timeout: Duration::from_secs(30),
            capture: Capture::Summary,
            rate_limit_per_minute: 120,
            hostname: None,
            forward: None,
            forward_key_file: None,
            heartbeat: Duration::from_secs(60),
            run_as: None,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Run(Config),
    Check(Config),
    Help,
    Version,
}

fn address(text: &str) -> Result<SocketAddr, String> {
    text.parse().map_err(|_| format!("`{text}` is not an IP:PORT address (host names are not resolved; use [::]:PORT for IPv6)"))
}

fn listen(value: &str) -> Result<Listen, String> {
    let mut parts = value.split_whitespace();
    let addr = address(parts.next().ok_or("missing address")?)?;
    let persona = match parts.next() {
        None => Persona::Http,
        Some(name) => Persona::parse(name).ok_or_else(|| {
            let known: Vec<&str> = ALL.iter().map(|(_, n)| *n).collect();
            format!("unknown persona `{name}` (expected one of: {})", known.join(", "))
        })?,
    };
    match parts.next() {
        Some(extra) => Err(format!("unexpected `{extra}` after persona")),
        None => Ok(Listen { addr, persona }),
    }
}

fn number(value: &str, low: u64, high: u64) -> Result<u64, String> {
    let (digits, scale) = match value.as_bytes().last().map(u8::to_ascii_uppercase) {
        Some(b'K') => (&value[..value.len() - 1], 1 << 10),
        Some(b'M') => (&value[..value.len() - 1], 1 << 20),
        Some(b'G') => (&value[..value.len() - 1], 1 << 30),
        _ => (value, 1),
    };
    let n = digits.trim().parse::<u64>().ok().and_then(|n| n.checked_mul(scale)).ok_or_else(|| format!("`{value}` is not a number"))?;
    if (low..=high).contains(&n) { Ok(n) } else { Err(format!("{n} is outside {low}..={high}")) }
}

impl Config {
    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "listen" => self.listen.push(listen(value)?),
            "journal" if !value.is_empty() => self.journal = value.into(),
            "journal_max_bytes" => self.journal_max_bytes = number(value, 4096, 1 << 40)?,
            "max_sessions" => self.max_sessions = number(value, 16, 1 << 20)? as usize,
            "timeout_seconds" => self.timeout = Duration::from_secs(number(value, 1, 3600)?),
            "heartbeat_seconds" => self.heartbeat = Duration::from_secs(number(value, 0, 3600)?),
            "rate_limit_per_minute" => self.rate_limit_per_minute = number(value, 0, u32::MAX as u64)? as u32,
            "hostname" => {
                let valid = (1..=15).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !value.starts_with('-');
                if !valid {
                    return Err("expected 1 to 15 letters, digits or hyphens".into());
                }
                self.hostname = Some(value.into());
            }
            "forward" => {
                let target = address(value)?;
                if target.port() == 0 || target.ip().is_unspecified() || target.ip().is_multicast() {
                    return Err(format!("`{value}` is not a usable destination"));
                }
                if matches!(target.ip(), std::net::IpAddr::V4(v4) if v4.is_broadcast()) {
                    return Err("broadcast destinations are not allowed".into());
                }
                self.forward = Some(target);
            }
            "forward_key_file" if !value.is_empty() => self.forward_key_file = Some(value.into()),
            "capture" => {
                self.capture = match value {
                    "none" => Capture::None,
                    "summary" => Capture::Summary,
                    "prefix" => Capture::Prefix,
                    other => return Err(format!("unknown capture level `{other}` (expected none, summary or prefix)")),
                }
            }
            "run_as" => {
                let (uid, gid) = value.split_once(':').ok_or("expected UID:GID")?;
                let id = |s: &str| number(s.trim(), 1, u32::MAX as u64 - 1).map(|n| n as u32);
                self.run_as = Some((id(uid).map_err(|e| format!("uid: {e}"))?, id(gid).map_err(|e| format!("gid: {e}"))?));
            }
            "journal" | "forward_key_file" => return Err("empty path".into()),
            other => return Err(format!("unknown setting `{other}`")),
        }
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut config = Config::default();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let fail = |e: String| format!("line {}: {e}", index + 1);
            let (key, value) = line.split_once('=').ok_or_else(|| fail("expected `key = value`".into()))?;
            config.set(key.trim(), value.trim()).map_err(|e| fail(format!("{}: {e}", key.trim())))?;
        }
        Ok(config)
    }

    pub fn describe(&self) -> String {
        let mut out = String::new();
        for l in &self.listen {
            out += &format!("listen = {} {}\n", l.addr, l.persona.name());
        }
        out += &format!("journal = {}\njournal_max_bytes = {}\nmax_sessions = {}\ntimeout_seconds = {}\ncapture = {}\nrate_limit_per_minute = {}\n",
            self.journal.display(), self.journal_max_bytes, self.max_sessions, self.timeout.as_secs(), self.capture.name(), self.rate_limit_per_minute);
        if let Some(name) = &self.hostname {
            out += &format!("hostname = {name}\n");
        }
        if let Some(target) = self.forward {
            out += &format!("forward = {target}\nheartbeat_seconds = {}\n", self.heartbeat.as_secs());
        }
        if let Some(path) = &self.forward_key_file {
            out += &format!("forward_key_file = {}\n", path.display());
        }
        if let Some((uid, gid)) = self.run_as {
            out += &format!("run_as = {uid}:{gid}\n");
        }
        out
    }
}

pub fn from_args(args: impl Iterator<Item = String>, read: impl Fn(&str) -> std::io::Result<String>) -> Result<Command, String> {
    let (mut file, mut check, mut positional) = (None, false, Vec::new());
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--check" => check = true,
            "-c" | "--config" => file = Some(args.next().ok_or("--config needs a file")?),
            other if other.starts_with('-') => return Err(format!("unknown option `{other}` (try --help)")),
            _ => positional.push(arg),
        }
    }
    let mut config = match &file {
        Some(path) => Config::parse(&read(path).map_err(|e| format!("{path}: {e}"))?).map_err(|e| format!("{path}: {e}"))?,
        None => Config::default(),
    };
    if positional.len() > 2 {
        return Err("too many arguments (try --help)".into());
    }
    if let Some(addr) = positional.first() {
        config.listen = vec![Listen { addr: address(addr)?, persona: Persona::Http }];
    }
    if let Some(path) = positional.get(1) {
        config.journal = path.into();
    }
    if config.listen.is_empty() {
        config.listen.push(Listen { addr: address("127.0.0.1:8089")?, persona: Persona::Http });
    }
    if config.forward_key_file.is_some() && config.forward.is_none() {
        return Err("forward_key_file is set but forward is not".into());
    }
    if config.listen.len() > 64 {
        return Err("at most 64 listen addresses".into());
    }
    Ok(if check { Command::Check(config) } else { Command::Run(config) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str], file: &str) -> Result<Command, String> {
        let file = file.to_string();
        from_args(args.iter().map(|s| s.to_string()), move |_| Ok(file.clone()))
    }

    #[test]
    fn defaults_are_loopback() {
        let Command::Run(c) = run(&[], "").unwrap() else { panic!() };
        assert_eq!(c.listen, vec![Listen { addr: "127.0.0.1:8089".parse().unwrap(), persona: Persona::Http }]);
        assert_eq!(c.capture, Capture::Summary);
    }

    #[test]
    fn file_and_overrides() {
        let file = "# sensor\nlisten = 0.0.0.0:2222 ssh\nlisten = [::]:8080 # web\njournal_max_bytes = 2M\ncapture = none\nrun_as = 990:990\nforward = 10.0.0.5:514\n";
        let Command::Check(c) = run(&["--check", "-c", "x"], file).unwrap() else { panic!() };
        assert_eq!(c.listen.len(), 2);
        assert_eq!(c.listen[0].persona, Persona::Ssh);
        assert_eq!((c.journal_max_bytes, c.capture, c.run_as), (2 << 20, Capture::None, Some((990, 990))));
        assert_eq!(c.forward, Some("10.0.0.5:514".parse().unwrap()));
        assert!(c.describe().contains("forward = 10.0.0.5:514"));
        assert!(run(&["-c", "x"], "forward_key_file = /etc/k\n").unwrap_err().contains("forward is not"));
        let Command::Run(c) = run(&["-c", "x"], "forward = 10.0.0.5:514\nforward_key_file = /etc/k\n").unwrap() else { panic!() };
        assert_eq!(c.forward_key_file, Some(PathBuf::from("/etc/k")));
        let Command::Run(c) = run(&["-c", "x", "127.0.0.1:9", "j.log"], file).unwrap() else { panic!() };
        assert_eq!((c.listen.len(), c.journal), (1, PathBuf::from("j.log")));
        let Command::Run(c) = run(&["-c", "x"], "listen = 0.0.0.0:445 smb\nlisten = 0.0.0.0:3306 mysql\nhostname = fs02\n").unwrap() else { panic!() };
        assert_eq!((c.listen[0].persona, c.listen[1].persona, c.hostname.as_deref()), (Persona::Smb, Persona::Mysql, Some("fs02")));
    }

    #[test]
    fn rejects_mistakes() {
        for bad in ["hostname = my host", "hostname = a-name-that-is-too-long", "forward = 0.0.0.0:514", "forward = 255.255.255.255:514", "forward = 10.0.0.5:0", "forward = logs.example:514", "listen = localhost:80", "listen = 0.0.0.0:80 gopher", "colour = blue", "max_sessions = 3", "run_as = 0:0", "just words", "timeout_seconds = soon"] {
            let error = run(&["-c", "x"], bad).unwrap_err();
            assert!(error.contains("line 1"), "{bad}: {error}");
        }
        assert!(run(&["--frobnicate"], "").is_err());
    }
}
