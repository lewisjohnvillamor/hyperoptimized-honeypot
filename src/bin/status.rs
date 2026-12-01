//! Offline summary of the observer journal (the live file and its `.previous`).
use sentinelpot::{parse_line, KINDS};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "\
observer-status - summarise an observer journal

USAGE:
    observer-status [--json] [--top N] [JOURNAL]

    JOURNAL   journal path (default events.log); JOURNAL's .previous file is included
    --json    machine-readable output
    --top N   rows per ranking (default 10)
";
/// Never read more than this from one file, whatever its size on disk.
const MAX_BYTES: u64 = 1 << 30;
/// Stop tracking new distinct values past this, so memory stays bounded.
const MAX_DISTINCT: usize = 200_000;

#[derive(Default)]
struct Summary {
    records: u64,
    invalid: u64,
    first: Option<u64>,
    last: Option<u64>,
    kinds: HashMap<String, u64>,
    ports: HashMap<String, u64>,
    sources: HashMap<String, u64>,
    requests: HashMap<String, u64>,
    agents: HashMap<String, u64>,
}

fn bump(map: &mut HashMap<String, u64>, key: &str) {
    if let Some(n) = map.get_mut(key) {
        *n += 1;
    } else if map.len() < MAX_DISTINCT {
        map.insert(key.to_string(), 1);
    }
}

fn scan(path: &Path, s: &mut Summary) -> io::Result<()> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for line in BufReader::new(file.take(MAX_BYTES)).split(b'\n') {
        let line = line?;
        let Some(r) = std::str::from_utf8(&line).ok().and_then(parse_line) else {
            s.invalid += 1;
            continue;
        };
        s.records += 1;
        s.first = Some(s.first.map_or(r.time, |t| t.min(r.time)));
        s.last = Some(s.last.map_or(r.time, |t| t.max(r.time)));
        bump(&mut s.kinds, r.kind);
        bump(&mut s.ports, &r.local_port.to_string());
        bump(&mut s.sources, r.source);
        if r.kind == "http" && r.detail != "-" {
            bump(&mut s.requests, r.detail);
        }
        if r.user_agent != "-" {
            bump(&mut s.agents, r.user_agent);
        }
    }
    Ok(())
}

/// Unix seconds as `YYYY-MM-DD hh:mm:ssZ` (proleptic Gregorian, days-to-civil).
fn utc(seconds: u64) -> String {
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

fn ranked(map: &HashMap<String, u64>, top: usize) -> Vec<(&str, u64)> {
    let mut rows: Vec<(&str, u64)> = map.iter().map(|(k, &n)| (k.as_str(), n)).collect();
    rows.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    rows.truncate(top);
    rows
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c)
            }
            c if (c as u32) < 0x20 => out += &format!("\\u{:04x}", c as u32),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_ranking(map: &HashMap<String, u64>, top: usize) -> String {
    let rows: Vec<String> = ranked(map, top).iter().map(|(k, n)| format!("{{\"value\":{},\"count\":{n}}}", json_string(k))).collect();
    format!("[{}]", rows.join(","))
}

fn print_json(s: &Summary, top: usize) {
    let kinds: Vec<String> = KINDS.iter().map(|k| format!("\"{k}\":{}", s.kinds.get(*k).copied().unwrap_or(0))).collect();
    let time = |t: Option<u64>| t.map_or("null".to_string(), |t| t.to_string());
    println!(
        "{{\"records\":{},\"invalid\":{},\"first\":{},\"last\":{},\"sources\":{},\"kinds\":{{{}}},\"ports\":{},\"top_sources\":{},\"top_requests\":{},\"top_user_agents\":{}}}",
        s.records, s.invalid, time(s.first), time(s.last), s.sources.len(), kinds.join(","),
        json_ranking(&s.ports, top), json_ranking(&s.sources, top), json_ranking(&s.requests, top), json_ranking(&s.agents, top)
    );
}

fn print_text(s: &Summary, top: usize) {
    println!("records   {}   distinct sources {}   unparseable lines {}", s.records, s.sources.len(), s.invalid);
    if let (Some(first), Some(last)) = (s.first, s.last) {
        println!("period    {} .. {} ({:.1} h)", utc(first), utc(last), (last - first) as f64 / 3600.0);
    }
    let section = |title: &str, rows: Vec<(&str, u64)>| {
        if !rows.is_empty() {
            println!("\n{title}");
            for (value, count) in rows {
                println!("{count:>10}  {value}");
            }
        }
    };
    section("by kind", ranked(&s.kinds, usize::MAX));
    section("by local port", ranked(&s.ports, top));
    section("top sources", ranked(&s.sources, top));
    section("top HTTP requests", ranked(&s.requests, top));
    section("top user agents", ranked(&s.agents, top));
}

fn main() -> ExitCode {
    let (mut json, mut top, mut path) = (false, 10usize, "events.log".to_string());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "--json" => json = true,
            "--top" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) => top = n,
                None => {
                    eprintln!("observer-status: --top needs a number");
                    return ExitCode::FAILURE;
                }
            },
            other if other.starts_with('-') => {
                eprintln!("observer-status: unknown option `{other}` (try --help)");
                return ExitCode::FAILURE;
            }
            _ => path = arg,
        }
    }
    let path = Path::new(&path);
    let mut summary = Summary::default();
    for file in [path.with_extension("previous"), path.to_path_buf()] {
        if let Err(error) = scan(&file, &mut summary) {
            eprintln!("observer-status: {}: {error}", file.display());
            return ExitCode::FAILURE;
        }
    }
    if json { print_json(&summary, top) } else { print_text(&summary, top) }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00:00Z");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00Z");
        assert_eq!(utc(1_796_152_474), "2026-12-01 19:14:34Z");
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json_string(r#"a"b\x09"#), r#""a\"b\\x09""#);
    }
}
