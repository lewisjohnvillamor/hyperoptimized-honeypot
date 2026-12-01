//! Size-bounded append-only journal: the live file plus one rotated `.previous`.
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub struct Journal {
    file: BufWriter<File>,
    path: PathBuf,
    size: u64,
    limit: u64,
}

fn open(path: &PathBuf, fresh: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    // Owner and group only: records hold addresses. Never write through a symlink.
    options.append(true).mode(0o640).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    if fresh { options.create_new(true) } else { options.create(true) };
    options.open(path)
}

impl Journal {
    pub fn open(path: PathBuf, limit: u64) -> io::Result<Self> {
        let file = open(&path, false)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "journal is not a regular file"));
        }
        let size = file.metadata()?.len();
        Ok(Self { file: BufWriter::with_capacity(64 * 1024, file), path, size, limit })
    }

    /// Append one complete line, rotating first if it would exceed the limit.
    pub fn append(&mut self, line: &[u8]) -> io::Result<()> {
        let len = line.len() as u64;
        if self.size + len > self.limit && self.size > 0 {
            self.file.flush()?;
            self.file.get_ref().sync_data()?;
            std::fs::rename(&self.path, self.path.with_extension("previous"))?;
            self.file = BufWriter::with_capacity(64 * 1024, open(&self.path, true)?);
            self.size = 0;
        }
        self.file.write_all(line)?;
        self.size += len;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rotates_within_limit_and_restricts_mode() {
        let dir = std::env::temp_dir().join(format!("observer-journal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.log");
        let mut journal = Journal::open(path.clone(), 64).unwrap();
        for i in 0..20 {
            journal.append(format!("record number {i:02}\n").as_bytes()).unwrap();
        }
        journal.flush().unwrap();
        let current = std::fs::read_to_string(&path).unwrap();
        let previous = std::fs::read_to_string(path.with_extension("previous")).unwrap();
        assert!(!current.is_empty() && current.len() <= 64 && previous.len() <= 64);
        assert!(current.ends_with("record number 19\n"));
        assert!(current.lines().chain(previous.lines()).all(|l| l.starts_with("record number ")));
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o027, 0);

        // A symlink planted at the journal path is refused rather than followed.
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(dir.join("elsewhere"), &link).unwrap();
        assert!(Journal::open(link, 64).is_err());
        assert!(!dir.join("elsewhere").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
