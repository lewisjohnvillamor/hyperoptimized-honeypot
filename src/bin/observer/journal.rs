//! Size-bounded append-only journal: the live file plus one rotated `.previous`.
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

/// Unwritten records kept in memory while the disk refuses them.
const PENDING: usize = 64 * 1024;

pub struct Journal {
    file: File,
    /// Whole records not yet in the file.
    pending: Vec<u8>,
    path: PathBuf,
    /// Bytes in the file, always ending on a record boundary.
    written: u64,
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
        let written = file.metadata()?.len();
        Ok(Self { file, pending: Vec::with_capacity(PENDING), path, written, limit })
    }

    /// Queue one complete line, rotating first if it would exceed the limit.
    /// An error means this line was dropped.
    pub fn append(&mut self, line: &[u8]) -> io::Result<()> {
        let size = self.written + self.pending.len() as u64;
        if size + line.len() as u64 > self.limit && size > 0 {
            self.rotate()?;
        }
        if self.pending.len() + line.len() > PENDING {
            self.flush()?;
        }
        self.pending.extend_from_slice(line);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        // On a full disk the flush fails, but the rename below frees the space of the
        // older file; what is still pending then goes to the new one.
        if self.flush().is_ok() {
            self.file.sync_data()?;
        }
        match std::fs::rename(&self.path, self.path.with_extension("previous")) {
            // The live file is gone: moved away by someone, or by an earlier attempt that
            // could not create its successor. Either way, start a new one.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            other => other?,
        }
        self.file = open(&self.path, true)?;
        self.written = 0;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        if let Err(error) = self.file.write_all(&self.pending) {
            // Take back a partial write, so the file never holds a torn record.
            let _ = self.file.set_len(self.written);
            return Err(error);
        }
        self.written += self.pending.len() as u64;
        self.pending.clear();
        Ok(())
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

        // Someone moves the live file away; recording resumes in a new one at the next rotation.
        std::fs::rename(&path, dir.join("taken")).unwrap();
        for i in 0..20 {
            journal.append(format!("record number {i:02}\n").as_bytes()).unwrap();
        }
        journal.flush().unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().ends_with("record number 19\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
