use std::path::{Path, PathBuf};

pub fn previous_journal_path(path: &Path) -> PathBuf {
    let previous = path.with_extension("previous");
    if previous == path {
        let mut name = path.as_os_str().to_os_string();
        name.push(".previous");
        return name.into();
    }
    previous
}
