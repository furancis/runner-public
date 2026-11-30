//! Exact session identities shared by note storage and the remote hook cursor.
//!
//! Legacy flat names are reused only in a positively observed case-sensitive
//! directory. Otherwise every identity uses lowercase hex components in a separate
//! namespace. The non-hex `record` terminator separates a key from its prefix.
//! Actual filesystem path limits remain I/O errors; keys are never truncated or
//! replaced by hashes. One observed policy remains fixed for a whole operation.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub struct SessionKeys { root: PathBuf, case_sensitive: bool }

impl SessionKeys {
    pub fn open(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        Ok(Self { root: root.to_owned(), case_sensitive: observe_case_sensitive(root)? })
    }
    fn retains_legacy_name(&self, session: &str) -> bool {
        self.case_sensitive && session.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }
    /// `extension` is a storage-owned suffix, never a caller-supplied path.
    /// Empty IDs retain the current entry-point treatment; no validation is added.
    pub fn file(&self, session: &str, extension: &str) -> PathBuf {
        if self.retains_legacy_name(session) {
            return self.root.join(format!("{session}.{extension}"));
        }
        let mut path = self.root.join(".sessions-v1");
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for chunk in session.as_bytes().chunks(64) {
            let mut component = String::with_capacity(chunk.len() * 2);
            for &byte in chunk {
                component.push(HEX[(byte >> 4) as usize] as char);
                component.push(HEX[(byte & 15) as usize] as char);
            }
            path.push(component);
        }
        path.join(format!("record.{extension}"))
    }
    /// These paths are retained evidence, never this identity's content/cursor.
    /// On unqualified storage report actual directory entries, including A.md
    /// for the lookup a: a case-folding alias does not establish ownership.
    pub fn unattributed_legacy_files(&self, session: &str, extension: &str) -> io::Result<Vec<PathBuf>> {
        if self.retains_legacy_name(session) { return Ok(Vec::new()); }
        let old: String = session.chars().map(|c|
            if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
        let name = format!("{old}.{extension}");
        let mut paths = Vec::new();
        if self.case_sensitive {
            let path = self.root.join(&name);
            match fs::symlink_metadata(&path) {
                Ok(_) => paths.push(path),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {},
                Err(error) => return Err(error),
            }
        } else {
            for entry in fs::read_dir(&self.root)? {
                let entry = entry?;
                if entry.file_name().to_str().is_some_and(|actual| actual.eq_ignore_ascii_case(&name)) {
                    paths.push(entry.path());
                }
            }
        }
        paths.sort();
        Ok(paths)
    }
    /// Publish newly needed parent directories before a note/cursor transaction.
    pub fn prepare_parent(&self, file: &Path) -> io::Result<()> {
        let parent = file.parent().filter(|p| p.starts_with(&self.root))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "session file must be inside its state root"))?;
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        for directory in parent.ancestors() {
            fs::File::open(directory)?.sync_all()?;
            if directory == self.root { break; }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn unqualified(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        Ok(Self { root: root.to_owned(), case_sensitive: false })
    }
}

#[cfg(unix)]
fn observe_case_sensitive(root: &Path) -> io::Result<bool> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let stem = format!(".session-key-probe-{}-{}-", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let lower = root.join(format!("{stem}a"));
        let upper = root.join(format!("{stem}A"));
        let file = match fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&lower) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let own = file.metadata()?;
        let outcome = match fs::metadata(&upper) {
            Ok(other) if (other.dev(), other.ino()) == (own.dev(), own.ino()) => Ok(Some(false)),
            Ok(_) => Ok(None), // another probe's retained name; never remove it
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Some(true)),
            Err(error) => Err(error),
        };
        let current = fs::symlink_metadata(&lower)?;
        if (current.dev(), current.ino()) != (own.dev(), own.ino()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "session key probe identity changed"));
        }
        fs::remove_file(&lower)?;
        drop(file);
        if let Some(observed) = outcome? { return Ok(observed); }
    }
}

// The current portable owner does not have an independent native case-identity
// observer here. In particular Windows old flat names are all unattributed;
// lowercase hex storage avoids its case folding and reserved device basenames.
#[cfg(not(unix))]
fn observe_case_sensitive(_root: &Path) -> io::Result<bool> { Ok(false) }

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn observed_directory_policy_matches_distinct_real_files() {
        let d = tempfile::tempdir().unwrap();
        let lower = d.path().join("witness-a");
        let upper = d.path().join("witness-A");
        let mut first = fs::OpenOptions::new().write(true).create_new(true).open(&lower).unwrap();
        first.write_all(b"lower witness").unwrap();
        let distinct = match fs::OpenOptions::new().write(true).create_new(true).open(&upper) {
            Ok(mut second) => {
                second.write_all(b"upper witness").unwrap();
                let (a, b) = (first.metadata().unwrap(), second.metadata().unwrap());
                assert_ne!((a.dev(), a.ino()), (b.dev(), b.ino()));
                assert_eq!(fs::read(&lower).unwrap(), b"lower witness");
                assert_eq!(fs::read(&upper).unwrap(), b"upper witness");
                true
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                assert_eq!(fs::read(&upper).unwrap(), b"lower witness");
                false
            }
            Err(error) => panic!("independent filesystem witness failed: {error}"),
        };
        let before: Vec<_> = fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().path()).collect();
        let keys = SessionKeys::open(d.path()).unwrap();
        let legacy = d.path().join("01a1b5fd-9e54-7d82-9b64-96754dc333c1.md");
        assert_eq!(keys.file("01a1b5fd-9e54-7d82-9b64-96754dc333c1", "md") == legacy, distinct);
        let after: Vec<_> = fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(before.len(), after.len(), "the owned observation left a probe behind");
        assert!(after.iter().all(|p| before.contains(p)));
    }
}
