// AskWall — bounded reads and same-directory replacement of local state.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_BYTES: usize = 64 * 1024 * 1024;

pub fn read_limited(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "state exceeds 64 MiB"));
    }
    Ok(bytes)
}

pub fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".bak");
    PathBuf::from(name)
}

/// A missing primary with a backup is a recovery case, not a fresh install.
pub fn is_new(path: &Path) -> io::Result<bool> {
    if path.try_exists()? {
        return Ok(false);
    }
    if backup_path(path).try_exists()? {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing state with existing backup"));
    }
    Ok(true)
}

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

fn stage(parent: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    for _ in 0..32 {
        let seq = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".askwall-{}-{seq}.tmp", std::process::id()));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = result {
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        return Ok(path);
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no free staging name"))
}

/// Never truncate the live file. Retain the previous generation beside it.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "state exceeds 64 MiB"));
    }
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let existing = !is_new(path)?;
    let backup = backup_path(path);
    for name in [path, backup.as_path()] {
        match fs::symlink_metadata(name) {
            Ok(meta) if meta.is_file() && !meta.permissions().readonly() => {}
            Ok(_) => return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unsafe state location")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let staged = stage(parent, bytes)?;
    let result = if existing {
        replace(path, &staged, &backup)
    } else {
        fs::rename(&staged, path)
    };
    if result.is_err() {
        let _ = fs::remove_file(staged);
    }
    result
}

#[cfg(windows)]
fn replace(path: &Path, staged: &Path, backup: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::ReplaceFileW;
    use windows::core::PCWSTR;

    let wide = |p: &Path| p.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
    let (path, staged, backup) = (wide(path), wide(staged), wide(backup));
    // Require the original DACL to be preserved. No delete-and-retry fallback.
    unsafe {
        ReplaceFileW(
            PCWSTR(path.as_ptr()), PCWSTR(staged.as_ptr()), PCWSTR(backup.as_ptr()),
            Default::default(), None, None,
        )
    }.map_err(io::Error::other)
}

#[cfg(not(windows))]
fn replace(path: &Path, staged: &Path, backup: &Path) -> io::Result<()> {
    let prior = stage(path.parent().unwrap_or(Path::new(".")), &read_limited(path)?)?;
    if let Err(e) = fs::rename(&prior, backup) {
        let _ = fs::remove_file(prior);
        return Err(e);
    }
    fs::rename(staged, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_one_backup_and_refuses_to_overwrite_a_recovery_case() {
        let dir = std::env::temp_dir().join(format!("askwall-state-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("profile.xml");
        let backup = backup_path(&path);
        assert!(is_new(&path).unwrap());
        atomic_write(&path, b"one").unwrap();
        atomic_write(&path, b"two").unwrap();
        atomic_write(&path, b"three").unwrap();
        assert_eq!(read_limited(&path).unwrap(), b"three");
        assert_eq!(read_limited(&backup).unwrap(), b"two");
        fs::remove_file(&path).unwrap();
        assert!(atomic_write(&path, b"four").is_err());
        assert_eq!(read_limited(&backup).unwrap(), b"two");
        fs::remove_file(&backup).unwrap();
        fs::create_dir(&backup).unwrap();
        fs::write(&path, b"original").unwrap();
        assert!(atomic_write(&path, b"new").is_err());
        assert_eq!(read_limited(&path).unwrap(), b"original");
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&backup).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}
