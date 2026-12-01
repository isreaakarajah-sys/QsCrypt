//! File descriptors for hosts that open files themselves (the desktop app).
//!
//! The engine API refers to files by descriptor (`"fd": 0` → `fds[0]`). On
//! Android those are Storage Access Framework descriptors. The desktop app
//! opens files with its own dialogs, registers them here, and passes the
//! numbers it gets back in `fds`, so every method works unchanged.
//!
//! - On Unix the number is the file's real descriptor, so the existing
//!   descriptor path (`BorrowedFd` + dup) reads it as on Android.
//! - Elsewhere (Windows) it is a table key, and [`duplicate`] gives the
//!   engine a new handle to the same open file, sharing its position like
//!   `dup()` does.
//!
//! The registering side keeps each file open until it calls [`release`].

use std::collections::HashMap;
use std::fs::File;
use std::sync::{Mutex, OnceLock};

fn table() -> &'static Mutex<HashMap<i32, File>> {
    static T: OnceLock<Mutex<HashMap<i32, File>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(not(unix))]
static NEXT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(1000);

/// Keeps `file` open and returns the number the engine knows it by.
pub fn register(file: File) -> i32 {
    #[cfg(unix)]
    let fd = {
        use std::os::fd::AsRawFd;
        file.as_raw_fd()
    };
    #[cfg(not(unix))]
    let fd = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    table().lock().unwrap_or_else(|e| e.into_inner()).insert(fd, file);
    fd
}

/// Closes a file registered with [`register`].
pub fn release(fd: i32) {
    table().lock().unwrap_or_else(|e| e.into_inner()).remove(&fd);
}

/// A new handle to a registered file.
pub fn duplicate(fd: i32) -> std::io::Result<File> {
    match table().lock().unwrap_or_else(|e| e.into_inner()).get(&fd) {
        Some(f) => f.try_clone(),
        None => Err(std::io::Error::new(std::io::ErrorKind::NotFound, "bad file descriptor")),
    }
}

/// Number of files still registered (for leak checks in tests).
pub fn open_count() -> usize {
    table().lock().unwrap_or_else(|e| e.into_inner()).len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn registered_files_are_shared_until_released() {
        let mut p = std::env::temp_dir();
        p.push(format!("qscrypt-hostfd-{}", std::process::id()));
        let mut f = File::options().read(true).write(true).create(true).truncate(true).open(&p).unwrap();
        f.write_all(b"QsCrypt").unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        let fd = register(f);
        let mut a = duplicate(fd).unwrap();
        let mut s = String::new();
        a.read_to_string(&mut s).unwrap();
        assert_eq!(s, "QsCrypt");
        release(fd);
        assert!(duplicate(fd).is_err());
        drop(a);
        let _ = std::fs::remove_file(&p);
    }
}
