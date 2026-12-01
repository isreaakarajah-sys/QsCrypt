//! Where QsCrypt keeps its own data, and how.
//!
//! - `%LOCALAPPDATA%\com.sajedapps.qscrypt\` normally; with a `portable.flag`
//!   file next to the exe, a `QsCrypt-Data` folder next to it instead.
//! - State (settings, the list of vaults, jobs to resume): plain JSON written
//!   by the UI, nothing secret in it.
//! - Secrets (lock, identity, contacts, the unlocked fonts): encrypted with
//!   the Windows account's key (DPAPI) before they touch the disk.
//!
//! Every write goes to a temporary file first, then replaces the old one.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static DIR: OnceLock<PathBuf> = OnceLock::new();
static PORTABLE: OnceLock<bool> = OnceLock::new();

pub fn init(default_dir: PathBuf) -> std::io::Result<()> {
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let portable = exe_dir.as_ref().is_some_and(|d| d.join("portable.flag").exists());
    let base = match (portable, exe_dir) {
        (true, Some(d)) => d.join("QsCrypt-Data"),
        _ => default_dir,
    };
    fs::create_dir_all(base.join("state"))?;
    fs::create_dir_all(base.join("secrets"))?;
    let _ = PORTABLE.set(portable);
    let _ = DIR.set(base);
    Ok(())
}

pub fn dir() -> PathBuf {
    DIR.get().cloned().unwrap_or_else(std::env::temp_dir)
}

pub fn portable() -> bool {
    PORTABLE.get().copied().unwrap_or(false)
}

/// "settings.json", "main/vaults.json": letters, digits, `._-`, at most one folder.
fn safe(name: &str) -> Result<PathBuf, String> {
    let parts: Vec<&str> = name.split('/').collect();
    let ok = !parts.is_empty()
        && parts.len() <= 2
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 64 && *p != "." && *p != ".." && p.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)));
    if !ok {
        return Err(format!("bad name: {name}"));
    }
    Ok(parts.iter().collect())
}

pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp-write");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

#[tauri::command]
pub fn state_read(name: String) -> Result<Option<String>, String> {
    let p = dir().join("state").join(safe(&name)?);
    match fs::read_to_string(&p) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(e)),
    }
}

#[tauri::command]
pub fn state_write(name: String, text: String) -> Result<(), String> {
    write_atomic(&dir().join("state").join(safe(&name)?), text.as_bytes()).map_err(err)
}

#[tauri::command]
pub fn state_remove(name: String) -> Result<(), String> {
    let p = dir().join("state").join(safe(&name)?);
    match fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(err(e)),
        _ => Ok(()),
    }
}

fn protect(data: &[u8]) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        crate::win::protect(data)
    }
    #[cfg(not(windows))]
    {
        // Development builds on other systems: no DPAPI, kept as is.
        Some(data.to_vec())
    }
}

fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        crate::win::unprotect(data)
    }
    #[cfg(not(windows))]
    {
        Some(data.to_vec())
    }
}

pub fn secret_load(name: &str) -> Result<Option<Vec<u8>>, String> {
    let p = dir().join("secrets").join(safe(name)?);
    match fs::read(&p) {
        // A blob from another Windows account or computer (a portable copy) does not open: as if absent.
        Ok(b) => Ok(unprotect(&b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(e)),
    }
}

pub fn secret_store(name: &str, data: &[u8]) -> Result<(), String> {
    let sealed = protect(data).ok_or("Windows refused to protect the data (DPAPI)")?;
    write_atomic(&dir().join("secrets").join(safe(name)?), &sealed).map_err(err)
}

/// The secret's bytes; an empty answer means there is none (or it no longer opens).
#[tauri::command]
pub fn secret_read(name: String) -> Result<tauri::ipc::Response, String> {
    Ok(tauri::ipc::Response::new(secret_load(&name)?.unwrap_or_default()))
}

#[tauri::command]
pub fn secret_write(name: String, data: Vec<u8>) -> Result<(), String> {
    let mut data = data;
    let r = secret_store(&name, &data);
    qscrypt_core::util::wipe(&mut data);
    r
}

#[tauri::command]
pub fn secret_remove(name: String) -> Result<(), String> {
    let p = dir().join("secrets").join(safe(&name)?);
    match fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(err(e)),
        _ => Ok(()),
    }
}

/// Removes everything of one profile ("duress" when it is reset).
#[tauri::command]
pub fn profile_wipe(profile: String) -> Result<(), String> {
    let p = safe(&profile)?;
    for sub in ["state", "secrets"] {
        let d = dir().join(sub).join(&p);
        if d.is_dir() {
            fs::remove_dir_all(d).map_err(err)?;
        }
    }
    Ok(())
}
