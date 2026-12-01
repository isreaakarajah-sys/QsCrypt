//! Files and folders of this computer, as the UI needs them: what a dropped
//! path is, the files of a folder to add to a vault, small reads (keyfiles,
//! pictures to hide data in), and the exe itself (its fingerprint, a copy
//! for a friend). Dialogs come from the dialog plugin's JavaScript API.

use qscrypt_core::crypto::Backend as _;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b.get(i + 1).copied()), hex(b.get(i + 2).copied())) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: Option<u8>) -> Option<u8> {
    match c? {
        c @ b'0'..=b'9' => Some(c - b'0'),
        c @ b'a'..=b'f' => Some(c - b'a' + 10),
        c @ b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn mtime(m: &fs::Metadata) -> i64 {
    m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[derive(Serialize)]
pub struct Stat {
    exists: bool,
    dir: bool,
    size: u64,
    mtime: i64,
    #[serde(rename = "readOnly")]
    read_only: bool,
    name: String,
}

#[tauri::command]
pub fn fs_stat(path: String) -> Stat {
    let name = Path::new(&path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match fs::metadata(&path) {
        Ok(m) => Stat { exists: true, dir: m.is_dir(), size: m.len(), mtime: mtime(&m), read_only: m.permissions().readonly(), name },
        Err(_) => Stat { exists: false, dir: false, size: 0, mtime: 0, read_only: false, name },
    }
}

#[derive(Serialize)]
pub struct WalkItem {
    /// Path below the folder, with `/`.
    rel: String,
    size: u64,
    dir: bool,
}

#[derive(Serialize)]
pub struct Walk {
    items: Vec<WalkItem>,
    files: u64,
    bytes: u64,
    truncated: bool,
}

/// Everything under a folder (folders listed before their files), for
/// adding a whole folder to a vault. Links are not followed.
#[tauri::command]
pub async fn fs_walk(path: String, max: Option<usize>) -> Result<Walk, String> {
    crate::engine::blocking(move || {
        let max = max.unwrap_or(200_000);
        let mut out = Walk { items: Vec::new(), files: 0, bytes: 0, truncated: false };
        let root = PathBuf::from(&path);
        let mut stack = vec![(root, String::new())];
        while let Some((dir, rel)) = stack.pop() {
            let mut entries: Vec<_> = match fs::read_dir(&dir) {
                Ok(r) => r.filter_map(|e| e.ok()).collect(),
                Err(_) => continue,
            };
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                if out.items.len() >= max {
                    out.truncated = true;
                    return out;
                }
                let name = e.file_name().to_string_lossy().into_owned();
                let r = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
                let ft = match e.file_type() {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    out.items.push(WalkItem { rel: r.clone(), size: 0, dir: true });
                    stack.push((e.path(), r));
                } else if ft.is_file() {
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    out.files += 1;
                    out.bytes += size;
                    out.items.push(WalkItem { rel: r, size, dir: false });
                }
            }
        }
        out
    })
    .await
}

/// Deletes a file (after it was moved into a vault) or an empty folder.
#[tauri::command]
pub fn fs_remove(path: String) -> Result<(), String> {
    let m = fs::symlink_metadata(&path).map_err(err)?;
    if m.is_dir() {
        fs::remove_dir(&path).map_err(err)
    } else {
        fs::remove_file(&path).map_err(err)
    }
}

/// Renames a file of this PC (a decrypted file gets its real name once complete).
#[tauri::command]
pub fn fs_rename(from: String, to: String) -> Result<(), String> {
    if Path::new(&to).exists() {
        return Err(format!("exists|{to}|exists"));
    }
    fs::rename(&from, &to).map_err(err)
}

#[tauri::command]
pub fn fs_mkdirs(path: String) -> Result<(), String> {
    fs::create_dir_all(path).map_err(err)
}

/// A name in `dir` that is not taken yet: "photo.jpg", "photo (2).jpg"...
#[tauri::command]
pub fn fs_free_name(dir: String, name: String) -> String {
    let d = Path::new(&dir);
    if !d.join(&name).exists() {
        return name;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name.as_str(), ""),
    };
    for n in 2..10_000 {
        let candidate = format!("{stem} ({n}){ext}");
        if !d.join(&candidate).exists() {
            return candidate;
        }
    }
    name
}

/// The first `max` bytes of a file (keyfiles use the first megabyte).
#[tauri::command]
pub async fn fs_read(path: String, max: Option<u64>) -> Result<tauri::ipc::Response, String> {
    crate::engine::blocking(move || {
        use std::io::Read;
        let f = fs::File::open(&path).map_err(err)?;
        let mut buf = Vec::new();
        f.take(max.unwrap_or(64 << 20)).read_to_end(&mut buf).map_err(err)?;
        Ok(tauri::ipc::Response::new(buf))
    })
    .await?
}

/// Shows a file selected in Explorer.
#[tauri::command]
pub fn reveal(path: String) -> Result<(), String> {
    #[cfg(windows)]
    {
        // Explorer wants /select,"path" exactly as written (raw, not re-quoted).
        use std::os::windows::process::CommandExt;
        std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{path}\"")).spawn().map_err(err)?;
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
    Ok(())
}

#[derive(Serialize)]
pub struct ExeInfo {
    path: String,
    size: u64,
    sha256: String,
}

/// The exe's own SHA-256: friends compare it to know their copy is the same,
/// unmodified program (the desktop counterpart of the APK's signature).
#[tauri::command]
pub async fn exe_info() -> Result<ExeInfo, String> {
    crate::engine::blocking(|| {
        let p = std::env::current_exe().map_err(err)?;
        let data = fs::read(&p).map_err(err)?;
        let h = qscrypt_ffi::backend().sha256(&[data.as_slice()]);
        Ok(ExeInfo { path: p.to_string_lossy().into_owned(), size: data.len() as u64, sha256: h.iter().map(|b| format!("{b:02x}")).collect() })
    })
    .await?
}

/// Copies the app (and Dokany's installer, when it sits next to the exe) into
/// a folder: a flash drive for a friend.
#[tauri::command]
pub async fn save_app_copy(dir: String) -> Result<Vec<String>, String> {
    crate::engine::blocking(move || {
        let exe = std::env::current_exe().map_err(err)?;
        let src_dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
        let dest = PathBuf::from(&dir);
        let mut copied = Vec::new();
        let name = exe.file_name().map(|n| n.to_owned()).unwrap_or_else(|| "QsCrypt.exe".into());
        fs::copy(&exe, dest.join(&name)).map_err(err)?;
        copied.push(name.to_string_lossy().into_owned());
        if let Ok(rd) = fs::read_dir(&src_dir) {
            for e in rd.filter_map(|e| e.ok()) {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.to_ascii_lowercase().starts_with("dokansetup") && n.to_ascii_lowercase().ends_with(".exe") {
                    if fs::copy(e.path(), dest.join(&n)).is_ok() {
                        copied.push(n);
                    }
                }
            }
        }
        Ok(copied)
    })
    .await?
}

/// Existing files named on the command line (double-click in Explorer, or
/// files dropped on the exe).
pub fn paths_from_args(args: &[String]) -> Vec<String> {
    args.iter().skip(1).filter(|a| !a.starts_with("--") && Path::new(a).exists()).cloned().collect()
}

#[tauri::command]
pub fn launch_paths() -> Vec<String> {
    let args: Vec<String> = std::env::args().collect();
    paths_from_args(&args)
}
