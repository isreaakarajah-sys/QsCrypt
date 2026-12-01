//! The engine (core/crates/qscrypt-ffi), called the way the Android app calls
//! it through JNI: method name, non-secret arguments as JSON, secrets as byte
//! arrays, and files by descriptor. The desktop opens the files itself and
//! registers them in `qscrypt_ffi::hostfd`, so every engine method works
//! unchanged.
//!
//! Long calls report progress as `qs-progress` events (at most ~8 a second)
//! and can be paused (the engine waits inside its progress callback, like on
//! Android) or cancelled.

use qscrypt_core::util::{wipe, Secret};
use qscrypt_ffi::hostfd;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

/// A file the call needs, opened before it runs and closed after.
#[derive(Deserialize, Clone)]
pub struct FileSpec {
    pub path: String,
    /// "r", "rw", "rw?" (read-write, or read-only if refused), "new"
    /// (must not exist), "trunc" (create or empty), "create" (create or keep).
    pub mode: String,
}

pub struct JobFlags {
    cancel: AtomicBool,
    pause: AtomicBool,
}

fn jobs() -> &'static Mutex<HashMap<u64, Arc<JobFlags>>> {
    static J: OnceLock<Mutex<HashMap<u64, Arc<JobFlags>>>> = OnceLock::new();
    J.get_or_init(|| Mutex::new(HashMap::new()))
}

fn job_flags(job: u64) -> Arc<JobFlags> {
    jobs().lock().unwrap_or_else(|e| e.into_inner()).entry(job).or_insert_with(|| Arc::new(JobFlags { cancel: AtomicBool::new(false), pause: AtomicBool::new(false) })).clone()
}

fn job_done(job: u64) {
    jobs().lock().unwrap_or_else(|e| e.into_inner()).remove(&job);
}

#[tauri::command]
pub fn job_cancel(job: u64) {
    let f = job_flags(job);
    f.cancel.store(true, Ordering::SeqCst);
    f.pause.store(false, Ordering::SeqCst);
}

#[tauri::command]
pub fn job_pause(job: u64, paused: bool) {
    job_flags(job).pause.store(paused, Ordering::SeqCst);
}

/// A progress callback for the engine: throttled events, pause and cancel.
pub struct Reporter {
    app: AppHandle,
    job: Option<u64>,
    flags: Option<Arc<JobFlags>>,
    last: Option<Instant>,
}

impl Reporter {
    pub fn new(app: &AppHandle, job: Option<u64>) -> Reporter {
        Reporter { app: app.clone(), job, flags: job.map(job_flags), last: None }
    }

    pub fn report(&mut self, done: u64, total: u64) -> bool {
        if let Some(f) = &self.flags {
            while f.pause.load(Ordering::SeqCst) && !f.cancel.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(150));
            }
            if f.cancel.load(Ordering::SeqCst) {
                return false;
            }
        }
        if let Some(job) = self.job {
            let now = Instant::now();
            if done >= total || self.last.map_or(true, |t| now.duration_since(t) >= Duration::from_millis(120)) {
                self.last = Some(now);
                let _ = self.app.emit("qs-progress", serde_json::json!({ "job": job, "done": done, "total": total }));
            }
        }
        true
    }
}

impl Drop for Reporter {
    fn drop(&mut self) {
        if let Some(j) = self.job {
            job_done(j);
        }
    }
}

fn open_one(path: &str, mode: &str) -> std::io::Result<(File, bool)> {
    let mut o = OpenOptions::new();
    let mut fallback = false;
    match mode {
        "r" => {
            o.read(true);
        }
        "rw" => {
            o.read(true).write(true);
        }
        "rw?" => {
            o.read(true).write(true);
            fallback = true;
        }
        "new" => {
            o.read(true).write(true).create_new(true);
        }
        "trunc" => {
            o.read(true).write(true).create(true).truncate(true);
        }
        "create" => {
            o.read(true).write(true).create(true);
        }
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad file mode")),
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // While QsCrypt writes a file (an open container), others may read it but not change it.
        let share = if mode == "r" { 0x1 | 0x2 } else { 0x1 };
        o.share_mode(share);
    }
    match o.open(path) {
        Ok(f) => Ok((f, false)),
        Err(e) if fallback => {
            let mut r = OpenOptions::new();
            r.read(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                r.share_mode(0x1 | 0x2);
            }
            r.open(path).map(|f| (f, true)).map_err(|_| e)
        }
        Err(e) => Err(e),
    }
}

/// Opened files of one call, released (closed) when dropped.
pub struct Opened {
    pub fds: Vec<i32>,
    /// Indexes that fell back to read-only ("rw?").
    pub read_only: Vec<usize>,
}

impl Drop for Opened {
    fn drop(&mut self) {
        for fd in &self.fds {
            hostfd::release(*fd);
        }
    }
}

pub fn open_files(specs: &[FileSpec]) -> Result<Opened, String> {
    let mut out = Opened { fds: Vec::new(), read_only: Vec::new() };
    for (i, s) in specs.iter().enumerate() {
        let (f, ro) = open_one(&s.path, &s.mode).map_err(|e| io_text(&s.path, &e))?;
        out.fds.push(hostfd::register(f));
        if ro {
            out.read_only.push(i);
        }
    }
    Ok(out)
}

fn io_text(path: &str, e: &std::io::Error) -> String {
    let code = match e.kind() {
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::PermissionDenied => "denied",
        std::io::ErrorKind::AlreadyExists => "exists",
        _ => "io",
    };
    format!("{code}|{path}|{e}")
}

fn secrets(blobs: Vec<Vec<u8>>) -> Vec<Secret> {
    blobs
        .into_iter()
        .map(|mut b| {
            let s = Secret::from_slice(&b);
            wipe(&mut b);
            s
        })
        .collect()
}

fn panic_text(p: Box<dyn std::any::Any + Send>) -> String {
    let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
    qscrypt_ffi::err_json("internal", &format!("engine error: {msg}"))
}

pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())
}

/// Runs one engine call: opens its files, turns blobs into wiped-on-drop
/// secrets, reports progress. Returns `{"ro":[...],"reply":{...}}`: the
/// engine's JSON reply, and which files opened read-only after a refused "rw?".
pub fn run_call(app: &AppHandle, method: &str, args: &str, blobs: Vec<Vec<u8>>, files: &[FileSpec], job: Option<u64>) -> Result<String, String> {
    let opened = open_files(files)?;
    let secrets = secrets(blobs);
    let mut rep = Reporter::new(app, job);
    let reply = catch_unwind(AssertUnwindSafe(|| qscrypt_ffi::call(method, args, &secrets, &opened.fds, &mut |d, t| rep.report(d, t)))).unwrap_or_else(panic_text);
    Ok(format!("{{\"ro\":{:?},\"reply\":{}}}", opened.read_only, reply))
}

#[tauri::command]
pub async fn engine_call(app: AppHandle, method: String, args: String, blobs: Vec<Vec<u8>>, files: Vec<FileSpec>, job: Option<u64>) -> Result<String, String> {
    blocking(move || run_call(&app, &method, &args, blobs, &files, job)).await?
}

/// Methods returning bytes (identities, backups, file ranges). An error is an
/// empty answer, as on Android.
#[tauri::command]
pub async fn engine_bytes(method: String, args: String, blobs: Vec<Vec<u8>>, files: Vec<FileSpec>) -> Result<tauri::ipc::Response, String> {
    blocking(move || {
        let opened = open_files(&files)?;
        let secrets = secrets(blobs);
        let out = catch_unwind(AssertUnwindSafe(|| qscrypt_ffi::call_bytes(&method, &args, &secrets, &opened.fds))).ok().flatten();
        Ok(tauri::ipc::Response::new(out.unwrap_or_default()))
    })
    .await?
}

// ---------------------------------------------------------------- the first-generation calls

#[tauri::command]
pub async fn vault_list(handle: i64, path: String) -> Result<String, String> {
    blocking(move || catch_unwind(|| qscrypt_ffi::list(handle, &path)).unwrap_or_else(panic_text)).await
}

#[tauri::command]
pub async fn vault_info(handle: i64) -> Result<String, String> {
    blocking(move || catch_unwind(|| qscrypt_ffi::volume_info(handle)).unwrap_or_else(panic_text)).await
}

#[tauri::command]
pub async fn vault_mkdir(handle: i64, path: String) -> Result<String, String> {
    blocking(move || catch_unwind(|| qscrypt_ffi::mkdir(handle, &path)).unwrap_or_else(panic_text)).await
}

#[tauri::command]
pub async fn vault_remove(handle: i64, path: String) -> Result<String, String> {
    blocking(move || catch_unwind(|| qscrypt_ffi::remove(handle, &path)).unwrap_or_else(panic_text)).await
}

#[tauri::command]
pub async fn vault_rename(handle: i64, path: String, name: String) -> Result<String, String> {
    blocking(move || catch_unwind(|| qscrypt_ffi::rename(handle, &path, &name)).unwrap_or_else(panic_text)).await
}

/// Closes a vault (and its drive letter first, if it has one).
#[tauri::command]
pub async fn vault_close(handle: i64) -> Result<(), String> {
    blocking(move || {
        #[cfg(all(windows, feature = "mount"))]
        crate::mount::unmount_handle(handle);
        let _ = catch_unwind(|| qscrypt_ffi::close_volume(handle));
    })
    .await
}

#[tauri::command]
pub async fn vault_close_all() -> Result<(), String> {
    blocking(close_everything).await
}

pub fn close_everything() {
    #[cfg(all(windows, feature = "mount"))]
    crate::mount::unmount_all();
    let _ = catch_unwind(qscrypt_ffi::close_all);
}

/// Copies a file of this computer into a vault.
#[tauri::command]
pub async fn vault_import(app: AppHandle, handle: i64, src: String, dest: String, overwrite: bool, job: Option<u64>) -> Result<String, String> {
    blocking(move || {
        let (f, _) = open_one(&src, "r").map_err(|e| io_text(&src, &e))?;
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        let fd = hostfd::register(f);
        let mut rep = Reporter::new(&app, job);
        let r = catch_unwind(AssertUnwindSafe(|| qscrypt_ffi::import_file(handle, fd, size, &dest, overwrite, &mut |d, t| rep.report(d, t)))).unwrap_or_else(panic_text);
        hostfd::release(fd);
        Ok(r)
    })
    .await?
}

/// Copies a file of a vault to this computer. A failed or cancelled export
/// leaves no partial file behind.
#[tauri::command]
pub async fn vault_export(app: AppHandle, handle: i64, path: String, dest: String, overwrite: bool, job: Option<u64>) -> Result<String, String> {
    blocking(move || {
        let (f, _) = open_one(&dest, if overwrite { "trunc" } else { "new" }).map_err(|e| io_text(&dest, &e))?;
        let fd = hostfd::register(f);
        let mut rep = Reporter::new(&app, job);
        let r = catch_unwind(AssertUnwindSafe(|| qscrypt_ffi::export_file(handle, &path, fd, &mut |d, t| rep.report(d, t)))).unwrap_or_else(panic_text);
        hostfd::release(fd);
        if !r.contains("\"ok\":true") {
            let _ = std::fs::remove_file(&dest);
        }
        Ok(r)
    })
    .await?
}

/// What a file looks like to the engine (QsCrypt file, container...).
#[tauri::command]
pub async fn engine_sniff(path: String) -> Result<String, String> {
    blocking(move || {
        let (f, _) = open_one(&path, "r").map_err(|e| io_text(&path, &e))?;
        let fd = hostfd::register(f);
        let r = catch_unwind(|| qscrypt_ffi::sniff(fd)).unwrap_or_else(panic_text);
        hostfd::release(fd);
        Ok(r)
    })
    .await?
}

#[tauri::command]
pub async fn engine_self_test() -> Result<String, String> {
    blocking(|| catch_unwind(qscrypt_ffi::self_test).unwrap_or_else(panic_text)).await
}

#[tauri::command]
pub fn engine_version() -> String {
    qscrypt_core::version().to_string()
}

/// PBKDF2 of the app lock code (as on Android).
#[tauri::command]
pub async fn pin_hash(pin: Vec<u8>, salt: Vec<u8>) -> Result<Vec<u8>, String> {
    blocking(move || {
        let mut pin = pin;
        let h = qscrypt_ffi::pin_hash(&pin, &salt);
        wipe(&mut pin);
        h.ok_or_else(|| "pin hash failed".to_string())
    })
    .await?
}

#[tauri::command]
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    qscrypt_ffi::random_bytes(n.min(1 << 16)).ok_or_else(|| "no randomness".to_string())
}
