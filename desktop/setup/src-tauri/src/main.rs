//! QsCrypt Setup: installs QsCrypt on Windows.
//!
//! Its password is the activation code: the program it carries is sealed
//! with that code (bundle.rs), and after copying it QsCrypt is activated with
//! the same code, so the code is typed once, here, and QsCrypt then starts
//! normally. The same code opens the Hacen fonts for the remaining screens
//! (fonts.rs). With `--uninstall` it removes QsCrypt (Windows' "Installed apps"
//! runs it that way). For the build: `--pack` writes the installer and
//! `--verify` checks one (the code comes in QS_SETUP_CODE, never as an argument).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bundle;
mod fonts;
mod install;
mod sys;

use serde_json::{json, Value};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Install,
    Uninstall,
}

/// The bundle once the right code opened it.
struct Opened {
    data: Vec<u8>,
    files: Vec<(String, Range<usize>)>,
    code: String,
}

impl Drop for Opened {
    fn drop(&mut self) {
        qscrypt_core::util::wipe(&mut self.data);
        let mut c = std::mem::take(&mut self.code).into_bytes();
        qscrypt_core::util::wipe(&mut c);
    }
}

struct Setup {
    mode: Mode,
    exe: Option<PathBuf>,
    layout: Option<bundle::Layout>,
    info: Value,
    opened: Mutex<Option<Opened>>,
    /// The Hacen fonts, once the code (or QsCrypt's saved copy) opened them.
    fonts: Mutex<fonts::Fonts>,
    /// Wrong codes so far, and until when the next one must wait.
    tries: Mutex<(u32, Option<Instant>)>,
    /// The folder to remove (uninstall).
    target: Option<PathBuf>,
    /// This is the uninstaller's copy in %TEMP%: delete it when done.
    from_temp: bool,
}

fn read_layout(path: &Path) -> Option<bundle::Layout> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len < bundle::TRAILER_LEN as u64 {
        return None;
    }
    f.seek(SeekFrom::Start(len - bundle::TRAILER_LEN as u64)).ok()?;
    let mut t = [0u8; bundle::TRAILER_LEN];
    f.read_exact(&mut t).ok()?;
    bundle::parse_trailer(&t, len)
}

fn read_part(path: &Path, r: &Range<u64>) -> std::io::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(r.start))?;
    let mut buf = vec![0u8; (r.end - r.start) as usize];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- commands

#[tauri::command]
fn setup_info(state: tauri::State<'_, Setup>) -> Value {
    let installed = install::installed();
    let mode = match state.mode {
        Mode::Install if state.layout.is_none() => "broken",
        Mode::Install => "install",
        Mode::Uninstall => "uninstall",
    };
    let default_dir = installed.as_ref().map(|i| i.dir.clone()).unwrap_or_else(|| install::default_dir().display().to_string());
    json!({
        "mode": mode,
        "version": state.info.get("version").cloned().unwrap_or(Value::Null),
        "size": state.info.get("size").cloned().unwrap_or(Value::Null),
        "installed": installed,
        "defaultDir": default_dir,
        "dokany": install::dokany_installed(),
        "target": state.target.as_ref().map(|p| p.display().to_string()),
        "fonts": !lock(&state.fonts).is_empty(),
    })
}

/// One of the opened fonts, as bytes for the page's FontFace.
#[tauri::command]
fn setup_font(state: tauri::State<'_, Setup>, name: String) -> Result<tauri::ipc::Response, String> {
    match lock(&state.fonts).get(&name) {
        Some(bytes) => Ok(tauri::ipc::Response::new(bytes.clone())),
        None => Err(format!("no font {name}")),
    }
}

fn wait_left(st: &Setup) -> Option<u64> {
    let t = lock(&st.tries);
    let until = t.1?;
    let now = Instant::now();
    (until > now).then(|| (until - now).as_secs() + 1)
}

/// A wrong code: after five, each try waits longer (30 s, 1 min, 2 min...).
fn mistake(st: &Setup) -> Value {
    let mut t = lock(&st.tries);
    t.0 += 1;
    let wait = if t.0 >= 5 { 30u64 << (t.0 - 5).min(6) } else { 0 };
    if wait > 0 {
        t.1 = Some(Instant::now() + Duration::from_secs(wait));
    }
    json!({ "ok": false, "wait": wait, "tries": t.0 })
}

fn unlock(app: &AppHandle, code: &str) -> Value {
    let st = app.state::<Setup>();
    if let Some(left) = wait_left(&st) {
        return json!({ "ok": false, "wait": left });
    }
    let (Some(exe), Some(layout)) = (st.exe.as_ref(), st.layout.as_ref()) else {
        return json!({ "ok": false, "broken": true });
    };
    let norm = qscrypt_ffi::normalize_activation(code);
    if norm.is_empty() {
        return json!({ "ok": false });
    }
    let Ok(sealed) = read_part(exe, &layout.sealed) else {
        return json!({ "ok": false, "broken": true });
    };
    // Argon2id with 128 MiB: about a second, on purpose. The fonts are sealed
    // the same way with the same code, so both open side by side.
    let (plain, faces) = std::thread::scope(|s| {
        let faces = s.spawn(|| fonts::open(&norm));
        let plain = std::panic::catch_unwind(|| qscrypt_ffi::open_asset(&sealed, norm.as_bytes())).ok().flatten();
        (plain, faces.join().ok().flatten())
    });
    match plain.and_then(|data| bundle::parse_bundle(&data).map(|files| (data, files))) {
        Some((data, files)) => {
            let names: Vec<String> = files.iter().map(|(n, _)| n.clone()).collect();
            let has_fonts = faces.is_some();
            if let Some(f) = faces {
                *lock(&st.fonts) = f;
            }
            *lock(&st.tries) = (0, None);
            *lock(&st.opened) = Some(Opened { data, files, code: norm });
            json!({ "ok": true, "files": names, "fonts": has_fonts })
        }
        None => mistake(&st),
    }
}

#[tauri::command]
async fn setup_unlock(app: AppHandle, code: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || unlock(&app, &code)).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn setup_space(dir: String) -> Value {
    json!({ "free": sys::free_space(Path::new(dir.trim())) })
}

fn emitter(app: &AppHandle) -> impl FnMut(&str, u64, u64, &str) + '_ {
    let mut last: Option<Instant> = None;
    move |stage: &str, done: u64, total: u64, file: &str| {
        // Copying files: at most about 20 updates a second.
        if stage == "files" && done < total && last.is_some_and(|t| t.elapsed() < Duration::from_millis(50)) {
            return;
        }
        last = Some(Instant::now());
        let _ = app.emit("setup-progress", json!({ "stage": stage, "done": done, "total": total, "file": file }));
    }
}

fn do_install(app: &AppHandle, dir: &str, desktop: bool, start_menu: bool, dokany: bool) -> Result<install::Report, String> {
    let st = app.state::<Setup>();
    let (Some(exe), Some(layout)) = (st.exe.clone(), st.layout.clone()) else {
        return Err("broken".into());
    };
    let stub = read_part(&exe, &(0..layout.stub_len)).map_err(|e| format!("failed:{e}"))?;
    let guard = lock(&st.opened);
    let Some(op) = guard.as_ref() else {
        return Err("locked".into());
    };
    let files: Vec<(&str, &[u8])> = op.files.iter().map(|(n, r)| (n.as_str(), &op.data[r.clone()])).collect();
    let version = st.info.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let opts = install::Options { dir: PathBuf::from(dir.trim()), desktop, start_menu, dokany };
    let mut emit = emitter(app);
    install::install(&files, &stub, &op.code, &version, &opts, &mut emit)
}

#[tauri::command]
async fn setup_install(app: AppHandle, dir: String, desktop: bool, start_menu: bool, dokany: bool) -> Result<install::Report, String> {
    tauri::async_runtime::spawn_blocking(move || do_install(&app, &dir, desktop, start_menu, dokany)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn setup_launch(dir: String) -> bool {
    let d = PathBuf::from(dir.trim());
    std::process::Command::new(d.join(install::APP_EXE)).current_dir(&d).spawn().is_ok()
}

#[tauri::command]
async fn setup_uninstall(app: AppHandle, remove_data: bool) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let st = app.state::<Setup>();
        let Some(dir) = st.target.clone() else {
            return Err("not_installed".to_string());
        };
        let mut emit = emitter(&app);
        install::uninstall(&dir, remove_data, &mut emit)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Leaves nothing behind: WebView2's cache of this program, and the
/// uninstaller's own copy in %TEMP%, go a few seconds after it exits.
#[tauri::command]
fn setup_exit(app: AppHandle) {
    let st = app.state::<Setup>();
    let mut files = Vec::new();
    if st.from_temp {
        if let Some(me) = st.exe.clone() {
            files.push(me);
        }
    }
    let folders: Vec<PathBuf> = install::local_app_data().map(|d| d.join(install::SETUP_ID)).into_iter().collect();
    sys::delete_after_exit(&files, &folders);
    app.exit(0);
}

// ---------------------------------------------------------------- the build

fn finish(report: &Option<PathBuf>, ok: bool, message: &str) -> i32 {
    if let Some(r) = report {
        let _ = std::fs::write(r, json!({ "ok": ok, "message": message }).to_string());
    }
    if ok {
        0
    } else {
        1
    }
}

fn code_from_env() -> String {
    let code = qscrypt_ffi::normalize_activation(&std::env::var("QS_SETUP_CODE").unwrap_or_default());
    std::env::remove_var("QS_SETUP_CODE");
    code
}

/// `--pack --out <setup.exe> --version <v> [--report <json>] name=path...`:
/// this (peppered) program + the files sealed with the code in QS_SETUP_CODE.
fn pack(args: &[String]) -> i32 {
    let mut out: Option<PathBuf> = None;
    let mut version = String::new();
    let mut report: Option<PathBuf> = None;
    let mut inputs: Vec<(String, PathBuf)> = Vec::new();
    let mut bad: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out = it.next().map(PathBuf::from),
            "--version" => version = it.next().cloned().unwrap_or_default(),
            "--report" => report = it.next().map(PathBuf::from),
            s => match s.split_once('=') {
                Some((n, p)) if bundle::safe_name(n) => inputs.push((n.to_string(), PathBuf::from(p))),
                _ => bad = Some(format!("unknown argument: {s}")),
            },
        }
    }
    if let Some(b) = bad {
        return finish(&report, false, &b);
    }
    let Some(out) = out else {
        return finish(&report, false, "--out is missing");
    };
    let code = code_from_env();
    if code.is_empty() {
        return finish(&report, false, "QS_SETUP_CODE is empty");
    }
    let Ok(me) = std::env::current_exe() else {
        return finish(&report, false, "cannot find this program");
    };
    let mut stub = match std::fs::read(&me) {
        Ok(s) => s,
        Err(e) => return finish(&report, false, &format!("{}: {e}", me.display())),
    };
    if let Some(l) = bundle::layout_of(&stub) {
        stub.truncate(l.stub_len as usize);
    }
    if !qscrypt_ffi::pepper_written() {
        return finish(&report, false, "the pepper is not written into this setup program (desktop/tools/pepper)");
    }
    let mut files = Vec::new();
    for (name, path) in &inputs {
        match std::fs::read(path) {
            Ok(d) => files.push((name.clone(), d)),
            Err(e) => return finish(&report, false, &format!("{}: {e}", path.display())),
        }
    }
    if !files.iter().any(|(n, _)| n.eq_ignore_ascii_case(install::APP_EXE)) {
        return finish(&report, false, "QsCrypt.exe is not among the files");
    }
    let size: u64 = files.iter().map(|(_, d)| d.len() as u64).sum::<u64>() + stub.len() as u64;
    let plain = match bundle::build_bundle(&files) {
        Ok(b) => b,
        Err(e) => return finish(&report, false, &e),
    };
    drop(files);
    let Some(sealed) = qscrypt_ffi::seal_asset(&plain, code.as_bytes()) else {
        return finish(&report, false, "sealing failed");
    };
    let back = std::panic::catch_unwind(|| qscrypt_ffi::open_asset(&sealed, code.as_bytes())).ok().flatten();
    if back.as_deref() != Some(&plain[..]) {
        return finish(&report, false, "the sealed program does not open again with the code");
    }
    let info = json!({ "version": version, "size": size, "files": inputs.len() }).to_string().into_bytes();
    let off = stub.len() as u64;
    let mut file = stub;
    file.extend_from_slice(&sealed);
    file.extend_from_slice(&info);
    file.extend_from_slice(&bundle::trailer(off, sealed.len() as u64, info.len() as u32));
    if let Err(e) = std::fs::write(&out, &file) {
        return finish(&report, false, &format!("{}: {e}", out.display()));
    }
    finish(&report, true, &format!("{} bytes", file.len()))
}

/// `--verify [--report <json>]`: this installer opens with the code in QS_SETUP_CODE.
fn verify(args: &[String]) -> i32 {
    let report = args.iter().position(|a| a == "--report").and_then(|i| args.get(i + 1)).map(PathBuf::from);
    let code = code_from_env();
    let Ok(me) = std::env::current_exe() else {
        return finish(&report, false, "cannot find this program");
    };
    let Some(layout) = read_layout(&me) else {
        return finish(&report, false, "no program inside this setup");
    };
    let Ok(sealed) = read_part(&me, &layout.sealed) else {
        return finish(&report, false, "cannot read the program inside");
    };
    let plain = std::panic::catch_unwind(|| qscrypt_ffi::open_asset(&sealed, code.as_bytes())).ok().flatten();
    let Some(plain) = plain else {
        return finish(&report, false, "the code does not open this setup");
    };
    let Some(files) = bundle::parse_bundle(&plain) else {
        return finish(&report, false, "the program inside is damaged");
    };
    if !files.iter().any(|(n, _)| n.eq_ignore_ascii_case(install::APP_EXE)) {
        return finish(&report, false, "QsCrypt.exe is not inside");
    }
    // The screens after the code use the Hacen fonts sealed with the same code.
    if fonts::open(&code).is_none() {
        return finish(&report, false, "the code opens the program but not the fonts (fonts.qsa)");
    }
    let mut list: Vec<String> = files.iter().map(|(n, r)| format!("{n} ({} bytes)", r.len())).collect();
    list.push("Hacen fonts".into());
    finish(&report, true, &list.join(", "))
}

// ---------------------------------------------------------------- start

fn run(mode: Mode, target: Option<PathBuf>, from_temp: bool) {
    let exe = std::env::current_exe().ok();
    let layout = if mode == Mode::Install { exe.as_deref().and_then(read_layout) } else { None };
    let info = match (&exe, &layout) {
        (Some(e), Some(l)) => read_part(e, &l.info).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null),
        _ => Value::Null,
    };
    // Removing QsCrypt asks for no code: its own copy of the fonts, if any.
    let faces = if mode == Mode::Uninstall { fonts::saved().unwrap_or_default() } else { fonts::Fonts::new() };
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Setup { mode, exe, layout, info, opened: Mutex::new(None), fonts: Mutex::new(faces), tries: Mutex::new((0, None)), target, from_temp })
        .setup(|app| {
            // The page shows the window once drawn; if it never does, show it anyway.
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(2500));
                if let Some(w) = handle.get_webview_window("main") {
                    if !w.is_visible().unwrap_or(true) {
                        let _ = w.show();
                    }
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // The page decides (it asks first, and never closes mid-install).
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.app_handle().emit("setup-close-requested", ());
            }
        })
        .invoke_handler(tauri::generate_handler![setup_info, setup_font, setup_unlock, setup_space, setup_install, setup_launch, setup_uninstall, setup_exit])
        .run(tauri::generate_context!())
        .expect("QsCrypt Setup could not start");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--pack") {
        std::process::exit(pack(&args[2..]));
    }
    if args.iter().any(|a| a == "--verify") {
        std::process::exit(verify(&args));
    }
    if args.iter().any(|a| a == "--uninstall") {
        let given = args.iter().position(|a| a == "--dir").and_then(|i| args.get(i + 1)).map(PathBuf::from);
        let beside = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)).filter(|d| d.join(install::APP_EXE).exists());
        let dir = given.clone().or_else(|| install::installed().map(|i| PathBuf::from(i.dir))).or(beside);
        if given.is_none() {
            if let Some(d) = &dir {
                if install::relaunch_from_temp(d) {
                    return;
                }
            }
        }
        run(Mode::Uninstall, dir, given.is_some());
        return;
    }
    run(Mode::Install, None, false);
}
