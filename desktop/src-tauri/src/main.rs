//! QsCrypt for Windows: VeraCrypt, TrueCrypt, BitLocker and QsCrypt vaults,
//! with the same engine as the Android app.
//!
//! The window is a Vue page (ui/) served from inside the exe. Everything it
//! does goes through the commands below; nothing in QsCrypt opens a network
//! connection.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
#[cfg(all(windows, feature = "drives"))]
mod drives;
mod engine;
mod files;
mod fonts;
mod hello;
#[cfg(all(windows, feature = "mount"))]
mod mount;
mod protocol;
mod win;

/// Built without whole-drive access: the same commands, always refusing.
#[cfg(not(all(windows, feature = "drives")))]
mod drives {
    #[tauri::command]
    pub async fn drives_list() -> Result<Vec<serde_json::Value>, String> {
        Ok(Vec::new())
    }
    #[tauri::command]
    pub async fn drive_open(number: u32, write: bool) -> Result<String, String> {
        let _ = (number, write);
        Err("unsupported".into())
    }
    #[tauri::command]
    pub async fn drive_eject(number: u32) -> Result<bool, String> {
        let _ = number;
        Ok(false)
    }
}

/// Built without drive letters: the same commands, always refusing.
#[cfg(not(all(windows, feature = "mount")))]
mod mount {
    pub fn current_status() -> serde_json::Value {
        serde_json::json!({ "available": false, "version": 0, "driver": 0, "letters": [], "mounted": {} })
    }
    #[tauri::command]
    pub async fn mount_status() -> Result<serde_json::Value, String> {
        Ok(current_status())
    }
    #[tauri::command]
    pub async fn mount_vault(handle: i64, letter: Option<String>, read_only: bool) -> Result<String, String> {
        let _ = (handle, letter, read_only);
        Err("dokany_missing".into())
    }
    #[tauri::command]
    pub async fn unmount_vault(handle: i64, force: bool) -> Result<(), String> {
        let _ = (handle, force);
        Ok(())
    }
    #[tauri::command]
    pub async fn mount_open(handle: i64) -> Result<bool, String> {
        let _ = handle;
        Ok(false)
    }
    #[tauri::command]
    pub async fn mount_open_file(handle: i64, path: String) -> Result<bool, String> {
        let _ = (handle, path);
        Ok(false)
    }
    #[tauri::command]
    pub async fn mount_notify(handle: i64, path: String, dir: bool, kind: String, from: Option<String>) -> Result<(), String> {
        let _ = (handle, path, dir, kind, from);
        Ok(())
    }
}

use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewWindow, WindowEvent};

const ELEVATED_FLAG: &str = "--elevated-restart";
/// tauri.conf.json's identifier: the data folder is %LOCALAPPDATA%\<identifier>.
const IDENTIFIER: &str = "com.sajedapps.qscrypt";
const CALC_ICON: &[u8] = include_bytes!("../icons/calc.png");

/// The UI showed itself.
static SHOWN: AtomicBool = AtomicBool::new(false);
/// When the window was last asked to close (ms since 1970): a second request
/// within 5 s closes even if the UI does not answer.
static CLOSE_ASKED: AtomicU64 = AtomicU64::new(0);
static DISGUISED: AtomicBool = AtomicBool::new(false);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // Build checks, without a window: the engine's known-answer tests, and
    // whether an activation code opens the fonts with this exe's pepper.
    if let Some(out) = args.iter().find_map(|a| a.strip_prefix("--self-test=")) {
        let report = std::panic::catch_unwind(qscrypt_ffi::self_test).unwrap_or_else(|_| "{\"ok\":false,\"message\":\"panic\"}".into());
        let ok = report.contains("\"ok\":true");
        let _ = std::fs::write(out, &report);
        std::process::exit(if ok { 0 } else { 1 });
    }
    if let Some(code_file) = args.iter().find_map(|a| a.strip_prefix("--verify-activation=")) {
        // "env": the code is in QS_ACTIVATION_CODE (typed at the build, never written to disk).
        let code = if code_file == "env" { std::env::var("QS_ACTIVATION_CODE").ok() } else { std::fs::read_to_string(code_file).ok() };
        let ok = code.is_some_and(|c| fonts::verify(c.trim()));
        std::process::exit(if ok { 0 } else { 2 });
    }
    // Changing the activation code at the build: the fonts opened with the
    // earlier code (QS_OLD_CODE) and sealed again for the new one
    // (QS_ACTIVATION_CODE) into <file>, which replaces fonts.qsa.
    if let Some(out) = args.iter().find_map(|a| a.strip_prefix("--reseal-fonts=")) {
        let old = std::env::var("QS_OLD_CODE").unwrap_or_default();
        let new = std::env::var("QS_ACTIVATION_CODE").unwrap_or_default();
        std::env::remove_var("QS_OLD_CODE");
        std::env::remove_var("QS_ACTIVATION_CODE");
        let rc = match fonts::reseal(&old, &new) {
            Some(sealed) if std::fs::write(out.trim_matches('"'), &sealed).is_ok() => 0,
            Some(_) => 3,
            None => 2,
        };
        std::process::exit(rc);
    }
    // The installer activates the program for this Windows account right
    // after copying it, so the activation code is entered once, in the
    // installer. The code comes in the environment, never on the command line.
    if args.iter().any(|a| a == "--activate") {
        let code = std::env::var("QS_ACTIVATION_CODE").unwrap_or_default();
        std::env::remove_var("QS_ACTIVATION_CODE");
        let ok = match std::env::var_os("LOCALAPPDATA") {
            Some(base) if !code.trim().is_empty() => {
                app::init(std::path::PathBuf::from(base).join(IDENTIFIER)).is_ok() && fonts::activate_now(&code).unwrap_or(false)
            }
            _ => false,
        };
        std::process::exit(if ok { 0 } else { 2 });
    }
    run(args.iter().any(|a| a == ELEVATED_FLAG));
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// Closes every vault and drive at once (the tray's «أقفل الكل»), then tells the UI.
fn lock_all(app: &AppHandle) {
    engine::close_everything();
    let _ = app.emit("qs-locked-all", ());
}

fn quit(app: &AppHandle) {
    engine::close_everything();
    app.exit(0);
}

fn run(elevated_restart: bool) {
    let mut builder = tauri::Builder::default();
    // The administrator restart must not hand its files to the old instance,
    // which is still closing.
    if !elevated_restart {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            show(app);
            let paths = files::paths_from_args(&args);
            if !paths.is_empty() {
                let _ = app.emit("qs-open-paths", paths);
            }
        }));
    }
    let app = builder
        .plugin(tauri_plugin_dialog::init())
        .register_asynchronous_uri_scheme_protocol("qs", |_ctx, request, responder| protocol::handle(request, responder))
        .setup(|app| {
            let default_dir = app.path().app_local_data_dir()?;
            app::init(default_dir)?;
            let handle = app.handle().clone();
            protocol::init(&handle);
            fonts::load_saved();
            // Leftovers of a run that did not end normally.
            let _ = std::fs::remove_dir_all(app::dir().join("spool"));
            win::clear_drive_icons();

            if let Some(w) = app.get_webview_window("main") {
                if let Ok(h) = w.hwnd() {
                    win::style_window(h.0 as isize);
                }
                fit_window(&w);
            }

            #[cfg(all(windows, feature = "mount"))]
            {
                let h = handle.clone();
                mount::set_notifier(move |kind, detail| {
                    let _ = h.emit("qs-mount", serde_json::json!({ "kind": kind, "detail": detail }));
                });
            }

            // The UI shows the window when its first screen is ready; if it
            // never does, show it anyway so QsCrypt is not invisible.
            let h = handle.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(5));
                if !SHOWN.swap(true, Ordering::SeqCst) {
                    show(&h);
                }
            });

            // Windows locked (Win+L, sleep): the UI locks the app if asked to.
            let h = handle.clone();
            std::thread::spawn(move || {
                let mut was = false;
                loop {
                    std::thread::sleep(Duration::from_millis(1200));
                    let locked = win::session_locked();
                    if locked != was {
                        was = locked;
                        let _ = h.emit("qs-session", serde_json::json!({ "locked": locked }));
                    }
                }
            });

            // The tray icon: show the window, lock everything, quit.
            let show_i = MenuItem::with_id(app, "show", "إظهار QsCrypt", true, None::<&str>)?;
            let lock_i = MenuItem::with_id(app, "lock", "أقفل الكل", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_i = MenuItem::with_id(app, "quit", "خروج", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &lock_i, &sep, &quit_i])?;
            let mut tray = TrayIconBuilder::with_id("qs").tooltip("QsCrypt").menu(&menu).show_menu_on_left_click(false);
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.on_menu_event(|app, e| match e.id.as_ref() {
                "show" => show(app),
                "lock" => lock_all(app),
                "quit" => quit(app),
                _ => {}
            })
            .on_tray_icon_event(|t, e| {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                    show(t.app_handle());
                }
            })
            .build(app)?;
            Ok(())
        })
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e {
                api.prevent_close();
                let now = now_ms();
                let before = CLOSE_ASKED.swap(now, Ordering::SeqCst);
                if now.saturating_sub(before) < 5000 && before != 0 {
                    // Asked twice and the UI did not answer: close for real.
                    quit(w.app_handle());
                } else {
                    let _ = w.emit("qs-close-requested", ());
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            device_id,
            set_ui_zoom,
            app_ready,
            app_info,
            app_quit,
            app_hide,
            app_lock_all,
            relaunch_admin,
            set_protected,
            set_disguise,
            file_types,
            file_types_state,
            idle_ms,
            session_locked,
            net_online,
            net_via,
            dokany_setup,
            app::state_read,
            app::state_write,
            app::state_remove,
            app::secret_read,
            app::secret_write,
            app::secret_remove,
            app::profile_wipe,
            engine::engine_call,
            engine::engine_bytes,
            engine::job_cancel,
            engine::job_pause,
            engine::vault_list,
            engine::vault_info,
            engine::vault_mkdir,
            engine::vault_remove,
            engine::vault_rename,
            engine::vault_close,
            engine::vault_close_all,
            engine::vault_import,
            engine::vault_export,
            engine::engine_sniff,
            engine::engine_self_test,
            engine::engine_version,
            engine::pin_hash,
            engine::random_bytes,
            files::fs_stat,
            files::fs_walk,
            files::fs_remove,
            files::fs_rename,
            files::fs_mkdirs,
            files::fs_free_name,
            files::fs_read,
            files::reveal,
            files::exe_info,
            files::save_app_copy,
            files::launch_paths,
            fonts::activation_state,
            fonts::activate,
            hello::hello_available,
            hello::hello_protect,
            hello::hello_unprotect,
            drives_available,
            drives::drives_list,
            drives::drive_open,
            drives::drive_eject,
            mount::mount_status,
            mount::mount_vault,
            mount::unmount_vault,
            mount::mount_open,
            mount::mount_open_file,
            mount::mount_notify,
        ])
        .build(tauri::generate_context!())
        .expect("QsCrypt could not start");

    app.run(|_app, event| {
        if let RunEvent::Exit = event {
            engine::close_everything();
            #[cfg(all(windows, feature = "mount"))]
            mount::shutdown();
            let _ = std::fs::remove_dir_all(app::dir().join("spool"));
        }
    });
}

// ---------------------------------------------------------------- commands

/// The window opens at 1200 × 760 (less on a small screen: room is left for
/// the taskbar and a margin), resizable and maximizable; the page keeps its
/// designed size (no zoom: the person picks one in Settings, see
/// set_ui_zoom). It is still hidden here, so the change is never seen.
fn fit_window(w: &WebviewWindow) {
    let (mut width, mut height) = (1200.0_f64, 760.0_f64);
    let monitor = w.current_monitor().ok().flatten().or_else(|| w.primary_monitor().ok().flatten());
    if let Some(m) = monitor {
        let s = m.scale_factor();
        let (mw, mh) = (m.size().width as f64 / s, m.size().height as f64 / s);
        width = width.min(mw - 48.0).max(900.0);
        height = height.min(mh - 112.0).max(580.0);
    }
    let _ = w.set_size(tauri::LogicalSize::new(width.round(), height.round()));
    let _ = w.center();
}

/// The size of everything in the window (Settings > interface size, and
/// Ctrl + / Ctrl - / Ctrl 0): 70 % to 150 %.
#[tauri::command]
fn set_ui_zoom(window: WebviewWindow, zoom: f64) -> Result<(), String> {
    let z = if zoom.is_finite() { zoom.clamp(0.7, 1.5) } else { 1.0 };
    window.set_zoom(z).map_err(|e| e.to_string())
}

/// The first screen is drawn: show the window (it starts hidden, so there is
/// no white flash).
#[tauri::command]
fn app_ready(window: WebviewWindow) {
    SHOWN.store(true, Ordering::SeqCst);
    let _ = window.show();
    let _ = window.set_focus();
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    token: String,
    data_dir: String,
    portable: bool,
    elevated: bool,
    elevated_restart: bool,
    dokany: bool,
    dokany_version: u32,
    drives: bool,
    fonts: bool,
    sealed: bool,
    hello: bool,
    version: String,
    engine: String,
    exe: String,
    launch: Vec<String>,
}

/// This device's id for files bound to it: 16 bytes (hex) derived from
/// Windows' installation id, never the id itself.
#[tauri::command]
fn device_id() -> String {
    let Some(guid) = win::machine_guid() else { return String::new() };
    let lower = guid.to_lowercase();
    let h = qscrypt_ffi::backend().sha256(&[&b"QsCrypt device v1|"[..], lower.as_bytes()]);
    h[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Everything the UI needs to know at start.
#[tauri::command]
async fn app_info(app: AppHandle) -> AppInfo {
    let (dokany, dokany_version) = {
        let s = engine::blocking(|| serde_json::to_value(mount::current_status()).unwrap_or_default()).await.unwrap_or_default();
        (s["available"].as_bool().unwrap_or(false), s["version"].as_u64().unwrap_or(0) as u32)
    };
    let hello = engine::blocking(hello::available).await.unwrap_or(false);
    AppInfo {
        token: protocol::token(),
        data_dir: app::dir().to_string_lossy().to_string(),
        portable: app::portable(),
        elevated: win::is_elevated(),
        elevated_restart: std::env::args().any(|a| a == ELEVATED_FLAG),
        dokany,
        dokany_version,
        drives: cfg!(all(windows, feature = "drives")),
        fonts: fonts::activation_state(),
        sealed: fonts::sealed_present(),
        hello,
        version: app.package_info().version.to_string(),
        engine: qscrypt_core::version().to_string(),
        exe: std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
        launch: files::launch_paths(),
    }
}

#[tauri::command]
fn drives_available() -> bool {
    cfg!(all(windows, feature = "drives"))
}

/// Quits after closing every vault and drive.
#[tauri::command]
fn app_quit(app: AppHandle) {
    quit(&app);
}

/// Keeps QsCrypt running in the tray (vaults stay open).
#[tauri::command]
fn app_hide(window: WebviewWindow) {
    CLOSE_ASKED.store(0, Ordering::SeqCst);
    let _ = window.hide();
}

#[tauri::command]
fn app_lock_all(app: AppHandle) {
    lock_all(&app);
}

/// Starts QsCrypt again as administrator (for whole USB drives). The UI has
/// already closed everything; this instance quits if the user agreed.
#[tauri::command]
fn relaunch_admin(app: AppHandle) -> bool {
    engine::close_everything();
    if win::relaunch_as_admin(ELEVATED_FLAG) {
        app.exit(0);
        true
    } else {
        false
    }
}

/// Screenshot protection: the window shows black in captures and recordings.
#[tauri::command]
fn set_protected(window: WebviewWindow, on: bool) -> bool {
    window.set_content_protected(on).is_ok()
}

/// The calculator disguise: another title, icon and tray tip.
#[tauri::command]
fn set_disguise(app: AppHandle, window: WebviewWindow, on: bool) {
    DISGUISED.store(on, Ordering::SeqCst);
    let title = if on { "الآلة الحاسبة" } else { "QsCrypt" };
    let _ = window.set_title(title);
    let icon = if on { tauri::image::Image::from_bytes(CALC_ICON).ok() } else { app.default_window_icon().cloned() };
    if let Some(icon) = icon {
        let _ = window.set_icon(icon.clone());
        if let Some(tray) = app.tray_by_id("qs") {
            let _ = tray.set_icon(Some(icon));
        }
    }
    if let Some(tray) = app.tray_by_id("qs") {
        let _ = tray.set_tooltip(Some(title));
    }
}

/// Double-click on .qsv / .qsc (and "Open with" for .hc / .tc) in Explorer.
#[tauri::command]
fn file_types(enable: bool) -> bool {
    win::register_file_types(enable)
}

#[tauri::command]
fn file_types_state() -> bool {
    win::file_types_registered()
}

#[tauri::command]
fn idle_ms() -> u64 {
    win::idle_ms()
}

#[tauri::command]
fn session_locked() -> bool {
    win::session_locked()
}

/// For QsCrypt files that refuse to open online: whether Windows reports a
/// working internet connection (a local query, no traffic; off the UI thread).
#[tauri::command]
async fn net_online() -> bool {
    engine::blocking(win::online).await.unwrap_or(true)
}

/// The connections that reach the internet, by name: which one to cut.
#[tauri::command]
async fn net_via() -> Vec<String> {
    engine::blocking(|| win::internet_connections().unwrap_or_default()).await.unwrap_or_default()
}

/// Starts the Dokany installer found next to QsCrypt.exe (it asks for administrator rights).
#[tauri::command]
fn dokany_setup() -> bool {
    let Some(dir) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) else {
        return false;
    };
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return false;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_lowercase();
        if n.starts_with("dokansetup") && n.ends_with(".exe") {
            return win::shell_open(&e.path().to_string_lossy());
        }
    }
    false
}
