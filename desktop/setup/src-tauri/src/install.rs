//! Installing and removing QsCrypt for the current Windows user, with no
//! administrator rights: the files, the shortcuts, the entry in Windows'
//! list of installed apps, activation, and Dokany when asked (Dokany is a
//! driver: Windows asks for administrator approval for that one step).

use crate::sys;
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const APP_EXE: &str = "QsCrypt.exe";
pub const UNINSTALLER: &str = "Uninstall QsCrypt.exe";
pub const DOKANY: &str = "DokanSetup.exe";
/// The app's identifier (tauri.conf.json): its data is in %LOCALAPPDATA%\<id>.
pub const APP_ID: &str = "com.sajedapps.qscrypt";
/// This program's identifier: WebView2 keeps its cache in %LOCALAPPDATA%\<id>.
pub const SETUP_ID: &str = "com.sajedapps.qscrypt.setup";
const UNINSTALL_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\QsCrypt";
const LINK: &str = "QsCrypt.lnk";
/// Free space kept beyond the files themselves.
const MARGIN: u64 = 32 << 20;

fn fail(e: impl std::fmt::Display) -> String {
    format!("failed:{e}")
}

fn no_write(e: std::io::Error) -> String {
    match e.raw_os_error() {
        Some(5) => "no_write".into(),
        Some(32) | Some(33) => "app_running".into(),
        Some(39) | Some(112) => "no_space".into(),
        _ => fail(e),
    }
}

#[derive(Serialize, Clone)]
pub struct Installed {
    pub dir: String,
    pub version: String,
}

/// The installed copy, from Windows' list of installed apps.
pub fn installed() -> Option<Installed> {
    let k = sys::open_key(UNINSTALL_KEY, false)?;
    let dir = sys::get_string(&k, Some("InstallLocation"))?;
    let version = sys::get_string(&k, Some("DisplayVersion")).unwrap_or_default();
    Path::new(&dir).join(APP_EXE).exists().then_some(Installed { dir, version })
}

/// %LOCALAPPDATA%\Programs\QsCrypt: no administrator rights needed.
pub fn default_dir() -> PathBuf {
    sys::known_folder(&sys::FOLDER_USER_PROGRAM_FILES)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Programs")))
        .unwrap_or_else(|| PathBuf::from("C:\\"))
        .join("QsCrypt")
}

pub fn local_app_data() -> Option<PathBuf> {
    sys::known_folder(&sys::FOLDER_LOCAL_APP_DATA).or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
}

pub fn dokany_installed() -> bool {
    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\Windows"));
    system.join("System32\\dokan2.dll").exists()
}

pub struct Options {
    pub dir: PathBuf,
    pub desktop: bool,
    pub start_menu: bool,
    pub dokany: bool,
}

#[derive(Serialize)]
pub struct Report {
    pub dir: String,
    /// The program opened its fonts with the code: it will not ask for it.
    pub activated: bool,
    /// "installed", "present", "skipped", "cancelled", "failed" or "missing".
    pub dokany: &'static str,
    pub shortcuts: bool,
}

/// What the progress callback is told: stage, bytes done, bytes in all, file.
pub type Progress<'a> = &'a mut dyn FnMut(&str, u64, u64, &str);

/// Writes `data` as `dir\name`, safely: a new file first, then swapped in.
fn put_file(dir: &Path, name: &str, data: &[u8], step: &mut dyn FnMut(u64)) -> Result<(), String> {
    let target = dir.join(name);
    let fresh = dir.join(format!("{name}.qs-new"));
    {
        let mut f = fs::File::create(&fresh).map_err(no_write)?;
        for chunk in data.chunks(1 << 20) {
            f.write_all(chunk).map_err(no_write)?;
            step(chunk.len() as u64);
        }
        f.sync_all().map_err(no_write)?;
    }
    if target.exists() {
        // A running program can be renamed but not replaced.
        let old = dir.join(format!("{name}.qs-old"));
        let _ = fs::remove_file(&old);
        if let Err(e) = fs::rename(&target, &old) {
            let _ = fs::remove_file(&fresh);
            return Err(no_write(e));
        }
        if let Err(e) = fs::rename(&fresh, &target) {
            let _ = fs::rename(&old, &target);
            return Err(no_write(e));
        }
        let _ = fs::remove_file(&old);
    } else {
        fs::rename(&fresh, &target).map_err(no_write)?;
    }
    Ok(())
}

/// Today as YYYYMMDD (UTC), for the "installed on" column.
fn today() -> String {
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 86_400).unwrap_or(0) as i64;
    // Civil date from days since 1970-01-01 (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}")
}

fn register(dir: &Path, version: &str, bytes: u64, files: &[&str]) -> Result<(), String> {
    let k = sys::create_key(UNINSTALL_KEY).ok_or_else(|| fail("registry"))?;
    let exe = dir.join(APP_EXE);
    let un = dir.join(UNINSTALLER);
    let ok = sys::set_string(&k, Some("DisplayName"), "QsCrypt")
        && sys::set_string(&k, Some("DisplayVersion"), version)
        && sys::set_string(&k, Some("Publisher"), "SaJedApps")
        && sys::set_string(&k, Some("Comments"), "حاويات وملفات مشفّرة، بلا إنترنت")
        && sys::set_string(&k, Some("DisplayIcon"), &format!("{},0", exe.display()))
        && sys::set_string(&k, Some("InstallLocation"), &dir.display().to_string())
        && sys::set_string(&k, Some("UninstallString"), &format!("\"{}\" --uninstall", un.display()))
        && sys::set_string(&k, Some("InstallDate"), &today())
        && sys::set_string(&k, Some("QsFiles"), &files.join("|"))
        && sys::set_dword(&k, "EstimatedSize", (bytes / 1024).min(u32::MAX as u64) as u32)
        && sys::set_dword(&k, "NoModify", 1)
        && sys::set_dword(&k, "NoRepair", 1);
    if ok {
        Ok(())
    } else {
        Err(fail("registry"))
    }
}

/// Runs the installed program once to open and keep its fonts for this
/// Windows account (DPAPI), so it starts normally without asking for the code.
fn activate(app: &Path, code: &str) -> bool {
    sys::hidden(app).arg("--activate").env("QS_ACTIVATION_CODE", code).status().map(|s| s.success()).unwrap_or(false)
}

fn run_dokany(dir: &Path) -> &'static str {
    if dokany_installed() {
        return "present";
    }
    let setup = dir.join(DOKANY);
    if !setup.exists() {
        return "missing";
    }
    match sys::run_elevated_wait(&setup, "/install /passive /norestart") {
        Ok(0) | Ok(3010) | Ok(1641) => "installed",
        Ok(1602) | Err(1223) => "cancelled",
        _ => "failed",
    }
}

/// Installs `files` (the program first) and the uninstaller (`stub`).
pub fn install(files: &[(&str, &[u8])], stub: &[u8], code: &str, version: &str, o: &Options, progress: Progress) -> Result<Report, String> {
    let dir = &o.dir;
    if !dir.is_absolute() {
        return Err("bad_dir".into());
    }
    fs::create_dir_all(dir).map_err(no_write)?;
    let probe = dir.join(".qs-write-test");
    fs::write(&probe, b"QsCrypt").map_err(no_write)?;
    let _ = fs::remove_file(&probe);
    let app = dir.join(APP_EXE);
    if app.exists() && sys::in_use(&app) {
        return Err("app_running".into());
    }
    let total: u64 = files.iter().map(|(_, d)| d.len() as u64).sum::<u64>() + stub.len() as u64;
    if let Some(free) = sys::free_space(dir) {
        // A file being replaced frees its own space, so count only what grows.
        let existing: u64 = files.iter().filter_map(|(n, _)| fs::metadata(dir.join(n)).ok()).map(|m| m.len()).sum();
        if free + existing < total + MARGIN {
            return Err("no_space".into());
        }
    }

    let mut done = 0u64;
    let mut order: Vec<&(&str, &[u8])> = files.iter().collect();
    order.sort_by_key(|(n, _)| u8::from(!n.eq_ignore_ascii_case(APP_EXE)));
    for (name, data) in order {
        progress("files", done, total, name);
        let mut last = done;
        put_file(dir, name, data, &mut |n| {
            done += n;
            if done - last >= 1 << 20 {
                last = done;
                progress("files", done, total, name);
            }
        })?;
    }
    progress("files", done, total, UNINSTALLER);
    put_file(dir, UNINSTALLER, stub, &mut |n| done += n)?;
    progress("files", total, total, "");

    progress("shortcuts", 0, 1, "");
    let description = "QsCrypt: حاويات وملفات مشفّرة";
    let mut shortcuts = true;
    if o.start_menu {
        if let Some(p) = sys::known_folder(&sys::FOLDER_PROGRAMS) {
            shortcuts &= sys::create_shortcut(&p.join(LINK), &app, description).is_ok();
        }
    }
    if o.desktop {
        if let Some(p) = sys::known_folder(&sys::FOLDER_DESKTOP) {
            shortcuts &= sys::create_shortcut(&p.join(LINK), &app, description).is_ok();
        }
    }
    let mut names: Vec<&str> = files.iter().map(|(n, _)| *n).collect();
    names.push(UNINSTALLER);
    register(dir, version, total, &names)?;

    progress("activate", 0, 1, "");
    let activated = activate(&app, code);

    let dokany = if o.dokany {
        progress("dokany", 0, 1, "");
        run_dokany(dir)
    } else if dokany_installed() {
        "present"
    } else {
        "skipped"
    };
    progress("done", 1, 1, "");
    Ok(Report { dir: dir.display().to_string(), activated, dokany, shortcuts })
}

/// What QsCrypt.exe itself registers (win.rs): its file types and drive icons.
fn forget_app_keys() {
    let classes = "Software\\Classes";
    sys::delete_tree(&format!("{classes}\\QsCrypt.Container"));
    sys::delete_tree(&format!("{classes}\\QsCrypt.File"));
    for ext in [".qsv", ".qsc", ".hc", ".tc", ".vc"] {
        if let Some(k) = sys::open_key(&format!("{classes}\\{ext}"), true) {
            if matches!(sys::get_string(&k, None).as_deref(), Some("QsCrypt.Container") | Some("QsCrypt.File")) {
                sys::delete_value(&k, None);
            }
        }
        if let Some(k) = sys::open_key(&format!("{classes}\\{ext}\\OpenWithProgids"), true) {
            sys::delete_value(&k, Some("QsCrypt.Container"));
        }
    }
    for l in 'A'..='Z' {
        let path = format!("{classes}\\Applications\\Explorer.exe\\Drives\\{l}\\DefaultIcon");
        let ours = sys::open_key(&path, false).and_then(|k| sys::get_string(&k, None)).is_some_and(|v| v.to_lowercase().contains("qscrypt"));
        if ours {
            sys::delete_tree(&path);
        }
    }
    sys::notify_file_types();
}

/// Removes the program from `dir`. Vaults and encrypted files are the
/// user's own files elsewhere and are never touched; the app's settings
/// (identity, contacts, lock code) go only when `remove_data`.
pub fn uninstall(dir: &Path, remove_data: bool, progress: Progress) -> Result<(), String> {
    let app = dir.join(APP_EXE);
    if app.exists() && sys::in_use(&app) {
        return Err("app_running".into());
    }
    progress("files", 0, 4, "");
    let mut names: Vec<String> = sys::open_key(UNINSTALL_KEY, false)
        .and_then(|k| sys::get_string(&k, Some("QsFiles")))
        .map(|s| s.split('|').filter(|n| crate::bundle::safe_name(n)).map(String::from).collect())
        .unwrap_or_default();
    for n in [APP_EXE, DOKANY, "README-ar.txt", UNINSTALLER] {
        if !names.iter().any(|x| x.eq_ignore_ascii_case(n)) {
            names.push(n.to_string());
        }
    }
    for n in &names {
        for f in [n.clone(), format!("{n}.qs-old"), format!("{n}.qs-new")] {
            let p = dir.join(&f);
            if p.exists() {
                fs::remove_file(&p).map_err(no_write)?;
            }
        }
    }
    // The folder goes only if nothing else is in it.
    let _ = fs::remove_dir(dir);
    progress("shortcuts", 1, 4, "");
    for folder in [&sys::FOLDER_PROGRAMS, &sys::FOLDER_DESKTOP] {
        if let Some(p) = sys::known_folder(folder) {
            let _ = fs::remove_file(p.join(LINK));
        }
    }
    forget_app_keys();
    if remove_data {
        progress("data", 2, 4, "");
        if let Some(base) = local_app_data() {
            let data = base.join(APP_ID);
            if data.exists() {
                fs::remove_dir_all(&data).map_err(no_write)?;
            }
        }
    }
    sys::delete_tree(UNINSTALL_KEY);
    progress("done", 4, 4, "");
    Ok(())
}

/// The uninstaller runs from the folder it deletes: it starts a copy of
/// itself from %TEMP% and lets that copy do the work. True if it did.
pub fn relaunch_from_temp(dir: &Path) -> bool {
    let Ok(me) = std::env::current_exe() else { return false };
    let copy = std::env::temp_dir().join(format!("QsCrypt-Uninstall-{}.exe", std::process::id()));
    if fs::copy(&me, &copy).is_err() {
        return false;
    }
    std::process::Command::new(&copy).arg("--uninstall").arg("--dir").arg(dir).spawn().is_ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn today_is_eight_digits() {
        let t = super::today();
        assert_eq!(t.len(), 8);
        assert!(t.starts_with("20"));
    }
}
