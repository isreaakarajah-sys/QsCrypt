//! Plain Win32 calls, declared here like the app's win.rs (no extra crates):
//! known folders, the registry (current user only), shortcuts, free space,
//! and running a program with administrator rights.

use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

type Hkey = isize;
type Handle = isize;

#[repr(C)]
#[allow(dead_code)]
pub struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    Guid { d1, d2, d3, d4 }
}

pub const FOLDER_DESKTOP: Guid = guid(0xB4BF_CC3A, 0xDB2C, 0x424C, [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41]);
/// The user's Start menu programs.
pub const FOLDER_PROGRAMS: Guid = guid(0xA77F_5D77, 0x2E2B, 0x44C3, [0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51]);
/// %LOCALAPPDATA%\Programs: where per-user programs go.
pub const FOLDER_USER_PROGRAM_FILES: Guid = guid(0x5CD7_AEE2, 0x2219, 0x4A67, [0xB8, 0x5D, 0x6C, 0x9C, 0xE1, 0x56, 0x60, 0xCB]);
pub const FOLDER_LOCAL_APP_DATA: Guid = guid(0xF1B3_2785, 0x6FBA, 0x4FCF, [0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91]);

const CLSID_SHELL_LINK: Guid = guid(0x0002_1401, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_SHELL_LINK_W: Guid = guid(0x0002_14F9, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_PERSIST_FILE: Guid = guid(0x0000_010B, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);

#[repr(C)]
#[allow(dead_code)]
struct ShellExecuteInfo {
    cb_size: u32,
    mask: u32,
    hwnd: isize,
    verb: *const u16,
    file: *const u16,
    params: *const u16,
    dir: *const u16,
    show: i32,
    inst_app: isize,
    id_list: *mut c_void,
    class: *const u16,
    hkey_class: isize,
    hot_key: u32,
    icon_or_monitor: isize,
    process: Handle,
}

#[repr(C)]
struct DataBlob {
    cb: u32,
    pb: *mut u8,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetDiskFreeSpaceExW(dir: *const u16, avail: *mut u64, total: *mut u64, free: *mut u64) -> i32;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetLastError() -> u32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptUnprotectData(input: *const DataBlob, descr: *mut *mut u16, entropy: *const DataBlob, reserved: *mut c_void, prompt: *mut c_void, flags: u32, out: *mut DataBlob) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegCreateKeyExW(key: Hkey, sub: *const u16, reserved: u32, class: *const u16, options: u32, sam: u32, sa: *mut c_void, result: *mut Hkey, disposition: *mut u32) -> i32;
    fn RegOpenKeyExW(key: Hkey, sub: *const u16, options: u32, sam: u32, result: *mut Hkey) -> i32;
    fn RegSetValueExW(key: Hkey, name: *const u16, reserved: u32, kind: u32, data: *const u8, len: u32) -> i32;
    fn RegQueryValueExW(key: Hkey, name: *const u16, reserved: *mut u32, kind: *mut u32, data: *mut u8, len: *mut u32) -> i32;
    fn RegDeleteValueW(key: Hkey, name: *const u16) -> i32;
    fn RegDeleteTreeW(key: Hkey, sub: *const u16) -> i32;
    fn RegCloseKey(key: Hkey) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: Handle, path: *mut *mut u16) -> i32;
    fn ShellExecuteExW(info: *mut ShellExecuteInfo) -> i32;
    fn SHChangeNotify(event: i32, flags: u32, item1: *const c_void, item2: *const c_void);
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(clsid: *const Guid, outer: *mut c_void, ctx: u32, iid: *const Guid, out: *mut *mut c_void) -> i32;
    fn CoTaskMemFree(p: *mut c_void);
}

const HKCU: Hkey = 0x8000_0001u32 as i32 as isize;
const KEY_ALL: u32 = 0xF003F;
const KEY_READ: u32 = 0x20019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 1;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// A known folder of the current user (follows OneDrive and moved folders).
pub fn known_folder(id: &Guid) -> Option<PathBuf> {
    let mut p: *mut u16 = null_mut();
    // SAFETY: a valid GUID and out pointer; the string is freed with CoTaskMemFree.
    let hr = unsafe { SHGetKnownFolderPath(id, 0, 0, &mut p) };
    if hr < 0 || p.is_null() {
        return None;
    }
    // SAFETY: SHGetKnownFolderPath returned a NUL-terminated string.
    let path = unsafe {
        let mut n = 0usize;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    };
    // SAFETY: allocated by the shell for us.
    unsafe { CoTaskMemFree(p as *mut c_void) };
    (!path.is_empty()).then(|| PathBuf::from(path))
}

// ---------------------------------------------------------------- registry

pub struct Key(Hkey);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: an open key we own.
        unsafe { RegCloseKey(self.0) };
    }
}

pub fn create_key(path: &str) -> Option<Key> {
    let p = wide(path);
    let mut k: Hkey = 0;
    // SAFETY: valid strings and out pointer.
    let r = unsafe { RegCreateKeyExW(HKCU, p.as_ptr(), 0, null(), 0, KEY_ALL, null_mut(), &mut k, null_mut()) };
    (r == 0).then_some(Key(k))
}

pub fn open_key(path: &str, write: bool) -> Option<Key> {
    let p = wide(path);
    let mut k: Hkey = 0;
    // SAFETY: as above.
    let r = unsafe { RegOpenKeyExW(HKCU, p.as_ptr(), 0, if write { KEY_ALL } else { KEY_READ }, &mut k) };
    (r == 0).then_some(Key(k))
}

pub fn set_string(key: &Key, name: Option<&str>, value: &str) -> bool {
    let n = name.map(wide);
    let v = wide(value);
    // SAFETY: REG_SZ data is the wide string with its NUL, in bytes.
    let r = unsafe { RegSetValueExW(key.0, n.as_ref().map_or(null(), |n| n.as_ptr()), 0, REG_SZ, v.as_ptr() as *const u8, (v.len() * 2) as u32) };
    r == 0
}

pub fn set_dword(key: &Key, name: &str, value: u32) -> bool {
    let n = wide(name);
    let v = value.to_le_bytes();
    // SAFETY: 4 bytes of DWORD data.
    let r = unsafe { RegSetValueExW(key.0, n.as_ptr(), 0, REG_DWORD, v.as_ptr(), 4) };
    r == 0
}

/// A string value (`None` for the default value).
pub fn get_string(key: &Key, name: Option<&str>) -> Option<String> {
    let n = name.map(wide);
    let mut buf = vec![0u16; 1024];
    let mut len = (buf.len() * 2) as u32;
    let mut kind = 0u32;
    // SAFETY: the buffer is `len` bytes long.
    let r = unsafe { RegQueryValueExW(key.0, n.as_ref().map_or(null(), |n| n.as_ptr()), null_mut(), &mut kind, buf.as_mut_ptr() as *mut u8, &mut len) };
    if r != 0 || (kind != REG_SZ && kind != REG_EXPAND_SZ) {
        return None;
    }
    let count = (len as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..count]).trim_end_matches('\0').to_string();
    (!s.is_empty()).then_some(s)
}

pub fn delete_value(key: &Key, name: Option<&str>) {
    let n = name.map(wide);
    // SAFETY: a valid key; NULL is the default value.
    unsafe { RegDeleteValueW(key.0, n.as_ref().map_or(null(), |n| n.as_ptr())) };
}

pub fn delete_tree(path: &str) {
    let p = wide(path);
    // SAFETY: a valid string under HKCU.
    unsafe { RegDeleteTreeW(HKCU, p.as_ptr()) };
}

/// Tells Explorer that file types changed (icons and "Open with").
pub fn notify_file_types() {
    // SAFETY: SHCNE_ASSOCCHANGED with no items.
    unsafe { SHChangeNotify(0x0800_0000, 0, null(), null()) };
}

// ---------------------------------------------------------------- files and programs

/// Opens what QsCrypt protected with DPAPI for this Windows account (only
/// this user on this computer can); `entropy` must be the one it used.
pub fn unprotect(data: &[u8], entropy: &[u8]) -> Option<Vec<u8>> {
    let input = DataBlob { cb: data.len() as u32, pb: data.as_ptr() as *mut u8 };
    let ent = DataBlob { cb: entropy.len() as u32, pb: entropy.as_ptr() as *mut u8 };
    let mut out = DataBlob { cb: 0, pb: null_mut() };
    // SAFETY: valid pointers for the call; DPAPI allocates `out` with LocalAlloc.
    let ok = unsafe { CryptUnprotectData(&input, null_mut(), &ent, null_mut(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
    if ok == 0 || out.pb.is_null() {
        return None;
    }
    // SAFETY: DPAPI returned `cb` bytes at `pb`; they are wiped before being freed.
    unsafe {
        let plain = std::slice::from_raw_parts_mut(out.pb, out.cb as usize);
        let v = plain.to_vec();
        qscrypt_core::util::wipe(plain);
        LocalFree(out.pb as *mut c_void);
        Some(v)
    }
}

/// Free bytes for this user on the drive of `dir` (or of its nearest existing parent).
pub fn free_space(dir: &Path) -> Option<u64> {
    let mut p = dir.to_path_buf();
    while !p.exists() {
        if !p.pop() {
            return None;
        }
    }
    let w = wide_os(p.as_os_str());
    let mut avail = 0u64;
    // SAFETY: a valid path and out pointer.
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, null_mut(), null_mut()) };
    (ok != 0).then_some(avail)
}

/// Whether a program file is running (Windows refuses to open it for writing).
pub fn in_use(path: &Path) -> bool {
    match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(_) => false,
        Err(e) => e.raw_os_error() == Some(32),
    }
}

/// Runs a program with administrator rights (Windows asks the user) and
/// waits for it: its exit code, or the Windows error (1223: the user said no).
pub fn run_elevated_wait(file: &Path, params: &str) -> Result<u32, u32> {
    let verb = wide("runas");
    let f = wide_os(file.as_os_str());
    let p = wide(params);
    let dir = file.parent().map(|d| wide_os(d.as_os_str()));
    let mut info = ShellExecuteInfo {
        cb_size: std::mem::size_of::<ShellExecuteInfo>() as u32,
        // SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
        mask: 0x40 | 0x100,
        hwnd: 0,
        verb: verb.as_ptr(),
        file: f.as_ptr(),
        params: p.as_ptr(),
        dir: dir.as_ref().map_or(null(), |d| d.as_ptr()),
        show: 1,
        inst_app: 0,
        id_list: null_mut(),
        class: null(),
        hkey_class: 0,
        hot_key: 0,
        icon_or_monitor: 0,
        process: 0,
    };
    // SAFETY: every pointer stays valid for the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: plain call.
        return Err(unsafe { GetLastError() });
    }
    if info.process == 0 {
        return Ok(0);
    }
    let mut code = 0u32;
    // SAFETY: a process handle we own.
    unsafe {
        WaitForSingleObject(info.process, 0xFFFF_FFFF);
        GetExitCodeProcess(info.process, &mut code);
        CloseHandle(info.process);
    }
    Ok(code)
}

/// A program run without a console window.
pub fn hidden(program: &Path) -> std::process::Command {
    let mut c = std::process::Command::new(program);
    c.creation_flags(CREATE_NO_WINDOW);
    c
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Deletes files and folders a few seconds after this program exits (a
/// running program cannot delete itself). Uses PowerShell, hidden.
pub fn delete_after_exit(files: &[PathBuf], folders: &[PathBuf]) {
    let q = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "''"));
    let mut script = String::from("Start-Sleep -Seconds 3\n");
    for f in files {
        script.push_str(&format!("Remove-Item -LiteralPath {} -Force -ErrorAction SilentlyContinue\n", q(f)));
    }
    for d in folders {
        script.push_str(&format!("Remove-Item -LiteralPath {} -Recurse -Force -ErrorAction SilentlyContinue\n", q(d)));
    }
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\Windows"));
    let ps = system.join("System32\\WindowsPowerShell\\v1.0\\powershell.exe");
    let encoded = base64(&utf16);
    let _ = hidden(&ps).args(["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded.as_str()]).spawn();
}

// ---------------------------------------------------------------- shortcuts

#[repr(C)]
#[allow(dead_code)]
struct UnknownVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

/// IShellLinkW, in the order of ShObjIdl_core.h.
#[repr(C)]
#[allow(dead_code)]
struct ShellLinkVtbl {
    base: UnknownVtbl,
    get_path: usize,
    get_id_list: usize,
    set_id_list: usize,
    get_description: usize,
    set_description: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    get_working_directory: usize,
    set_working_directory: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    get_arguments: usize,
    set_arguments: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    get_hotkey: usize,
    set_hotkey: usize,
    get_show_cmd: usize,
    set_show_cmd: usize,
    get_icon_location: usize,
    set_icon_location: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32,
    set_relative_path: usize,
    resolve: usize,
    set_path: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
}

/// IPersistFile (after IPersist::GetClassID).
#[repr(C)]
#[allow(dead_code)]
struct PersistFileVtbl {
    base: UnknownVtbl,
    get_class_id: usize,
    is_dirty: usize,
    load: usize,
    save: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32,
    save_completed: usize,
    get_cur_file: usize,
}

/// Writes a .lnk shortcut to `target`. COM runs on a thread of its own, so
/// the caller's thread state does not matter.
pub fn create_shortcut(lnk: &Path, target: &Path, description: &str) -> Result<(), String> {
    let (lnk, target, description) = (lnk.to_path_buf(), target.to_path_buf(), description.to_string());
    std::thread::spawn(move || {
        // SAFETY: COM is set up and torn down on this thread only.
        unsafe { shortcut_here(&lnk, &target, &description) }
    })
    .join()
    .map_err(|_| "shortcut thread failed".to_string())?
}

unsafe fn shortcut_here(lnk: &Path, target: &Path, description: &str) -> Result<(), String> {
    // COINIT_APARTMENTTHREADED
    let hr = CoInitializeEx(null_mut(), 0x2);
    if hr < 0 {
        return Err(format!("COM {hr:#x}"));
    }
    let r = shortcut_com(lnk, target, description);
    CoUninitialize();
    r
}

unsafe fn shortcut_com(lnk: &Path, target: &Path, description: &str) -> Result<(), String> {
    let mut obj: *mut c_void = null_mut();
    // CLSCTX_INPROC_SERVER
    let hr = CoCreateInstance(&CLSID_SHELL_LINK, null_mut(), 0x1, &IID_SHELL_LINK_W, &mut obj);
    if hr < 0 || obj.is_null() {
        return Err(format!("ShellLink {hr:#x}"));
    }
    let vt = *(obj as *const *const ShellLinkVtbl);
    let t = wide_os(target.as_os_str());
    let dir = wide_os(target.parent().unwrap_or(target).as_os_str());
    let d = wide(description);
    let empty = wide("");
    let mut hr = ((*vt).set_path)(obj, t.as_ptr());
    if hr >= 0 {
        hr = ((*vt).set_working_directory)(obj, dir.as_ptr());
    }
    if hr >= 0 {
        hr = ((*vt).set_arguments)(obj, empty.as_ptr());
    }
    if hr >= 0 {
        hr = ((*vt).set_icon_location)(obj, t.as_ptr(), 0);
    }
    if hr >= 0 {
        hr = ((*vt).set_description)(obj, d.as_ptr());
    }
    if hr >= 0 {
        let mut pf: *mut c_void = null_mut();
        hr = ((*vt).base.query_interface)(obj, &IID_PERSIST_FILE, &mut pf);
        if hr >= 0 && !pf.is_null() {
            let pvt = *(pf as *const *const PersistFileVtbl);
            let l = wide_os(lnk.as_os_str());
            hr = ((*pvt).save)(pf, l.as_ptr(), 1);
            ((*pvt).base.release)(pf);
        }
    }
    ((*vt).base.release)(obj);
    if hr < 0 {
        Err(format!("shortcut {hr:#x}"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(super::base64(b""), "");
        assert_eq!(super::base64(b"f"), "Zg==");
        assert_eq!(super::base64(b"fo"), "Zm8=");
        assert_eq!(super::base64(b"foo"), "Zm9v");
        assert_eq!(super::base64(b"foobar"), "Zm9vYmFy");
    }
}
