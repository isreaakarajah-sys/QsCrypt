//! Windows-only helpers, as plain Win32 calls (no extra crates):
//! DPAPI for secrets at rest, elevation, the window's frame, file types,
//! and noticing when Windows locks or the user goes idle.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

type Handle = isize;
type Hkey = isize;

#[repr(C)]
struct DataBlob {
    cb: u32,
    pb: *mut u8,
}

#[repr(C)]
struct LastInputInfo {
    cb_size: u32,
    dw_time: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn GetTickCount() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(token: Handle, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn RegCreateKeyExW(key: Hkey, sub: *const u16, reserved: u32, class: *const u16, options: u32, sam: u32, sa: *mut c_void, result: *mut Hkey, disposition: *mut u32) -> i32;
    fn RegOpenKeyExW(key: Hkey, sub: *const u16, options: u32, sam: u32, result: *mut Hkey) -> i32;
    fn RegSetValueExW(key: Hkey, name: *const u16, reserved: u32, kind: u32, data: *const u8, len: u32) -> i32;
    fn RegQueryValueExW(key: Hkey, name: *const u16, reserved: *mut u32, kind: *mut u32, data: *mut u8, len: *mut u32) -> i32;
    fn RegDeleteValueW(key: Hkey, name: *const u16) -> i32;
    fn RegDeleteTreeW(key: Hkey, sub: *const u16) -> i32;
    fn RegCloseKey(key: Hkey) -> i32;
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(input: *const DataBlob, descr: *const u16, entropy: *const DataBlob, reserved: *mut c_void, prompt: *mut c_void, flags: u32, out: *mut DataBlob) -> i32;
    fn CryptUnprotectData(input: *const DataBlob, descr: *mut *mut u16, entropy: *const DataBlob, reserved: *mut c_void, prompt: *mut c_void, flags: u32, out: *mut DataBlob) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(hwnd: isize, op: *const u16, file: *const u16, params: *const u16, dir: *const u16, show: i32) -> isize;
    fn SHChangeNotify(event: i32, flags: u32, item1: *const c_void, item2: *const c_void);
}

#[link(name = "user32")]
extern "system" {
    fn OpenInputDesktop(flags: u32, inherit: i32, access: u32) -> Handle;
    fn CloseDesktop(desktop: Handle) -> i32;
    fn GetLastInputInfo(info: *mut LastInputInfo) -> i32;
}

#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(hwnd: isize, attr: u32, value: *const c_void, size: u32) -> i32;
}

#[link(name = "wininet")]
extern "system" {
    fn InternetGetConnectedState(flags: *mut u32, reserved: u32) -> i32;
}

const HKCU: Hkey = 0x8000_0001u32 as i32 as isize;
const KEY_ALL: u32 = 0xF003F;
const KEY_READ: u32 = 0x20019;
const REG_SZ: u32 = 1;
const CRYPTPROTECT_UI_FORBIDDEN: u32 = 1;
/// Ties our DPAPI blobs to QsCrypt: another program of the same user must know it too.
const ENTROPY: &[u8] = b"QsCrypt desktop secrets v1";

pub fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: a valid, exclusive reference.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
}

// ---------------------------------------------------------------- DPAPI

/// Encrypts with the Windows account's key (DPAPI): only this user on this
/// computer can open it again.
pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
    let input = DataBlob { cb: data.len() as u32, pb: data.as_ptr() as *mut u8 };
    let entropy = DataBlob { cb: ENTROPY.len() as u32, pb: ENTROPY.as_ptr() as *mut u8 };
    let mut out = DataBlob { cb: 0, pb: null_mut() };
    // SAFETY: all pointers are valid for the call; DPAPI allocates `out` with LocalAlloc.
    let ok = unsafe { CryptProtectData(&input, null(), &entropy, null_mut(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
    if ok == 0 || out.pb.is_null() {
        return None;
    }
    // SAFETY: DPAPI returned `cb` bytes at `pb`.
    let v = unsafe { std::slice::from_raw_parts(out.pb, out.cb as usize) }.to_vec();
    unsafe { LocalFree(out.pb as *mut c_void) };
    Some(v)
}

pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
    let input = DataBlob { cb: data.len() as u32, pb: data.as_ptr() as *mut u8 };
    let entropy = DataBlob { cb: ENTROPY.len() as u32, pb: ENTROPY.as_ptr() as *mut u8 };
    let mut out = DataBlob { cb: 0, pb: null_mut() };
    // SAFETY: as above.
    let ok = unsafe { CryptUnprotectData(&input, null_mut(), &entropy, null_mut(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) };
    if ok == 0 || out.pb.is_null() {
        return None;
    }
    // SAFETY: as above; the plaintext is wiped before it is freed.
    let plain = unsafe { std::slice::from_raw_parts_mut(out.pb, out.cb as usize) };
    let v = plain.to_vec();
    wipe(plain);
    unsafe { LocalFree(out.pb as *mut c_void) };
    Some(v)
}

// ---------------------------------------------------------------- this device

const HKLM: Hkey = 0x8000_0002u32 as i32 as isize;
/// KEY_READ | KEY_WOW64_64KEY: the real key, also from a 32-bit build.
const KEY_READ64: u32 = 0x20019 | 0x0100;

/// Windows' own id of this installation (HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid).
pub fn machine_guid() -> Option<String> {
    let path = wide("SOFTWARE\\Microsoft\\Cryptography");
    let name = wide("MachineGuid");
    let mut k: Hkey = 0;
    // SAFETY: valid strings and out pointer; the key is closed by `Key`.
    if unsafe { RegOpenKeyExW(HKLM, path.as_ptr(), 0, KEY_READ64, &mut k) } != 0 {
        return None;
    }
    let key = Key(k);
    let mut buf = vec![0u16; 128];
    let mut len = (buf.len() * 2) as u32;
    let mut kind = 0u32;
    // SAFETY: the buffer is `len` bytes long.
    let r = unsafe { RegQueryValueExW(key.0, name.as_ptr(), null_mut(), &mut kind, buf.as_mut_ptr() as *mut u8, &mut len) };
    if r != 0 || kind != REG_SZ {
        return None;
    }
    let n = (len as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..n]).trim_end_matches('\0').trim().to_string();
    (!s.is_empty()).then_some(s)
}

// ---------------------------------------------------------------- elevation

pub fn is_elevated() -> bool {
    // SAFETY: plain Win32 calls with valid out pointers.
    unsafe {
        let mut token: Handle = 0;
        if OpenProcessToken(GetCurrentProcess(), 0x0008 /* TOKEN_QUERY */, &mut token) == 0 {
            return false;
        }
        let mut elevated: u32 = 0;
        let mut len = 0u32;
        let ok = GetTokenInformation(token, 20 /* TokenElevation */, &mut elevated as *mut u32 as *mut c_void, 4, &mut len);
        CloseHandle(token);
        ok != 0 && elevated != 0
    }
}

/// Starts this program again as administrator (UAC prompt). False if refused.
pub fn relaunch_as_admin(params: &str) -> bool {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };
    let exe = wide(&exe.to_string_lossy());
    let op = wide("runas");
    let p = wide(params);
    // SAFETY: valid NUL-terminated wide strings.
    let r = unsafe { ShellExecuteW(0, op.as_ptr(), exe.as_ptr(), p.as_ptr(), null(), 1) };
    r > 32
}

/// Opens a file with Windows (an installer asks for elevation itself).
pub fn shell_open(path: &str) -> bool {
    let op = wide("open");
    let f = wide(path);
    // SAFETY: valid NUL-terminated wide strings.
    let r = unsafe { ShellExecuteW(0, op.as_ptr(), f.as_ptr(), null(), null(), 1) };
    r > 32
}

// ---------------------------------------------------------------- the window

/// Windows 11: rounded corners, a thin brass border and a dark frame for our
/// own title bar. Older Windows ignores the attributes.
pub fn style_window(hwnd: isize) {
    let round: u32 = 2; // DWMWCP_ROUND
    let border: u32 = 0x0026_637A; // COLORREF 0x00BBGGRR: brass #7A6326
    let dark: u32 = 1;
    // SAFETY: `hwnd` is our window; each value is a 4-byte DWORD.
    unsafe {
        DwmSetWindowAttribute(hwnd, 33, &round as *const u32 as *const c_void, 4);
        DwmSetWindowAttribute(hwnd, 34, &border as *const u32 as *const c_void, 4);
        DwmSetWindowAttribute(hwnd, 20, &dark as *const u32 as *const c_void, 4);
    }
}

// ---------------------------------------------------------------- session

/// True while Windows is locked (the input desktop is the secure one).
pub fn session_locked() -> bool {
    // SAFETY: plain calls; the desktop handle is closed when obtained.
    unsafe {
        let d = OpenInputDesktop(0, 0, 0x0100 /* DESKTOP_SWITCHDESKTOP */);
        if d == 0 {
            return true;
        }
        CloseDesktop(d);
        false
    }
}

/// Milliseconds since the last keyboard or mouse input anywhere in the session.
pub fn idle_ms() -> u64 {
    let mut info = LastInputInfo { cb_size: std::mem::size_of::<LastInputInfo>() as u32, dw_time: 0 };
    // SAFETY: a valid, sized struct.
    unsafe {
        if GetLastInputInfo(&mut info) == 0 {
            return 0;
        }
        GetTickCount().wrapping_sub(info.dw_time) as u64
    }
}

// ---------------------------------------------------------------- network state

/// The connections through which Windows reaches the internet, by name
/// ("Wi-Fi", "Ethernet 2"…): what Windows itself judges (the check behind the
/// taskbar's "No internet"). A network without internet (a router with no
/// line, a virtual adapter) is not one. None if Windows could not be asked.
/// A local query of the system's state: QsCrypt sends nothing.
pub fn internet_connections() -> Option<Vec<String>> {
    use windows::Networking::Connectivity::{ConnectionProfile, NetworkConnectivityLevel, NetworkInformation};
    let mut out: Vec<String> = Vec::new();
    let mut add = |p: &ConnectionProfile| {
        if p.GetNetworkConnectivityLevel().map(|l| l == NetworkConnectivityLevel::InternetAccess).unwrap_or(false) {
            let name = p.ProfileName().map(|n| n.to_string()).unwrap_or_default();
            if !out.contains(&name) {
                out.push(name);
            }
        }
    };
    // The connection Windows uses for the internet (none: an error here)…
    if let Ok(p) = NetworkInformation::GetInternetConnectionProfile() {
        add(&p);
    }
    // …and every other one, in case another adapter also reaches it.
    let all = NetworkInformation::GetConnectionProfiles().ok()?;
    for i in 0..all.Size().unwrap_or(0) {
        if let Ok(p) = all.GetAt(i) {
            add(&p);
        }
    }
    Some(out)
}

/// Whether the device is online, for QsCrypt files that must not open while
/// it is: a working internet connection, as Windows reports it. Only if
/// Windows cannot say does the older test answer (any network at all).
pub fn online() -> bool {
    match internet_connections() {
        Some(c) => !c.is_empty(),
        None => {
            let mut flags = 0u32;
            // SAFETY: a plain query with a valid out pointer.
            unsafe { InternetGetConnectedState(&mut flags, 0) != 0 }
        }
    }
}

// ---------------------------------------------------------------- file types

struct Key(Hkey);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: an open key we own.
        unsafe { RegCloseKey(self.0) };
    }
}

fn create_key(path: &str) -> Option<Key> {
    let p = wide(path);
    let mut k: Hkey = 0;
    // SAFETY: valid strings and out pointer.
    let r = unsafe { RegCreateKeyExW(HKCU, p.as_ptr(), 0, null(), 0, KEY_ALL, null_mut(), &mut k, null_mut()) };
    (r == 0).then_some(Key(k))
}

fn open_key(path: &str, sam: u32) -> Option<Key> {
    let p = wide(path);
    let mut k: Hkey = 0;
    // SAFETY: as above.
    let r = unsafe { RegOpenKeyExW(HKCU, p.as_ptr(), 0, sam, &mut k) };
    (r == 0).then_some(Key(k))
}

fn set_string(key: &Key, name: Option<&str>, value: &str) -> bool {
    let n = name.map(wide);
    let v = wide(value);
    // SAFETY: REG_SZ data is the wide string with its NUL, in bytes.
    let r = unsafe { RegSetValueExW(key.0, n.as_ref().map_or(null(), |n| n.as_ptr()), 0, REG_SZ, v.as_ptr() as *const u8, (v.len() * 2) as u32) };
    r == 0
}

fn get_default(key: &Key) -> Option<String> {
    let mut buf = vec![0u16; 260];
    let mut len = (buf.len() * 2) as u32;
    let mut kind = 0u32;
    // SAFETY: the buffer is `len` bytes long.
    let r = unsafe { RegQueryValueExW(key.0, null(), null_mut(), &mut kind, buf.as_mut_ptr() as *mut u8, &mut len) };
    if r != 0 || kind != REG_SZ {
        return None;
    }
    let n = (len as usize / 2).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..n]);
    let s = s.trim_end_matches('\0').to_string();
    (!s.is_empty()).then_some(s)
}

const CONTAINER_ID: &str = "QsCrypt.Container";
const FILE_ID: &str = "QsCrypt.File";
/// VeraCrypt and TrueCrypt files: offered in "Open with", never taken over from VeraCrypt.
const SHARED_EXTS: &[&str] = &[".hc", ".tc", ".vc"];

/// Double-click to open in QsCrypt (per user, no administrator rights):
/// `.qsv` containers and `.qsc` files belong to QsCrypt; VeraCrypt's `.hc`
/// and `.tc` get QsCrypt in "Open with" (and as default only if nothing
/// else claims them).
pub fn register_file_types(enable: bool) -> bool {
    let exe = match std::env::current_exe() {
        Ok(p) => p.to_string_lossy().to_string(),
        Err(_) => return false,
    };
    let base = "Software\\Classes\\";
    if enable {
        for (id, label) in [(CONTAINER_ID, "حاوية مشفّرة"), (FILE_ID, "ملف QsCrypt مشفّر")] {
            let ok = (|| {
                let k = create_key(&format!("{base}{id}"))?;
                set_string(&k, None, label).then_some(())?;
                let icon = create_key(&format!("{base}{id}\\DefaultIcon"))?;
                set_string(&icon, None, &format!("\"{exe}\",0")).then_some(())?;
                let cmd = create_key(&format!("{base}{id}\\shell\\open\\command"))?;
                set_string(&cmd, None, &format!("\"{exe}\" \"%1\"")).then_some(())
            })();
            if ok.is_none() {
                return false;
            }
        }
        for (ext, id) in [(".qsv", CONTAINER_ID), (".qsc", FILE_ID)] {
            if let Some(k) = create_key(&format!("{base}{ext}")) {
                set_string(&k, None, id);
            }
        }
        for ext in SHARED_EXTS {
            if let Some(k) = create_key(&format!("{base}{ext}")) {
                if get_default(&k).is_none() {
                    set_string(&k, None, CONTAINER_ID);
                }
            }
            if let Some(k) = create_key(&format!("{base}{ext}\\OpenWithProgids")) {
                set_string(&k, Some(CONTAINER_ID), "");
            }
        }
    } else {
        for id in [CONTAINER_ID, FILE_ID] {
            let p = wide(&format!("{base}{id}"));
            // SAFETY: valid string.
            unsafe { RegDeleteTreeW(HKCU, p.as_ptr()) };
        }
        for ext in [".qsv", ".qsc"].iter().chain(SHARED_EXTS) {
            if let Some(k) = open_key(&format!("{base}{ext}"), KEY_ALL) {
                if get_default(&k).as_deref() == Some(CONTAINER_ID) || get_default(&k).as_deref() == Some(FILE_ID) {
                    // SAFETY: valid key; NULL deletes the default value.
                    unsafe { RegDeleteValueW(k.0, null()) };
                }
            }
            if let Some(k) = open_key(&format!("{base}{ext}\\OpenWithProgids"), KEY_ALL) {
                let n = wide(CONTAINER_ID);
                // SAFETY: valid key and name.
                unsafe { RegDeleteValueW(k.0, n.as_ptr()) };
            }
        }
    }
    // SAFETY: SHCNE_ASSOCCHANGED with no items.
    unsafe { SHChangeNotify(0x0800_0000, 0, null(), null()) };
    true
}

pub fn file_types_registered() -> bool {
    open_key(&format!("Software\\Classes\\{CONTAINER_ID}\\shell\\open\\command"), KEY_READ).is_some()
}

// ---------------------------------------------------------------- drive icons

const DRIVES: &str = "Software\\Classes\\Applications\\Explorer.exe\\Drives";

/// QsCrypt's emblem on the drive letter of a mounted vault, in Explorer
/// (per user, no administrator rights). Set before mounting, removed after.
pub fn drive_icon(letter: char, set: bool) {
    let path = format!("{DRIVES}\\{letter}\\DefaultIcon");
    if set {
        if let (Ok(exe), Some(k)) = (std::env::current_exe(), create_key(&path)) {
            set_string(&k, None, &format!("\"{}\",0", exe.to_string_lossy()));
        }
    } else {
        let p = wide(&path);
        // SAFETY: a valid string; only our DefaultIcon key goes.
        unsafe { RegDeleteTreeW(HKCU, p.as_ptr()) };
    }
}

/// Icons left behind when QsCrypt did not close normally.
pub fn clear_drive_icons() {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default();
    for l in 'A'..='Z' {
        let ours = open_key(&format!("{DRIVES}\\{l}\\DefaultIcon"), KEY_READ).and_then(|k| get_default(&k)).is_some_and(|v| {
            let v = v.to_lowercase();
            (!exe.is_empty() && v.contains(&exe)) || v.contains("qscrypt")
        });
        if ours {
            drive_icon(l, false);
        }
    }
}
