//! Open vaults as drive letters, like VeraCrypt, through Dokany.
//!
//! Dokany (LGPL: dokan2.dll and its driver) is installed once per computer.
//! QsCrypt loads it at run time from System32, so it starts and works
//! without it (the in-app browser) and offers "mount" only where it exists.
//!
//! Every file operation of Windows becomes a call on the vault's own file
//! system (FAT, exFAT or NTFS of the engine), under the same vault lock as
//! the in-app browser. Reads go straight to the vault. Writes go to a
//! per-file spool: in memory for small files, otherwise a temporary file
//! encrypted with AES-256-CTR under a key that exists only in memory
//! (Windows deletes it when closed). The spool goes back into the vault
//! when the program flushes or closes the file, so nothing unencrypted
//! ever reaches a disk.
//!
//! Long callbacks (a big file going back into the vault, or waiting while
//! the app imports into the same vault) tell Dokany they are alive, since
//! Dokany unmounts a drive whose requests time out.
//!
//! Structures follow dokan.h of Dokany 2.x (minimum version 2.0.0).

#![allow(clippy::missing_safety_doc)]

use qscrypt_core::crypto::{ctr_xor, BlockCipher, CipherKind};
use qscrypt_core::fs::{DirEntry, FileSystem};
use qscrypt_core::util::{wipe, xor_into};
use qscrypt_core::Error;
use serde::Serialize;
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{Duration, Instant};

type Ntstatus = i32;
type DokanHandle = isize;

const fn nt(v: u32) -> Ntstatus {
    v as i32
}

const STATUS_SUCCESS: Ntstatus = 0;
const STATUS_INVALID_PARAMETER: Ntstatus = nt(0xC000_000D);
const STATUS_ACCESS_DENIED: Ntstatus = nt(0xC000_0022);
const STATUS_OBJECT_NAME_INVALID: Ntstatus = nt(0xC000_0033);
const STATUS_OBJECT_NAME_NOT_FOUND: Ntstatus = nt(0xC000_0034);
const STATUS_OBJECT_NAME_COLLISION: Ntstatus = nt(0xC000_0035);
const STATUS_OBJECT_PATH_NOT_FOUND: Ntstatus = nt(0xC000_003A);
const STATUS_DISK_FULL: Ntstatus = nt(0xC000_007F);
const STATUS_MEDIA_WRITE_PROTECTED: Ntstatus = nt(0xC000_00A2);
const STATUS_FILE_IS_A_DIRECTORY: Ntstatus = nt(0xC000_00BA);
const STATUS_INTERNAL_ERROR: Ntstatus = nt(0xC000_00E5);
const STATUS_DIRECTORY_NOT_EMPTY: Ntstatus = nt(0xC000_0101);
const STATUS_NOT_A_DIRECTORY: Ntstatus = nt(0xC000_0103);
const STATUS_CANNOT_DELETE: Ntstatus = nt(0xC000_0121);
const STATUS_IO_DEVICE_ERROR: Ntstatus = nt(0xC000_0185);
const STATUS_FILE_TOO_LARGE: Ntstatus = nt(0xC000_0904);

const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_SUPERSEDE: u32 = 0;
const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OPEN_IF: u32 = 3;
const FILE_OVERWRITE: u32 = 4;
const FILE_OVERWRITE_IF: u32 = 5;
/// FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL
const WRITE_ACCESS: u32 = 0x2 | 0x4 | 0x4000_0000 | 0x1000_0000;

const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;

const DOKAN_OPTION_WRITE_PROTECT: u32 = 1 << 3;
const DOKAN_OPTION_REMOVABLE: u32 = 1 << 5;

/// Milliseconds Dokany waits for one request; long ones extend it.
const TIMEOUT_MS: u32 = 120_000;
/// Spools larger than this move from memory to an encrypted temporary file.
const MEM_SPOOL: u64 = 64 << 20;
/// Bytes of a vault kept free by the "disk full" check (cluster rounding).
const SPACE_MARGIN: u64 = 1 << 20;

#[repr(C)]
struct DokanOptions {
    version: u16,
    single_thread: u8,
    options: u32,
    global_context: u64,
    mount_point: *const u16,
    unc_name: *const u16,
    timeout: u32,
    allocation_unit_size: u32,
    sector_size: u32,
    volume_security_descriptor_length: u32,
    volume_security_descriptor: [u8; 16 * 1024],
}

#[repr(C)]
pub struct DokanFileInfo {
    context: u64,
    dokan_context: u64,
    dokan_options: *mut DokanOptions,
    processing_context: *mut c_void,
    process_id: u32,
    is_directory: u8,
    delete_pending: u8,
    paging_io: u8,
    synchronous_io: u8,
    nocache: u8,
    write_to_end_of_file: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
pub struct Win32FindDataW {
    attributes: u32,
    creation: FileTime,
    access: FileTime,
    write: FileTime,
    size_high: u32,
    size_low: u32,
    reserved0: u32,
    reserved1: u32,
    name: [u16; 260],
    alt_name: [u16; 14],
}

#[repr(C)]
pub struct ByHandleFileInformation {
    attributes: u32,
    creation: FileTime,
    access: FileTime,
    write: FileTime,
    volume_serial: u32,
    size_high: u32,
    size_low: u32,
    links: u32,
    index_high: u32,
    index_low: u32,
}

type FillFindData = unsafe extern "system" fn(*mut Win32FindDataW, *mut DokanFileInfo) -> i32;
type Info = *mut DokanFileInfo;
type Name = *const u16;

#[repr(C)]
struct DokanOperations {
    zw_create_file: Option<unsafe extern "system" fn(Name, *mut c_void, u32, u32, u32, u32, u32, Info) -> Ntstatus>,
    cleanup: Option<unsafe extern "system" fn(Name, Info)>,
    close_file: Option<unsafe extern "system" fn(Name, Info)>,
    read_file: Option<unsafe extern "system" fn(Name, *mut c_void, u32, *mut u32, i64, Info) -> Ntstatus>,
    write_file: Option<unsafe extern "system" fn(Name, *const c_void, u32, *mut u32, i64, Info) -> Ntstatus>,
    flush_file_buffers: Option<unsafe extern "system" fn(Name, Info) -> Ntstatus>,
    get_file_information: Option<unsafe extern "system" fn(Name, *mut ByHandleFileInformation, Info) -> Ntstatus>,
    find_files: Option<unsafe extern "system" fn(Name, FillFindData, Info) -> Ntstatus>,
    find_files_with_pattern: Option<unsafe extern "system" fn(Name, Name, FillFindData, Info) -> Ntstatus>,
    set_file_attributes: Option<unsafe extern "system" fn(Name, u32, Info) -> Ntstatus>,
    set_file_time: Option<unsafe extern "system" fn(Name, *const FileTime, *const FileTime, *const FileTime, Info) -> Ntstatus>,
    delete_file: Option<unsafe extern "system" fn(Name, Info) -> Ntstatus>,
    delete_directory: Option<unsafe extern "system" fn(Name, Info) -> Ntstatus>,
    move_file: Option<unsafe extern "system" fn(Name, Name, i32, Info) -> Ntstatus>,
    set_end_of_file: Option<unsafe extern "system" fn(Name, i64, Info) -> Ntstatus>,
    set_allocation_size: Option<unsafe extern "system" fn(Name, i64, Info) -> Ntstatus>,
    lock_file: Option<unsafe extern "system" fn(Name, i64, i64, Info) -> Ntstatus>,
    unlock_file: Option<unsafe extern "system" fn(Name, i64, i64, Info) -> Ntstatus>,
    get_disk_free_space: Option<unsafe extern "system" fn(*mut u64, *mut u64, *mut u64, Info) -> Ntstatus>,
    get_volume_information: Option<unsafe extern "system" fn(*mut u16, u32, *mut u32, *mut u32, *mut u32, *mut u16, u32, Info) -> Ntstatus>,
    mounted: Option<unsafe extern "system" fn(Name, Info) -> Ntstatus>,
    unmounted: Option<unsafe extern "system" fn(Info) -> Ntstatus>,
    get_file_security: Option<unsafe extern "system" fn(Name, *mut u32, *mut c_void, u32, *mut u32, Info) -> Ntstatus>,
    set_file_security: Option<unsafe extern "system" fn(Name, *mut u32, *mut c_void, u32, Info) -> Ntstatus>,
    find_streams: Option<unsafe extern "system" fn(Name, *mut c_void, *mut c_void, Info) -> Ntstatus>,
}

// ---------------------------------------------------------------- dokan2.dll

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: isize, flags: u32) -> isize;
    fn GetProcAddress(module: isize, name: *const u8) -> *mut c_void;
    fn GetLogicalDrives() -> u32;
}

/// LOAD_LIBRARY_SEARCH_SYSTEM32: never a dokan2.dll planted beside a portable exe.
const SEARCH_SYSTEM32: u32 = 0x0000_0800;

struct Api {
    init: unsafe extern "system" fn(),
    shutdown: unsafe extern "system" fn(),
    create: unsafe extern "system" fn(*mut DokanOptions, *mut DokanOperations, *mut DokanHandle) -> i32,
    close_handle: unsafe extern "system" fn(DokanHandle),
    reset_timeout: unsafe extern "system" fn(u32, Info) -> i32,
    version: unsafe extern "system" fn() -> u32,
    driver_version: unsafe extern "system" fn() -> u32,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    static INIT: std::sync::Once = std::sync::Once::new();
    let a = API
        .get_or_init(|| {
            let name = wide("dokan2.dll");
            // SAFETY: a valid wide string; the module stays loaded for the process.
            let m = unsafe { LoadLibraryExW(name.as_ptr(), 0, SEARCH_SYSTEM32) };
            if m == 0 {
                return None;
            }
            // SAFETY: NUL-terminated names; each pointer is cast to the
            // signature dokan.h declares for it.
            unsafe {
                let f = |n: &[u8]| -> Option<*mut c_void> {
                    let p = GetProcAddress(m, n.as_ptr());
                    (!p.is_null()).then_some(p)
                };
                use std::mem::transmute as t;
                Some(Api {
                    init: t::<*mut c_void, unsafe extern "system" fn()>(f(b"DokanInit\0")?),
                    shutdown: t::<*mut c_void, unsafe extern "system" fn()>(f(b"DokanShutdown\0")?),
                    create: t::<*mut c_void, unsafe extern "system" fn(*mut DokanOptions, *mut DokanOperations, *mut DokanHandle) -> i32>(f(b"DokanCreateFileSystem\0")?),
                    close_handle: t::<*mut c_void, unsafe extern "system" fn(DokanHandle)>(f(b"DokanCloseHandle\0")?),
                    reset_timeout: t::<*mut c_void, unsafe extern "system" fn(u32, Info) -> i32>(f(b"DokanResetTimeout\0")?),
                    version: t::<*mut c_void, unsafe extern "system" fn() -> u32>(f(b"DokanVersion\0")?),
                    driver_version: t::<*mut c_void, unsafe extern "system" fn() -> u32>(f(b"DokanDriverVersion\0")?),
                })
            }
        })
        .as_ref()?;
    // SAFETY: DokanInit once, before the first mount.
    INIT.call_once(|| {
        unsafe { (a.init)() };
        let _ = INITIALIZED.set(());
    });
    Some(a)
}

/// Set once DokanInit ran, so exit shuts Dokany down only if it was started.
static INITIALIZED: OnceLock<()> = OnceLock::new();

/// Tells Dokany a long request is still being served.
struct Beat {
    info: Info,
    last: Cell<Instant>,
}

impl Beat {
    fn new(info: Info) -> Beat {
        Beat { info, last: Cell::new(Instant::now()) }
    }

    fn none() -> Beat {
        Beat::new(null_mut())
    }

    fn tick(&self) {
        if self.info.is_null() || self.last.get().elapsed() < Duration::from_secs(4) {
            return;
        }
        if let Some(a) = api() {
            // SAFETY: the DOKAN_FILE_INFO of the request being served.
            unsafe { (a.reset_timeout)(TIMEOUT_MS, self.info) };
        }
        self.last.set(Instant::now());
    }
}

/// A lock taken while telling Dokany we are alive.
fn lock<'a, T>(m: &'a Mutex<T>, beat: &Beat) -> MutexGuard<'a, T> {
    loop {
        match m.try_lock() {
            Ok(g) => return g,
            Err(TryLockError::Poisoned(p)) => return p.into_inner(),
            Err(TryLockError::WouldBlock) => {
                beat.tick();
                std::thread::sleep(Duration::from_millis(4));
            }
        }
    }
}

// ---------------------------------------------------------------- spools

fn write_all_at(file: &File, mut data: &[u8], mut off: u64) -> io::Result<()> {
    while !data.is_empty() {
        let n = file.seek_write(data, off)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[n..];
        off += n as u64;
    }
    Ok(())
}

enum Store {
    Mem(Vec<u8>),
    /// An encrypted temporary file: `phys` bytes of it are written; the rest
    /// up to the spool's length reads as zeros.
    Disk { file: File, cipher: Box<dyn BlockCipher>, prefix: [u8; 8], phys: u64 },
}

/// The new content of a file, until it goes back into the vault.
struct Spool {
    store: Store,
    len: u64,
}

impl Spool {
    fn empty() -> Spool {
        Spool { store: Store::Mem(Vec::new()), len: 0 }
    }

    /// AES-CTR keystream at byte `off`, XORed into `data`.
    fn xor(cipher: &dyn BlockCipher, prefix: &[u8; 8], off: u64, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        let start = off / 16 * 16;
        let skip = (off - start) as usize;
        let mut ks = vec![0u8; skip + data.len()];
        ctr_xor(cipher, prefix, start / 16, &mut ks);
        xor_into(data, &ks[skip..]);
    }

    fn random<const N: usize>() -> io::Result<[u8; N]> {
        qscrypt_ffi::random_bytes(N).and_then(|v| v.try_into().ok()).ok_or_else(|| io::Error::other("no randomness"))
    }

    fn to_disk(&mut self) -> io::Result<()> {
        let Store::Mem(data) = &mut self.store else {
            return Ok(());
        };
        let mut key: [u8; 32] = Self::random()?;
        let prefix: [u8; 8] = Self::random()?;
        let cipher = qscrypt_ffi::backend().cipher(CipherKind::Aes, &key).map_err(|e| io::Error::other(e.to_string()));
        wipe(&mut key);
        let cipher = cipher?;
        let dir = crate::app::dir().join("spool");
        std::fs::create_dir_all(&dir)?;
        let name: String = Self::random::<8>()?.iter().map(|b| format!("{b:02x}")).collect();
        // FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE: gone when
        // closed, even if QsCrypt dies.
        let file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).attributes(0x100).custom_flags(0x0400_0000).open(dir.join(format!("{name}.spool")))?;
        let mut off = 0u64;
        for chunk in data.chunks(1 << 20) {
            let mut c = chunk.to_vec();
            Self::xor(&*cipher, &prefix, off, &mut c);
            write_all_at(&file, &c, off)?;
            off += c.len() as u64;
        }
        wipe(data);
        self.store = Store::Disk { file, cipher, prefix, phys: off };
        Ok(())
    }

    fn read(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        if off >= self.len {
            return Ok(0);
        }
        let n = ((self.len - off) as usize).min(buf.len());
        match &self.store {
            Store::Mem(d) => buf[..n].copy_from_slice(&d[off as usize..off as usize + n]),
            Store::Disk { file, cipher, prefix, phys } => {
                let have = if off < *phys { ((*phys - off) as usize).min(n) } else { 0 };
                let mut done = 0;
                while done < have {
                    let r = file.seek_read(&mut buf[done..have], off + done as u64)?;
                    if r == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    done += r;
                }
                Self::xor(&**cipher, prefix, off, &mut buf[..have]);
                buf[have..n].fill(0);
            }
        }
        Ok(n)
    }

    fn write(&mut self, off: u64, data: &[u8]) -> io::Result<()> {
        let end = off + data.len() as u64;
        if end > MEM_SPOOL {
            self.to_disk()?;
        }
        match &mut self.store {
            Store::Mem(d) => {
                if d.len() < end as usize {
                    d.resize(end as usize, 0);
                }
                d[off as usize..end as usize].copy_from_slice(data);
            }
            Store::Disk { file, cipher, prefix, phys } => {
                // Encrypted zeros for a gap, so it reads back as zeros.
                while *phys < off {
                    let n = ((off - *phys) as usize).min(1 << 20);
                    let mut z = vec![0u8; n];
                    Self::xor(&**cipher, prefix, *phys, &mut z);
                    write_all_at(file, &z, *phys)?;
                    *phys += n as u64;
                }
                let mut c = data.to_vec();
                Self::xor(&**cipher, prefix, off, &mut c);
                write_all_at(file, &c, off)?;
                *phys = (*phys).max(end);
            }
        }
        self.len = self.len.max(end);
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        if len > MEM_SPOOL {
            self.to_disk()?;
        }
        match &mut self.store {
            Store::Mem(d) => {
                if len as usize > d.len() {
                    d.resize(len as usize, 0);
                } else {
                    wipe(&mut d[len as usize..]);
                    d.truncate(len as usize);
                }
            }
            Store::Disk { file, phys, .. } => {
                if *phys > len {
                    file.set_len(len)?;
                    *phys = len;
                }
            }
        }
        self.len = len;
        Ok(())
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        if let Store::Mem(d) = &mut self.store {
            wipe(d);
        }
    }
}

/// Streams a spool into `write_file`.
struct SpoolReader<'a> {
    spool: &'a Spool,
    pos: u64,
}

impl Read for SpoolReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.spool.read(self.pos, buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

// ---------------------------------------------------------------- a mounted vault

/// A file open in Windows, shared by all handles on it.
struct OpenFile {
    /// Its path in the vault now (follows renames).
    path: String,
    refs: usize,
    spool: Option<Spool>,
    dirty: bool,
    /// Its size in the vault when the spool was made (free space check).
    base: u64,
    deleted: bool,
}

type Shared = Arc<Mutex<OpenFile>>;

/// What `DOKAN_FILE_INFO.Context` points to.
struct HandleState {
    file: Option<Shared>,
    write: bool,
}

struct MountCtx {
    vault: i64,
    read_only: bool,
    serial: u32,
    label: String,
    kind: String,
    max_file: u64,
    files: Mutex<HashMap<String, Shared>>,
    /// (when, total, free): Explorer asks for free space very often.
    space: Mutex<Option<(Instant, u64, u64)>>,
}

struct Mount {
    dokan: DokanHandle,
    letter: char,
    ctx: Arc<MountCtx>,
    _mount_point: Vec<u16>,
    _options: Box<DokanOptions>,
    _operations: Box<DokanOperations>,
}

// SAFETY: the raw pointers in the boxed options point only at data this
// struct owns (the mount point, the context), which lives as long as it.
unsafe impl Send for Mount {}

fn mounts() -> &'static Mutex<HashMap<i64, Mount>> {
    static M: OnceLock<Mutex<HashMap<i64, Mount>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

type Notify = Box<dyn Fn(&str, &str) + Send + Sync>;
static NOTIFY: OnceLock<Notify> = OnceLock::new();

/// Where the mount reports what Windows could not be told: a file that did
/// not go back into its vault, a drive Windows removed by itself.
pub fn set_notifier(f: impl Fn(&str, &str) + Send + Sync + 'static) {
    let _ = NOTIFY.set(Box::new(f));
}

fn notify(kind: &str, detail: &str) {
    if let Some(f) = NOTIFY.get() {
        f(kind, detail);
    }
}

fn key(path: &str) -> String {
    path.to_lowercase()
}

fn path_of(name: Name) -> String {
    if name.is_null() {
        return "/".into();
    }
    // SAFETY: Dokan passes a NUL-terminated wide string.
    let s = unsafe {
        let mut n = 0;
        while *name.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(name, n))
    };
    let p = s.replace('\\', "/");
    let p = p.trim_end_matches('/');
    if p.is_empty() {
        "/".into()
    } else if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    }
}

fn split(path: &str) -> (String, String) {
    match path.rfind('/') {
        Some(0) => ("/".into(), path[1..].into()),
        Some(i) => (path[..i].into(), path[i + 1..].into()),
        None => ("/".into(), path.into()),
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn status(e: &Error) -> Ntstatus {
    match e.code() {
        "not_found" => STATUS_OBJECT_NAME_NOT_FOUND,
        "exists" => STATUS_OBJECT_NAME_COLLISION,
        "read_only" | "hidden_protected" => STATUS_MEDIA_WRITE_PROTECTED,
        "no_space" => STATUS_DISK_FULL,
        "invalid_name" => STATUS_OBJECT_NAME_INVALID,
        "not_a_directory" => STATUS_NOT_A_DIRECTORY,
        "is_a_directory" => STATUS_FILE_IS_A_DIRECTORY,
        "invalid_argument" | "unsupported" => STATUS_ACCESS_DENIED,
        _ => STATUS_IO_DEVICE_ERROR,
    }
}

unsafe fn ctx<'a>(info: Info) -> &'a MountCtx {
    &*((*(*info).dokan_options).global_context as *const MountCtx)
}

unsafe fn state<'a>(info: Info) -> Option<&'a HandleState> {
    ((*info).context as *const HandleState).as_ref()
}

fn guard(f: impl FnOnce() -> Ntstatus) -> Ntstatus {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(STATUS_INTERNAL_ERROR)
}

fn filetime(unix: i64) -> FileTime {
    let t = ((unix.max(0) as u64) + 11_644_473_600) * 10_000_000;
    FileTime { low: t as u32, high: (t >> 32) as u32 }
}

/// FNV-1a: a stable file index per path.
fn hash(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

impl MountCtx {
    fn read<T>(&self, beat: &Beat, f: impl FnOnce(&mut dyn FileSystem) -> Result<T, Error>) -> Result<T, Error> {
        qscrypt_ffi::with_fs_waiting(self.vault, &mut || beat.tick(), f)
    }

    fn change<T>(&self, paths: &[&str], beat: &Beat, f: impl FnOnce(&mut dyn FileSystem) -> Result<T, Error>) -> Result<T, Error> {
        let r = qscrypt_ffi::change_fs_waiting(self.vault, paths, &mut || beat.tick(), f);
        *self.space.lock().unwrap_or_else(|e| e.into_inner()) = None;
        r
    }

    fn stat(&self, path: &str, beat: &Beat) -> Result<DirEntry, Error> {
        if path == "/" {
            return Ok(DirEntry { name: String::new(), is_dir: true, size: 0, modified: 0 });
        }
        self.read(beat, |fs| fs.stat(path))
    }

    /// (total, free), at most two seconds old.
    fn space(&self, beat: &Beat) -> Result<(u64, u64), Error> {
        if let Some((t, total, free)) = *self.space.lock().unwrap_or_else(|e| e.into_inner()) {
            if t.elapsed() < Duration::from_secs(2) {
                return Ok((total, free));
            }
        }
        let (total, free) = self.read(beat, |fs| Ok((fs.total_bytes(), fs.free_bytes()?)))?;
        *self.space.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), total, free));
        Ok((total, free))
    }

    fn open_file(&self, path: &str, beat: &Beat) -> Shared {
        let mut map = lock(&self.files, beat);
        map.entry(key(path))
            .or_insert_with(|| Arc::new(Mutex::new(OpenFile { path: path.to_string(), refs: 0, spool: None, dirty: false, base: 0, deleted: false })))
            .clone()
    }

    /// Writes a spool back into the vault.
    fn commit(&self, of: &mut OpenFile, beat: &Beat) -> Ntstatus {
        if !of.dirty || of.deleted {
            return STATUS_SUCCESS;
        }
        let Some(spool) = &of.spool else {
            of.dirty = false;
            return STATUS_SUCCESS;
        };
        let len = spool.len;
        let path = of.path.clone();
        let r = self.change(&[&path], beat, |fs| {
            let mut rd = SpoolReader { spool, pos: 0 };
            fs.write_file(&path, &mut rd, len, true, &mut |_| {
                beat.tick();
                true
            })
        });
        match r {
            Ok(()) => {
                of.dirty = false;
                of.base = len;
                STATUS_SUCCESS
            }
            Err(e) => {
                notify("write_failed", &format!("{}|{}|{}", self.vault, path, e.code()));
                status(&e)
            }
        }
    }

    /// The spool of an open file, filled from the vault the first time a
    /// program writes into an existing file.
    fn ensure_spool(&self, of: &mut OpenFile, beat: &Beat) -> Result<(), Ntstatus> {
        if of.spool.is_some() {
            return Ok(());
        }
        let size = self.stat(&of.path, beat).map(|e| e.size).unwrap_or(0);
        let mut s = Spool::empty();
        if size > MEM_SPOOL {
            s.to_disk().map_err(|_| STATUS_IO_DEVICE_ERROR)?;
        }
        let mut buf = vec![0u8; 1 << 20];
        let mut off = 0u64;
        let path = of.path.clone();
        while off < size {
            let want = ((size - off) as usize).min(buf.len());
            let n = self.read(beat, |fs| fs.read_range(&path, off, &mut buf[..want])).map_err(|e| status(&e))?;
            if n == 0 {
                break;
            }
            s.write(off, &buf[..n]).map_err(|_| STATUS_DISK_FULL)?;
            off += n as u64;
            beat.tick();
        }
        wipe(&mut buf);
        of.base = size;
        of.spool = Some(s);
        Ok(())
    }

    fn not_found(&self, path: &str, beat: &Beat) -> Ntstatus {
        let (parent, _) = split(path);
        if self.stat(&parent, beat).is_ok() {
            STATUS_OBJECT_NAME_NOT_FOUND
        } else {
            STATUS_OBJECT_PATH_NOT_FOUND
        }
    }

    /// Open files under `path` (itself or inside it) follow it to `to`.
    fn renamed(&self, from: &str, to: &str, beat: &Beat) {
        let fk = key(from);
        let prefix = format!("{fk}/");
        let mut map = lock(&self.files, beat);
        let moved: Vec<String> = map.keys().filter(|k| **k == fk || k.starts_with(&prefix)).cloned().collect();
        for k in moved {
            if let Some(f) = map.remove(&k) {
                let new_path = {
                    let mut of = lock(&f, beat);
                    of.path = format!("{to}{}", &of.path[from.len().min(of.path.len())..]);
                    of.path.clone()
                };
                map.insert(key(&new_path), f);
            }
        }
    }

    /// A file replaced by another: its handles must not write it back.
    fn forget(&self, path: &str, beat: &Beat) {
        let mut map = lock(&self.files, beat);
        if let Some(f) = map.remove(&key(path)) {
            let mut of = lock(&f, beat);
            of.deleted = true;
            of.dirty = false;
            of.spool = None;
        }
    }
}

// ---------------------------------------------------------------- Dokan callbacks

unsafe extern "system" fn zw_create_file(name: Name, _sec: *mut c_void, access: u32, _attrs: u32, _share: u32, disposition: u32, options: u32, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        let beat = Beat::new(info);
        let path = path_of(name);
        let wants_write = access & WRITE_ACCESS != 0 || matches!(disposition, FILE_SUPERSEDE | FILE_CREATE | FILE_OVERWRITE | FILE_OVERWRITE_IF);
        let found = c.stat(&path, &beat);
        let exists = found.is_ok();
        let is_dir = found.as_ref().map(|e| e.is_dir).unwrap_or(false);
        let dir_handle = |info: Info| {
            (*info).is_directory = 1;
            (*info).context = Box::into_raw(Box::new(HandleState { file: None, write: false })) as u64;
            STATUS_SUCCESS
        };

        if exists && is_dir {
            if options & FILE_NON_DIRECTORY_FILE != 0 {
                return STATUS_FILE_IS_A_DIRECTORY;
            }
            if disposition == FILE_CREATE {
                return STATUS_OBJECT_NAME_COLLISION;
            }
            return dir_handle(info);
        }
        if options & FILE_DIRECTORY_FILE != 0 {
            if exists {
                return STATUS_NOT_A_DIRECTORY;
            }
            if !matches!(disposition, FILE_CREATE | FILE_OPEN_IF) {
                return c.not_found(&path, &beat);
            }
            if c.read_only {
                return STATUS_MEDIA_WRITE_PROTECTED;
            }
            if let Err(e) = c.change(&[&path], &beat, |fs| fs.mkdir(&path)) {
                return if e.code() == "not_found" { STATUS_OBJECT_PATH_NOT_FOUND } else { status(&e) };
            }
            return dir_handle(info);
        }
        if wants_write && c.read_only {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        let mut result = STATUS_SUCCESS;
        let mut truncate = false;
        if exists {
            match disposition {
                FILE_CREATE => return STATUS_OBJECT_NAME_COLLISION,
                FILE_OPEN => {}
                FILE_OPEN_IF => result = STATUS_OBJECT_NAME_COLLISION,
                FILE_OVERWRITE => truncate = true,
                FILE_OVERWRITE_IF | FILE_SUPERSEDE => {
                    truncate = true;
                    result = STATUS_OBJECT_NAME_COLLISION;
                }
                _ => return STATUS_INVALID_PARAMETER,
            }
            if wants_write && qscrypt_ffi::check_writable(c.vault, &path, &mut || beat.tick()).is_err() {
                return STATUS_ACCESS_DENIED;
            }
        } else {
            match disposition {
                FILE_OPEN | FILE_OVERWRITE => return c.not_found(&path, &beat),
                FILE_CREATE | FILE_OPEN_IF | FILE_OVERWRITE_IF | FILE_SUPERSEDE => {
                    if c.read_only {
                        return STATUS_MEDIA_WRITE_PROTECTED;
                    }
                    let empty: &[u8] = &[];
                    if let Err(e) = c.change(&[&path], &beat, |fs| fs.write_file(&path, &mut &*empty, 0, false, &mut |_| true)) {
                        return if e.code() == "not_found" { STATUS_OBJECT_PATH_NOT_FOUND } else { status(&e) };
                    }
                }
                _ => return STATUS_INVALID_PARAMETER,
            }
        }
        let shared = c.open_file(&path, &beat);
        {
            let mut of = lock(&shared, &beat);
            of.refs += 1;
            if truncate {
                of.spool = Some(Spool::empty());
                of.dirty = true;
                of.base = found.as_ref().map(|e| e.size).unwrap_or(0);
            }
        }
        (*info).is_directory = 0;
        (*info).context = Box::into_raw(Box::new(HandleState { file: Some(shared), write: wants_write })) as u64;
        result
    })
}

unsafe extern "system" fn cleanup(name: Name, info: Info) {
    guard(|| {
        let c = ctx(info);
        let beat = Beat::new(info);
        let Some(h) = state(info) else {
            return STATUS_SUCCESS;
        };
        if (*info).delete_pending != 0 {
            let path = match &h.file {
                Some(f) => {
                    let mut of = lock(f, &beat);
                    of.spool = None;
                    of.dirty = false;
                    of.deleted = true;
                    of.path.clone()
                }
                None => path_of(name),
            };
            if path != "/" {
                let _ = c.change(&[&path], &beat, |fs| fs.remove(&path));
            }
            if let Some(f) = &h.file {
                let mut map = lock(&c.files, &beat);
                if map.get(&key(&path)).is_some_and(|x| Arc::ptr_eq(x, f)) {
                    map.remove(&key(&path));
                }
            }
            return STATUS_SUCCESS;
        }
        if h.write {
            if let Some(f) = &h.file {
                let mut of = lock(f, &beat);
                c.commit(&mut of, &beat);
            }
        }
        STATUS_SUCCESS
    });
}

unsafe extern "system" fn close_file(_name: Name, info: Info) {
    guard(|| {
        let c = ctx(info);
        let p = (*info).context as *mut HandleState;
        if p.is_null() {
            return STATUS_SUCCESS;
        }
        (*info).context = 0;
        // SAFETY: made by Box::into_raw in zw_create_file; CloseFile comes once.
        let h = Box::from_raw(p);
        let Some(f) = h.file else {
            return STATUS_SUCCESS;
        };
        let beat = Beat::new(info);
        let k = {
            let mut of = lock(&f, &beat);
            of.refs = of.refs.saturating_sub(1);
            if of.refs > 0 {
                return STATUS_SUCCESS;
            }
            c.commit(&mut of, &beat);
            // Frees the memory, or deletes the temporary file.
            of.spool = None;
            of.dirty = false;
            key(&of.path)
        };
        let mut map = lock(&c.files, &beat);
        if map.get(&k).is_some_and(|x| Arc::ptr_eq(x, &f)) && lock(&f, &beat).refs == 0 {
            map.remove(&k);
        }
        STATUS_SUCCESS
    });
}

unsafe extern "system" fn read_file(name: Name, buffer: *mut c_void, len: u32, read: *mut u32, offset: i64, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        let beat = Beat::new(info);
        let buf = std::slice::from_raw_parts_mut(buffer as *mut u8, len as usize);
        let off = offset.max(0) as u64;
        let mut path = path_of(name);
        if let Some(f) = state(info).and_then(|h| h.file.as_ref()) {
            let of = lock(f, &beat);
            if let Some(sp) = &of.spool {
                return match sp.read(off, buf) {
                    Ok(n) => {
                        *read = n as u32;
                        STATUS_SUCCESS
                    }
                    Err(_) => STATUS_IO_DEVICE_ERROR,
                };
            }
            path = of.path.clone();
        }
        let mut done = 0usize;
        while done < buf.len() {
            match c.read(&beat, |fs| fs.read_range(&path, off + done as u64, &mut buf[done..])) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) => {
                    if done == 0 {
                        return status(&e);
                    }
                    break;
                }
            }
        }
        *read = done as u32;
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn write_file(_name: Name, buffer: *const c_void, len: u32, written: *mut u32, offset: i64, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        if c.read_only {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        let Some(f) = state(info).and_then(|h| h.file.as_ref()) else {
            return STATUS_ACCESS_DENIED;
        };
        let beat = Beat::new(info);
        let mut data = std::slice::from_raw_parts(buffer as *const u8, len as usize);
        let mut g = lock(f, &beat);
        let of: &mut OpenFile = &mut g;
        if of.deleted {
            return STATUS_ACCESS_DENIED;
        }
        if let Err(st) = c.ensure_spool(of, &beat) {
            return st;
        }
        let base = of.base;
        let Some(spool) = of.spool.as_mut() else {
            return STATUS_INTERNAL_ERROR;
        };
        let off = if (*info).write_to_end_of_file != 0 { spool.len } else { offset.max(0) as u64 };
        if (*info).paging_io != 0 {
            // Paging writes never extend a file.
            if off >= spool.len {
                *written = 0;
                return STATUS_SUCCESS;
            }
            let room = (spool.len - off) as usize;
            if data.len() > room {
                data = &data[..room];
            }
        }
        let end = off + data.len() as u64;
        if end > c.max_file {
            return STATUS_FILE_TOO_LARGE;
        }
        if end > spool.len {
            if let Ok((_, free)) = c.space(&beat) {
                if end.saturating_sub(base) + SPACE_MARGIN > free {
                    return STATUS_DISK_FULL;
                }
            }
        }
        if spool.write(off, data).is_err() {
            return STATUS_DISK_FULL;
        }
        of.dirty = true;
        *written = data.len() as u32;
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn flush_file_buffers(_name: Name, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        let beat = Beat::new(info);
        match state(info).and_then(|h| h.file.as_ref()) {
            Some(f) => {
                let mut of = lock(f, &beat);
                c.commit(&mut of, &beat)
            }
            None => STATUS_SUCCESS,
        }
    })
}

unsafe extern "system" fn get_file_information(name: Name, out: *mut ByHandleFileInformation, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        let beat = Beat::new(info);
        let mut path = path_of(name);
        let mut spool_len = None;
        if let Some(f) = state(info).and_then(|h| h.file.as_ref()) {
            let of = lock(f, &beat);
            spool_len = of.spool.as_ref().map(|s| s.len);
            path = of.path.clone();
        }
        let e = match c.stat(&path, &beat) {
            Ok(e) => e,
            Err(e) => return status(&e),
        };
        let size = if e.is_dir { 0 } else { spool_len.unwrap_or(e.size) };
        let t = filetime(e.modified);
        let h = hash(&key(&path));
        let mut attrs = if e.is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_ARCHIVE };
        if c.read_only && !e.is_dir {
            attrs |= FILE_ATTRIBUTE_READONLY;
        }
        *out = ByHandleFileInformation {
            attributes: attrs,
            creation: t,
            access: t,
            write: t,
            volume_serial: c.serial,
            size_high: (size >> 32) as u32,
            size_low: size as u32,
            links: 1,
            index_high: (h >> 32) as u32,
            index_low: h as u32,
        };
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn find_files(name: Name, fill: FillFindData, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        let beat = Beat::new(info);
        let path = path_of(name);
        let entries = match c.read(&beat, |fs| fs.list(&path)) {
            Ok(v) => v,
            Err(e) => return status(&e),
        };
        // Sizes of files being written right now (never waiting on one).
        let open: HashMap<String, u64> = {
            let map = lock(&c.files, &beat);
            map.iter().filter_map(|(k, f)| f.try_lock().ok().and_then(|of| of.spool.as_ref().map(|s| (k.clone(), s.len)))).collect()
        };
        for e in entries {
            let size = if e.is_dir { 0 } else { open.get(&key(&join(&path, &e.name))).copied().unwrap_or(e.size) };
            let t = filetime(e.modified);
            let attributes = if e.is_dir {
                FILE_ATTRIBUTE_DIRECTORY
            } else if c.read_only {
                FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY
            } else {
                FILE_ATTRIBUTE_ARCHIVE
            };
            let mut d = Win32FindDataW {
                attributes,
                creation: t,
                access: t,
                write: t,
                size_high: (size >> 32) as u32,
                size_low: size as u32,
                reserved0: 0,
                reserved1: 0,
                name: [0; 260],
                alt_name: [0; 14],
            };
            for (i, u) in e.name.encode_utf16().take(259).enumerate() {
                d.name[i] = u;
            }
            fill(&mut d, info);
            beat.tick();
        }
        STATUS_SUCCESS
    })
}

unsafe extern "system" fn set_file_attributes(_name: Name, _attrs: u32, _info: Info) -> Ntstatus {
    STATUS_SUCCESS
}

unsafe extern "system" fn set_file_time(_name: Name, _c: *const FileTime, _a: *const FileTime, _w: *const FileTime, _info: Info) -> Ntstatus {
    STATUS_SUCCESS
}

unsafe extern "system" fn delete_file(name: Name, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        if c.read_only {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        let beat = Beat::new(info);
        let path = path_of(name);
        match c.stat(&path, &beat) {
            Ok(e) if e.is_dir => STATUS_ACCESS_DENIED,
            Ok(_) => {
                if qscrypt_ffi::check_writable(c.vault, &path, &mut || beat.tick()).is_err() {
                    STATUS_ACCESS_DENIED
                } else {
                    STATUS_SUCCESS
                }
            }
            Err(e) => status(&e),
        }
    })
}

unsafe extern "system" fn delete_directory(name: Name, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        if c.read_only {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        let path = path_of(name);
        if path == "/" {
            return STATUS_CANNOT_DELETE;
        }
        let beat = Beat::new(info);
        match c.read(&beat, |fs| fs.list(&path)) {
            Ok(v) if v.is_empty() => STATUS_SUCCESS,
            Ok(_) => STATUS_DIRECTORY_NOT_EMPTY,
            Err(e) => status(&e),
        }
    })
}

unsafe extern "system" fn move_file(name: Name, new_name: Name, replace: i32, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        if c.read_only {
            return STATUS_MEDIA_WRITE_PROTECTED;
        }
        let beat = Beat::new(info);
        let from = path_of(name);
        let to = path_of(new_name);
        if from == to {
            return STATUS_SUCCESS;
        }
        // Pending writes go in first, under the old name.
        if let Some(f) = state(info).and_then(|h| h.file.as_ref()) {
            let mut of = lock(f, &beat);
            let st = c.commit(&mut of, &beat);
            if st != STATUS_SUCCESS {
                return st;
            }
        }
        let same = key(&from) == key(&to);
        if !same {
            if let Ok(target) = c.stat(&to, &beat) {
                if replace == 0 {
                    return STATUS_OBJECT_NAME_COLLISION;
                }
                if target.is_dir {
                    return STATUS_ACCESS_DENIED;
                }
                if let Err(e) = c.change(&[&to], &beat, |fs| fs.remove(&to)) {
                    return status(&e);
                }
                c.forget(&to, &beat);
            }
        }
        let (from_dir, from_name) = split(&from);
        let (to_dir, to_name) = split(&to);
        let r = c.change(&[&from, &to], &beat, |fs| {
            if key(&from_dir) == key(&to_dir) {
                if same {
                    // Only the letter case changes: through a temporary name.
                    let tmp = format!("{from_name}.qs-rename");
                    fs.rename(&from, &tmp)?;
                    fs.rename(&join(&from_dir, &tmp), &to_name)
                } else {
                    fs.rename(&from, &to_name)
                }
            } else {
                fs.move_item(&from, &to_dir)?;
                if from_name != to_name {
                    fs.rename(&join(&to_dir, &from_name), &to_name)?;
                }
                Ok(())
            }
        });
        match r {
            Ok(()) => {
                c.renamed(&from, &to, &beat);
                STATUS_SUCCESS
            }
            Err(e) => status(&e),
        }
    })
}

unsafe fn resize(info: Info, size: i64, shrink_only: bool) -> Ntstatus {
    let c = ctx(info);
    if c.read_only {
        return STATUS_MEDIA_WRITE_PROTECTED;
    }
    let Some(f) = state(info).and_then(|h| h.file.as_ref()) else {
        return if shrink_only { STATUS_SUCCESS } else { STATUS_ACCESS_DENIED };
    };
    let beat = Beat::new(info);
    let size = size.max(0) as u64;
    let mut g = lock(f, &beat);
    let of: &mut OpenFile = &mut g;
    if of.deleted {
        return STATUS_SUCCESS;
    }
    let current = match &of.spool {
        Some(s) => s.len,
        None => c.stat(&of.path, &beat).map(|e| e.size).unwrap_or(0),
    };
    if size == current || (shrink_only && size > current) {
        return STATUS_SUCCESS;
    }
    if size > c.max_file {
        return STATUS_FILE_TOO_LARGE;
    }
    if let Err(st) = c.ensure_spool(of, &beat) {
        return st;
    }
    if size > current {
        if let Ok((_, free)) = c.space(&beat) {
            if size.saturating_sub(of.base) + SPACE_MARGIN > free {
                return STATUS_DISK_FULL;
            }
        }
    }
    match of.spool.as_mut().map(|s| s.set_len(size)) {
        Some(Ok(())) => {
            of.dirty = true;
            STATUS_SUCCESS
        }
        _ => STATUS_DISK_FULL,
    }
}

unsafe extern "system" fn set_end_of_file(_name: Name, offset: i64, info: Info) -> Ntstatus {
    guard(|| resize(info, offset, false))
}

unsafe extern "system" fn set_allocation_size(_name: Name, size: i64, info: Info) -> Ntstatus {
    // Only a smaller allocation changes the file; a larger one is a hint.
    guard(|| resize(info, size, true))
}

unsafe extern "system" fn get_disk_free_space(avail: *mut u64, total: *mut u64, free: *mut u64, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        let beat = Beat::new(info);
        match c.space(&beat) {
            Ok((t, f)) => {
                for (p, v) in [(avail, f), (total, t), (free, f)] {
                    if !p.is_null() {
                        *p = v;
                    }
                }
                STATUS_SUCCESS
            }
            Err(e) => status(&e),
        }
    })
}

unsafe fn copy_wide(dst: *mut u16, cap: u32, s: &str) {
    if dst.is_null() || cap == 0 {
        return;
    }
    let w: Vec<u16> = s.encode_utf16().take(cap as usize - 1).collect();
    std::ptr::copy_nonoverlapping(w.as_ptr(), dst, w.len());
    *dst.add(w.len()) = 0;
}

unsafe extern "system" fn get_volume_information(name_buf: *mut u16, name_size: u32, serial: *mut u32, max_comp: *mut u32, flags: *mut u32, fs_buf: *mut u16, fs_size: u32, info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        copy_wide(name_buf, name_size, if c.label.trim().is_empty() { "QsCrypt" } else { c.label.trim() });
        if !serial.is_null() {
            *serial = c.serial;
        }
        if !max_comp.is_null() {
            *max_comp = 255;
        }
        if !flags.is_null() {
            // FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK (| FILE_READ_ONLY_VOLUME)
            *flags = 0x2 | 0x4 | if c.read_only { 0x0008_0000 } else { 0 };
        }
        copy_wide(fs_buf, fs_size, &c.kind);
        STATUS_SUCCESS
    })
}

/// Windows removed the drive (Eject in Explorer): release it on our side.
unsafe extern "system" fn unmounted(info: Info) -> Ntstatus {
    guard(|| {
        let c = ctx(info);
        let vault = c.vault;
        let me = c as *const MountCtx as usize;
        std::thread::spawn(move || {
            // Only this mount: the vault may have been mounted again since.
            let ours = mounts().lock().unwrap_or_else(|e| e.into_inner()).get(&vault).is_some_and(|m| Arc::as_ptr(&m.ctx) as usize == me);
            if ours {
                unmount_handle(vault);
                notify("unmounted", &vault.to_string());
            }
        });
        STATUS_SUCCESS
    })
}

fn operations() -> DokanOperations {
    DokanOperations {
        zw_create_file: Some(zw_create_file),
        cleanup: Some(cleanup),
        close_file: Some(close_file),
        read_file: Some(read_file),
        write_file: Some(write_file),
        flush_file_buffers: Some(flush_file_buffers),
        get_file_information: Some(get_file_information),
        find_files: Some(find_files),
        // NULL: Dokany lists with find_files and matches the pattern itself.
        find_files_with_pattern: None,
        set_file_attributes: Some(set_file_attributes),
        set_file_time: Some(set_file_time),
        delete_file: Some(delete_file),
        delete_directory: Some(delete_directory),
        move_file: Some(move_file),
        set_end_of_file: Some(set_end_of_file),
        set_allocation_size: Some(set_allocation_size),
        lock_file: None,
        unlock_file: None,
        get_disk_free_space: Some(get_disk_free_space),
        get_volume_information: Some(get_volume_information),
        mounted: None,
        unmounted: Some(unmounted),
        get_file_security: None,
        set_file_security: None,
        find_streams: None,
    }
}

// ---------------------------------------------------------------- commands

fn free_letters() -> Vec<char> {
    // SAFETY: a plain query.
    let used = unsafe { GetLogicalDrives() };
    ('D'..='Z').rev().filter(|c| used & (1 << (*c as u32 - 'A' as u32)) == 0).collect()
}

#[derive(Serialize)]
pub struct MountStatus {
    available: bool,
    version: u32,
    driver: u32,
    letters: Vec<String>,
    /// Vault handle -> "E:".
    mounted: HashMap<String, String>,
}

/// Whether Dokany is installed, the free letters, and the vaults mounted now.
#[tauri::command]
pub fn mount_status() -> MountStatus {
    let a = api();
    let mounted = mounts().lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(h, m)| (h.to_string(), format!("{}:", m.letter))).collect();
    MountStatus {
        available: a.is_some(),
        // SAFETY: plain getters of the loaded library.
        version: a.map(|a| unsafe { (a.version)() }).unwrap_or(0),
        driver: a.map(|a| unsafe { (a.driver_version)() }).unwrap_or(0),
        letters: free_letters().into_iter().map(|c| format!("{c}:")).collect(),
        mounted,
    }
}

/// Mounts an open vault as a drive letter ("E:"); returns the letter.
#[tauri::command]
pub async fn mount_vault(handle: i64, letter: Option<String>, read_only: bool) -> Result<String, String> {
    crate::engine::blocking(move || mount(handle, letter, read_only)).await?
}

fn mount(handle: i64, letter: Option<String>, read_only: bool) -> Result<String, String> {
    let api = api().ok_or("dokany_missing")?;
    if let Some(m) = mounts().lock().unwrap_or_else(|e| e.into_inner()).get(&handle) {
        return Ok(format!("{}:", m.letter));
    }
    let (label, kind, vault_ro, max_file) = qscrypt_ffi::with_fs(handle, |fs| Ok((fs.label(), fs.kind().to_string(), fs.read_only(), fs.max_file_size()))).map_err(|e| e.code().to_string())?;
    let letter = match letter.and_then(|l| l.chars().next()).map(|c| c.to_ascii_uppercase()) {
        Some(c) if free_letters().contains(&c) => c,
        Some(_) => return Err("letter_taken".into()),
        None => *free_letters().first().ok_or("no_letter")?,
    };
    let ro = read_only || vault_ro;
    let serial = qscrypt_ffi::random_bytes(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0x5153_4352);
    let ctx = Arc::new(MountCtx { vault: handle, read_only: ro, serial, label, kind, max_file, files: Mutex::new(HashMap::new()), space: Mutex::new(None) });
    let mount_point = wide(&format!("{letter}:\\"));
    let mut options = Box::new(DokanOptions {
        version: 200,
        single_thread: 0,
        options: DOKAN_OPTION_REMOVABLE | if ro { DOKAN_OPTION_WRITE_PROTECT } else { 0 },
        global_context: Arc::as_ptr(&ctx) as u64,
        mount_point: mount_point.as_ptr(),
        unc_name: null(),
        timeout: TIMEOUT_MS,
        allocation_unit_size: 4096,
        sector_size: 512,
        volume_security_descriptor_length: 0,
        volume_security_descriptor: [0; 16 * 1024],
    });
    let mut operations = Box::new(operations());
    crate::win::drive_icon(letter, true);
    let mut dokan: DokanHandle = 0;
    // SAFETY: options, operations, the mount point and the context stay
    // alive in `Mount` until DokanCloseHandle has returned.
    let r = unsafe { (api.create)(&mut *options, &mut *operations, &mut dokan) };
    if r != 0 {
        crate::win::drive_icon(letter, false);
        return Err(match r {
            -2 | -6 => "letter_taken",
            -3 => "dokany_driver",
            -7 => "dokany_version",
            _ => "mount_failed",
        }
        .into());
    }
    mounts().lock().unwrap_or_else(|e| e.into_inner()).insert(handle, Mount { dokan, letter, ctx, _mount_point: mount_point, _options: options, _operations: operations });
    Ok(format!("{letter}:"))
}

fn unmount_one(m: Mount) {
    // Pending writes go into the vault before the drive disappears.
    let beat = Beat::none();
    let open: Vec<Shared> = lock(&m.ctx.files, &beat).values().cloned().collect();
    for f in open {
        let mut of = lock(&f, &beat);
        m.ctx.commit(&mut of, &beat);
    }
    if let Some(api) = api() {
        // SAFETY: a handle made by DokanCreateFileSystem, closed once.
        unsafe { (api.close_handle)(m.dokan) };
    }
    crate::win::drive_icon(m.letter, false);
    drop(m);
}

/// Unmounts a vault's drive. Without `force`, refuses while programs still
/// have files open on it: "busy|<count>".
#[tauri::command]
pub async fn unmount_vault(handle: i64, force: bool) -> Result<(), String> {
    crate::engine::blocking(move || {
        if !force {
            let busy = mounts().lock().unwrap_or_else(|e| e.into_inner()).get(&handle).map(|m| m.ctx.files.lock().unwrap_or_else(|e| e.into_inner()).len()).unwrap_or(0);
            if busy > 0 {
                return Err(format!("busy|{busy}"));
            }
        }
        unmount_handle(handle);
        Ok(())
    })
    .await?
}

/// Opens the drive of a mounted vault in Explorer.
#[tauri::command]
pub fn mount_open(handle: i64) -> bool {
    let letter = mounts().lock().unwrap_or_else(|e| e.into_inner()).get(&handle).map(|m| m.letter);
    match letter {
        Some(l) => std::process::Command::new("explorer.exe").arg(format!("{l}:\\")).spawn().is_ok(),
        None => false,
    }
}

pub fn unmount_handle(handle: i64) {
    let m = mounts().lock().unwrap_or_else(|e| e.into_inner()).remove(&handle);
    if let Some(m) = m {
        unmount_one(m);
    }
}

pub fn unmount_all() {
    let all: Vec<Mount> = mounts().lock().unwrap_or_else(|e| e.into_inner()).drain().map(|(_, m)| m).collect();
    for m in all {
        unmount_one(m);
    }
}

pub fn any_mounted() -> bool {
    !mounts().lock().unwrap_or_else(|e| e.into_inner()).is_empty()
}

/// At exit, after every mount is gone.
pub fn shutdown() {
    unmount_all();
    if INITIALIZED.get().is_some() {
        if let Some(api) = api() {
            // SAFETY: DokanShutdown once, at the end, after DokanInit.
            unsafe { (api.shutdown)() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        let w = wide("\\Docs\\a.txt");
        assert_eq!(path_of(w.as_ptr()), "/Docs/a.txt");
        let w = wide("\\");
        assert_eq!(path_of(w.as_ptr()), "/");
        assert_eq!(split("/a"), ("/".into(), "a".into()));
        assert_eq!(split("/a/b/c"), ("/a/b".into(), "c".into()));
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(join("/a", "x"), "/a/x");
    }
}
