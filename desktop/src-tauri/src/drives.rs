//! Whole USB drives, the desktop counterpart of Android's OTG drives.
//!
//! Listing needs no rights. Opening `\\.\PhysicalDriveN` needs
//! administrator rights (Windows' rule); the drive is then handed to the
//! engine like a USB drive (`qscrypt_ffi::register_drive`), so partitions,
//! VeraCrypt / BitLocker / QsCrypt volumes and whole-drive encryption work
//! exactly as on Android. To write, Windows' own volumes on the drive are
//! locked and dismounted first, and released when the drive is closed.
//! The system disk and internal disks are never listed.

use qscrypt_core::disk::{Aligned, Disk};
use qscrypt_core::usb::DriveInfo;
use qscrypt_core::{Error, Result};
use serde::Serialize;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

#[link(name = "kernel32")]
extern "system" {
    fn DeviceIoControl(dev: *mut c_void, code: u32, inb: *const c_void, inlen: u32, outb: *mut c_void, outlen: u32, ret: *mut u32, ov: *mut c_void) -> i32;
    fn FindFirstVolumeW(name: *mut u16, len: u32) -> isize;
    fn FindNextVolumeW(h: isize, name: *mut u16, len: u32) -> i32;
    fn FindVolumeClose(h: isize) -> i32;
    fn GetVolumePathNamesForVolumeNameW(volume: *const u16, names: *mut u16, len: u32, ret: *mut u32) -> i32;
    fn GetWindowsDirectoryW(buf: *mut u16, len: u32) -> u32;
}

const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const IOCTL_STORAGE_EJECT_MEDIA: u32 = 0x002D_4808;
const IOCTL_STORAGE_MEDIA_REMOVAL: u32 = 0x002D_4804;
const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
const FSCTL_UNLOCK_VOLUME: u32 = 0x0009_001C;
const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
const SHARE_RW: u32 = 0x1 | 0x2;

fn ioctl(f: &File, code: u32, input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut ret = 0u32;
    // SAFETY: buffers are valid for their lengths; synchronous handle.
    let ok = unsafe {
        DeviceIoControl(
            f.as_raw_handle() as *mut c_void,
            code,
            if input.is_empty() { std::ptr::null() } else { input.as_ptr() as *const c_void },
            input.len() as u32,
            if out.is_empty() { null_mut() } else { out.as_mut_ptr() as *mut c_void },
            out.len() as u32,
            &mut ret,
            null_mut(),
        )
    };
    (ok != 0).then_some(ret as usize)
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8]))).unwrap_or(0)
}

fn cstr_at(b: &[u8], o: usize) -> String {
    if o == 0 || o >= b.len() {
        return String::new();
    }
    let end = b[o..].iter().position(|&c| c == 0).map(|p| o + p).unwrap_or(b.len());
    String::from_utf8_lossy(&b[o..end]).trim().to_string()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(b: &[u16]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..n])
}

/// Opens a device for queries only (no rights needed) or for I/O.
fn open_device(path: &str, read: bool, write: bool) -> Option<File> {
    let mut o = OpenOptions::new();
    if read || write {
        o.read(read).write(write);
    } else {
        o.access_mode(0);
    }
    o.share_mode(SHARE_RW).open(path).ok()
}

struct Descriptor {
    vendor: String,
    product: String,
    revision: String,
    bus: u32,
    removable: bool,
}

fn descriptor(f: &File) -> Option<Descriptor> {
    let query = [0u8; 12]; // StorageDeviceProperty, PropertyStandardQuery
    let mut out = vec![0u8; 1024];
    let n = ioctl(f, IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut out)?;
    let b = &out[..n.max(36).min(out.len())];
    Some(Descriptor {
        vendor: cstr_at(b, u32_at(b, 12) as usize),
        product: cstr_at(b, u32_at(b, 16) as usize),
        revision: cstr_at(b, u32_at(b, 20) as usize),
        bus: u32_at(b, 28),
        removable: b.get(10).copied().unwrap_or(0) != 0,
    })
}

/// (size in bytes, bytes per sector).
fn geometry(f: &File) -> Option<(u64, u32)> {
    let mut out = vec![0u8; 256];
    ioctl(f, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut out)?;
    let sector = u32_at(&out, 20);
    Some((u64_at(&out, 24), if sector >= 512 { sector } else { 512 }))
}

/// Disk numbers a volume lives on.
fn volume_disks(f: &File) -> Vec<u32> {
    let mut out = vec![0u8; 8 + 24 * 16];
    let Some(_) = ioctl(f, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out) else {
        return Vec::new();
    };
    let n = (u32_at(&out, 0) as usize).min(16);
    (0..n).map(|i| u32_at(&out, 8 + i * 24)).collect()
}

struct Volume {
    /// `\\?\Volume{...}` without the trailing backslash (the device).
    device: String,
    letters: Vec<String>,
    disks: Vec<u32>,
}

fn volumes() -> Vec<Volume> {
    let mut out = Vec::new();
    let mut name = vec![0u16; 300];
    // SAFETY: buffer of the given length; the find handle is closed below.
    let h = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if h == -1 {
        return out;
    }
    loop {
        let guid_path = from_wide(&name);
        let device = guid_path.trim_end_matches('\\').to_string();
        let disks = open_device(&device, false, false).map(|f| volume_disks(&f)).unwrap_or_default();
        let mut paths = vec![0u16; 1024];
        let mut ret = 0u32;
        let w = wide(&guid_path);
        // SAFETY: valid strings and buffer.
        let ok = unsafe { GetVolumePathNamesForVolumeNameW(w.as_ptr(), paths.as_mut_ptr(), paths.len() as u32, &mut ret) };
        let mut letters = Vec::new();
        if ok != 0 {
            for p in paths.split(|&c| c == 0) {
                let s = String::from_utf16_lossy(p);
                if s.len() == 3 && s.ends_with(":\\") {
                    letters.push(s[..2].to_string());
                }
            }
        }
        out.push(Volume { device, letters, disks });
        // SAFETY: as above.
        if unsafe { FindNextVolumeW(h, name.as_mut_ptr(), name.len() as u32) } == 0 {
            break;
        }
    }
    // SAFETY: a handle from FindFirstVolumeW.
    unsafe { FindVolumeClose(h) };
    out
}

fn system_disks(vols: &[Volume]) -> Vec<u32> {
    let mut buf = vec![0u16; 260];
    // SAFETY: buffer of the given length.
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let win = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
    let letter = win.get(..2).unwrap_or("C:").to_ascii_uppercase();
    vols.iter().filter(|v| v.letters.iter().any(|l| l.eq_ignore_ascii_case(&letter))).flat_map(|v| v.disks.clone()).collect()
}

#[derive(Serialize)]
pub struct DriveDesc {
    number: u32,
    vendor: String,
    product: String,
    size: u64,
    sector: u32,
    bus: &'static str,
    removable: bool,
    letters: Vec<String>,
}

fn bus_name(b: u32) -> Option<&'static str> {
    match b {
        7 => Some("USB"),
        0xC => Some("SD"),
        0xD => Some("MMC"),
        4 => Some("1394"),
        _ => None,
    }
}

/// External drives (USB, SD cards), never the disk Windows runs from.
#[tauri::command]
pub async fn drives_list() -> std::result::Result<Vec<DriveDesc>, String> {
    crate::engine::blocking(|| {
        let vols = volumes();
        let system = system_disks(&vols);
        let mut out = Vec::new();
        for n in 0..32u32 {
            if system.contains(&n) {
                continue;
            }
            let Some(f) = open_device(&format!("\\\\.\\PhysicalDrive{n}"), false, false) else {
                continue;
            };
            let Some(d) = descriptor(&f) else { continue };
            let bus = match bus_name(d.bus) {
                Some(b) => b,
                None if d.removable => "USB",
                None => continue,
            };
            let (size, sector) = geometry(&f).unwrap_or((0, 512));
            if size == 0 {
                continue;
            }
            let mut letters: Vec<String> = vols.iter().filter(|v| v.disks.contains(&n)).flat_map(|v| v.letters.clone()).collect();
            letters.sort();
            out.push(DriveDesc { number: n, vendor: d.vendor, product: d.product, size, sector, bus, removable: d.removable, letters });
        }
        out
    })
    .await
}

/// A physical drive as the engine's `Disk`, holding its volumes locked while writable.
struct RawDrive {
    file: File,
    len: u64,
    read_only: bool,
    locks: Vec<File>,
    wrote: bool,
}

impl Disk for RawDrive {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let n = self.file.seek_read(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
            done += n;
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        self.wrote = true;
        let mut done = 0;
        while done < buf.len() {
            let n = self.file.seek_write(&buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(Error::Io(std::io::ErrorKind::WriteZero.into()));
            }
            done += n;
        }
        Ok(())
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn flush(&mut self) -> Result<()> {
        if !self.read_only {
            self.file.sync_all()?;
        }
        Ok(())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

impl Drop for RawDrive {
    fn drop(&mut self) {
        if self.wrote {
            let _ = self.file.sync_all();
            // Let Windows read the (possibly new) partition table again.
            ioctl(&self.file, IOCTL_DISK_UPDATE_PROPERTIES, &[], &mut []);
        }
        for v in &self.locks {
            ioctl(v, FSCTL_UNLOCK_VOLUME, &[], &mut []);
        }
    }
}

fn lock_volumes(number: u32) -> std::result::Result<Vec<File>, String> {
    let mut locks = Vec::new();
    for v in volumes().into_iter().filter(|v| v.disks.contains(&number)) {
        let Some(f) = open_device(&v.device, true, true) else {
            return Err(format!("busy|{}", v.letters.join(" ")));
        };
        let mut locked = false;
        for _ in 0..10 {
            if ioctl(&f, FSCTL_LOCK_VOLUME, &[], &mut []).is_some() {
                locked = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        if !locked {
            for l in &locks {
                ioctl(l, FSCTL_UNLOCK_VOLUME, &[], &mut []);
            }
            return Err(format!("busy|{}", v.letters.join(" ")));
        }
        ioctl(&f, FSCTL_DISMOUNT_VOLUME, &[], &mut []);
        locks.push(f);
    }
    Ok(locks)
}

/// Opens drive `number` for the engine (administrator only). Returns the
/// same JSON as Android's `usb.open`, with the handle to use as `src.usb`.
#[tauri::command]
pub async fn drive_open(number: u32, write: bool) -> std::result::Result<String, String> {
    crate::engine::blocking(move || {
        if !crate::win::is_elevated() {
            return Ok(qscrypt_ffi::err_json("needs_admin", "administrator rights are needed for whole drives"));
        }
        let path = format!("\\\\.\\PhysicalDrive{number}");
        let probe = open_device(&path, false, false).ok_or("not_found")?;
        let d = descriptor(&probe).ok_or("not_found")?;
        let (size, sector) = geometry(&probe).ok_or("not_found")?;
        drop(probe);
        let locks = if write {
            match lock_volumes(number) {
                Ok(l) => l,
                Err(e) => return Ok(qscrypt_ffi::err_json("busy", &e)),
            }
        } else {
            Vec::new()
        };
        let file = match open_device(&path, true, write) {
            Some(f) => f,
            None => return Ok(qscrypt_ffi::err_json("io", "the drive could not be opened")),
        };
        let raw = RawDrive { file, len: size, read_only: !write, locks, wrote: false };
        let info = DriveInfo {
            vendor: d.vendor,
            product: d.product,
            revision: d.revision,
            block_size: sector,
            blocks: size / sector as u64,
            write_protected: !write,
            removable: d.removable,
        };
        let disk: Box<dyn Disk> = Box::new(Aligned::new(raw, sector));
        Ok(qscrypt_ffi::register_drive(disk, info))
    })
    .await?
}

/// Safe removal after QsCrypt closed the drive: flush, then eject the medium.
#[tauri::command]
pub async fn drive_eject(number: u32) -> std::result::Result<bool, String> {
    crate::engine::blocking(move || {
        let Some(f) = open_device(&format!("\\\\.\\PhysicalDrive{number}"), true, false) else {
            return false;
        };
        let allow = [0u8; 4]; // PREVENT_MEDIA_REMOVAL { FALSE }
        ioctl(&f, IOCTL_STORAGE_MEDIA_REMOVAL, &allow, &mut []);
        ioctl(&f, IOCTL_STORAGE_EJECT_MEDIA, &[], &mut []).is_some()
    })
    .await
}
