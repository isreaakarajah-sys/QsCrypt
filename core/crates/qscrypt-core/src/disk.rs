//! Random-access storage: raw container files, decrypted volumes, memory.

use crate::error::{Error, Result};
use std::fs::File;
use std::io::{Seek, SeekFrom};

pub trait Disk: Send {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()>;
    fn len(&self) -> u64;
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
    fn is_read_only(&self) -> bool {
        false
    }
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn check_range(offset: u64, len: usize, size: u64) -> Result<()> {
    match offset.checked_add(len as u64) {
        Some(end) if end <= size => Ok(()),
        _ => Err(Error::invalid(format!("access {offset}+{len} beyond end {size}"))),
    }
}

/// In-memory disk, used by tests and for building images.
pub struct MemDisk {
    pub data: Vec<u8>,
}

impl MemDisk {
    pub fn new(size: usize) -> MemDisk {
        MemDisk { data: vec![0u8; size] }
    }
}

impl Disk for MemDisk {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.data.len() as u64)?;
        let o = offset as usize;
        buf.copy_from_slice(&self.data[o..o + buf.len()]);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        check_range(offset, buf.len(), self.data.len() as u64)?;
        let o = offset as usize;
        self.data[o..o + buf.len()].copy_from_slice(buf);
        Ok(())
    }

    fn len(&self) -> u64 {
        self.data.len() as u64
    }
}

/// A file (or a file descriptor handed over by Android's Storage Access
/// Framework) accessed with positional reads and writes.
pub struct FileDisk {
    file: File,
    len: u64,
    read_only: bool,
}

impl FileDisk {
    pub fn new(mut file: File, read_only: bool) -> Result<FileDisk> {
        let len = file.seek(SeekFrom::End(0))?;
        Ok(FileDisk { file, len, read_only })
    }

    /// Takes a duplicate of a raw descriptor owned by the caller (the app
    /// keeps and closes its own copy).
    #[cfg(unix)]
    pub fn from_borrowed_fd(fd: i32, read_only: bool) -> Result<FileDisk> {
        use std::os::fd::BorrowedFd;
        if fd < 0 {
            return Err(Error::invalid("bad file descriptor"));
        }
        // SAFETY: the caller guarantees `fd` is open for the duration of this call.
        let owned = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
        FileDisk::new(File::from(owned), read_only)
    }

    /// Grows or shrinks the underlying file (used when creating containers).
    pub fn set_len(&mut self, len: u64) -> Result<()> {
        self.file.set_len(len)?;
        self.len = len;
        Ok(())
    }

    pub fn into_file(self) -> File {
        self.file
    }
}

impl Disk for FileDisk {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(buf, offset)?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut done = 0;
            while done < buf.len() {
                let n = self.file.seek_read(&mut buf[done..], offset + done as u64)?;
                if n == 0 {
                    return Err(Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
                }
                done += n;
            }
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_range(offset, buf.len(), self.len)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.write_all_at(buf, offset)?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut done = 0;
            while done < buf.len() {
                let n = self.file.seek_write(&buf[done..], offset + done as u64)?;
                done += n;
            }
        }
        Ok(())
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn flush(&mut self) -> Result<()> {
        if !self.read_only {
            self.file.sync_data()?;
        }
        Ok(())
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

/// A device that only accepts whole, aligned sectors (a Windows physical
/// drive opened as `\\.\PhysicalDriveN`), made to accept any read or write:
/// partial sectors at the edges are read and written back whole.
pub struct Aligned<D: Disk> {
    inner: D,
    sector: u64,
}

impl<D: Disk> Aligned<D> {
    pub fn new(inner: D, sector: u32) -> Aligned<D> {
        let sector = if sector >= 512 && sector.is_power_of_two() { sector as u64 } else { 512 };
        Aligned { inner, sector }
    }

    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D: Disk> Disk for Aligned<D> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let s = self.sector;
        let len = buf.len() as u64;
        if offset % s == 0 && len % s == 0 {
            return self.inner.read_at(offset, buf);
        }
        check_range(offset, buf.len(), self.inner.len())?;
        let start = offset / s * s;
        let end = (offset + len).div_ceil(s) * s;
        if end > self.inner.len() {
            return Err(Error::invalid("unaligned access past the end of the device"));
        }
        let mut tmp = vec![0u8; (end - start) as usize];
        self.inner.read_at(start, &mut tmp)?;
        let o = (offset - start) as usize;
        buf.copy_from_slice(&tmp[o..o + buf.len()]);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        let s = self.sector;
        let len = buf.len() as u64;
        if offset % s == 0 && len % s == 0 {
            return self.inner.write_at(offset, buf);
        }
        check_range(offset, buf.len(), self.inner.len())?;
        let start = offset / s * s;
        let end = (offset + len).div_ceil(s) * s;
        if end > self.inner.len() {
            return Err(Error::invalid("unaligned access past the end of the device"));
        }
        let mut tmp = vec![0u8; (end - start) as usize];
        let su = s as usize;
        // Only the edge sectors keep bytes outside the write.
        if offset != start {
            self.inner.read_at(start, &mut tmp[..su])?;
        }
        let tail = end - s;
        if offset + len != end && (tail != start || offset == start) {
            let t = tmp.len() - su;
            self.inner.read_at(tail, &mut tmp[t..])?;
        }
        let o = (offset - start) as usize;
        tmp[o..o + buf.len()].copy_from_slice(buf);
        self.inner.write_at(start, &tmp)
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
}

#[cfg(test)]
mod aligned_tests {
    use super::*;

    /// Refuses anything but whole sectors, like a raw Windows drive.
    struct Strict(MemDisk, u64);

    impl Disk for Strict {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            assert!(offset % self.1 == 0 && buf.len() as u64 % self.1 == 0, "unaligned read {offset}+{}", buf.len());
            self.0.read_at(offset, buf)
        }
        fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
            assert!(offset % self.1 == 0 && buf.len() as u64 % self.1 == 0, "unaligned write {offset}+{}", buf.len());
            self.0.write_at(offset, buf)
        }
        fn len(&self) -> u64 {
            self.0.len()
        }
    }

    #[test]
    fn any_access_matches_a_plain_disk() {
        for sector in [512u64, 4096] {
            let size = 16 * sector as usize;
            let mut plain = MemDisk::new(size);
            let mut a = Aligned::new(Strict(MemDisk::new(size), sector), sector as u32);
            let mut seed = 0x1234_5678u64;
            let mut rnd = move |m: u64| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed % m
            };
            for i in 0..400 {
                let off = rnd(size as u64 - 1);
                let len = 1 + rnd((size as u64 - off).min(3 * sector)) as usize;
                if i % 3 == 0 {
                    let mut x = vec![0u8; len];
                    let mut y = vec![0u8; len];
                    plain.read_at(off, &mut x).unwrap();
                    a.read_at(off, &mut y).unwrap();
                    assert_eq!(x, y, "read {off}+{len}");
                } else {
                    let data: Vec<u8> = (0..len).map(|j| (i * 31 + j * 7) as u8).collect();
                    plain.write_at(off, &data).unwrap();
                    a.write_at(off, &data).unwrap();
                }
            }
            let mut x = vec![0u8; size];
            let mut y = vec![0u8; size];
            plain.read_at(0, &mut x).unwrap();
            a.read_at(0, &mut y).unwrap();
            assert_eq!(x, y);
            assert!(a.read_at(size as u64 - 3, &mut [0u8; 8]).is_err());
        }
    }
}
