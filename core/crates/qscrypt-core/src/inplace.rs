//! Encrypting a partition (a USB stick, a data partition) as a QsCrypt
//! container in place, without erasing what is on it.
//!
//! The data is not moved: sector `i` of the partition becomes encrypted unit
//! `i` of the container. The container's header and its copy live in the
//! unused gap before the partition (partitions start 1 MiB into the disk),
//! together with the progress record and a backup of the piece being
//! encrypted:
//!
//! ```text
//! start - 960 KiB   header (64 KiB)            ┐
//!       + 64 KiB    header copy (64 KiB)       │ the "reserved" region,
//!       + 128 KiB   progress record A (4 KiB)  │ just before the partition
//!       + 132 KiB   progress record B (4 KiB)  │
//!       + 136 KiB   backup of one piece (512 KiB) ┘
//! start             the partition: encrypted from its first sector on
//! ```
//!
//! Seen through [Composite], the reserved header, the partition and the
//! header copy are exactly the layout of an ordinary container (see qvol),
//! so the same code opens it.
//!
//! Power cuts: every piece is first copied to the backup area and the
//! progress record says so (two records, written alternately, each with a
//! sequence number and a checksum; the newest valid one wins); only then is
//! the piece encrypted in place, and the record moves on. After a cut in the
//! middle of a piece, the piece is encrypted again from its backup, so the
//! work always resumes where it stopped, and can be paused at any time.

use crate::crypto::Backend;
use crate::disk::Disk;
use crate::error::{Error, Result};
use crate::part::SharedDisk;
use crate::qsc2::{self, Options, Unlock, FLAG_CONTAINER};
use crate::qvol::{self, AREA};
use crate::util::{crc32, now_unix};
use std::sync::atomic::{AtomicBool, Ordering};

pub const RESERVED: u64 = 960 << 10;
const HEADER_COPY: u64 = 64 << 10;
const RECORD_A: u64 = 128 << 10;
const RECORD_B: u64 = 132 << 10;
const BACKUP: u64 = 136 << 10;
pub const PIECE: u64 = 512 << 10;
const RECORD_MAGIC: &[u8; 8] = b"QSINPL1\0";

/// Where the reserved region of a partition starting at `start` begins.
pub fn reserved_at(start: u64) -> Result<u64> {
    if start < (1 << 20) || start % 512 != 0 {
        return Err(Error::unsupported("the partition must start at least 1 MiB into the drive"));
    }
    Ok(start - RESERVED)
}

/// The container a partition holds once encrypted in place: the reserved
/// header, the partition, the header copy (the layout of qvol).
pub struct Composite {
    disk: SharedDisk,
    reserved: u64,
    start: u64,
    size: u64,
    read_only: bool,
}

impl Composite {
    pub fn new(disk: SharedDisk, start: u64, size: u64, read_only: bool) -> Result<Composite> {
        let reserved = reserved_at(start)?;
        let total = disk.lock().map_err(|_| Error::corrupt("disk lock poisoned"))?.len();
        if size % 512 != 0 || start.checked_add(size).is_none_or(|e| e > total) {
            return Err(Error::invalid("partition outside the disk"));
        }
        Ok(Composite { disk, reserved, start, size, read_only })
    }

    /// The pieces of an access: (disk offset, range in buf).
    fn map(&self, offset: u64, len: usize) -> Result<Vec<(u64, std::ops::Range<usize>)>> {
        let end = offset.checked_add(len as u64).filter(|e| *e <= self.len()).ok_or_else(|| Error::invalid("access beyond the end"))?;
        let mut out = Vec::new();
        let mut at = offset;
        while at < end {
            let (disk_at, region_end) = if at < AREA {
                (self.reserved + at, AREA)
            } else if at < AREA + self.size {
                (self.start + (at - AREA), AREA + self.size)
            } else {
                (self.reserved + HEADER_COPY + (at - AREA - self.size), self.len())
            };
            let n = (region_end.min(end) - at) as usize;
            let b = (at - offset) as usize;
            out.push((disk_at, b..b + n));
            at += n as u64;
        }
        Ok(out)
    }
}

impl Disk for Composite {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let parts = self.map(offset, buf.len())?;
        let mut d = self.disk.lock().map_err(|_| Error::corrupt("disk lock poisoned"))?;
        for (at, r) in parts {
            d.read_at(at, &mut buf[r])?;
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let parts = self.map(offset, buf.len())?;
        let mut d = self.disk.lock().map_err(|_| Error::corrupt("disk lock poisoned"))?;
        for (at, r) in parts {
            d.write_at(at, &buf[r])?;
        }
        Ok(())
    }

    fn len(&self) -> u64 {
        self.size + 2 * AREA
    }

    fn flush(&mut self) -> Result<()> {
        self.disk.lock().map_err(|_| Error::corrupt("disk lock poisoned"))?.flush()
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

/// The progress of an encryption in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub seq: u64,
    /// Pieces fully encrypted (from the start of the partition).
    pub done: u64,
    /// Some(crc of the backup): the piece `done` is being encrypted from its backup.
    pub backed: Option<u32>,
    pub size: u64,
}

impl Progress {
    pub fn pieces(&self) -> u64 {
        self.size.div_ceil(PIECE)
    }
    pub fn finished(&self) -> bool {
        self.backed.is_none() && self.done >= self.pieces()
    }
    pub fn bytes_done(&self) -> u64 {
        (self.done * PIECE).min(self.size)
    }

    fn encode(&self) -> [u8; 512] {
        let mut r = [0u8; 512];
        r[..8].copy_from_slice(RECORD_MAGIC);
        r[8..16].copy_from_slice(&self.seq.to_le_bytes());
        r[16..24].copy_from_slice(&self.done.to_le_bytes());
        r[24] = self.backed.is_some() as u8;
        r[28..32].copy_from_slice(&self.backed.unwrap_or(0).to_le_bytes());
        r[32..40].copy_from_slice(&self.size.to_le_bytes());
        let c = crc32(&r[..60]);
        r[60..64].copy_from_slice(&c.to_le_bytes());
        r
    }

    fn decode(r: &[u8]) -> Option<Progress> {
        if r.len() < 64 || &r[..8] != RECORD_MAGIC || crc32(&r[..60]) != u32::from_le_bytes(r[60..64].try_into().ok()?) {
            return None;
        }
        Some(Progress {
            seq: u64::from_le_bytes(r[8..16].try_into().ok()?),
            done: u64::from_le_bytes(r[16..24].try_into().ok()?),
            backed: (r[24] == 1).then(|| u32::from_le_bytes(r[28..32].try_into().unwrap())),
            size: u64::from_le_bytes(r[32..40].try_into().ok()?),
        })
    }
}

/// The newest valid progress record, if the partition is (being) encrypted in place.
pub fn progress(disk: &mut dyn Disk, start: u64) -> Result<Option<Progress>> {
    let r = reserved_at(start)?;
    let mut best: Option<Progress> = None;
    for at in [RECORD_A, RECORD_B] {
        let mut b = [0u8; 512];
        disk.read_at(r + at, &mut b)?;
        if let Some(p) = Progress::decode(&b) {
            if best.is_none_or(|x| p.seq > x.seq) {
                best = Some(p);
            }
        }
    }
    Ok(best)
}

fn write_progress(disk: &mut dyn Disk, reserved: u64, p: &Progress) -> Result<()> {
    // Alternating: the other record still holds the previous state if this write is cut.
    let at = if p.seq % 2 == 0 { RECORD_A } else { RECORD_B };
    disk.write_at(reserved + at, &p.encode())?;
    disk.flush()
}

/// Whether the reserved region is free (all zeros): nothing else uses that gap.
pub fn gap_is_free(disk: &mut dyn Disk, start: u64) -> Result<bool> {
    let r = reserved_at(start)?;
    let mut buf = vec![0u8; RESERVED as usize];
    disk.read_at(r, &mut buf)?;
    Ok(buf.iter().all(|b| *b == 0))
}

/// Writes the container header (keys, policies) into the reserved region and
/// the first progress record. Nothing in the partition changes yet.
pub fn begin(backend: &dyn Backend, disk: &mut dyn Disk, start: u64, size: u64, opts: &Options) -> Result<Vec<u8>> {
    let r = reserved_at(start)?;
    if size < 2 << 20 || size % 512 != 0 {
        return Err(Error::invalid("partition too small"));
    }
    if progress(disk, start)?.is_some() {
        return Err(Error::invalid("this partition is already encrypted, or being encrypted"));
    }
    let (header, _fk, _id) = qsc2::build_header(backend, opts, FLAG_CONTAINER, 0, size, now_unix())?;
    let mut area = vec![0u8; AREA as usize];
    backend.fill_random(&mut area)?;
    area[..header.len()].copy_from_slice(&header);
    disk.write_at(r, &area)?;
    disk.write_at(r + HEADER_COPY, &area)?;
    disk.flush()?;
    write_progress(disk, r, &Progress { seq: 1, done: 0, backed: None, size })?;
    Ok(header)
}

fn lk(d: &SharedDisk) -> Result<std::sync::MutexGuard<'_, Box<dyn Disk>>> {
    d.lock().map_err(|_| Error::corrupt("disk lock poisoned"))
}

/// Encrypts the partition from where it stopped, until it is finished,
/// `cancel` is set (a pause), or an error (a pulled-out drive): run it again
/// to continue. `how` unlocks the header written by [begin].
pub fn run(
    backend: &dyn Backend,
    disk: SharedDisk,
    start: u64,
    how: &Unlock,
    progress_cb: &mut dyn FnMut(u64, u64) -> bool,
    cancel: &AtomicBool,
) -> Result<Progress> {
    let lock = lk;
    let r = reserved_at(start)?;
    let mut p = {
        let mut d = lock(&disk)?;
        progress(&mut **d, start)?.ok_or_else(|| Error::invalid("not being encrypted in place"))?
    };
    let size = p.size;
    // The encrypting side: the composite container opened like any other.
    let comp = Composite::new(disk.clone(), start, size, false)?;
    let mut comp_box: Box<dyn Disk> = Box::new(comp);
    let header = qvol::read_header(comp_box.as_mut())?;
    let opened = qvol::open(backend, comp_box, header, how, false)?;
    if opened.duress {
        return Err(Error::WrongPassword);
    }
    let mut vol = opened.volume.ok_or_else(|| Error::corrupt("container"))?;
    let mut buf = vec![0u8; PIECE as usize];
    while !p.finished() {
        let at = p.done * PIECE;
        let n = (size - at).min(PIECE) as usize;
        let piece = &mut buf[..n];
        match p.backed {
            Some(crc) => {
                // Cut in the middle of this piece: its plain content is in the backup.
                lock(&disk)?.read_at(r + BACKUP, piece)?;
                if crc32(piece) != crc {
                    return Err(Error::corrupt("the backup of the interrupted piece is damaged"));
                }
            }
            None => {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let mut d = lock(&disk)?;
                d.read_at(start + at, piece)?;
                d.write_at(r + BACKUP, piece)?;
                d.flush()?;
                p = Progress { seq: p.seq + 1, backed: Some(crc32(piece)), ..p };
                write_progress(&mut **d, r, &p)?;
            }
        }
        // In place, through the container: unit i of the partition encrypted as unit i.
        vol.write_at(at, piece)?;
        vol.flush()?;
        p = Progress { seq: p.seq + 1, done: p.done + 1, backed: None, ..p };
        write_progress(&mut **lock(&disk)?, r, &p)?;
        if !progress_cb(p.bytes_done(), size) {
            break;
        }
    }
    if p.finished() {
        // The backup held plain data: overwrite it.
        let mut d = lock(&disk)?;
        let mut junk = vec![0u8; PIECE as usize];
        backend.fill_random(&mut junk)?;
        d.write_at(r + BACKUP, &junk)?;
        d.flush()?;
    }
    buf.iter_mut().for_each(|b| *b = 0);
    Ok(p)
}

/// Whether the partition starting at `start` holds a container encrypted in
/// place (or being encrypted): its progress, when its header is there.
pub fn detect(disk: &mut dyn Disk, start: u64) -> Option<Progress> {
    let r = reserved_at(start).ok()?;
    let mut head = vec![0u8; 512];
    disk.read_at(r, &mut head).ok()?;
    if !qvol::is_container(&head) {
        return None;
    }
    progress(disk, start).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::MemDisk;
    use crate::qsc::Params;
    use crate::qsc2::Policy;
    use std::sync::{Arc, Mutex};

    /// A disk that fails after a number of writes: a power cut.
    struct Flaky {
        inner: SharedDisk,
        writes_left: Arc<Mutex<i64>>,
    }

    impl Disk for Flaky {
        fn read_at(&mut self, o: u64, b: &mut [u8]) -> Result<()> {
            self.inner.lock().unwrap().read_at(o, b)
        }
        fn write_at(&mut self, o: u64, b: &[u8]) -> Result<()> {
            let mut left = self.writes_left.lock().unwrap();
            if *left == 0 {
                return Err(Error::Io(std::io::Error::other("power cut")));
            }
            if *left == 1 {
                // The last write before the cut lands only halfway.
                *left = 0;
                let half = b.len() / 2;
                return self.inner.lock().unwrap().write_at(o, &b[..half]).and(Err(Error::Io(std::io::Error::other("power cut"))));
            }
            *left -= 1;
            self.inner.lock().unwrap().write_at(o, b)
        }
        fn len(&self) -> u64 {
            self.inner.lock().unwrap().len()
        }
    }

    use crate::reference::RefBackend;

    fn params() -> Params {
        Params { memory_kib: 64, iterations: 1, lanes: 1, chunk_size: 4096 }
    }

    #[test]
    fn encrypts_in_place_through_power_cuts() {
        let b = RefBackend::with_fakes();
        let start = 1u64 << 20;
        let size = 5 * PIECE + 4096; // not a whole number of pieces
        let total = start + size + (1 << 20);
        let mut mem = MemDisk::new(total as usize);
        let original: Vec<u8> = (0..size).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        mem.write_at(start, &original).unwrap();
        let shared: SharedDisk = Arc::new(Mutex::new(Box::new(mem)));
        assert!(gap_is_free(&mut **shared.lock().unwrap(), start).unwrap());

        let pw = b"correct horse";
        let opts = Options { password: Some(pw), duress: None, recovery: None, recipients: &[], shared: &[], signer: None, policy: Policy::default(), params: params() };
        begin(&b, &mut **shared.lock().unwrap(), start, size, &opts).unwrap();
        // Nothing in the partition moved yet.
        let mut now = vec![0u8; size as usize];
        shared.lock().unwrap().read_at(start, &mut now).unwrap();
        assert_eq!(now, original);

        // Power cuts at many points, each followed by a resume.
        let cancel = AtomicBool::new(false);
        let mut cuts = 0;
        for budget in [1i64, 2, 3, 5, 8, 4, 7, 2, 6, 3, 9, 1000] {
            let left = Arc::new(Mutex::new(budget));
            let flaky: SharedDisk = Arc::new(Mutex::new(Box::new(Flaky { inner: shared.clone(), writes_left: left })));
            match run(&b, flaky, start, &Unlock::Password(pw), &mut |_, _| true, &cancel) {
                Ok(p) if p.finished() => break,
                Ok(_) => {}
                Err(_) => cuts += 1,
            }
        }
        assert!(cuts > 3);
        let p = progress(&mut **shared.lock().unwrap(), start).unwrap().unwrap();
        assert!(p.finished(), "{p:?}");
        // The partition no longer holds the plain data.
        shared.lock().unwrap().read_at(start, &mut now).unwrap();
        assert_ne!(now[..4096], original[..4096]);
        // Opened as a container: exactly the original content.
        let mut comp: Box<dyn Disk> = Box::new(Composite::new(shared.clone(), start, size, true).unwrap());
        let header = qvol::read_header(comp.as_mut()).unwrap();
        let opened = qvol::open(&b, comp, header, &Unlock::Password(pw), true).unwrap();
        let mut vol = opened.volume.unwrap();
        let mut back = vec![0u8; size as usize];
        vol.read_at(0, &mut back).unwrap();
        assert_eq!(back, original);
        assert!(detect(&mut **shared.lock().unwrap(), start).is_some_and(|p| p.finished()));
        // A wrong password changes nothing.
        let shared2 = shared.clone();
        assert!(run(&b, shared2, start, &Unlock::Password(b"wrong"), &mut |_, _| true, &cancel).is_err());
    }

    #[test]
    fn pauses_and_resumes() {
        let b = RefBackend::with_fakes();
        let start = 1u64 << 20;
        let size = 4 * PIECE;
        let mut mem = MemDisk::new((start + size) as usize);
        let original: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
        mem.write_at(start, &original).unwrap();
        let shared: SharedDisk = Arc::new(Mutex::new(Box::new(mem)));
        let opts = Options { password: Some(b"pw"), duress: None, recovery: None, recipients: &[], shared: &[], signer: None, policy: Policy::default(), params: params() };
        begin(&b, &mut **shared.lock().unwrap(), start, size, &opts).unwrap();
        assert!(begin(&b, &mut **shared.lock().unwrap(), start, size, &opts).is_err(), "not twice");
        let cancel = AtomicBool::new(false);
        // Stops after two pieces (the progress callback asks to).
        let mut n = 0;
        let p = run(&b, shared.clone(), start, &Unlock::Password(b"pw"), &mut |_, _| { n += 1; n < 2 }, &cancel).unwrap();
        assert_eq!(p.done, 2);
        assert!(!p.finished());
        let p = run(&b, shared.clone(), start, &Unlock::Password(b"pw"), &mut |_, _| true, &cancel).unwrap();
        assert!(p.finished());
        let mut comp: Box<dyn Disk> = Box::new(Composite::new(shared, start, size, true).unwrap());
        let header = qvol::read_header(comp.as_mut()).unwrap();
        let mut vol = qvol::open(&b, comp, header, &Unlock::Password(b"pw"), true).unwrap().volume.unwrap();
        let mut back = vec![0u8; size as usize];
        vol.read_at(0, &mut back).unwrap();
        assert_eq!(back, original);
    }
}
