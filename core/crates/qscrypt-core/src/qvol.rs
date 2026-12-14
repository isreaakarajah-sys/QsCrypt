//! QsCrypt containers: a FAT/exFAT volume whose data area is encrypted with
//! the AES-Twofish-Serpent XTS cascade, behind a QsCrypt v2 header (so the
//! same key slots and policies as files: password, duress password,
//! recovery key, contacts, offline-only, expiry, attempts).
//!
//! ```text
//! 0         QsCrypt v2 header (flags: container), padded with random to 64 KiB
//! 65536     encrypted data area (units of 512 bytes, numbered from 0 at 0)
//! S-65536   copy of the header (same bytes)
//! ```

use crate::crypto::Backend;
use crate::disk::Disk;
use crate::error::{Error, Result};
use crate::fs::{apply_patches, FsChoice};
use crate::qsc2::{self, Header, Options, Unlock, FLAG_CONTAINER};
use crate::util::now_unix;
use crate::vc::{CipherChain, Ea, EncVolume};
use std::sync::atomic::{AtomicBool, Ordering};

pub const AREA: u64 = 65536;
pub const EXTENSION: &str = "qsv";
/// The original cipher, and the one of containers whose header names none.
pub const DEFAULT_EA: Ea = Ea::AesTwofishSerpent;

/// The cipher of a container's data area, as its header says.
pub fn ea_of(policy: &qsc2::Policy) -> Result<Ea> {
    match policy.cipher {
        None => Ok(DEFAULT_EA),
        Some(id) => Ea::from_id(id as u32).ok_or_else(|| Error::unsupported("a newer cipher")),
    }
}

/// True if `prefix` starts a QsCrypt container.
pub fn is_container(prefix: &[u8]) -> bool {
    qsc2::is_v2(prefix) && prefix.len() >= 12 && u16::from_le_bytes([prefix[10], prefix[11]]) & FLAG_CONTAINER != 0
}

pub fn create(
    backend: &dyn Backend,
    disk: &mut dyn Disk,
    opts: &Options,
    filesystem: FsChoice,
    label: &str,
    quick: bool,
    progress: &mut dyn FnMut(u64, u64) -> bool,
    cancel: &AtomicBool,
) -> Result<()> {
    let size = disk.len() / 512 * 512;
    if size < 2 * AREA + (1 << 20) {
        return Err(Error::invalid("container too small"));
    }
    let data = size - 2 * AREA;
    let (header, fk, file_id) = qsc2::build_header(backend, opts, FLAG_CONTAINER, 0, data, now_unix())?;
    let mut area = vec![0u8; AREA as usize];
    backend.fill_random(&mut area)?;
    area[..header.len()].copy_from_slice(&header);
    disk.write_at(0, &area)?;
    disk.write_at(size - AREA, &area)?;

    let key = qsc2::container_key(backend, &fk, &file_id)?;
    let chain = CipherChain::new(backend, ea_of(&opts.policy)?, &key)?;
    let mut vid = [0u8; 4];
    backend.fill_random(&mut vid)?;
    let plan = filesystem.plan(data, label, u32::from_le_bytes(vid))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = 0u64;
    while pos < data {
        let n = ((data - pos) as usize).min(buf.len());
        let has_meta = plan.patches.iter().any(|(o, b)| *o < pos + n as u64 && o + b.len() as u64 > pos);
        if !quick || has_meta || pos < plan.meta_end {
            let c = &mut buf[..n];
            c.fill(0);
            apply_patches(&plan.patches, pos, c);
            chain.encrypt(c, 512, pos / 512);
            disk.write_at(AREA + pos, c)?;
        }
        pos += n as u64;
        if cancel.load(Ordering::Relaxed) || !progress(pos, data) {
            return Err(Error::Cancelled);
        }
    }
    disk.flush()
}

/// Reads the header (the copy at the end if the first is damaged).
pub fn read_header(disk: &mut dyn Disk) -> Result<Header> {
    let size = disk.len();
    let mut last = Error::corrupt("not a QsCrypt container");
    for at in [0, size.saturating_sub(AREA)] {
        let mut area = vec![0u8; AREA.min(size) as usize];
        if disk.read_at(at, &mut area).is_err() {
            continue;
        }
        if !is_container(&area) {
            continue;
        }
        let len = u32::from_le_bytes(area[12..16].try_into().unwrap()) as usize;
        if len > area.len() {
            continue;
        }
        match qsc2::parse_header(area[..len].to_vec()) {
            Ok(h) => return Ok(h),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub struct Opened {
    pub header: Header,
    pub duress: bool,
    /// Opened with the password as the other keyboard types it (qsc2::Unlocked).
    pub retyped: bool,
    /// None when the duress password was used.
    pub volume: Option<EncVolume>,
    pub file_key: Option<crate::util::Secret>,
}

/// Unlocks and returns the decrypted data area (policies are the caller's
/// to evaluate first, with `header.evaluate`).
pub fn open(backend: &dyn Backend, mut disk: Box<dyn Disk>, header: Header, how: &Unlock, read_only: bool) -> Result<Opened> {
    let u = qsc2::unlock(backend, &header, how)?;
    if u.duress {
        return Ok(Opened { header, duress: true, retyped: false, volume: None, file_key: None });
    }
    let size = disk.len() / 512 * 512;
    let data = header.stream_len();
    if data + 2 * AREA != size {
        // The header copy may be read from a file that was cut or grown.
        let _ = disk.flush();
        return Err(Error::corrupt("container size does not match its header"));
    }
    let key = qsc2::container_key(backend, &u.file_key, &header.file_id)?;
    let chain = CipherChain::new(backend, ea_of(&header.policy)?, &key)?;
    // Units are numbered from the start of the data area.
    let vol = EncVolume::with_unit_base(disk, chain, AREA, data, read_only, 0)?;
    Ok(Opened { header, duress: false, retyped: u.retyped, volume: Some(vol), file_key: Some(u.file_key) })
}

/// Makes the container unrecoverable: both header copies are overwritten.
pub fn destroy(backend: &dyn Backend, disk: &mut dyn Disk) -> Result<()> {
    let size = disk.len();
    let mut junk = vec![0u8; AREA as usize];
    for at in [0, size.saturating_sub(AREA)] {
        backend.fill_random(&mut junk)?;
        disk.write_at(at, &junk[..AREA.min(size) as usize])?;
    }
    disk.flush()
}

// ---------------------------------------------------------------- the owner's seal

/// The owner's seal: a signature over a digest of the whole encrypted data
/// area, kept in the random padding at the end of both header areas. The
/// owner's app makes it again after each of the owner's changes; any other
/// change (by a contact with full control, or by anyone with the key and
/// other software) leaves a seal that no longer matches, and the app says so.
/// The digest is of the ciphertext, so it needs no key and reads the
/// container once.
pub const SEAL_AT: u64 = AREA - 512;
const SEAL_MAGIC: &[u8; 8] = b"QSSEAL1\0";
const SEAL_LEN: usize = 8 + 32 + 64 + 8 + 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    pub signer: [u8; 32],
    pub digest: [u8; 64],
    pub counter: u64,
    pub signature_valid: bool,
}

/// A hash chain over the encrypted data area (between the two header areas).
pub fn digest(backend: &dyn Backend, disk: &mut dyn Disk, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<[u8; 64]> {
    let size = disk.len() / 512 * 512;
    if size < 2 * AREA {
        return Err(Error::corrupt("container too small"));
    }
    let data = size - 2 * AREA;
    let mut h = backend.sha512(&[b"QsCrypt seal v1", &data.to_le_bytes()]);
    let mut buf = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < data {
        let n = ((data - at) as usize).min(buf.len());
        disk.read_at(AREA + at, &mut buf[..n])?;
        h = backend.sha512(&[&h, &buf[..n]]);
        at += n as u64;
        if !progress(at, data) {
            return Err(Error::Cancelled);
        }
    }
    Ok(h)
}

fn seal_message(signer: &[u8; 32], digest: &[u8; 64], counter: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(SEAL_LEN);
    m.extend_from_slice(SEAL_MAGIC);
    m.extend_from_slice(signer);
    m.extend_from_slice(digest);
    m.extend_from_slice(&counter.to_le_bytes());
    m
}

/// Signs the current content (both header areas get the seal).
pub fn write_seal(backend: &dyn Backend, disk: &mut dyn Disk, signer: &crate::identity::SecretIdentity, digest: &[u8; 64]) -> Result<u64> {
    let header = read_header(disk)?;
    if header.raw.len() as u64 > SEAL_AT {
        return Err(Error::unsupported("no room for a seal in this header"));
    }
    let counter = read_seal(backend, disk).map_or(1, |s| s.counter + 1);
    let public = signer.public.ed25519;
    let mut rec = seal_message(&public, digest, counter);
    let sig = signer.sign(backend, &rec)?;
    rec.extend_from_slice(&sig);
    let size = disk.len() / 512 * 512;
    disk.write_at(SEAL_AT, &rec)?;
    disk.write_at(size - AREA + SEAL_AT, &rec)?;
    disk.flush()?;
    Ok(counter)
}

/// The seal, if there is one (the first header area's, else the copy's).
pub fn read_seal(backend: &dyn Backend, disk: &mut dyn Disk) -> Option<Seal> {
    let size = disk.len() / 512 * 512;
    for at in [SEAL_AT, size.checked_sub(AREA)? + SEAL_AT] {
        let mut r = [0u8; SEAL_LEN];
        if disk.read_at(at, &mut r).is_err() || &r[..8] != SEAL_MAGIC {
            continue;
        }
        let signer: [u8; 32] = r[8..40].try_into().ok()?;
        let digest: [u8; 64] = r[40..104].try_into().ok()?;
        let counter = u64::from_le_bytes(r[104..112].try_into().ok()?);
        let sig: [u8; 64] = r[112..176].try_into().ok()?;
        let signature_valid = backend.ed25519_verify(&signer, &r[..112], &sig);
        return Some(Seal { signer, digest, counter, signature_valid });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::MemDisk;
    use crate::identity::SecretIdentity;
    use crate::part::{DiskView, SharedDisk};
    use crate::qsc::Params;
    use crate::qsc2::{Action, Context, Policy, Verdict};
    use crate::reference::RefBackend;
    use std::sync::{Arc, Mutex};

    #[test]
    fn containers_round_trip() {
        let b = RefBackend::with_fakes();
        let bob = SecretIdentity::generate(&b, "Bob").unwrap();
        let recipients = vec![bob.public.clone()];
        let o = Options {
            password: Some(b"vault pw"),
            duress: Some(b"duress"),
            recovery: None,
            recipients: &recipients,
            shared: &[[9u8; 32]],
            signer: None,
            policy: Policy { offline_only: Some(Action::Refuse), ..Policy::default() },
            params: Params { memory_kib: 64, iterations: 1, lanes: 1, chunk_size: 4096 },
        };
        let shared: SharedDisk = Arc::new(Mutex::new(Box::new(MemDisk::new(6 << 20))));
        let mut d = DiskView::whole(shared.clone(), false).unwrap();
        create(&b, &mut d, &o, FsChoice::Exfat, "QsVault", false, &mut |_, _| true, &AtomicBool::new(false)).unwrap();
        let view = || Box::new(DiskView::whole(shared.clone(), false).unwrap());

        let h = read_header(view().as_mut()).unwrap();
        assert_eq!(h.evaluate(&Context { now: now_unix(), max_seen: 0, online: true, device: None }), Verdict::Refuse("online"));
        let opened = open(&b, view(), h.clone(), &Unlock::Password(b"vault pw"), false).unwrap();
        let mut fs = crate::fs::mount(Box::new(opened.volume.unwrap()), false, 0).unwrap();
        assert_eq!((fs.kind(), fs.label()), ("exFAT", "QsVault".to_string()));
        fs.write_file("/a.txt", &mut &b"inside"[..], 6, false, &mut |_| true).unwrap();
        drop(fs);
        let opened = open(&b, view(), h.clone(), &Unlock::Identity(&bob), true).unwrap();
        let mut fs = crate::fs::mount(Box::new(opened.volume.unwrap()), true, 0).unwrap();
        let mut out = Vec::new();
        fs.read_file("/a.txt", &mut out, &mut |_| true).unwrap();
        assert_eq!(out, b"inside");
        // A contact paired by a short code opens it with the key the two devices share.
        assert!(open(&b, view(), h.clone(), &Unlock::Contacts(None, &[[8u8; 32], [9u8; 32]]), true).unwrap().volume.is_some());
        assert!(open(&b, view(), h.clone(), &Unlock::Shared(&[[8u8; 32]]), true).is_err());
        assert!(open(&b, view(), h.clone(), &Unlock::Password(b"duress"), true).unwrap().duress);

        // The first header damaged: the copy at the end still opens it.
        shared.lock().unwrap().write_at(20, &[0xAA; 64]).unwrap();
        let h2 = read_header(view().as_mut()).unwrap();
        assert!(open(&b, view(), h2, &Unlock::Password(b"vault pw"), true).is_ok());
        destroy(&b, view().as_mut()).unwrap();
        assert!(read_header(view().as_mut()).is_err());
    }
}
