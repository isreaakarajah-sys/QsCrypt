//! What the installer carries, and where it sits in QsCrypt-Setup.exe.
//!
//! ```text
//! setup program | sealed bundle | info (JSON) | trailer (32 bytes)
//! trailer: "QSSETUP1" | u64 sealed offset | u64 sealed length
//!          | u32 info length | u32 CRC-32 of the 28 bytes before it
//! ```
//!
//! The sealed bundle is a QSASSET1 blob (qscrypt_core::qsc): Argon2id of the
//! activation code + the pepper, then XChaCha20-Poly1305, exactly like the
//! app's fonts. Without the code nothing in it can be read.
//! The info is not secret (version and size, for the first screen).
//!
//! Bundle (inside the seal): `"QSBUNDL1" | u32 count | { u16 name length |
//! name (UTF-8) | u64 size | bytes }*`, little-endian.
//!
//! Plain std only, so it is tested on its own:
//! `rustc --edition 2021 --test bundle.rs -o /tmp/bundle && /tmp/bundle`.

use std::ops::Range;

pub const TRAILER_MAGIC: &[u8; 8] = b"QSSETUP1";
pub const TRAILER_LEN: usize = 32;
pub const BUNDLE_MAGIC: &[u8; 8] = b"QSBUNDL1";
/// The most files a bundle may name (the program, Dokany, a readme...).
const MAX_FILES: u32 = 64;

/// Where the parts are, in bytes from the start of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The setup program itself (also the uninstaller): bytes `0..stub_len`.
    pub stub_len: u64,
    pub sealed: Range<u64>,
    pub info: Range<u64>,
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

pub fn trailer(sealed_off: u64, sealed_len: u64, info_len: u32) -> [u8; TRAILER_LEN] {
    let mut t = [0u8; TRAILER_LEN];
    t[..8].copy_from_slice(TRAILER_MAGIC);
    t[8..16].copy_from_slice(&sealed_off.to_le_bytes());
    t[16..24].copy_from_slice(&sealed_len.to_le_bytes());
    t[24..28].copy_from_slice(&info_len.to_le_bytes());
    let crc = crc32(&t[..28]);
    t[28..32].copy_from_slice(&crc.to_le_bytes());
    t
}

/// The layout from the last 32 bytes of a file of `file_len` bytes, if they are a valid trailer.
pub fn parse_trailer(t: &[u8], file_len: u64) -> Option<Layout> {
    if t.len() != TRAILER_LEN || &t[..8] != TRAILER_MAGIC {
        return None;
    }
    if crc32(&t[..28]) != u32::from_le_bytes(t[28..32].try_into().ok()?) {
        return None;
    }
    let off = u64::from_le_bytes(t[8..16].try_into().ok()?);
    let len = u64::from_le_bytes(t[16..24].try_into().ok()?);
    let info_len = u32::from_le_bytes(t[24..28].try_into().ok()?) as u64;
    let end = off.checked_add(len)?.checked_add(info_len)?.checked_add(TRAILER_LEN as u64)?;
    if end != file_len || off == 0 || len == 0 {
        return None;
    }
    Some(Layout { stub_len: off, sealed: off..off + len, info: off + len..off + len + info_len })
}

/// The layout of a whole file held in memory.
pub fn layout_of(file: &[u8]) -> Option<Layout> {
    let n = file.len();
    if n < TRAILER_LEN {
        return None;
    }
    parse_trailer(&file[n - TRAILER_LEN..], n as u64)
}

/// A plain file name, safe to write into the install folder.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 120
        && name != "."
        && name != ".."
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && name.chars().all(|c| !c.is_control() && !"<>:\"/\\|?*".contains(c))
}

pub fn build_bundle(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    if files.is_empty() || files.len() > MAX_FILES as usize {
        return Err("a bundle holds 1 to 64 files".into());
    }
    let total: usize = files.iter().map(|(n, d)| 2 + n.len() + 8 + d.len()).sum();
    let mut out = Vec::with_capacity(12 + total);
    out.extend_from_slice(BUNDLE_MAGIC);
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for (name, data) in files {
        if !safe_name(name) || name.len() > u16::MAX as usize {
            return Err(format!("not a plain file name: {name}"));
        }
        if files.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name)).count() > 1 {
            return Err(format!("named twice: {name}"));
        }
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(data);
    }
    Ok(out)
}

/// The files of an opened bundle, as names and byte ranges into `data`.
pub fn parse_bundle(data: &[u8]) -> Option<Vec<(String, Range<usize>)>> {
    fn take(data: &[u8], p: &mut usize, n: usize) -> Option<Range<usize>> {
        let end = p.checked_add(n)?;
        if end > data.len() {
            return None;
        }
        let r = *p..end;
        *p = end;
        Some(r)
    }
    if data.len() < 12 || &data[..8] != BUNDLE_MAGIC {
        return None;
    }
    let mut p = 8usize;
    let count = u32::from_le_bytes(data[take(data, &mut p, 4)?].try_into().ok()?);
    if count == 0 || count > MAX_FILES {
        return None;
    }
    let mut out: Vec<(String, Range<usize>)> = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let nl = u16::from_le_bytes(data[take(data, &mut p, 2)?].try_into().ok()?) as usize;
        let name = String::from_utf8(data[take(data, &mut p, nl)?].to_vec()).ok()?;
        let size = u64::from_le_bytes(data[take(data, &mut p, 8)?].try_into().ok()?);
        let range = take(data, &mut p, usize::try_from(size).ok()?)?;
        if !safe_name(&name) || out.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            return None;
        }
        out.push((name, range));
    }
    (p == data.len()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<(String, Vec<u8>)> {
        vec![
            ("QsCrypt.exe".to_string(), (0..70_000u32).map(|i| (i % 251) as u8).collect()),
            ("DokanSetup.exe".to_string(), vec![7u8; 1234]),
            ("اقرأني.txt".to_string(), "مرحبا".as_bytes().to_vec()),
        ]
    }

    #[test]
    fn bundle_round_trips() {
        let files = sample();
        let b = build_bundle(&files).unwrap();
        let parsed = parse_bundle(&b).unwrap();
        assert_eq!(parsed.len(), 3);
        for ((name, data), (pname, range)) in files.iter().zip(&parsed) {
            assert_eq!(name, pname);
            assert_eq!(&b[range.clone()], &data[..]);
        }
    }

    #[test]
    fn bundle_rejects_damage_and_bad_names() {
        let b = build_bundle(&sample()).unwrap();
        assert!(parse_bundle(&b[..b.len() - 1]).is_none());
        let mut longer = b.clone();
        longer.push(0);
        assert!(parse_bundle(&longer).is_none());
        assert!(parse_bundle(b"QSBUNDL1\0\0\0\0").is_none());
        for bad in ["", "..", "a/b", "a\\b", "C:x", "x.", "x ", "a\u{1}"] {
            assert!(build_bundle(&[(bad.to_string(), vec![1])]).is_err(), "{bad:?}");
        }
        assert!(build_bundle(&[("a.txt".into(), vec![1]), ("A.TXT".into(), vec![2])]).is_err());
        assert!(build_bundle(&[]).is_err());
    }

    #[test]
    fn trailer_finds_the_parts() {
        let stub = vec![0x4Du8; 5000];
        let sealed = vec![9u8; 777];
        let info = br#"{"version":"1.0.0"}"#.to_vec();
        let mut file = stub.clone();
        file.extend_from_slice(&sealed);
        file.extend_from_slice(&info);
        file.extend_from_slice(&trailer(stub.len() as u64, sealed.len() as u64, info.len() as u32));
        let l = layout_of(&file).unwrap();
        assert_eq!(l.stub_len, 5000);
        assert_eq!(&file[l.sealed.start as usize..l.sealed.end as usize], &sealed[..]);
        assert_eq!(&file[l.info.start as usize..l.info.end as usize], &info[..]);
        // A plain program (no payload) and any damage give nothing.
        assert!(layout_of(&stub).is_none());
        let mut bad = file.clone();
        let n = bad.len();
        bad[n - 20] ^= 1;
        assert!(layout_of(&bad).is_none());
        let mut shifted = file.clone();
        shifted.insert(0, 0);
        assert!(layout_of(&shifted).is_none());
    }

    #[test]
    fn crc_matches_the_standard() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
