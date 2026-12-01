//! Release step: writes the activation pepper into QsCrypt.exe, or into the
//! engine libraries of an Android APK.
//!
//! The fonts are sealed with Argon2id(activation code + pepper). The pepper
//! is kept with the signing key, never in the repository. This tool finds the
//! slot of `core/crates/qscrypt-ffi/src/pepper.rs` (its 16-byte marker must
//! appear exactly once), writes the pepper there masked, and overwrites the
//! marker, like `android/tools/pepper.py`.
//!
//!     qs-pepper <QsCrypt.exe | app.apk> --pepper-file <QS_ACTIVATION_PEPPER.txt> [--out <file>]
//!
//! An APK (a zip) gets the pepper in every `lib/*/libqscrypt_ffi.so`, which
//! is stored uncompressed, so the layout stays and only the entries' CRCs
//! change. Sign the APK afterwards: the old signature no longer matches
//! (android/finish-apk.bat does both).
//!
//! The pepper file holds 64 hex digits (32 bytes). Without --out the file is
//! changed in place (through a temporary file, so a failure leaves it intact).

use std::process::ExitCode;

const MARKER: &[u8; 16] = b"QsPepperSlot-v1:";
/// The same bytes as MASK in pepper.rs and pepper.py.
const MASK: [u8; 32] = [
    0xb2, 0x3d, 0xa5, 0x8d, 0x91, 0x60, 0x77, 0x0d, 0x1b, 0x4b, 0xfc, 0xd7, 0xb2, 0x36, 0x3e, 0xcc, 0x16, 0x46, 0x0d, 0xc5, 0xbc, 0xc5, 0xad, 0x99, 0xf0, 0x44, 0x1c, 0xd6, 0x2e, 0xbd, 0xb0, 0xe5,
];

fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return Vec::new();
    }
    let first = needle[0];
    let mut out = Vec::new();
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            out.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    out
}

pub fn parse_pepper(text: &str) -> Result<[u8; 32], String> {
    let hex: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if hex.len() != 64 {
        return Err("the pepper must be 32 bytes (64 hex digits)".into());
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "the pepper file is not hexadecimal".to_string())?;
    }
    Ok(out)
}

/// 16 bytes that are not the marker (they only have to hide it).
fn filler() -> [u8; 16] {
    let mut x = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0x9E37_79B9_7F4A_7C15);
    x ^= (std::process::id() as u64) << 32;
    x ^= &x as *const u64 as u64;
    let mut out = [0u8; 16];
    for chunk in out.chunks_mut(8) {
        // SplitMix64
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
    }
    if &out == MARKER {
        out[0] ^= 0xFF;
    }
    out
}

/// Writes the pepper into the image of an exe; returns the slot's offset.
pub fn patch(data: &mut [u8], pepper: &[u8; 32]) -> Result<usize, String> {
    let hits = find_all(data, MARKER);
    match hits.len() {
        0 => return Err("the pepper slot is not in this file (already finished, or not a QsCrypt build)".into()),
        1 => {}
        n => return Err(format!("the pepper marker appears {n} times; expected exactly once")),
    }
    let at = hits[0];
    if at + 48 > data.len() {
        return Err("the pepper slot is cut short".into());
    }
    if data[at + 16..at + 48].iter().any(|&b| b != 0) {
        return Err("the pepper slot is not empty".into());
    }
    data[at..at + 16].copy_from_slice(&filler());
    for i in 0..32 {
        data[at + 16 + i] = pepper[i] ^ MASK[i];
    }
    Ok(at)
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *t = c;
    }
    let mut c = !0u32;
    for &b in data {
        c = table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

fn le16(d: &[u8], at: usize) -> Result<usize, String> {
    d.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or_else(|| "broken zip".to_string())
}

fn le32(d: &[u8], at: usize) -> Result<usize, String> {
    d.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or_else(|| "broken zip".to_string())
}

fn put32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Writes the pepper into every engine library of an APK and fixes their
/// CRCs (local header, central directory, data descriptor). Returns how many.
pub fn patch_apk(data: &mut [u8], pepper: &[u8; 32]) -> Result<usize, String> {
    let eocd = (0..data.len().saturating_sub(21)).rev().find(|&i| &data[i..i + 4] == b"PK\x05\x06").ok_or("not a zip file")?;
    let count = le16(data, eocd + 10)?;
    let mut p = le32(data, eocd + 16)?;
    let mut done = 0;
    for _ in 0..count {
        if data.get(p..p + 4) != Some(&b"PK\x01\x02"[..]) {
            return Err("broken central directory".into());
        }
        let method = le16(data, p + 10)?;
        let csize = le32(data, p + 20)?;
        let usize_ = le32(data, p + 24)?;
        let (nlen, xlen, clen) = (le16(data, p + 28)?, le16(data, p + 30)?, le16(data, p + 32)?);
        let lho = le32(data, p + 42)?;
        let name = String::from_utf8_lossy(data.get(p + 46..p + 46 + nlen).ok_or("broken zip")?).into_owned();
        if name.starts_with("lib/") && name.ends_with("/libqscrypt_ffi.so") {
            if method != 0 {
                return Err(format!("{name} is compressed; expected stored"));
            }
            if data.get(lho..lho + 4) != Some(&b"PK\x03\x04"[..]) {
                return Err(format!("{name}: broken local header"));
            }
            let start = lho + 30 + le16(data, lho + 26)? + le16(data, lho + 28)?;
            let end = start.checked_add(usize_).filter(|&e| e <= data.len()).ok_or("broken zip")?;
            patch(&mut data[start..end], pepper).map_err(|e| format!("{name}: {e}"))?;
            let crc = crc32(&data[start..end]);
            put32(data, lho + 14, crc);
            put32(data, p + 16, crc);
            if le16(data, lho + 6)? & 8 != 0 {
                let d = start + csize;
                let at = if data.get(d..d + 4) == Some(&b"PK\x07\x08"[..]) { d + 4 } else { d };
                put32(data, at, crc);
            }
            eprintln!("  {name}: pepper written");
            done += 1;
        }
        p += 46 + nlen + xlen + clen;
    }
    if done == 0 {
        return Err("no engine library in this APK".into());
    }
    Ok(done)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut exe = None;
    let mut pepper_file = None;
    let mut out = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pepper-file" => {
                pepper_file = args.get(i + 1).cloned();
                i += 1;
            }
            "--out" => {
                out = args.get(i + 1).cloned();
                i += 1;
            }
            a if !a.starts_with("--") && exe.is_none() => exe = Some(a.to_string()),
            a => return Err(format!("unknown argument: {a}")),
        }
        i += 1;
    }
    let exe = exe.ok_or("usage: qs-pepper <QsCrypt.exe | app.apk> --pepper-file <file> [--out <file>]")?;
    let pepper_file = pepper_file.ok_or("--pepper-file is required")?;
    let text = std::fs::read_to_string(&pepper_file).map_err(|e| format!("{pepper_file}: {e}"))?;
    let pepper = parse_pepper(&text)?;
    let mut data = std::fs::read(&exe).map_err(|e| format!("{exe}: {e}"))?;
    let is_apk = data.starts_with(b"PK\x03\x04");
    let at = if is_apk { patch_apk(&mut data, &pepper)? } else { patch(&mut data, &pepper)? };
    let dest = out.unwrap_or_else(|| exe.clone());
    let tmp = format!("{dest}.pepper-tmp");
    std::fs::write(&tmp, &data).map_err(|e| format!("{tmp}: {e}"))?;
    std::fs::rename(&tmp, &dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{dest}: {e}")
    })?;
    if is_apk {
        eprintln!("pepper written into {at} engine libraries of {dest} (sign it now)");
    } else {
        eprintln!("pepper written at offset 0x{at:x} of {dest}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qs-pepper: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Vec<u8> {
        let mut d = vec![0x5Au8; 4096];
        d[1000..1016].copy_from_slice(MARKER);
        d[1016..1048].fill(0);
        d
    }

    #[test]
    fn writes_the_masked_pepper_once() {
        let mut d = image();
        let pepper = [0x11u8; 32];
        assert_eq!(patch(&mut d, &pepper).unwrap(), 1000);
        assert_ne!(&d[1000..1016], MARKER);
        for i in 0..32 {
            assert_eq!(d[1016 + i] ^ MASK[i], 0x11);
        }
        // What pepper.rs reads back: raw[16 + i] ^ MASK[i].
        let back: Vec<u8> = (0..32).map(|i| d[1016 + i] ^ MASK[i]).collect();
        assert_eq!(back, pepper.to_vec());
        // Everything else is untouched.
        assert!(d[..1000].iter().all(|&b| b == 0x5A) && d[1048..].iter().all(|&b| b == 0x5A));
        // A second run refuses: the marker is gone.
        assert!(patch(&mut d, &pepper).is_err());
    }

    /// A minimal zip: entries stored (method 0), the second with a data descriptor.
    fn zip(entries: &[(&str, Vec<u8>, bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, body, descriptor) in entries {
            let lho = out.len() as u32;
            let crc = crc32(body);
            let flags: u16 = if *descriptor { 8 } else { 0 };
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&(if *descriptor { 0 } else { crc }).to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(body);
            if *descriptor {
                out.extend_from_slice(b"PK\x07\x08");
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(body.len() as u32).to_le_bytes());
                out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            }
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&flags.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&[0; 4]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&lho.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn finishes_an_apk_and_fixes_its_crcs() {
        let mut apk = zip(&[
            ("AndroidManifest.xml", vec![1, 2, 3], false),
            ("lib/arm64-v8a/libqscrypt_ffi.so", image(), false),
            ("lib/armeabi-v7a/libqscrypt_ffi.so", image(), true),
        ]);
        let pepper = [0x42u8; 32];
        assert_eq!(patch_apk(&mut apk, &pepper).unwrap(), 2);
        assert!(find_all(&apk, MARKER).is_empty(), "both markers gone");
        // Every CRC in the archive matches its entry again (as Android checks).
        let eocd = apk.len() - 22;
        let mut p = le32(&apk, eocd + 16).unwrap();
        for _ in 0..3 {
            let crc = le32(&apk, p + 16).unwrap() as u32;
            let size = le32(&apk, p + 24).unwrap();
            let nlen = le16(&apk, p + 28).unwrap();
            let lho = le32(&apk, p + 42).unwrap();
            let flags = le16(&apk, lho + 6).unwrap();
            let start = lho + 30 + le16(&apk, lho + 26).unwrap() + le16(&apk, lho + 28).unwrap();
            assert_eq!(crc32(&apk[start..start + size]), crc);
            let local = if flags & 8 != 0 { le32(&apk, start + size + 4).unwrap() } else { le32(&apk, lho + 14).unwrap() };
            assert_eq!(local as u32, crc);
            p += 46 + nlen;
        }
        // Done once only.
        assert!(patch_apk(&mut apk, &pepper).is_err());
        assert!(patch_apk(&mut zip(&[("classes.dex", vec![0; 10], false)]), &pepper).is_err());
    }

    #[test]
    fn refuses_two_markers_and_bad_files() {
        let mut d = image();
        d[3000..3016].copy_from_slice(MARKER);
        assert!(patch(&mut d, &[1; 32]).unwrap_err().contains("2 times"));
        let mut none = vec![0u8; 100];
        assert!(patch(&mut none, &[1; 32]).is_err());
        assert!(parse_pepper("abcd").is_err());
        assert!(parse_pepper(&"zz".repeat(32)).is_err());
        assert_eq!(parse_pepper(&format!("{}\n", "0f".repeat(32))).unwrap(), [0x0f; 32]);
    }
}
