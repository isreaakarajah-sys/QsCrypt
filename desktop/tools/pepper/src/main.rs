//! Release step for Windows: writes the activation pepper into QsCrypt.exe.
//!
//! The fonts are sealed with Argon2id(activation code + pepper). The pepper
//! is kept with the signing key, never in the repository. This tool finds the
//! slot of `core/crates/qscrypt-ffi/src/pepper.rs` in the built exe (its
//! 16-byte marker must appear exactly once), writes the pepper there masked,
//! and overwrites the marker, exactly like `android/tools/pepper.py` does for
//! the APK's library.
//!
//!     qs-pepper <QsCrypt.exe> --pepper-file <QS_ACTIVATION_PEPPER.txt> [--out <file>]
//!
//! The pepper file holds 64 hex digits (32 bytes). Without --out the exe is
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
    let exe = exe.ok_or("usage: qs-pepper <QsCrypt.exe> --pepper-file <file> [--out <file>]")?;
    let pepper_file = pepper_file.ok_or("--pepper-file is required")?;
    let text = std::fs::read_to_string(&pepper_file).map_err(|e| format!("{pepper_file}: {e}"))?;
    let pepper = parse_pepper(&text)?;
    let mut data = std::fs::read(&exe).map_err(|e| format!("{exe}: {e}"))?;
    let at = patch(&mut data, &pepper)?;
    let dest = out.unwrap_or_else(|| exe.clone());
    let tmp = format!("{dest}.pepper-tmp");
    std::fs::write(&tmp, &data).map_err(|e| format!("{tmp}: {e}"))?;
    std::fs::rename(&tmp, &dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{dest}: {e}")
    })?;
    eprintln!("pepper written at offset 0x{at:x} of {dest}");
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
