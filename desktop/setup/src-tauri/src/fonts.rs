//! The Hacen fonts on the installer's own screens.
//!
//! Before the code, the screens show outlines drawn from these fonts when the
//! source was prepared (ui/art.css, tools/setup_art.py): pictures of fixed
//! phrases, never the fonts themselves. The fonts come sealed with the
//! activation code, the same `fonts.qsa` the app carries, so the code that
//! opens the installer opens them too; they stay in this program's memory and
//! go to the page from there (`setup_font`), never to the disk. The
//! uninstaller has no code: it reads the copy QsCrypt keeps for this Windows
//! account (DPAPI). Without either, the page keeps its outlines and the
//! system font.

use std::collections::HashMap;

const SEALED: &[u8] = include_bytes!("../../../../android/app/src/main/assets/fonts.qsa");
pub const NAMES: [&str; 3] = ["hacen_xxl.ttf", "hacen_xl.ttf", "hacen_print.ttf"];
/// QsCrypt's DPAPI entropy (desktop/src-tauri/src/win.rs) and where it keeps
/// the opened fonts, under %LOCALAPPDATA%\com.sajedapps.qscrypt.
const ENTROPY: &[u8] = b"QsCrypt desktop secrets v1";
const SAVED: [&str; 2] = ["secrets", "fonts.bin"];

pub type Fonts = HashMap<String, Vec<u8>>;

fn take<'a>(data: &'a [u8], p: &mut usize, n: usize) -> Option<&'a [u8]> {
    let s = data.get(*p..p.checked_add(n)?)?;
    *p += n;
    Some(s)
}

/// "QSFONTS1" | u32 count | { u16 name length | name | u32 size | bytes }*,
/// little-endian; all three fonts or nothing.
fn parse(data: &[u8]) -> Option<Fonts> {
    if data.len() < 12 || &data[..8] != b"QSFONTS1" {
        return None;
    }
    let mut p = 8usize;
    let count = u32::from_le_bytes(take(data, &mut p, 4)?.try_into().ok()?);
    let mut out = Fonts::new();
    for _ in 0..count.min(64) {
        let nl = u16::from_le_bytes(take(data, &mut p, 2)?.try_into().ok()?) as usize;
        let name = String::from_utf8(take(data, &mut p, nl)?.to_vec()).ok()?;
        let size = u32::from_le_bytes(take(data, &mut p, 4)?.try_into().ok()?) as usize;
        let bytes = take(data, &mut p, size)?.to_vec();
        out.insert(name, bytes);
    }
    out.retain(|n, _| NAMES.contains(&n.as_str()));
    (out.len() == NAMES.len()).then_some(out)
}

fn parse_wiped(mut plain: Vec<u8>) -> Option<Fonts> {
    let r = parse(&plain);
    qscrypt_core::util::wipe(&mut plain);
    r
}

/// The fonts, opened with the activation code (already normalized). Slow on
/// purpose, like the app: Argon2id(code + pepper) with 128 MiB.
pub fn open(code: &str) -> Option<Fonts> {
    if SEALED.len() < 64 || code.is_empty() {
        return None;
    }
    let plain = std::panic::catch_unwind(|| qscrypt_ffi::open_asset(SEALED, code.as_bytes())).ok().flatten()?;
    parse_wiped(plain)
}

/// The copy QsCrypt keeps for this Windows account, if it was activated.
pub fn saved() -> Option<Fonts> {
    let path = SAVED.iter().fold(crate::install::local_app_data()?.join(crate::install::APP_ID), |p, s| p.join(s));
    let blob = std::fs::read(path).ok()?;
    parse_wiped(crate::sys::unprotect(&blob, ENTROPY)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(items: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = b"QSFONTS1".to_vec();
        b.extend_from_slice(&(items.len() as u32).to_le_bytes());
        for (n, d) in items {
            b.extend_from_slice(&(n.len() as u16).to_le_bytes());
            b.extend_from_slice(n.as_bytes());
            b.extend_from_slice(&(d.len() as u32).to_le_bytes());
            b.extend_from_slice(d);
        }
        b
    }

    #[test]
    fn all_three_fonts_or_nothing() {
        let full = bundle(&[("hacen_xxl.ttf", b"a"), ("hacen_xl.ttf", b"bb"), ("hacen_print.ttf", b"ccc"), ("other.ttf", b"x")]);
        let f = parse(&full).expect("three fonts");
        assert_eq!(f.len(), 3);
        assert_eq!(f["hacen_print.ttf"], b"ccc");
        assert!(parse(&bundle(&[("hacen_xxl.ttf", b"a"), ("hacen_xl.ttf", b"bb")])).is_none());
        let mut cut = full.clone();
        cut.truncate(full.len() - 3);
        assert!(parse(&cut).is_none());
        assert!(parse(b"QSFONTS2\0\0\0\0").is_none());
    }
}
