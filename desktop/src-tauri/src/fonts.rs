//! Activation and the app's licensed fonts.
//!
//! The Hacen fonts ship sealed in Android's `assets/fonts.qsa`, built into
//! the exe as is. The activation code opens them through the engine:
//! Argon2id(code + pepper), where the pepper is written into the exe after
//! the build (desktop/tools/pepper), exactly as on Android. The code is never
//! stored. The opened fonts are kept encrypted with DPAPI, so the code is
//! asked once per Windows account, and are served to the UI from memory.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

const SEALED: &[u8] = include_bytes!("../../../android/app/src/main/assets/fonts.qsa");
const STORE: &str = "fonts.bin";
pub const FONTS: [&str; 3] = ["hacen_xxl.ttf", "hacen_xl.ttf", "hacen_print.ttf"];

fn loaded() -> &'static Mutex<HashMap<String, Vec<u8>>> {
    static F: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();
    F.get_or_init(|| Mutex::new(HashMap::new()))
}

fn take<'a>(data: &'a [u8], p: &mut usize, n: usize) -> Option<&'a [u8]> {
    let s = data.get(*p..p.checked_add(n)?)?;
    *p += n;
    Some(s)
}

/// "QSFONTS1" | u32 count | { u16 name length | name | u32 size | bytes }*, little-endian.
fn parse(data: &[u8]) -> Option<HashMap<String, Vec<u8>>> {
    if data.len() < 12 || &data[..8] != b"QSFONTS1" {
        return None;
    }
    let mut p = 8usize;
    let count = u32::from_le_bytes(take(data, &mut p, 4)?.try_into().ok()?);
    let mut out = HashMap::new();
    for _ in 0..count.min(64) {
        let nl = u16::from_le_bytes(take(data, &mut p, 2)?.try_into().ok()?) as usize;
        let name = String::from_utf8(take(data, &mut p, nl)?.to_vec()).ok()?;
        let size = u32::from_le_bytes(take(data, &mut p, 4)?.try_into().ok()?) as usize;
        let bytes = take(data, &mut p, size)?.to_vec();
        out.insert(name, bytes);
    }
    FONTS.iter().all(|f| out.contains_key(*f)).then_some(out)
}

/// Letters and digits only, upper case, digits in English: "k7mp-q4xr", "K7MPQ4XR"
/// and the same typed with ٧ and ٤ on an Arabic keyboard are one code (as on Android).
fn normalize(code: &str) -> String {
    code.chars().map(english_digit).filter(|c| c.is_alphanumeric()).flat_map(|c| c.to_uppercase()).collect()
}

/// ٠-٩ (Arabic keyboards) and ۰-۹ (Persian) as 0-9: the code is written in English digits.
fn english_digit(c: char) -> char {
    match c {
        '\u{0660}'..='\u{0669}' => char::from(b'0' + (c as u32 - 0x0660) as u8),
        '\u{06F0}'..='\u{06F9}' => char::from(b'0' + (c as u32 - 0x06F0) as u8),
        c => c,
    }
}

/// At start: the fonts opened earlier on this Windows account, if any.
pub fn load_saved() -> bool {
    let Ok(Some(mut data)) = crate::app::secret_load(STORE) else {
        return false;
    };
    let r = parse(&data);
    qscrypt_core::util::wipe(&mut data);
    match r {
        Some(map) => {
            *loaded().lock().unwrap_or_else(|e| e.into_inner()) = map;
            true
        }
        None => false,
    }
}

pub fn font(name: &str) -> Option<Vec<u8>> {
    loaded().lock().unwrap_or_else(|e| e.into_inner()).get(name).cloned()
}

#[tauri::command]
pub fn activation_state() -> bool {
    !loaded().lock().unwrap_or_else(|e| e.into_inner()).is_empty()
}

/// Opens the fonts with `code` and keeps them for this Windows account
/// (DPAPI), so the code is not asked again. Slow on purpose (Argon2id, 128 MiB).
pub fn activate_now(code: &str) -> Result<bool, String> {
    let mut key = normalize(code).into_bytes();
    let plain = std::panic::catch_unwind(|| qscrypt_ffi::open_asset(SEALED, &key)).ok().flatten();
    qscrypt_core::util::wipe(&mut key);
    let Some(mut plain) = plain else {
        return Ok(false);
    };
    let Some(map) = parse(&plain) else {
        qscrypt_core::util::wipe(&mut plain);
        return Ok(false);
    };
    let saved = crate::app::secret_store(STORE, &plain);
    qscrypt_core::util::wipe(&mut plain);
    saved?;
    *loaded().lock().unwrap_or_else(|e| e.into_inner()) = map;
    Ok(true)
}

/// True and the fonts unlocked if the code is right.
#[tauri::command]
pub async fn activate(code: String) -> Result<bool, String> {
    crate::engine::blocking(move || activate_now(&code)).await?
}

/// Build check (`QsCrypt.exe --verify-activation=<file>`): whether a code
/// opens the sealed fonts with the pepper written into this exe.
pub fn verify(code: &str) -> bool {
    let mut key = normalize(code).into_bytes();
    let plain = std::panic::catch_unwind(|| qscrypt_ffi::open_asset(SEALED, &key)).ok().flatten();
    qscrypt_core::util::wipe(&mut key);
    match plain {
        Some(mut p) => {
            let ok = parse(&p).is_some();
            qscrypt_core::util::wipe(&mut p);
            ok
        }
        None => false,
    }
}

/// Build tool for changing the activation code (`QsCrypt.exe --reseal-fonts=<file>`):
/// the fonts sealed in this exe, opened with the `old` code and sealed again
/// with the `new` one and this exe's pepper, checked to open with `new`.
/// No plain copy of the fonts is written anywhere. None if `old` is wrong.
pub fn reseal(old: &str, new: &str) -> Option<Vec<u8>> {
    let mut new_key = normalize(new).into_bytes();
    let mut old_key = normalize(old).into_bytes();
    let plain = if new_key.is_empty() || !qscrypt_ffi::pepper_written() {
        None
    } else {
        std::panic::catch_unwind(|| qscrypt_ffi::open_asset(SEALED, &old_key)).ok().flatten()
    };
    qscrypt_core::util::wipe(&mut old_key);
    let sealed = plain.as_ref().filter(|p| parse(p).is_some()).and_then(|p| {
        let s = qscrypt_ffi::seal_asset(p, &new_key)?;
        let back = std::panic::catch_unwind(|| qscrypt_ffi::open_asset(&s, &new_key)).ok().flatten();
        let same = back.as_deref() == Some(&p[..]);
        if let Some(mut b) = back {
            qscrypt_core::util::wipe(&mut b);
        }
        same.then_some(s)
    });
    if let Some(mut p) = plain {
        qscrypt_core::util::wipe(&mut p);
    }
    qscrypt_core::util::wipe(&mut new_key);
    sealed
}

/// Whether this build can activate at all: an exe without its pepper (built
/// but not finished by the build script) never opens the fonts.
pub fn sealed_present() -> bool {
    SEALED.len() > 64
}
