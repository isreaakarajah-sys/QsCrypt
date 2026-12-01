//! Windows Hello (face, fingerprint or PIN) for favourite vaults: the PC's
//! counterpart of the phone's biometric unlock.
//!
//! A Windows Hello key (kept by the TPM when there is one) signs a fixed
//! challenge after the user is verified. The signature (RSA PKCS#1 v1.5, so
//! always the same) is the key that wraps a vault's password; the wrapped
//! blob is also sealed with DPAPI. Without the person in front of the PC,
//! neither QsCrypt nor anything else of this account can unwrap it.

use qscrypt_core::crypto::{ctr_xor, CipherKind};
use qscrypt_core::util::{wipe, xor_into};

const CREDENTIAL: &str = "QsCrypt";
const CHALLENGE: &[u8] = b"QsCrypt Windows Hello favourites v1";
const MAGIC: &[u8; 4] = b"QSH1";

pub fn available() -> bool {
    use windows::Security::Credentials::KeyCredentialManager;
    KeyCredentialManager::IsSupportedAsync().and_then(|op| op.get()).unwrap_or(false)
}

/// Verifies the user with Windows Hello and returns the signature of the
/// fixed challenge. The Hello key is made the first time.
fn sign() -> Result<Vec<u8>, String> {
    use windows::core::HSTRING;
    use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Security::Cryptography::CryptographicBuffer;
    let e = |x: windows::core::Error| x.message().to_string();
    let name = HSTRING::from(CREDENTIAL);
    let mut res = KeyCredentialManager::OpenAsync(&name).map_err(e)?.get().map_err(e)?;
    if res.Status().map_err(e)? == KeyCredentialStatus::NotFound {
        res = KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::FailIfExists).map_err(e)?.get().map_err(e)?;
    }
    match res.Status().map_err(e)? {
        KeyCredentialStatus::Success => {}
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => return Err("cancelled".into()),
        _ => return Err("unavailable".into()),
    }
    let cred = res.Credential().map_err(e)?;
    let buf = CryptographicBuffer::CreateFromByteArray(CHALLENGE).map_err(e)?;
    let sr = cred.RequestSignAsync(&buf).map_err(e)?.get().map_err(e)?;
    if sr.Status().map_err(e)? != KeyCredentialStatus::Success {
        return Err("cancelled".into());
    }
    let out = sr.Result().map_err(e)?;
    let mut arr = windows::core::Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&out, &mut arr).map_err(e)?;
    Ok(arr.to_vec())
}

/// (encryption key, MAC key) for one blob.
fn keys(sig: &[u8], salt: &[u8]) -> ([u8; 32], [u8; 32]) {
    let b = qscrypt_ffi::backend();
    let enc = b.sha256(&[b"qscrypt-hello-enc", sig, salt]);
    let mac = b.sha256(&[b"qscrypt-hello-mac", sig, salt]);
    (enc, mac)
}

fn mac_of(mac_key: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let full = qscrypt_ffi::backend().hmac_sha512(mac_key, &[body]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Wraps a secret so only Windows Hello opens it again.
#[tauri::command]
pub async fn hello_protect(secret: Vec<u8>) -> Result<Vec<u8>, String> {
    crate::engine::blocking(move || {
        let mut secret = secret;
        let mut sig = sign()?;
        let salt = qscrypt_ffi::random_bytes(16).ok_or("no randomness")?;
        let (mut ek, mut mk) = keys(&sig, &salt);
        wipe(&mut sig);
        let cipher = qscrypt_ffi::backend().cipher(CipherKind::Aes, &ek).map_err(|e| e.to_string())?;
        let mut body = secret.clone();
        wipe(&mut secret);
        let mut ks = vec![0u8; body.len()];
        let prefix: [u8; 8] = salt[..8].try_into().map_err(|_| "salt")?;
        ctr_xor(&*cipher, &prefix, 0, &mut ks);
        xor_into(&mut body, &ks);
        let mut blob = Vec::with_capacity(4 + 16 + body.len() + 32);
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&body);
        let tag = mac_of(&mk, &blob);
        blob.extend_from_slice(&tag);
        wipe(&mut ek);
        wipe(&mut mk);
        crate::win::protect(&blob).ok_or_else(|| "dpapi".to_string())
    })
    .await?
}

/// The secret again, after the user passes Windows Hello.
#[tauri::command]
pub async fn hello_unprotect(blob: Vec<u8>) -> Result<Vec<u8>, String> {
    crate::engine::blocking(move || {
        let inner = crate::win::unprotect(&blob).ok_or("dpapi")?;
        if inner.len() < 4 + 16 + 32 || &inner[..4] != MAGIC {
            return Err("corrupt".into());
        }
        let salt = &inner[4..20];
        let body = &inner[20..inner.len() - 32];
        let tag_given = &inner[inner.len() - 32..];
        let mut sig = sign()?;
        let (mut ek, mut mk) = keys(&sig, salt);
        wipe(&mut sig);
        let ok = same(&mac_of(&mk, &inner[..inner.len() - 32]), tag_given);
        wipe(&mut mk);
        if !ok {
            wipe(&mut ek);
            return Err("wrong_key".into());
        }
        let cipher = qscrypt_ffi::backend().cipher(CipherKind::Aes, &ek).map_err(|e| e.to_string())?;
        wipe(&mut ek);
        let mut out = body.to_vec();
        let mut ks = vec![0u8; out.len()];
        let prefix: [u8; 8] = salt[..8].try_into().map_err(|_| "salt")?;
        ctr_xor(&*cipher, &prefix, 0, &mut ks);
        xor_into(&mut out, &ks);
        Ok(out)
    })
    .await?
}

#[tauri::command]
pub fn hello_available() -> bool {
    available()
}
