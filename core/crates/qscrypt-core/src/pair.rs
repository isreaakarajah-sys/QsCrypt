//! Adding a friend with a short code, for a device that has no camera (a
//! laptop): it shows a QR code, the friend's phone reads it and shows a
//! short code, and that code is typed on the device without a camera.
//!
//! A card (public keys, about 1.3 KB) cannot travel in a short code, so the
//! two devices derive a key that only they know, and each encrypts to the
//! other with it (shared-key slots, see `qsc2`). The phone also keeps the
//! other device's card from the QR code, as with any contact: its own card,
//! or its linked identity's (`QSID2:`, see `link`) so files reach every one
//! of that person's devices.
//!
//! ```text
//! offer = "QSPAIR1:" base45( 1 | R[32] | kind (1 QSID1, 2 QSID2) | card bytes | crc32 )
//! code  = 7 random symbols + 1 check symbol, Crockford base32 (35 bits): "K7MP-Q4XR"
//! salt  = SHA-256("QsCrypt pair v1" | R | fingerprint(card))
//! key   = HKDF-SHA-512("QsCrypt pair v1 key", Argon2id(code, salt, 128 MiB, 4 passes) | R, fingerprint(card))
//! ```
//!
//! Without the QR code (R, 256 bits) there is nothing to guess. Someone who
//! photographed the QR code still needs the code: 35 bits, each guess an
//! Argon2id run with 128 MiB. The check symbol catches a mistyped symbol
//! (always) and a code read from another QR code (31 times in 32), so a
//! typo is reported instead of silently pairing with the wrong key.

use crate::crypto::Backend;
use crate::error::{Error, Result};
use crate::identity::{PublicIdentity, CARD_PREFIX};
use crate::kdf::hkdf_sha512;
use crate::link::{Group, GROUP_PREFIX};
use crate::util::{base45_decode, base45_encode, crc32, Secret};

pub const OFFER_PREFIX: &str = "QSPAIR1:";
const VERSION: u8 = 1;
/// Symbols in a code, the check symbol included.
pub const CODE_LEN: usize = 8;
/// Crockford's base32: no I, L, O or U, so nothing reads as something else.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Argon2id cost of the pairing key, as for the activation password.
pub const KDF_MEMORY_KIB: u32 = 128 * 1024;
pub const KDF_PASSES: u32 = 4;

/// What the device without a camera shows: the card to add and a fresh secret.
pub struct Offer {
    secret: [u8; 32],
    /// The card to add: the device's own (`QSID1:`) or its linked identity's (`QSID2:`).
    pub card: String,
    /// Fingerprint of that card's keys (the group's, for a linked identity).
    fingerprint: [u8; 32],
}

/// A card as the engine writes it, and its fingerprint (a group's signatures are checked).
fn canonical(backend: &dyn Backend, text: &str) -> Result<(String, [u8; 32])> {
    let t = text.trim();
    if t.starts_with(GROUP_PREFIX) {
        let g = Group::parse(backend, t)?;
        return Ok((g.card(), g.fingerprint(backend)));
    }
    let p = PublicIdentity::parse_card(t)?;
    Ok((p.card(), p.fingerprint(backend)))
}

impl Offer {
    /// An offer for `card`: this device's own, or its linked identity's.
    pub fn new(backend: &dyn Backend, card: &str) -> Result<Offer> {
        let (card, fingerprint) = canonical(backend, card)?;
        let mut secret = [0u8; 32];
        backend.fill_random(&mut secret)?;
        Ok(Offer { secret, card, fingerprint })
    }

    /// The QR code's text (QR alphanumeric mode only).
    pub fn text(&self) -> String {
        // The card's bytes behind its prefix (they carry their own CRC).
        let (kind, body) = match self.card.strip_prefix(GROUP_PREFIX) {
            Some(rest) => (2u8, rest),
            None => (1u8, self.card.strip_prefix(CARD_PREFIX).unwrap_or("")),
        };
        let mut b = vec![VERSION];
        b.extend_from_slice(&self.secret);
        b.push(kind);
        b.extend_from_slice(&base45_decode(body).unwrap_or_default());
        let c = crc32(&b);
        b.extend_from_slice(&c.to_le_bytes());
        format!("{OFFER_PREFIX}{}", base45_encode(&b))
    }

    /// Finds the offer in a text (a QR code holds only the offer; a pasted
    /// message may have more around it).
    pub fn parse(backend: &dyn Backend, text: &str) -> Result<Offer> {
        let i = text.find(OFFER_PREFIX).ok_or_else(|| Error::invalid("not a QsCrypt pairing code"))?;
        let body: String = text[i + OFFER_PREFIX.len()..].chars().take_while(|c| c.is_ascii() && is_base45(*c as u8)).collect();
        Offer::decode(backend, &body).or_else(|e| if body.ends_with(' ') { Offer::decode(backend, body.trim_end()) } else { Err(e) })
    }

    fn decode(backend: &dyn Backend, body: &str) -> Result<Offer> {
        let bad = || Error::invalid("damaged pairing code");
        let b = base45_decode(body).ok_or_else(bad)?;
        if b.len() < 1 + 32 + 1 + 4 || b[0] != VERSION {
            return Err(bad());
        }
        let (data, crc) = b.split_at(b.len() - 4);
        if crc32(data) != u32::from_le_bytes(crc.try_into().unwrap()) {
            return Err(bad());
        }
        let prefix = match data[33] {
            1 => CARD_PREFIX,
            2 => GROUP_PREFIX,
            _ => return Err(bad()),
        };
        let (card, fingerprint) = canonical(backend, &format!("{prefix}{}", base45_encode(&data[34..]))).map_err(|_| bad())?;
        Ok(Offer { secret: data[1..33].try_into().unwrap(), card, fingerprint })
    }

    /// The name on the card (the person, for a linked identity).
    pub fn name(&self, backend: &dyn Backend) -> String {
        crate::link::parse_any(backend, &self.card).map(|(n, _)| n).unwrap_or_default()
    }

    /// Ties the check symbol to this offer, so a code from another QR code is caught.
    fn check_offset(&self, backend: &dyn Backend) -> u32 {
        (backend.sha256(&[b"QsCrypt pair check v1", &self.secret])[0] & 31) as u32
    }

    fn check_symbol(&self, backend: &dyn Backend, symbols: &[u8]) -> u8 {
        // Odd weights are invertible mod 32: any single wrong symbol changes the sum.
        let sum: u32 = symbols.iter().enumerate().map(|(i, &x)| (2 * i as u32 + 1) * x as u32).sum();
        ((sum + self.check_offset(backend)) % 32) as u8
    }

    /// A fresh code for this offer, shown as "XXXX-XXXX".
    pub fn new_code(&self, backend: &dyn Backend) -> Result<String> {
        let mut r = [0u8; CODE_LEN - 1];
        backend.fill_random(&mut r)?;
        let mut v: Vec<u8> = r.iter().map(|b| b & 31).collect();
        v.push(self.check_symbol(backend, &v));
        let s: String = v.iter().map(|&x| ALPHABET[x as usize] as char).collect();
        Ok(format!("{}-{}", &s[..4], &s[4..]))
    }

    /// Reads a typed code: case, dashes and spaces do not matter, O reads as
    /// 0 and I or L as 1, Arabic-Indic digits as digits. None if it is not a
    /// code for this offer.
    pub fn parse_code(&self, backend: &dyn Backend, typed: &str) -> Option<[u8; CODE_LEN]> {
        let mut v = Vec::with_capacity(CODE_LEN);
        for ch in typed.chars() {
            let c = match ch {
                '-' | '_' | '.' | ' ' | '\t' | '\u{00A0}' | '\u{2010}'..='\u{2015}' | '\u{2212}' => continue,
                // Direction marks and other invisible characters a copy may bring.
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' => continue,
                '\u{0660}'..='\u{0669}' => char::from(b'0' + (ch as u32 - 0x0660) as u8),
                '\u{06F0}'..='\u{06F9}' => char::from(b'0' + (ch as u32 - 0x06F0) as u8),
                c => c.to_ascii_uppercase(),
            };
            let c = match c {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let x = ALPHABET.iter().position(|&a| a as char == c)? as u8;
            v.push(x);
            if v.len() > CODE_LEN {
                return None;
            }
        }
        if v.len() != CODE_LEN || self.check_symbol(backend, &v[..CODE_LEN - 1]) != v[CODE_LEN - 1] {
            return None;
        }
        v.try_into().ok()
    }

    /// The key both devices derive from this offer and the code. Slow on
    /// purpose (Argon2id, 128 MiB): call it off the main thread.
    pub fn key(&self, backend: &dyn Backend, code: &[u8; CODE_LEN]) -> Result<Secret> {
        self.key_with(backend, code, KDF_MEMORY_KIB, KDF_PASSES)
    }

    fn key_with(&self, backend: &dyn Backend, code: &[u8; CODE_LEN], memory_kib: u32, passes: u32) -> Result<Secret> {
        let fp = self.fingerprint;
        let salt = backend.sha256(&[b"QsCrypt pair v1", &self.secret, &fp]);
        let symbols: Vec<u8> = code.iter().map(|&x| ALPHABET[x as usize & 31]).collect();
        let mut stretched = Secret::new(32);
        backend.argon2id(&symbols, &salt, memory_kib, passes, 1, &mut stretched)?;
        let mut ikm = Secret::new(64);
        ikm[..32].copy_from_slice(&stretched);
        ikm[32..].copy_from_slice(&self.secret);
        let mut key = Secret::new(32);
        hkdf_sha512(backend, b"QsCrypt pair v1 key", &ikm, &fp, &mut key)?;
        Ok(key)
    }
}

impl Drop for Offer {
    fn drop(&mut self) {
        crate::util::wipe(&mut self.secret);
    }
}

fn is_base45(c: u8) -> bool {
    c.is_ascii_digit() || c.is_ascii_uppercase() || b" $%*+-./:".contains(&c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::SecretIdentity;
    use crate::qsc::{Meta, Params};
    use crate::qsc2::{self, Options, Policy, Unlock};
    use crate::reference::RefBackend;

    fn key(o: &Offer, b: &dyn Backend, code: &[u8; CODE_LEN]) -> [u8; 32] {
        o.key_with(b, code, 64, 1).unwrap()[..].try_into().unwrap()
    }

    #[test]
    fn offers_round_trip_and_reject_damage() {
        let b = RefBackend::with_fakes();
        let laptop = SecretIdentity::generate(&b, "حاسوب سامي").unwrap();
        let o = Offer::new(&b, &laptop.public.card()).unwrap();
        let text = o.text();
        assert!(text.starts_with(OFFER_PREFIX));
        assert!(text.bytes().all(|c| b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:".contains(&c)), "QR alphanumeric only");
        let back = Offer::parse(&b, &text).unwrap();
        assert_eq!(back.card, laptop.public.card());
        assert_eq!(back.secret, o.secret);
        assert_eq!(back.fingerprint, laptop.public.fingerprint(&b));
        assert_eq!(back.name(&b), "حاسوب سامي");
        assert!(Offer::parse(&b, &format!("امسح هذا:\n{text}\nشكراً")).is_ok(), "text around it");
        assert!(Offer::parse(&b, &laptop.public.card()).is_err(), "a card is not an offer");
        assert!(Offer::new(&b, "QSID1:XYZ").is_err(), "a damaged card makes no offer");
        let mut damaged = text.clone().into_bytes();
        let i = damaged.len() / 2;
        damaged[i] = if damaged[i] == b'A' { b'B' } else { b'A' };
        assert!(Offer::parse(&b, std::str::from_utf8(&damaged).unwrap()).is_err());
        assert!(Offer::parse(&b, &text[..text.len() - 3]).is_err());
    }

    #[test]
    fn a_linked_identity_offers_its_group_card() {
        let b = RefBackend::with_fakes();
        let pc = SecretIdentity::generate(&b, "PC").unwrap();
        let phone = SecretIdentity::generate(&b, "Phone").unwrap();
        let mut g = Group::unsigned(&b, "سامي", vec![pc.public.clone(), phone.public.clone()]).unwrap();
        g.sign(&b, &pc).unwrap();
        g.sign(&b, &phone).unwrap();
        let o = Offer::new(&b, &g.card()).unwrap();
        let text = o.text();
        assert!(text.len() < 4296, "fits one QR code at level L: {}", text.len());
        let back = Offer::parse(&b, &text).unwrap();
        assert_eq!(back.card, g.card());
        assert_eq!(back.fingerprint, g.fingerprint(&b));
        assert_eq!(back.name(&b), "سامي");
        // A group signed by only one of its devices is refused.
        let mut half = Group::unsigned(&b, "سامي", vec![pc.public.clone(), phone.public.clone()]).unwrap();
        half.sign(&b, &pc).unwrap();
        assert!(Offer::new(&b, &half.card()).is_err());
    }

    #[test]
    fn codes_are_short_forgiving_and_checked() {
        let b = RefBackend::with_fakes();
        let laptop = SecretIdentity::generate(&b, "Laptop").unwrap();
        let o = Offer::new(&b, &laptop.public.card()).unwrap();
        let other = Offer::new(&b, &laptop.public.card()).unwrap();
        let mut caught_other = 0;
        for _ in 0..64 {
            let code = o.new_code(&b).unwrap();
            assert_eq!(code.len(), 9);
            assert_eq!(&code[4..5], "-");
            let v = o.parse_code(&b, &code).expect("its own code");
            assert_eq!(o.parse_code(&b, &code.to_lowercase().replace('-', " ")), Some(v));
            assert_eq!(o.parse_code(&b, &format!("\u{200F}{}\u{200F}", code.replace('-', ""))), Some(v));
            // Every single wrong symbol is caught.
            let clean: Vec<u8> = code.bytes().filter(|&c| c != b'-').collect();
            for pos in 0..CODE_LEN {
                for &a in ALPHABET.iter() {
                    if a == clean[pos] {
                        continue;
                    }
                    let mut t = clean.clone();
                    t[pos] = a;
                    assert!(o.parse_code(&b, std::str::from_utf8(&t).unwrap()).is_none(), "{code} with {} at {pos}", a as char);
                }
            }
            if other.parse_code(&b, &code).is_none() {
                caught_other += 1;
            }
        }
        assert!(caught_other >= 50, "a code for another QR code is caught almost always ({caught_other}/64)");
        assert!(o.parse_code(&b, "").is_none());
        assert!(o.parse_code(&b, "ABC").is_none());
    }

    #[test]
    fn look_alike_symbols_and_arabic_digits() {
        let b = RefBackend::with_fakes();
        let laptop = SecretIdentity::generate(&b, "Laptop").unwrap();
        let o = Offer::new(&b, &laptop.public.card()).unwrap();
        // Builds a valid code with 0, 1 and digits in it, then types it the forgiving ways.
        let body = [0u8, 1, 2, 3, 0, 1, 9];
        let check = o.check_symbol(&b, &body);
        let mut code: String = body.iter().map(|&x| ALPHABET[x as usize] as char).collect();
        code.push(ALPHABET[check as usize] as char);
        let want = o.parse_code(&b, &code).unwrap();
        let typed = code.replacen('0', "o", 1).replacen('1', "l", 1).replacen('1', "I", 1);
        assert_eq!(o.parse_code(&b, &typed), Some(want));
        let arabic: String = code.chars().map(|c| if c.is_ascii_digit() { char::from_u32(0x0660 + c.to_digit(10).unwrap()).unwrap() } else { c }).collect();
        assert_eq!(o.parse_code(&b, &arabic), Some(want));
        let persian: String = code.chars().map(|c| if c.is_ascii_digit() { char::from_u32(0x06F0 + c.to_digit(10).unwrap()).unwrap() } else { c }).collect();
        assert_eq!(o.parse_code(&b, &persian), Some(want));
    }

    #[test]
    fn both_devices_derive_the_same_key_and_encrypt_to_each_other() {
        let b = RefBackend::with_fakes();
        let laptop = SecretIdentity::generate(&b, "Laptop").unwrap();
        let phone = SecretIdentity::generate(&b, "Phone").unwrap();
        // The laptop shows its offer; the phone reads it and shows a code.
        let shown = Offer::new(&b, &laptop.public.card()).unwrap();
        let read = Offer::parse(&b, &shown.text()).unwrap();
        let code_text = read.new_code(&b).unwrap();
        let on_phone = key(&read, &b, &read.parse_code(&b, &code_text).unwrap());
        // The code is typed on the laptop.
        let on_laptop = key(&shown, &b, &shown.parse_code(&b, &code_text.to_lowercase()).unwrap());
        assert_eq!(on_phone, on_laptop);
        // Another code or another offer gives another key.
        let other_code = read.new_code(&b).unwrap();
        assert_ne!(key(&read, &b, &read.parse_code(&b, &other_code).unwrap()), on_phone);
        let again = Offer::new(&b, &laptop.public.card()).unwrap();
        assert_ne!(key(&again, &b, &shown.parse_code(&b, &code_text).unwrap()), on_phone);

        let params = Params { memory_kib: 64, iterations: 1, lanes: 1, chunk_size: 4096 };
        let meta = |n: usize| Meta { name: "msg".into(), modified: 0, size: n as u64 };
        // Laptop to phone: only the shared key (the laptop has no card of the phone).
        let o = Options { password: None, duress: None, recovery: None, recipients: &[], shared: &[on_laptop], signer: Some(&laptop), policy: Policy::default(), params };
        let mut f = Vec::new();
        qsc2::encrypt(&b, &o, &meta(5), 0, &mut &b"hello"[..], &mut f, &mut |_, _| true).unwrap();
        let mut input = &f[..];
        let h = qsc2::read_header(&mut input).unwrap();
        let u = qsc2::unlock(&b, &h, &Unlock::Contacts(Some(&phone), &[on_phone])).unwrap();
        let mut out = Vec::new();
        let d = qsc2::decrypt(&b, &h, &u.file_key, &mut input, Some(&mut out), &mut |_, _| true).unwrap();
        assert_eq!(out, b"hello");
        assert_eq!(d.signer, Some(laptop.public.ed25519), "the phone knows who signed: the card came in the offer");
        assert!(d.signature_valid);
        // Phone to laptop: the card that came in the offer.
        let cards = [PublicIdentity::parse_card(&read.card).unwrap()];
        let o2 = Options { password: None, duress: None, recovery: None, recipients: &cards, shared: &[], signer: None, policy: Policy::default(), params };
        let mut f2 = Vec::new();
        qsc2::encrypt(&b, &o2, &meta(3), 0, &mut &b"hey"[..], &mut f2, &mut |_, _| true).unwrap();
        let h2 = qsc2::read_header(&mut &f2[..]).unwrap();
        assert!(qsc2::unlock(&b, &h2, &Unlock::Identity(&laptop)).is_ok());
    }
}
