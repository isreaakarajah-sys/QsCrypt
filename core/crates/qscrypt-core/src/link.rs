//! Linking the phone and the PC into one identity.
//!
//! Each device keeps its own keys (a stolen device can be unlinked). The
//! group card `QSID2:` lists the devices' public keys, each device's
//! signature over the list, and one name: whoever encrypts for the group
//! encrypts for every device, so either opens the file.
//!
//! Linking happens face to face, with no network:
//!
//! 1. Device A shows `QSLA1:` (a fresh nonce, its name and public keys).
//! 2. Device B reads it and shows `QSLB1:` (its nonce, name, public keys,
//!    and its signature over the group) and a 6-digit code.
//! 3. A reads that, checks B's signature, and shows the same 6-digit code.
//!    Both codes match only if neither QR was swapped on the way.
//! 4. Once the user confirms, A signs the group and shows `QSLC1:` (its
//!    signature); B reads it and both hold the same group card.
//!
//! Everything is in base45 after an alphanumeric prefix, so each QR code is
//! in alphanumeric mode (a two-device group card fits one QR code, version
//! 40 at error correction level L).

use crate::crypto::Backend;
use crate::error::{Error, Result};
use crate::identity::{PublicIdentity, SecretIdentity, CARD_PREFIX, ED25519_LEN, MLKEM_EK_LEN, X25519_LEN};
use crate::util::{base45_decode, base45_encode, crc32};

pub const GROUP_PREFIX: &str = "QSID2:";
pub const OFFER_PREFIX: &str = "QSLA1:";
pub const ANSWER_PREFIX: &str = "QSLB1:";
pub const FINAL_PREFIX: &str = "QSLC1:";
/// The phone and the PC (and room to grow).
pub const MAX_DEVICES: usize = 4;
const KEYS_LEN: usize = X25519_LEN + ED25519_LEN + MLKEM_EK_LEN;
const NONCE_LEN: usize = 16;
const MAX_NAME: usize = 64;

/// One identity on several devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    /// In fingerprint order (the order everyone signs).
    pub devices: Vec<PublicIdentity>,
    /// `sigs[i]` is `devices[i]`'s signature over [Group::signed_bytes].
    pub sigs: Vec<[u8; 64]>,
}

fn keys_of(p: &PublicIdentity) -> Vec<u8> {
    let mut b = Vec::with_capacity(KEYS_LEN);
    b.extend_from_slice(&p.x25519);
    b.extend_from_slice(&p.ed25519);
    b.extend_from_slice(&p.mlkem);
    b
}

fn device_from(b: &[u8], name: &str) -> PublicIdentity {
    PublicIdentity {
        name: name.to_string(),
        x25519: b[..32].try_into().unwrap(),
        ed25519: b[32..64].try_into().unwrap(),
        mlkem: b[64..KEYS_LEN].to_vec(),
    }
}

fn clamp(name: &str) -> String {
    let mut n: String = name.trim().chars().filter(|c| !c.is_control()).collect();
    while n.len() > MAX_NAME {
        n.pop();
    }
    n
}

fn bad(what: &str) -> Error {
    Error::invalid(format!("damaged {what}"))
}

/// A little reader over a decoded message.
struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n)?)?;
        self.p += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn name(&mut self) -> Option<String> {
        let n = self.u8()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    fn done(&self) -> bool {
        self.p == self.b.len()
    }
}

fn push_name(b: &mut Vec<u8>, name: &str) {
    let n = clamp(name);
    b.push(n.len() as u8);
    b.extend_from_slice(n.as_bytes());
}

/// Decodes `prefix` + base45 with a trailing CRC-32.
fn unwrap_text(text: &str, prefix: &str, what: &str) -> Result<Vec<u8>> {
    let t = text.trim();
    let rest = t.strip_prefix(prefix).ok_or_else(|| Error::invalid(format!("not a QsCrypt {what}")))?;
    let mut b = base45_decode(rest).ok_or_else(|| bad(what))?;
    if b.len() < 5 {
        return Err(bad(what));
    }
    let c = u32::from_le_bytes(b[b.len() - 4..].try_into().unwrap());
    b.truncate(b.len() - 4);
    if crc32(&b) != c || b[0] != 1 {
        return Err(bad(what));
    }
    Ok(b)
}

fn wrap_text(prefix: &str, mut b: Vec<u8>) -> String {
    let c = crc32(&b);
    b.extend_from_slice(&c.to_le_bytes());
    format!("{prefix}{}", base45_encode(&b))
}

impl Group {
    /// The group of `devices` (any order) under `name`, not yet signed.
    pub fn unsigned(backend: &dyn Backend, name: &str, mut devices: Vec<PublicIdentity>) -> Result<Group> {
        if devices.is_empty() || devices.len() > MAX_DEVICES {
            return Err(Error::invalid("a group has 1 to 4 devices"));
        }
        devices.sort_by_key(|d| d.fingerprint(backend));
        devices.dedup_by(|a, b| a.fingerprint(backend) == b.fingerprint(backend));
        let name = clamp(name);
        for d in &mut devices {
            d.name = name.clone();
        }
        let n = devices.len();
        Ok(Group { name, devices, sigs: vec![[0u8; 64]; n] })
    }

    /// What every device signs: the name and every device's keys, in order.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut b = b"QsCrypt group v1".to_vec();
        push_name(&mut b, &self.name);
        b.push(self.devices.len() as u8);
        for d in &self.devices {
            b.extend_from_slice(&keys_of(d));
        }
        b
    }

    fn index_of(&self, backend: &dyn Backend, p: &PublicIdentity) -> Option<usize> {
        let f = p.fingerprint(backend);
        self.devices.iter().position(|d| d.fingerprint(backend) == f)
    }

    /// Adds this device's signature.
    pub fn sign(&mut self, backend: &dyn Backend, me: &SecretIdentity) -> Result<()> {
        let i = self.index_of(backend, &me.public).ok_or_else(|| Error::invalid("this device is not in the group"))?;
        self.sigs[i] = me.sign(backend, &self.signed_bytes())?;
        Ok(())
    }

    /// Records the signature of `device`, if it is valid.
    pub fn add_signature(&mut self, backend: &dyn Backend, device: &PublicIdentity, sig: &[u8; 64]) -> Result<()> {
        let i = self.index_of(backend, device).ok_or_else(|| Error::invalid("that device is not in the group"))?;
        if !backend.ed25519_verify(&self.devices[i].ed25519, &self.signed_bytes(), sig) {
            return Err(Error::invalid("the other device's signature does not match"));
        }
        self.sigs[i] = *sig;
        Ok(())
    }

    /// Every device signed the same list: none was added behind another's back.
    pub fn verify(&self, backend: &dyn Backend) -> Result<()> {
        let msg = self.signed_bytes();
        if self.sigs.len() != self.devices.len() {
            return Err(bad("group card"));
        }
        for (d, s) in self.devices.iter().zip(&self.sigs) {
            if !backend.ed25519_verify(&d.ed25519, &msg, s) {
                return Err(Error::invalid("a device of this group did not sign it"));
            }
        }
        Ok(())
    }

    /// The group card (what the QR code holds).
    pub fn card(&self) -> String {
        let mut b = vec![1u8];
        push_name(&mut b, &self.name);
        b.push(self.devices.len() as u8);
        for d in &self.devices {
            b.extend_from_slice(&keys_of(d));
        }
        for s in &self.sigs {
            b.extend_from_slice(s);
        }
        wrap_text(GROUP_PREFIX, b)
    }

    /// Reads a group card and checks every device's signature.
    pub fn parse(backend: &dyn Backend, text: &str) -> Result<Group> {
        let b = unwrap_text(text, GROUP_PREFIX, "group card")?;
        let mut r = Rd { b: &b, p: 1 };
        let name = r.name().ok_or_else(|| bad("group card"))?;
        let n = r.u8().ok_or_else(|| bad("group card"))? as usize;
        if n == 0 || n > MAX_DEVICES {
            return Err(bad("group card"));
        }
        let mut devices = Vec::with_capacity(n);
        for _ in 0..n {
            devices.push(device_from(r.take(KEYS_LEN).ok_or_else(|| bad("group card"))?, &name));
        }
        let mut sigs = Vec::with_capacity(n);
        for _ in 0..n {
            sigs.push(r.take(64).ok_or_else(|| bad("group card"))?.try_into().unwrap());
        }
        if !r.done() {
            return Err(bad("group card"));
        }
        let g = Group { name, devices, sigs };
        // The order everyone signed: refuse a reordered or duplicated list.
        let mut sorted = g.devices.clone();
        sorted.sort_by_key(|d| d.fingerprint(backend));
        sorted.dedup_by(|a, b| a.fingerprint(backend) == b.fingerprint(backend));
        if sorted != g.devices {
            return Err(bad("group card"));
        }
        g.verify(backend)?;
        Ok(g)
    }

    /// Identifies the group's keys (not the name).
    pub fn fingerprint(&self, backend: &dyn Backend) -> [u8; 32] {
        let f: Vec<[u8; 32]> = self.devices.iter().map(|d| d.fingerprint(backend)).collect();
        let parts: Vec<&[u8]> = std::iter::once(&b"QsCrypt group v1"[..]).chain(f.iter().map(|x| &x[..])).collect();
        backend.sha256(&parts)
    }

    /// Thirty digits in six groups, like a single identity's.
    pub fn safety_number(&self, backend: &dyn Backend) -> String {
        let f = self.fingerprint(backend);
        (0..6)
            .map(|g| {
                let v = u64::from_le_bytes([f[g * 5], f[g * 5 + 1], f[g * 5 + 2], f[g * 5 + 3], f[g * 5 + 4], 0, 0, 0]);
                format!("{:05}", v % 100_000)
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Every device a card stands for: one for a `QSID1:` card, each device of
/// a `QSID2:` group (whose signatures are checked). The name comes first.
pub fn parse_any(backend: &dyn Backend, text: &str) -> Result<(String, Vec<PublicIdentity>)> {
    let t = text.trim();
    if t.starts_with(GROUP_PREFIX) {
        let g = Group::parse(backend, t)?;
        return Ok((g.name, g.devices));
    }
    if t.starts_with(CARD_PREFIX) {
        let p = PublicIdentity::parse_card(t)?;
        return Ok((p.name.clone(), vec![p]));
    }
    Err(Error::invalid("not a QsCrypt contact card"))
}

/// The 6-digit code both screens show.
fn code(backend: &dyn Backend, nonce_a: &[u8; 16], nonce_b: &[u8; 16], a: &PublicIdentity, b: &PublicIdentity) -> String {
    let h = backend.sha256(&[b"QsCrypt link code v1", nonce_a, nonce_b, &keys_of(a), &keys_of(b)]);
    format!("{:06}", u32::from_le_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000)
}

/// Step 1, on device A: what its first QR code holds.
#[derive(Clone, Debug)]
pub struct Offer {
    pub nonce: [u8; 16],
    pub name: String,
    pub device: PublicIdentity,
}

impl Offer {
    pub fn new(backend: &dyn Backend, me: &SecretIdentity) -> Result<Offer> {
        let mut nonce = [0u8; NONCE_LEN];
        backend.fill_random(&mut nonce)?;
        Ok(Offer { nonce, name: me.public.name.clone(), device: me.public.clone() })
    }

    pub fn text(&self) -> String {
        let mut b = vec![1u8];
        b.extend_from_slice(&self.nonce);
        push_name(&mut b, &self.name);
        b.extend_from_slice(&keys_of(&self.device));
        wrap_text(OFFER_PREFIX, b)
    }

    pub fn parse(text: &str) -> Result<Offer> {
        let b = unwrap_text(text, OFFER_PREFIX, "linking code")?;
        let mut r = Rd { b: &b, p: 1 };
        let nonce: [u8; 16] = r.take(NONCE_LEN).ok_or_else(|| bad("linking code"))?.try_into().unwrap();
        let name = r.name().ok_or_else(|| bad("linking code"))?;
        let device = device_from(r.take(KEYS_LEN).ok_or_else(|| bad("linking code"))?, &name);
        if !r.done() {
            return Err(bad("linking code"));
        }
        Ok(Offer { nonce, name, device })
    }
}

/// Step 2, on device B: its answer, signed over the group it agrees to.
#[derive(Clone, Debug)]
pub struct Answer {
    pub nonce: [u8; 16],
    pub name: String,
    pub device: PublicIdentity,
    pub sig: [u8; 64],
}

/// The group's name: B's (usually the phone, where the identity began), else A's.
fn group_name(a: &str, b: &str) -> String {
    if clamp(b).is_empty() {
        clamp(a)
    } else {
        clamp(b)
    }
}

impl Answer {
    /// Device B answers an offer: (answer, 6-digit code, the group with B's signature).
    pub fn new(backend: &dyn Backend, me: &SecretIdentity, offer: &Offer) -> Result<(Answer, String, Group)> {
        if offer.device.fingerprint(backend) == me.public.fingerprint(backend) {
            return Err(Error::invalid("this is the same device"));
        }
        let mut nonce = [0u8; NONCE_LEN];
        backend.fill_random(&mut nonce)?;
        let name = group_name(&offer.name, &me.public.name);
        let mut g = Group::unsigned(backend, &name, vec![offer.device.clone(), me.public.clone()])?;
        g.sign(backend, me)?;
        let i = g.index_of(backend, &me.public).unwrap();
        let a = Answer { nonce, name: me.public.name.clone(), device: me.public.clone(), sig: g.sigs[i] };
        let c = code(backend, &offer.nonce, &nonce, &offer.device, &me.public);
        Ok((a, c, g))
    }

    pub fn text(&self) -> String {
        let mut b = vec![1u8];
        b.extend_from_slice(&self.nonce);
        push_name(&mut b, &self.name);
        b.extend_from_slice(&keys_of(&self.device));
        b.extend_from_slice(&self.sig);
        wrap_text(ANSWER_PREFIX, b)
    }

    pub fn parse(text: &str) -> Result<Answer> {
        let b = unwrap_text(text, ANSWER_PREFIX, "linking answer")?;
        let mut r = Rd { b: &b, p: 1 };
        let nonce: [u8; 16] = r.take(NONCE_LEN).ok_or_else(|| bad("linking answer"))?.try_into().unwrap();
        let name = r.name().ok_or_else(|| bad("linking answer"))?;
        let device = device_from(r.take(KEYS_LEN).ok_or_else(|| bad("linking answer"))?, &name);
        let sig: [u8; 64] = r.take(64).ok_or_else(|| bad("linking answer"))?.try_into().unwrap();
        if !r.done() {
            return Err(bad("linking answer"));
        }
        Ok(Answer { nonce, name, device, sig })
    }
}

/// Step 3, on device A: checks the answer; (6-digit code, the group with B's signature).
pub fn accept(backend: &dyn Backend, me: &SecretIdentity, offer: &Offer, answer: &Answer) -> Result<(String, Group)> {
    if offer.device != me.public && offer.device.fingerprint(backend) != me.public.fingerprint(backend) {
        return Err(Error::invalid("this linking code was made by another device"));
    }
    if answer.device.fingerprint(backend) == me.public.fingerprint(backend) {
        return Err(Error::invalid("this is the same device"));
    }
    let name = group_name(&offer.name, &answer.name);
    let mut g = Group::unsigned(backend, &name, vec![me.public.clone(), answer.device.clone()])?;
    g.add_signature(backend, &answer.device, &answer.sig)?;
    Ok((code(backend, &offer.nonce, &answer.nonce, &me.public, &answer.device), g))
}

/// Step 4, on device A, once the user saw the same code on both screens:
/// (the complete group, the final QR text for device B).
pub fn confirm(backend: &dyn Backend, me: &SecretIdentity, mut group: Group) -> Result<(Group, String)> {
    group.sign(backend, me)?;
    group.verify(backend)?;
    let i = group.index_of(backend, &me.public).unwrap();
    let mut b = vec![1u8];
    b.extend_from_slice(&group.sigs[i]);
    Ok((group, wrap_text(FINAL_PREFIX, b)))
}

/// Step 4, on device B: A's signature completes the same group.
pub fn complete(backend: &dyn Backend, offer: &Offer, mut group: Group, final_text: &str) -> Result<Group> {
    let b = unwrap_text(final_text, FINAL_PREFIX, "linking confirmation")?;
    if b.len() != 1 + 64 {
        return Err(bad("linking confirmation"));
    }
    let sig: [u8; 64] = b[1..].try_into().unwrap();
    group.add_signature(backend, &offer.device, &sig)?;
    group.verify(backend)?;
    Ok(group)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::RefBackend;

    fn alphanumeric(s: &str) -> bool {
        s.bytes().all(|c| b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:".contains(&c))
    }

    #[test]
    fn link_two_devices() {
        let be = RefBackend::with_fakes();
        let pc = SecretIdentity::generate(&be, "ساجد").unwrap();
        let phone = SecretIdentity::generate(&be, "ساجد (الهاتف)").unwrap();

        // 1. The PC shows its offer.
        let offer = Offer::new(&be, &pc).unwrap();
        let qa = offer.text();
        assert!(alphanumeric(&qa) && qa.starts_with(OFFER_PREFIX));
        // 2. The phone answers.
        let seen = Offer::parse(&qa).unwrap();
        let (ans, code_b, g_b) = Answer::new(&be, &phone, &seen).unwrap();
        let qb = ans.text();
        assert!(alphanumeric(&qb));
        assert_eq!(code_b.len(), 6);
        // 3. The PC checks it: same code.
        let (code_a, g_a) = accept(&be, &pc, &offer, &Answer::parse(&qb).unwrap()).unwrap();
        assert_eq!(code_a, code_b);
        // 4. The PC confirms, the phone completes: the same group, both signed.
        let (group_pc, qc) = confirm(&be, &pc, g_a).unwrap();
        let group_phone = complete(&be, &seen, g_b, &qc).unwrap();
        assert_eq!(group_pc, group_phone);
        assert_eq!(group_pc.name, "ساجد (الهاتف)");
        let card = group_pc.card();
        assert!(card.starts_with(GROUP_PREFIX) && alphanumeric(&card));
        // A two-device card fits one QR code (version 40-L: 4296 alphanumeric characters).
        assert!(card.len() < 4296, "{} characters", card.len());
        let back = Group::parse(&be, &card).unwrap();
        assert_eq!(back, group_pc);
        let (name, devices) = parse_any(&be, &card).unwrap();
        assert_eq!(name, "ساجد (الهاتف)");
        assert_eq!(devices.len(), 2);
        assert_eq!(back.safety_number(&be).len(), 35);
        // A plain card still parses as one device.
        assert_eq!(parse_any(&be, &pc.public.card()).unwrap().1.len(), 1);
    }

    #[test]
    fn a_swapped_qr_changes_the_code() {
        let be = RefBackend::with_fakes();
        let pc = SecretIdentity::generate(&be, "pc").unwrap();
        let phone = SecretIdentity::generate(&be, "phone").unwrap();
        let mallory = SecretIdentity::generate(&be, "phone").unwrap();
        let offer = Offer::new(&be, &pc).unwrap();
        let (_, code_phone, _) = Answer::new(&be, &phone, &Offer::parse(&offer.text()).unwrap()).unwrap();
        // Mallory answers the PC instead of the phone.
        let (ans_m, _, _) = Answer::new(&be, &mallory, &Offer::parse(&offer.text()).unwrap()).unwrap();
        let (code_pc, _) = accept(&be, &pc, &offer, &ans_m).unwrap();
        assert_ne!(code_pc, code_phone);
    }

    #[test]
    fn forged_or_damaged_cards_are_refused() {
        let be = RefBackend::with_fakes();
        let pc = SecretIdentity::generate(&be, "pc").unwrap();
        let phone = SecretIdentity::generate(&be, "phone").unwrap();
        let other = SecretIdentity::generate(&be, "x").unwrap();
        // A group the phone never signed.
        let mut g = Group::unsigned(&be, "pc", vec![pc.public.clone(), other.public.clone()]).unwrap();
        g.sign(&be, &pc).unwrap();
        assert!(Group::parse(&be, &g.card()).is_err());
        // A signature over another list.
        let mut fake = Group::unsigned(&be, "pc", vec![pc.public.clone(), phone.public.clone()]).unwrap();
        fake.sign(&be, &pc).unwrap();
        let mut other_list = Group::unsigned(&be, "pc", vec![phone.public.clone(), other.public.clone()]).unwrap();
        other_list.sign(&be, &phone).unwrap();
        let i = fake.index_of(&be, &phone.public).unwrap();
        let j = other_list.index_of(&be, &phone.public).unwrap();
        assert!(fake.add_signature(&be, &phone.public, &other_list.sigs[j]).is_err());
        fake.sigs[i] = other_list.sigs[j];
        assert!(fake.verify(&be).is_err());
        // A damaged card.
        let mut good = Group::unsigned(&be, "pc", vec![pc.public.clone(), phone.public.clone()]).unwrap();
        good.sign(&be, &pc).unwrap();
        good.sign(&be, &phone).unwrap();
        let card = good.card();
        assert!(Group::parse(&be, &card).is_ok());
        let mut b = card.into_bytes();
        let k = b.len() / 2;
        b[k] = if b[k] == b'A' { b'B' } else { b'A' };
        assert!(Group::parse(&be, std::str::from_utf8(&b).unwrap()).is_err());
        // Linking with oneself.
        let offer = Offer::new(&be, &pc).unwrap();
        assert!(Answer::new(&be, &pc, &offer).is_err());
    }
}
