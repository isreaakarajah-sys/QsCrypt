//! Cards: adding a friend, or linking one's own phone and PC, face to face,
//! with no network and a camera on one side at most.
//!
//! 1. Device A shows its card: a small QR code (`QSC1:`, the kind, twelve
//!    digits and a name) and the same twelve digits written out for a device
//!    without a camera: `1234 5678 9012`.
//! 2. Device B scans the QR code or types the digits, and shows its reply:
//!    twelve more digits.
//! 3. The reply is typed on A. Each device then derives the same 256-bit key
//!    from the 24 digits (Argon2id with 128 MiB, slow on purpose) and saves
//!    the other: a friend, or one of my devices. Nothing else travels between
//!    them; the key opens what one sends the other (QsCrypt v2 shared-key
//!    slots).
//!
//! Each number is eleven random digits and a check digit (Damm): any single
//! wrong digit, and any two swapped neighbours, are caught at once, before
//! the slow key. A card's check digit depends on its kind, so a friend's card
//! is never taken for a linking card; a reply's depends on the card it
//! answers, so one typed on another card is refused nine times in ten.
//!
//! Strength: the key needs both numbers (73 random bits). Someone who saw one
//! of the two screens still has 36.5 bits to guess, each guess an Argon2id
//! with 128 MiB, and must also hold a file sent with that key. Digits only:
//! they are typed the same on every keyboard, Arabic ones included.

use crate::crypto::Backend;
use crate::error::{Error, Result};
use crate::kdf::hkdf_sha512;
use crate::util::{base45_decode, base45_encode, wipe, Secret};

pub const PREFIX: &str = "QSC1:";
/// Digits in a card's number, and in a reply.
pub const DIGITS: usize = 12;
pub const KDF_MEMORY_KIB: u32 = 128 * 1024;
pub const KDF_PASSES: u32 = 4;
/// The longest name a card carries (bytes of UTF-8): its QR code stays small.
pub const MAX_NAME: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Adding a friend: each can then encrypt for the other.
    Friend,
    /// Linking my own devices: what one encrypts, the other opens.
    Link,
}

impl Kind {
    pub fn letter(self) -> char {
        match self {
            Kind::Friend => 'F',
            Kind::Link => 'L',
        }
    }

    pub fn from_letter(c: char) -> Option<Kind> {
        match c {
            'F' => Some(Kind::Friend),
            'L' => Some(Kind::Link),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Friend => "friend",
            Kind::Link => "link",
        }
    }

    pub fn from_name(s: &str) -> Option<Kind> {
        match s {
            "friend" | "F" => Some(Kind::Friend),
            "link" | "L" => Some(Kind::Link),
            _ => None,
        }
    }

    /// The digit every check of this kind starts from.
    fn digit(self) -> u8 {
        match self {
            Kind::Friend => 3,
            Kind::Link => 8,
        }
    }
}

// Damm's quasigroup of order 10 (weakly totally anti-symmetric, zeros on the
// diagonal): one check digit catches every single wrong digit and every swap
// of two neighbours.
const DAMM: [[u8; 10]; 10] = [
    [0, 3, 1, 7, 5, 9, 8, 6, 4, 2],
    [7, 0, 9, 2, 1, 5, 4, 8, 6, 3],
    [4, 2, 0, 6, 8, 7, 1, 3, 5, 9],
    [1, 7, 5, 0, 9, 8, 3, 4, 2, 6],
    [6, 1, 2, 3, 0, 4, 5, 9, 7, 8],
    [3, 6, 7, 4, 2, 0, 9, 5, 8, 1],
    [5, 8, 6, 9, 7, 2, 0, 1, 3, 4],
    [8, 9, 4, 5, 3, 6, 2, 0, 1, 7],
    [9, 4, 3, 8, 6, 1, 7, 2, 0, 5],
    [2, 5, 8, 1, 4, 3, 6, 7, 9, 0],
];

fn damm(digits: impl IntoIterator<Item = u8>) -> u8 {
    digits.into_iter().fold(0, |i, d| DAMM[i as usize][d as usize])
}

/// Eleven random digits (unbiased), then the check over `before` and them.
fn number(backend: &dyn Backend, before: &[u8]) -> Result<[u8; DIGITS]> {
    let mut out = [0u8; DIGITS];
    let mut pool = [0u8; 32];
    let mut n = 0;
    while n < DIGITS - 1 {
        backend.fill_random(&mut pool)?;
        for &b in pool.iter() {
            if b < 250 && n < DIGITS - 1 {
                out[n] = b % 10;
                n += 1;
            }
        }
    }
    wipe(&mut pool);
    out[DIGITS - 1] = damm(before.iter().copied().chain(out[..DIGITS - 1].iter().copied()));
    Ok(out)
}

/// Reads typed digits: spaces, dashes and invisible marks do not matter, and
/// Arabic-Indic, Persian and full-width digits read as 0-9. None unless
/// exactly twelve digits.
pub fn digits_of(typed: &str) -> Option<[u8; DIGITS]> {
    let mut v = [0u8; DIGITS];
    let mut n = 0;
    for ch in typed.chars() {
        let d = match ch {
            '0'..='9' => ch as u32 - '0' as u32,
            '\u{0660}'..='\u{0669}' => ch as u32 - 0x0660,
            '\u{06F0}'..='\u{06F9}' => ch as u32 - 0x06F0,
            '\u{FF10}'..='\u{FF19}' => ch as u32 - 0xFF10,
            '-' | '_' | '.' | '\u{2010}'..='\u{2015}' | '\u{2212}' => continue,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' => continue,
            c if c.is_whitespace() => continue,
            _ => return None,
        };
        if n == DIGITS {
            return None;
        }
        v[n] = d as u8;
        n += 1;
    }
    (n == DIGITS).then_some(v)
}

/// Twelve digits as people read them: three groups of four.
pub fn display(d: &[u8; DIGITS]) -> String {
    d.chunks(4).map(|c| c.iter().map(|x| char::from(b'0' + x)).collect::<String>()).collect::<Vec<_>>().join(" ")
}

fn valid(kind: Kind, number: &[u8; DIGITS]) -> bool {
    damm(std::iter::once(kind.digit()).chain(number.iter().copied())) == 0
}

fn clamp(name: &str) -> String {
    let mut n: String = name.trim().chars().filter(|c| !c.is_control()).collect();
    while n.len() > MAX_NAME {
        n.pop();
    }
    n.trim().to_string()
}

fn damaged() -> Error {
    Error::invalid("damaged QsCrypt card")
}

/// One device's card, shown to the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub kind: Kind,
    pub number: [u8; DIGITS],
    /// The name the other device suggests for this one (may be empty).
    pub name: String,
}

impl Card {
    pub fn new(backend: &dyn Backend, kind: Kind, name: &str) -> Result<Card> {
        Ok(Card { kind, number: number(backend, &[kind.digit()])?, name: clamp(name) })
    }

    /// What the QR code holds: alphanumeric characters only, so the code is
    /// small and quick to read (about 80 characters with an Arabic name).
    pub fn text(&self) -> String {
        let mut s = String::from(PREFIX);
        s.push(self.kind.letter());
        s.extend(self.number.iter().map(|d| char::from(b'0' + d)));
        if !self.name.is_empty() {
            s.push_str(&base45_encode(self.name.as_bytes()));
        }
        s
    }

    /// The number as people read it: `1234 5678 9012`.
    pub fn display(&self) -> String {
        display(&self.number)
    }

    /// Reads a card's QR code, or its typed number (the check digit tells its kind).
    pub fn read(text: &str) -> Result<Card> {
        let t = text.trim();
        if let Some(i) = t.find(PREFIX) {
            let rest = &t[i + PREFIX.len()..];
            let kind = rest.chars().next().and_then(Kind::from_letter).ok_or_else(damaged)?;
            let rest = &rest[1..];
            let num = rest.get(..DIGITS).filter(|n| n.bytes().all(|b| b.is_ascii_digit())).ok_or_else(damaged)?;
            let mut number = [0u8; DIGITS];
            for (d, b) in number.iter_mut().zip(num.bytes()) {
                *d = b - b'0';
            }
            if !valid(kind, &number) {
                return Err(damaged());
            }
            // A damaged name only loses the suggestion, not the card.
            let tail = rest[DIGITS..].split_whitespace().next().unwrap_or("");
            let name = base45_decode(tail).and_then(|b| String::from_utf8(b).ok()).map(|n| clamp(&n)).unwrap_or_default();
            return Ok(Card { kind, number, name });
        }
        let number = digits_of(t).ok_or_else(|| Error::invalid("a card number has twelve digits"))?;
        Card::from_number(number)
    }

    /// A typed number: its check digit tells whether it is a friend's card or a linking card.
    pub fn from_number(number: [u8; DIGITS]) -> Result<Card> {
        for kind in [Kind::Friend, Kind::Link] {
            if valid(kind, &number) {
                return Ok(Card { kind, number, name: String::new() });
            }
        }
        Err(Error::invalid("a digit of this number is wrong"))
    }

    /// Where a reply's check starts from: the card without its check digit.
    /// (A whole valid card always brings the check back to zero, which would
    /// leave the reply bound to no card at all.)
    fn reply_prefix(&self) -> [u8; DIGITS] {
        let mut p = [0u8; DIGITS];
        p[0] = self.kind.digit();
        p[1..].copy_from_slice(&self.number[..DIGITS - 1]);
        p
    }

    /// On device B: the reply to type on A.
    pub fn reply(&self, backend: &dyn Backend) -> Result<[u8; DIGITS]> {
        number(backend, &self.reply_prefix())
    }

    /// On device A: the reply typed there, if every digit is right.
    pub fn read_reply(&self, typed: &str) -> Option<[u8; DIGITS]> {
        let r = digits_of(typed)?;
        (damm(self.reply_prefix().iter().copied().chain(r.iter().copied())) == 0).then_some(r)
    }

    /// The key both devices derive. Slow on purpose (Argon2id, 128 MiB):
    /// call it off the main thread.
    pub fn key(&self, backend: &dyn Backend, reply: &[u8; DIGITS]) -> Result<Secret> {
        self.key_with(backend, reply, KDF_MEMORY_KIB, KDF_PASSES)
    }

    fn key_with(&self, backend: &dyn Backend, reply: &[u8; DIGITS], memory_kib: u32, passes: u32) -> Result<Secret> {
        if damm(self.reply_prefix().iter().copied().chain(reply.iter().copied())) != 0 {
            return Err(Error::invalid("this reply is not for this card"));
        }
        let mut input = Secret::new(2 + 2 * DIGITS);
        input[0] = self.kind.letter() as u8;
        input[1] = b'1';
        for (i, d) in self.number.iter().chain(reply.iter()).enumerate() {
            input[2 + i] = b'0' + d;
        }
        let salt = backend.sha256(&[b"QsCrypt card v1", &input]);
        let mut stretched = Secret::new(32);
        backend.argon2id(&input, &salt, memory_kib, passes, 1, &mut stretched)?;
        let mut key = Secret::new(32);
        hkdf_sha512(backend, b"QsCrypt card v1 key", &stretched, &[self.kind.letter() as u8], &mut key)?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reference::RefBackend;

    fn alphanumeric(s: &str) -> bool {
        s.bytes().all(|c| b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:".contains(&c))
    }

    fn fast_key(c: &Card, b: &dyn Backend, reply: &[u8; DIGITS]) -> [u8; 32] {
        c.key_with(b, reply, 64, 1).unwrap()[..].try_into().unwrap()
    }

    #[test]
    fn a_card_is_a_small_qr_code_and_twelve_digits() {
        let b = RefBackend::with_fakes();
        for kind in [Kind::Friend, Kind::Link] {
            let c = Card::new(&b, kind, "حاسوب ساجد في المكتب").unwrap();
            let t = c.text();
            assert!(t.starts_with(PREFIX) && alphanumeric(&t), "{t}");
            // Version 4 at level M holds 90 alphanumeric characters.
            assert!(t.len() <= 90, "{} characters", t.len());
            assert_eq!(Card::read(&t).unwrap(), c);
            assert_eq!(Card::read(&format!("  {t}\n")).unwrap(), c);
            // Typed: the same number and kind, no name.
            let typed = Card::read(&c.display()).unwrap();
            assert_eq!((typed.kind, typed.number), (kind, c.number));
            assert!(typed.name.is_empty());
            assert_eq!(c.display().len(), 14);
        }
        // Without a name, and with a long one.
        let c = Card::new(&b, Kind::Friend, "").unwrap();
        assert_eq!(c.text().len(), PREFIX.len() + 1 + DIGITS);
        assert_eq!(Card::read(&c.text()).unwrap(), c);
        let long = Card::new(&b, Kind::Friend, &"س".repeat(80)).unwrap();
        assert!(long.name.len() <= MAX_NAME && !long.name.is_empty());
        assert_eq!(Card::read(&long.text()).unwrap(), long);
    }

    #[test]
    fn both_devices_derive_the_same_key() {
        let b = RefBackend::with_fakes();
        let card = Card::new(&b, Kind::Link, "PC").unwrap();
        // The phone scans the card, or types its number.
        for seen in [Card::read(&card.text()).unwrap(), Card::read(&card.display()).unwrap()] {
            let reply = seen.reply(&b).unwrap();
            // The reply typed on the PC.
            let typed = card.read_reply(&display(&reply)).unwrap();
            assert_eq!(typed, reply);
            assert_eq!(fast_key(&card, &b, &typed), fast_key(&seen, &b, &reply));
        }
        // Another reply, another key; another kind, another key.
        let r1 = card.reply(&b).unwrap();
        let r2 = card.reply(&b).unwrap();
        assert_ne!(r1, r2);
        assert_ne!(fast_key(&card, &b, &r1), fast_key(&card, &b, &r2));
        let friend = Card { kind: Kind::Friend, ..card.clone() };
        assert!(friend.key_with(&b, &r1, 64, 1).is_err());
    }

    #[test]
    fn every_typo_of_one_digit_or_two_neighbours_is_caught() {
        let b = RefBackend::with_fakes();
        let card = Card::new(&b, Kind::Friend, "").unwrap();
        let reply = card.reply(&b).unwrap();
        for i in 0..DIGITS {
            for d in 0..10u8 {
                if d == reply[i] {
                    continue;
                }
                let mut r = reply;
                r[i] = d;
                assert!(card.read_reply(&display(&r)).is_none(), "digit {i} -> {d}");
            }
            for d in 0..10u8 {
                if d == card.number[i] {
                    continue;
                }
                let mut n = card.number;
                n[i] = d;
                assert!(!valid(Kind::Friend, &n), "card digit {i} -> {d}");
            }
            if i + 1 < DIGITS && reply[i] != reply[i + 1] {
                let mut r = reply;
                r.swap(i, i + 1);
                assert!(card.read_reply(&display(&r)).is_none(), "swap {i}");
            }
            if i + 1 < DIGITS && card.number[i] != card.number[i + 1] {
                let mut n = card.number;
                n.swap(i, i + 1);
                assert!(!valid(Kind::Friend, &n), "swap {i}");
            }
        }
        // Too few or too many digits, or letters.
        let shown = display(&reply);
        assert!(card.read_reply(&shown[..shown.len() - 1]).is_none());
        assert!(card.read_reply(&format!("{shown}7")).is_none());
        assert!(card.read_reply(&shown.replace('1', "I")).is_none() || !shown.contains('1'));
    }

    #[test]
    fn a_friend_card_is_never_a_linking_card() {
        let b = RefBackend::with_fakes();
        let mut strays = 0;
        for _ in 0..400 {
            let f = Card::new(&b, Kind::Friend, "").unwrap();
            let l = Card::new(&b, Kind::Link, "").unwrap();
            assert!(valid(Kind::Friend, &f.number) && !valid(Kind::Link, &f.number));
            assert!(valid(Kind::Link, &l.number) && !valid(Kind::Friend, &l.number));
            assert_eq!(Card::from_number(f.number).unwrap().kind, Kind::Friend);
            assert_eq!(Card::from_number(l.number).unwrap().kind, Kind::Link);
            // A reply is bound to its card: typed on another one, it is refused
            // nine times in ten (one check digit).
            let r = f.reply(&b).unwrap();
            assert!(f.read_reply(&display(&r)).is_some());
            if l.read_reply(&display(&r)).is_some() {
                strays += 1;
            }
        }
        assert!(strays < 80, "{strays} of 400");
    }

    #[test]
    fn arabic_digits_spaces_and_marks_are_read() {
        let b = RefBackend::with_fakes();
        let card = Card::new(&b, Kind::Friend, "").unwrap();
        let reply = card.reply(&b).unwrap();
        let western = display(&reply);
        let arabic: String = western.chars().map(|c| if c.is_ascii_digit() { char::from_u32(0x0660 + (c as u32 - 48)).unwrap() } else { c }).collect();
        let persian: String = western.chars().map(|c| if c.is_ascii_digit() { char::from_u32(0x06F0 + (c as u32 - 48)).unwrap() } else { c }).collect();
        let dashed = western.replace(' ', "-");
        let marked = format!("\u{200F}{}\u{00A0}", western.replace(' ', "\u{2066} "));
        for t in [western.clone(), arabic, persian, dashed, marked, western.replace(' ', "")] {
            assert_eq!(card.read_reply(&t), Some(reply), "{t:?}");
        }
        assert_eq!(Card::read(&card.display().replace(' ', "")).unwrap().number, card.number);
        // Not digits.
        assert!(Card::read("hello").is_err());
        assert!(Card::read("QSC1:X123456789012").is_err());
        assert!(Card::read("QSC1:F12345").is_err());
    }

    #[test]
    fn a_damaged_card_is_refused_but_a_damaged_name_is_only_dropped() {
        let b = RefBackend::with_fakes();
        let card = Card::new(&b, Kind::Link, "PC").unwrap();
        let t = card.text();
        // One digit of the number changed.
        let mut bytes = t.clone().into_bytes();
        let p = PREFIX.len() + 3;
        bytes[p] = if bytes[p] == b'9' { b'0' } else { bytes[p] + 1 };
        assert!(Card::read(std::str::from_utf8(&bytes).unwrap()).is_err());
        // The name cut short.
        let cut = Card::read(&t[..t.len() - 1]).unwrap();
        assert_eq!(cut.number, card.number);
    }
}
