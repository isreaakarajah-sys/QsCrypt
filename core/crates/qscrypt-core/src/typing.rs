//! The same password as another keyboard would have typed it.
//!
//! A password is made on one device and typed again on another, in a field
//! that shows only dots: an Arabic keyboard left on (a PC whose input language
//! is Arabic gives "ضصث" for the keys "qwe"), or a phone keyboard that types
//! Arabic-Indic digits ("١٢٣") where the PC typed "123". The password then
//! looks right and is refused. When the password as typed opens nothing,
//! QsCrypt tries it as the other keyboard would have typed it: the Arabic
//! (101) layout and the US layout key for key, and the two kinds of digits.
//! A few tries at most, each one key derivation; never instead of the
//! password as typed.

/// Keys of the US layout and what the Arabic (101) layout types for them.
const LAYOUT: &[(char, &str)] = &[
    ('`', "ذ"),
    ('q', "ض"),
    ('w', "ص"),
    ('e', "ث"),
    ('r', "ق"),
    ('t', "ف"),
    ('y', "غ"),
    ('u', "ع"),
    ('i', "ه"),
    ('o', "خ"),
    ('p', "ح"),
    ('[', "ج"),
    (']', "د"),
    ('a', "ش"),
    ('s', "س"),
    ('d', "ي"),
    ('f', "ب"),
    ('g', "ل"),
    ('h', "ا"),
    ('j', "ت"),
    ('k', "ن"),
    ('l', "م"),
    (';', "ك"),
    ('\'', "ط"),
    ('z', "ئ"),
    ('x', "ء"),
    ('c', "ؤ"),
    ('v', "ر"),
    ('b', "لا"),
    ('n', "ى"),
    ('m', "ة"),
    (',', "و"),
    ('.', "ز"),
    ('/', "ظ"),
    // With Shift.
    ('~', "\u{651}"),
    ('Q', "\u{64E}"),
    ('W', "\u{64B}"),
    ('E', "\u{64F}"),
    ('R', "\u{64C}"),
    ('T', "لإ"),
    ('Y', "إ"),
    ('U', "\u{2018}"),
    ('I', "÷"),
    ('O', "×"),
    ('P', "؛"),
    ('{', "<"),
    ('}', ">"),
    ('A', "\u{650}"),
    ('S', "\u{64D}"),
    ('D', "]"),
    ('F', "["),
    ('G', "لأ"),
    ('H', "أ"),
    ('J', "ـ"),
    ('K', "،"),
    ('L', "/"),
    ('Z', "~"),
    ('X', "\u{652}"),
    ('C', "}"),
    ('V', "{"),
    ('B', "لآ"),
    ('N', "آ"),
    ('M', "\u{2019}"),
    ('<', ","),
    ('>', "."),
    ('?', "؟"),
];

fn is_arabic(c: char) -> bool {
    ('\u{600}'..='\u{6FF}').contains(&c)
}

/// What the Arabic layout types for these US keys.
fn us_to_arabic(s: &str) -> String {
    s.chars().map(|c| LAYOUT.iter().find(|(k, _)| *k == c).map(|(_, a)| a.to_string()).unwrap_or_else(|| c.to_string())).collect()
}

/// The US keys under these Arabic letters, key for key. With `ligatures`,
/// "لا" (and لأ لإ لآ) count as the one key that types them (b, G, T, B);
/// without, as the two keys (g then h...), which type the same text.
fn arabic_to_us(s: &str, ligatures: bool) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if ligatures && i + 1 < chars.len() {
            let two: String = chars[i..i + 2].iter().collect();
            if let Some((k, _)) = LAYOUT.iter().find(|(_, a)| a.chars().count() == 2 && *a == two) {
                out.push(*k);
                i += 2;
                continue;
            }
        }
        let one = chars[i].to_string();
        match LAYOUT.iter().find(|(_, a)| a.chars().count() == 1 && *a == one) {
            Some((k, _)) => out.push(*k),
            None => out.push(chars[i]),
        }
        i += 1;
    }
    out
}

/// Arabic-Indic and Persian digits as 0-9.
fn western_digits(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{660}'..='\u{669}' => char::from(b'0' + (c as u32 - 0x660) as u8),
            '\u{6F0}'..='\u{6F9}' => char::from(b'0' + (c as u32 - 0x6F0) as u8),
            _ => c,
        })
        .collect()
}

/// 0-9 as Arabic-Indic digits.
fn arabic_digits(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_digit() { char::from_u32(0x660 + (c as u32 - '0' as u32)).unwrap_or(c) } else { c }).collect()
}

/// At most four other spellings of the password, the likeliest first, none
/// equal to it. Empty when none applies (no letters of either layout and no
/// digits) or when it is not UTF-8.
pub fn variants(password: &[u8]) -> Vec<Vec<u8>> {
    let Ok(s) = std::str::from_utf8(password) else {
        return Vec::new();
    };
    let arabic_letters = s.chars().any(|c| is_arabic(c) && !c.is_numeric());
    let latin_letters = s.chars().any(|c| c.is_ascii_alphabetic());
    let other_digits = s.chars().any(|c| ('\u{660}'..='\u{669}').contains(&c) || ('\u{6F0}'..='\u{6F9}').contains(&c));
    let ascii_digits = s.chars().any(|c| c.is_ascii_digit());
    let mut out: Vec<String> = Vec::new();
    if arabic_letters {
        // Typed on an Arabic keyboard, made on a US one.
        out.push(western_digits(&arabic_to_us(s, false)));
        if s.contains("لا") || s.contains("لأ") || s.contains("لإ") || s.contains("لآ") {
            out.push(western_digits(&arabic_to_us(s, true)));
        }
    } else if latin_letters {
        // Typed on a US keyboard, made on an Arabic one; its digits as either kind.
        let ar = us_to_arabic(s);
        out.push(western_digits(&ar));
        if ascii_digits {
            out.push(arabic_digits(&ar));
        }
    }
    if other_digits {
        out.push(western_digits(s));
    } else if ascii_digits {
        out.push(arabic_digits(s));
    }
    let mut seen: Vec<String> = Vec::new();
    for v in out {
        if v != s && !seen.contains(&v) {
            seen.push(v);
        }
    }
    seen.truncate(4);
    seen.into_iter().map(String::into_bytes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has(pw: &str, want: &str) -> bool {
        variants(pw.as_bytes()).iter().any(|v| v == want.as_bytes())
    }

    #[test]
    fn the_other_keyboard_and_the_other_digits() {
        // Made on a PC left on Arabic: "qwerty123" typed as "ضصثقفغ123".
        assert!(has("qwerty123", "ضصثقفغ123"));
        assert!(has("ضصثقفغ123", "qwerty123"));
        // A phone's Arabic digits.
        assert!(has("ahmad٢٠٢٦", "ahmad2026"));
        assert!(has("ahmad2026", "ahmad٢٠٢٦"));
        assert!(has("ضصث۱۲۳", "qwe123"));
        // Both at once, as a phone with an Arabic keyboard types what a US one made.
        assert!(has("ضصثقفغ١٢٣", "qwerty123"));
        assert!(has("qwerty١٢٣", "ضصثقفغ123"));
        // "لا" is one key (b) or two (g then h): both are tried.
        assert!(has("لاشس", "ghas"));
        assert!(has("لاشس", "bas"));
        assert!(has("bas", "لاشس"));
        // Shifted letters.
        assert!(has("Hello", "أثممخ"));
        assert!(has("أثممخ", "Hello"));
        // Nothing to change, nothing tried.
        assert!(variants("!@#$%".as_bytes()).is_empty());
        assert!(variants(&[0xff, 0xfe]).is_empty());
        // Never the password itself, never more than four.
        for pw in ["qwerty123", "ضصثقفغ١٢٣", "abc", "١٢٣", "لالالا123"] {
            let v = variants(pw.as_bytes());
            assert!(v.len() <= 4 && v.iter().all(|x| x != pw.as_bytes()), "{pw}");
        }
    }
}
