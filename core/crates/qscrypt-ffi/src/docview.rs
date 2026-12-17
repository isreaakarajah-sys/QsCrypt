//! The simple document viewer: Word (.docx), Excel (.xlsx), PowerPoint
//! (.pptx: text, tables and pictures) and CSV/TSV, read in memory into a
//! small model that the apps draw themselves.
//!
//! Nothing is written anywhere and nothing in the document runs: no macros,
//! no fields recalculated, no links followed. Every size is capped, so a
//! hostile file costs a refusal (or a cut), never the phone's memory.
//!
//! The reply is bytes: `QSDV`, the JSON length (u32, little-endian), the
//! JSON, then the pictures one after another (the JSON says where each is).
//!
//! A document: `{"ok":true,"kind":"doc","format":"docx","blocks":[…],"pics":[…],"more":false}`
//! - paragraph `{"p":[["text",flags,"#rrggbb"|null,size%]…],"h":1-6,"a":"c|e|j","d":"r|l","li":"1.","lv":0}`
//!   (all but `p` optional); flags: 1 bold, 2 italic, 4 underline, 8 struck,
//!   16 link, 32 raised, 64 lowered; size% only when far from the body size;
//! - table `{"t":[[{"s":span,"b":[blocks]}…]…],"d":"r|l"}`;
//! - picture `{"i":index,"w":px,"h":px}` (px at 96 dpi, 0 when unknown), one
//!   that cannot be shown `{"x":"emf|chart|big|format|missing"}`;
//! - page break `{"pg":1}`, start of slide n `{"sl":n}`.
//! - `pics`: `[{"o":offset,"n":length,"m":"image/png"}]` into the tail.
//!
//! A workbook: `{"ok":true,"kind":"sheet","format":"xlsx","sheets":[{"n":"name","d":"r|l","r":[["a","b"]…],"more":false}],"more":false}`.
//! A refusal: `{"ok":false,"code":"too_large|old_format|unsupported|damaged|unreadable"}`.

use crate::api;
use crate::api2::Call;
use qscrypt_core::json::escape;
use qscrypt_core::util::wipe;
use std::borrow::Cow;
use std::collections::HashMap;

/// The biggest file the viewer reads (bigger ones go to another app).
pub(crate) const MAX_FILE: u64 = 96 << 20;
/// One XML part, decompressed.
const MAX_PART: usize = 48 << 20;
/// A worksheet's XML: cut there, the rows read so far are shown.
const MAX_SHEET_XML: usize = 64 << 20;
const MAX_PICS: usize = 40 << 20;
const MAX_PIC: usize = 16 << 20;
const MAX_ROWS: usize = 3000;
const MAX_COLS: usize = 160;
const MAX_CELLS: usize = 200_000;
/// Characters kept of one cell.
const MAX_CELL: usize = 4000;
/// Bytes of text in a document.
const MAX_TEXT: usize = 3 << 20;
const MAX_DEPTH: usize = 24;
/// Tables in tables in tables… (deeper ones give their text as paragraphs).
const MAX_TABLE_DEPTH: usize = 6;
const MAX_SLIDES: usize = 400;
const MAX_TABLE_ROWS: usize = 4000;
/// Blocks (paragraphs, cells, pictures) in a document.
const MAX_BLOCKS: usize = 200_000;
/// XML read from all the slides or sheets of one file, decompressed.
const MAX_READ: usize = 256 << 20;

// ------------------------------------------------------------------ entry

/// `doc.view`: `{"src":{"handle":h,"path":p}}` (a file of an open vault) or
/// `{"data":blob,"name":"x.docx"}` (bytes the app already holds).
pub(crate) fn call(c: &Call) -> Vec<u8> {
    let name = c.args.get("name").str_or("").to_string();
    if let Some(data) = c.blob("data") {
        return view(&name, data);
    }
    let src = c.args.get("src");
    let handle = src.get("handle").i64_or(0);
    let path = src.get("path").str_or("");
    let name = if name.is_empty() { path.rsplit('/').next().unwrap_or("").to_string() } else { name };
    match api::file_size(handle, path) {
        None => refusal("unreadable"),
        Some(n) if n > MAX_FILE => refusal("too_large"),
        Some(_) => match api::read_file(handle, path, MAX_FILE) {
            None => refusal("unreadable"),
            Some(mut d) => {
                let out = view(&name, &d);
                wipe(&mut d);
                out
            }
        },
    }
}

/// The model of a document held in memory.
pub(crate) fn view(name: &str, data: &[u8]) -> Vec<u8> {
    if data.len() as u64 > MAX_FILE {
        return refusal("too_large");
    }
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    // Old binary Office files (and new ones protected by a password) are OLE storages.
    if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        return refusal("old_format");
    }
    if data.starts_with(b"PK") {
        let Some(zip) = Zip::open(data) else { return refusal("damaged") };
        return match office(&zip) {
            Ok(p) => p,
            Err(code) => refusal(code),
        };
    }
    if matches!(ext.as_str(), "csv" | "tsv" | "tab") {
        let sheet = csv(data, &ext, name);
        let more = sheet.more;
        let json = format!("{{\"ok\":true,\"kind\":\"sheet\",\"format\":\"csv\",\"sheets\":[{}],\"more\":{more}}}", sheet.json());
        return package(&json, &[]);
    }
    refusal("unsupported")
}

fn refusal(code: &str) -> Vec<u8> {
    package(&format!("{{\"ok\":false,\"code\":{}}}", escape(code)), &[])
}

fn package(json: &str, pics: &[Pic]) -> Vec<u8> {
    let total = 8 + json.len() + pics.iter().map(|p| p.bytes.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"QSDV");
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(json.as_bytes());
    for p in pics {
        out.extend_from_slice(&p.bytes);
    }
    out
}

fn pics_json(pics: &[Pic]) -> String {
    let mut s = String::from("[");
    let mut off = 0usize;
    for (i, p) in pics.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"o\":{off},\"n\":{},\"m\":\"{}\"}}", p.bytes.len(), p.mime));
        off += p.bytes.len();
    }
    s.push(']');
    s
}

/// Decompressed document text: wiped when dropped.
struct Plain(Vec<u8>);

impl Drop for Plain {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Word, Excel or PowerPoint, by what the package says its main part is.
fn office(zip: &Zip) -> Result<Vec<u8>, &'static str> {
    if zip.has("mimetype") && zip.has("content.xml") {
        return Err("unsupported"); // OpenDocument
    }
    let main = rels(zip, "").into_iter().find(|r| r.kind == "officeDocument").map(|r| r.target);
    let main = main
        .filter(|m| zip.has(m))
        .or_else(|| ["word/document.xml", "xl/workbook.xml", "ppt/presentation.xml"].iter().find(|p| zip.has(p)).map(|s| s.to_string()))
        .ok_or("damaged")?;
    let kind = content_type(zip, &main);
    let low = main.to_ascii_lowercase();
    if kind.contains("wordprocessingml") || kind.contains("ms-word") || (kind.is_empty() && low.starts_with("word/")) {
        docx(zip, &main)
    } else if kind.contains("spreadsheetml") || kind.contains("ms-excel") || (kind.is_empty() && low.starts_with("xl/")) {
        xlsx(zip, &main)
    } else if kind.contains("presentationml") || kind.contains("ms-powerpoint") || (kind.is_empty() && low.starts_with("ppt/")) {
        pptx(zip, &main)
    } else {
        Err("unsupported")
    }
}

/// The content type `[Content_Types].xml` gives a part ("" when it says nothing).
fn content_type(zip: &Zip, part: &str) -> String {
    let Some((b, _)) = zip.read("[Content_Types].xml", 4 << 20) else { return String::new() };
    let s = text_of(&b);
    let want = format!("/{part}");
    let mut x = Xml::new(&s);
    while let Some(ev) = x.next() {
        if let Ev::Start(t) = ev {
            if t.name == "Override" && t.attr("PartName").is_some_and(|p| p.eq_ignore_ascii_case(&want)) {
                return t.attr("ContentType").unwrap_or_default().to_ascii_lowercase();
            }
        }
    }
    String::new()
}

// ------------------------------------------------------------------ zip

struct Entry {
    name: String,
    method: u16,
    flags: u16,
    csize: u64,
    offset: u64,
}

pub(crate) struct Zip<'a> {
    data: &'a [u8],
    entries: Vec<Entry>,
}

fn u16le(d: &[u8], at: usize) -> Option<u16> {
    let b = d.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32le(d: &[u8], at: usize) -> Option<u32> {
    let b = d.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64le(d: &[u8], at: usize) -> Option<u64> {
    let b = d.get(at..at.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Some(u64::from_le_bytes(a))
}

impl<'a> Zip<'a> {
    /// Reads the central directory (ZIP64 included).
    pub(crate) fn open(data: &'a [u8]) -> Option<Zip<'a>> {
        if data.len() < 22 {
            return None;
        }
        let lowest = data.len().saturating_sub(22 + 65535);
        let mut i = data.len() - 22;
        let eocd = loop {
            if data.get(i..i + 4) == Some(&[0x50, 0x4b, 0x05, 0x06][..]) {
                break i;
            }
            if i == lowest {
                return None;
            }
            i -= 1;
        };
        let mut count = u16le(data, eocd + 10)? as u64;
        let mut cd_size = u32le(data, eocd + 12)? as u64;
        let mut cd_off = u32le(data, eocd + 16)? as u64;
        if (count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF) && eocd >= 20 && u32le(data, eocd - 20)? == 0x0706_4b50 {
            let z = usize::try_from(u64le(data, eocd - 20 + 8)?).ok()?;
            if u32le(data, z)? == 0x0606_4b50 {
                count = u64le(data, z + 32)?;
                cd_size = u64le(data, z + 40)?;
                cd_off = u64le(data, z + 48)?;
            }
        }
        let mut p = usize::try_from(cd_off).ok()?;
        let end = p.checked_add(usize::try_from(cd_size).ok()?)?.min(data.len());
        let mut entries = Vec::new();
        for _ in 0..count.min(200_000) {
            if p.checked_add(46)? > end || u32le(data, p)? != 0x0201_4b50 {
                break;
            }
            let flags = u16le(data, p + 8)?;
            let method = u16le(data, p + 10)?;
            let mut csize = u32le(data, p + 20)? as u64;
            let size = u32le(data, p + 24)? as u64;
            let n = u16le(data, p + 28)? as usize;
            let m = u16le(data, p + 30)? as usize;
            let k = u16le(data, p + 32)? as usize;
            let mut offset = u32le(data, p + 42)? as u64;
            let name = data.get(p + 46..p + 46 + n)?;
            let extra = data.get(p + 46 + n..p + 46 + n + m)?;
            if size == 0xFFFF_FFFF || csize == 0xFFFF_FFFF || offset == 0xFFFF_FFFF {
                // ZIP64 values, in the order of the fields that overflowed.
                let mut q = 0;
                while q + 4 <= extra.len() {
                    let id = u16le(extra, q)?;
                    let len = u16le(extra, q + 2)? as usize;
                    if id == 1 {
                        let mut r = q + 4;
                        if size == 0xFFFF_FFFF {
                            r += 8;
                        }
                        if csize == 0xFFFF_FFFF {
                            csize = u64le(extra, r).unwrap_or(csize);
                            r += 8;
                        }
                        if offset == 0xFFFF_FFFF {
                            offset = u64le(extra, r).unwrap_or(offset);
                        }
                        break;
                    }
                    q += 4 + len;
                }
            }
            entries.push(Entry { name: String::from_utf8_lossy(name).replace('\\', "/"), method, flags, csize, offset });
            p += 46 + n + m + k;
        }
        if entries.is_empty() {
            return None;
        }
        Some(Zip { data, entries })
    }

    fn find(&self, name: &str) -> Option<&Entry> {
        let name = name.trim_start_matches('/');
        self.entries.iter().find(|e| e.name == name).or_else(|| self.entries.iter().find(|e| e.name.eq_ignore_ascii_case(name)))
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.find(name).is_some()
    }

    /// A part, decompressed up to `limit` bytes, and whether it was cut there.
    pub(crate) fn read(&self, name: &str, limit: usize) -> Option<(Vec<u8>, bool)> {
        let e = self.find(name)?;
        if e.flags & 1 != 0 {
            return None;
        }
        let lh = usize::try_from(e.offset).ok()?;
        if u32le(self.data, lh)? != 0x0403_4b50 {
            return None;
        }
        let n = u16le(self.data, lh + 26)? as usize;
        let m = u16le(self.data, lh + 28)? as usize;
        let start = lh.checked_add(30 + n + m)?;
        let len = usize::try_from(e.csize).ok()?;
        let raw = self.data.get(start..start.checked_add(len)?.min(self.data.len()))?;
        match e.method {
            0 if raw.len() > limit => Some((raw[..limit].to_vec(), true)),
            0 => Some((raw.to_vec(), false)),
            8 => match miniz_oxide::inflate::decompress_to_vec_with_limit(raw, limit) {
                Ok(v) => Some((v, false)),
                Err(e) if e.output.is_empty() => None,
                // Cut at the limit, or damaged after a while: what came out is shown.
                Err(e) => Some((e.output, true)),
            },
            _ => None,
        }
    }
}

/// A part as text (UTF-8, or UTF-16 with its mark).
fn text_of(b: &[u8]) -> Cow<'_, str> {
    if let Some(r) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(r);
    }
    if b.len() >= 2 && (b[..2] == [0xFF, 0xFE] || b[..2] == [0xFE, 0xFF]) {
        let le = b[0] == 0xFF;
        let units: Vec<u16> = b[2..].chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        return Cow::Owned(String::from_utf16_lossy(&units));
    }
    String::from_utf8_lossy(b)
}

struct Rel {
    id: String,
    target: String,
    /// The last word of the relationship type ("image", "worksheet"...).
    kind: String,
}

/// The relationships of a part ("" for the package's own).
fn rels(zip: &Zip, part: &str) -> Vec<Rel> {
    let (dir, file) = match part.rfind('/') {
        Some(i) => (&part[..i], &part[i + 1..]),
        None => ("", part),
    };
    let path = if dir.is_empty() { format!("_rels/{file}.rels") } else { format!("{dir}/_rels/{file}.rels") };
    let Some((b, _)) = zip.read(&path, 8 << 20) else { return Vec::new() };
    let b = Plain(b);
    let s = text_of(&b.0);
    let mut x = Xml::new(&s);
    let mut out = Vec::new();
    while let Some(ev) = x.next() {
        if let Ev::Start(t) = ev {
            if t.name == "Relationship" {
                let external = t.attr("TargetMode").is_some_and(|m| m.eq_ignore_ascii_case("external"));
                let target = t.attr("Target").unwrap_or_default();
                out.push(Rel {
                    id: t.attr("Id").unwrap_or_default().into_owned(),
                    target: if external { String::new() } else { resolve(dir, &target) },
                    kind: t.attr("Type").unwrap_or_default().rsplit('/').next().unwrap_or("").to_string(),
                });
            }
        }
    }
    out
}

fn rel_map(rels: &[Rel]) -> HashMap<String, String> {
    rels.iter().filter(|r| !r.target.is_empty()).map(|r| (r.id.clone(), r.target.clone())).collect()
}

/// A target relative to a part's folder, as a path inside the package.
fn resolve(dir: &str, target: &str) -> String {
    let target = target.split('#').next().unwrap_or("");
    let target = if target.contains('%') { percent_decode(target) } else { target.to_string() };
    let mut parts: Vec<&str> = if target.starts_with('/') { Vec::new() } else { dir.split('/').filter(|s| !s.is_empty()).collect() };
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if let Some(v) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ------------------------------------------------------------------ xml

/// One step through an XML text. Names are local (the prefix dropped).
pub(crate) enum Ev<'a> {
    Start(Tag<'a>),
    End(&'a str),
    Text(Cow<'a, str>),
}

pub(crate) struct Tag<'a> {
    pub name: &'a str,
    attrs: &'a str,
    /// `<x/>`: no end follows.
    pub empty: bool,
}

fn local(q: &str) -> &str {
    match q.rfind(':') {
        Some(i) => &q[i + 1..],
        None => q,
    }
}

impl<'a> Tag<'a> {
    /// An attribute by local name (`val` finds `w:val`).
    pub fn attr(&self, want: &str) -> Option<Cow<'a, str>> {
        let s = self.attrs;
        let b = s.as_bytes();
        let mut i = 0;
        loop {
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= b.len() {
                return None;
            }
            let ns = i;
            while i < b.len() && b[i] != b'=' && !b[i].is_ascii_whitespace() {
                i += 1;
            }
            let name = &s[ns..i];
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= b.len() || b[i] != b'=' {
                return None;
            }
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= b.len() || (b[i] != b'"' && b[i] != b'\'') {
                return None;
            }
            let q = b[i];
            i += 1;
            let vs = i;
            while i < b.len() && b[i] != q {
                i += 1;
            }
            let v = &s[vs..i];
            i += 1;
            if !name.starts_with("xmlns") && local(name) == want {
                return Some(unescape(v));
            }
        }
    }

    /// `w:val`, or "".
    fn val(&self) -> Cow<'a, str> {
        self.attr("val").unwrap_or_default()
    }

    /// An on/off property: on unless its value says off.
    fn on(&self) -> bool {
        !matches!(self.attr("val").as_deref(), Some("0" | "false" | "off" | "none"))
    }
}

fn unescape(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        let after = &rest[p..];
        if let Some(semi) = after.find(';').filter(|&k| k <= 12) {
            let ent = &after[1..semi];
            let c = match ent {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(c) = c {
                if (c as u32) >= 0x20 || matches!(c, '\t' | '\n' | '\r') {
                    out.push(c);
                }
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &after[1..];
    }
    out.push_str(rest);
    Cow::Owned(out)
}

pub(crate) struct Xml<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> Xml<'a> {
    pub fn new(s: &'a str) -> Xml<'a> {
        Xml { s, i: 0 }
    }

    fn stop(&mut self) -> Option<Ev<'a>> {
        self.i = self.s.len();
        None
    }

    pub fn next(&mut self) -> Option<Ev<'a>> {
        loop {
            let rest = self.s.get(self.i..)?;
            if rest.is_empty() {
                return None;
            }
            if !rest.starts_with('<') {
                let end = rest.find('<').unwrap_or(rest.len());
                self.i += end;
                return Some(Ev::Text(unescape(&rest[..end])));
            }
            if rest.starts_with("<?") {
                match rest.find("?>") {
                    Some(k) => self.i += k + 2,
                    None => return self.stop(),
                }
                continue;
            }
            if rest.starts_with("<!--") {
                match rest.find("-->") {
                    Some(k) => self.i += k + 3,
                    None => return self.stop(),
                }
                continue;
            }
            if let Some(cd) = rest.strip_prefix("<![CDATA[") {
                let k = cd.find("]]>")?;
                self.i += 9 + k + 3;
                return Some(Ev::Text(Cow::Borrowed(&cd[..k])));
            }
            if rest.starts_with("<!") {
                // A DOCTYPE (entities): never in Office files, so never read.
                return self.stop();
            }
            if let Some(r) = rest.strip_prefix("</") {
                let Some(k) = r.find('>') else { return self.stop() };
                self.i += 2 + k + 1;
                return Some(Ev::End(local(r[..k].trim())));
            }
            let b = rest.as_bytes();
            let mut j = 1;
            let mut q = 0u8;
            while j < b.len() {
                let c = b[j];
                if q != 0 {
                    if c == q {
                        q = 0;
                    }
                } else if c == b'"' || c == b'\'' {
                    q = c;
                } else if c == b'>' {
                    break;
                }
                j += 1;
            }
            if j >= b.len() {
                return self.stop();
            }
            let inner = &rest[1..j];
            let (inner, empty) = match inner.strip_suffix('/') {
                Some(x) => (x, true),
                None => (inner, false),
            };
            let name_end = inner.find(|c: char| c.is_ascii_whitespace()).unwrap_or(inner.len());
            self.i += j + 1;
            return Some(Ev::Start(Tag { name: local(&inner[..name_end]), attrs: &inner[name_end..], empty }));
        }
    }

    /// Skips the rest of an element just started.
    pub fn skip(&mut self, t: &Tag) {
        if t.empty {
            return;
        }
        self.skip_rest();
    }

    /// Skips to the end of the element the reader is inside.
    pub fn skip_rest(&mut self) {
        let mut depth = 1usize;
        while let Some(ev) = self.next() {
            match ev {
                Ev::Start(t) if !t.empty => depth += 1,
                Ev::End(_) => {
                    depth -= 1;
                    if depth == 0 {
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    /// The text inside the element just started (its children's text too).
    fn text(&mut self, t: &Tag) -> String {
        let mut out = String::new();
        if t.empty {
            return out;
        }
        let mut depth = 1usize;
        while let Some(ev) = self.next() {
            match ev {
                Ev::Text(s) => {
                    if out.len() < MAX_TEXT {
                        out.push_str(&s);
                    }
                }
                Ev::Start(t) if !t.empty => depth += 1,
                Ev::End(_) => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        out
    }
}

// ------------------------------------------------------------------ the model

const BOLD: u8 = 1;
const ITALIC: u8 = 2;
const UNDER: u8 = 4;
const STRUCK: u8 = 8;
const LINK: u8 = 16;
const RAISED: u8 = 32;
const LOWERED: u8 = 64;
const HIDDEN: u8 = 128;

#[derive(Clone)]
struct Run {
    t: String,
    f: u8,
    c: Option<u32>,
    /// Size in percent of the body text; 0 = the body size.
    z: u16,
}

#[derive(Clone, Default)]
struct Para {
    runs: Vec<Run>,
    h: u8,
    /// 0 start, 1 centre, 2 end, 3 justified.
    a: u8,
    /// Right to left, left to right, or as the text goes.
    d: Option<bool>,
    li: String,
    lv: u8,
}

struct Cell {
    span: u32,
    blocks: Vec<Block>,
}

enum Block {
    P(Para),
    Table { rtl: bool, rows: Vec<Vec<Cell>> },
    Pic { i: usize, w: u32, h: u32 },
    NoPic(&'static str),
    Page,
    Slide(usize),
}

fn write_blocks(out: &mut String, blocks: &[Block]) {
    out.push('[');
    for (i, b) in blocks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match b {
            Block::P(p) => {
                out.push_str("{\"p\":[");
                for (j, r) in p.runs.iter().enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    out.push('[');
                    out.push_str(&escape(&r.t));
                    out.push(',');
                    out.push_str(&r.f.to_string());
                    if r.c.is_some() || r.z != 0 {
                        match r.c {
                            Some(c) => out.push_str(&format!(",\"#{c:06x}\"")),
                            None => out.push_str(",null"),
                        }
                    }
                    if r.z != 0 {
                        out.push_str(&format!(",{}", r.z));
                    }
                    out.push(']');
                }
                out.push(']');
                if p.h > 0 {
                    out.push_str(&format!(",\"h\":{}", p.h));
                }
                match p.a {
                    1 => out.push_str(",\"a\":\"c\""),
                    2 => out.push_str(",\"a\":\"e\""),
                    3 => out.push_str(",\"a\":\"j\""),
                    _ => {}
                }
                if let Some(rtl) = p.d {
                    out.push_str(if rtl { ",\"d\":\"r\"" } else { ",\"d\":\"l\"" });
                }
                if !p.li.is_empty() {
                    out.push_str(",\"li\":");
                    out.push_str(&escape(&p.li));
                }
                if p.lv > 0 {
                    out.push_str(&format!(",\"lv\":{}", p.lv));
                }
                out.push('}');
            }
            Block::Table { rtl, rows } => {
                out.push_str("{\"t\":[");
                for (j, row) in rows.iter().enumerate() {
                    if j > 0 {
                        out.push(',');
                    }
                    out.push('[');
                    for (k, cell) in row.iter().enumerate() {
                        if k > 0 {
                            out.push(',');
                        }
                        out.push('{');
                        if cell.span > 1 {
                            out.push_str(&format!("\"s\":{},", cell.span));
                        }
                        out.push_str("\"b\":");
                        write_blocks(out, &cell.blocks);
                        out.push('}');
                    }
                    out.push(']');
                }
                out.push_str(if *rtl { "],\"d\":\"r\"}" } else { "],\"d\":\"l\"}" });
            }
            Block::Pic { i, w, h } => out.push_str(&format!("{{\"i\":{i},\"w\":{w},\"h\":{h}}}")),
            Block::NoPic(why) => out.push_str(&format!("{{\"x\":\"{why}\"}}")),
            Block::Page => out.push_str("{\"pg\":1}"),
            Block::Slide(n) => out.push_str(&format!("{{\"sl\":{n}}}")),
        }
    }
    out.push(']');
}

struct Pic {
    mime: &'static str,
    bytes: Vec<u8>,
}

fn pic_mime(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG") {
        Some("image/png")
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF8") {
        Some("image/gif")
    } else if b.starts_with(b"BM") {
        Some("image/bmp")
    } else if b.len() > 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// What a document reader carries: the package, the pictures taken out of
/// it, and how much text it has given (the caps).
struct Ctx<'z> {
    zip: &'z Zip<'z>,
    /// Relationship id -> part, for the part being read.
    rels: HashMap<String, String>,
    pics: Vec<Pic>,
    seen: HashMap<String, Result<usize, &'static str>>,
    pic_bytes: usize,
    text: usize,
    blocks: usize,
    more: bool,
}

impl<'z> Ctx<'z> {
    fn new(zip: &'z Zip<'z>) -> Ctx<'z> {
        Ctx { zip, rels: HashMap::new(), pics: Vec::new(), seen: HashMap::new(), pic_bytes: 0, text: 0, blocks: 0, more: false }
    }

    /// Counts blocks made; past the cap the rest of the document is left out.
    fn count(&mut self, n: usize) {
        self.blocks += n;
        if self.blocks > MAX_BLOCKS {
            self.more = true;
        }
    }

    /// A picture by relationship id, as a block of the given size.
    fn picture(&mut self, id: &str, w: u32, h: u32) -> Block {
        let Some(part) = self.rels.get(id).cloned() else { return Block::NoPic("missing") };
        let r = match self.seen.get(&part) {
            Some(r) => *r,
            None => {
                let r = self.load(&part);
                self.seen.insert(part, r);
                r
            }
        };
        match r {
            Ok(i) => Block::Pic { i, w, h },
            Err(why) => Block::NoPic(why),
        }
    }

    fn load(&mut self, part: &str) -> Result<usize, &'static str> {
        let ext = part.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        if matches!(ext.as_str(), "emf" | "wmf" | "emz" | "wmz") {
            return Err("emf");
        }
        if self.pic_bytes >= MAX_PICS {
            return Err("big");
        }
        let (b, cut) = self.zip.read(part, MAX_PIC + 1).ok_or("missing")?;
        if cut || b.len() > MAX_PIC || self.pic_bytes + b.len() > MAX_PICS {
            return Err("big");
        }
        let mime = pic_mime(&b).ok_or("format")?;
        self.pic_bytes += b.len();
        self.pics.push(Pic { mime, bytes: b });
        Ok(self.pics.len() - 1)
    }
}

/// Pixels (96 dpi) from English Metric Units.
fn emu(v: Option<Cow<str>>) -> u32 {
    v.and_then(|s| s.trim().parse::<i64>().ok()).map(|e| (e / 9525).clamp(0, 8192) as u32).unwrap_or(0)
}

/// A colour for text on white paper: none for "auto" and for colours too
/// light to read there (white text on a shading the viewer does not draw).
fn ink(hex: &str) -> Option<u32> {
    let v = u32::from_str_radix(hex.trim().trim_start_matches('#'), 16).ok().filter(|_| hex.trim().len() >= 6)?;
    let (r, g, b) = ((v >> 16) & 255, (v >> 8) & 255, v & 255);
    let light = (299 * r + 587 * g + 114 * b) / 1000;
    if light > 215 || v == 0 {
        None
    } else {
        Some(v & 0xFF_FFFF)
    }
}

/// Whether text reads right to left, by its first strong letter.
fn rtl_text(s: &str) -> Option<bool> {
    for c in s.chars() {
        let u = c as u32;
        if (0x0590..=0x08FF).contains(&u) || (0xFB1D..=0xFDFF).contains(&u) || (0xFE70..=0xFEFF).contains(&u) {
            return Some(true);
        }
        if c.is_alphabetic() {
            return Some(false);
        }
    }
    None
}

/// A paragraph being read: text runs, then cut by pictures and page breaks
/// into the blocks it becomes.
struct PB {
    tpl: Para,
    runs: Vec<Run>,
    out: Vec<Block>,
    /// Text boxes found in the paragraph: shown after it.
    after: Vec<Block>,
    emitted: bool,
    base: u8,
    size: Option<u32>,
}

impl PB {
    fn new() -> PB {
        PB { tpl: Para::default(), runs: Vec::new(), out: Vec::new(), after: Vec::new(), emitted: false, base: 0, size: None }
    }

    fn text(&mut self, c: &mut Ctx, s: &str, f: u8, color: Option<u32>, z: u16) {
        if s.is_empty() || f & HIDDEN != 0 {
            return;
        }
        if c.text > MAX_TEXT {
            c.more = true;
            return;
        }
        c.text += s.len();
        if let Some(r) = self.runs.last_mut() {
            if r.f == f && r.c == color && r.z == z {
                r.t.push_str(s);
                return;
            }
        }
        self.runs.push(Run { t: s.to_string(), f, c: color, z });
    }

    fn flush(&mut self) {
        if self.runs.is_empty() {
            return;
        }
        let mut p = self.tpl.clone();
        if self.emitted {
            p.li.clear();
        }
        p.runs = std::mem::take(&mut self.runs);
        self.out.push(Block::P(p));
        self.emitted = true;
    }

    fn block(&mut self, b: Block) {
        self.flush();
        self.out.push(b);
        self.emitted = true;
    }

    fn finish(mut self, into: &mut Vec<Block>) {
        self.flush();
        if !self.emitted {
            // An empty paragraph keeps its line (and a list item its label).
            into.push(Block::P(self.tpl.clone()));
        }
        into.append(&mut self.out);
        into.append(&mut self.after);
    }
}

// ------------------------------------------------------------------ word

#[derive(Clone, Default)]
struct Style {
    name: String,
    based: String,
    outline: Option<u8>,
    num: Option<(String, u8)>,
    bold: Option<bool>,
    italic: Option<bool>,
    size: Option<u32>,
}

#[derive(Default)]
struct Styles {
    map: HashMap<String, Style>,
    /// Body text size in half-points.
    size: u32,
}

impl Styles {
    fn parse(s: &str) -> Styles {
        let mut out = Styles { map: HashMap::new(), size: 0 };
        let mut x = Xml::new(s);
        let mut cur: Option<(String, Style)> = None;
        let mut in_defaults = false;
        let mut in_ppr = false;
        let mut in_rpr = false;
        while let Some(ev) = x.next() {
            match ev {
                Ev::Start(t) => match t.name {
                    "docDefaults" => in_defaults = !t.empty,
                    "latentStyles" | "tblStylePr" | "tblPr" | "trPr" | "tcPr" => x.skip(&t),
                    "style" => {
                        let id = t.attr("styleId").unwrap_or_default().into_owned();
                        cur = if t.empty { None } else { Some((id, Style::default())) };
                    }
                    "pPr" => in_ppr = !t.empty,
                    "rPr" => in_rpr = !t.empty,
                    "name" => {
                        if let Some((_, st)) = cur.as_mut() {
                            st.name = t.val().to_ascii_lowercase();
                        }
                    }
                    "basedOn" => {
                        if let Some((_, st)) = cur.as_mut() {
                            st.based = t.val().into_owned();
                        }
                    }
                    "outlineLvl" if in_ppr => {
                        if let Some((_, st)) = cur.as_mut() {
                            st.outline = t.val().parse().ok();
                        }
                    }
                    "numId" if in_ppr => {
                        if let Some((_, st)) = cur.as_mut() {
                            let lvl = st.num.as_ref().map(|n| n.1).unwrap_or(0);
                            st.num = Some((t.val().into_owned(), lvl));
                        }
                    }
                    "ilvl" if in_ppr => {
                        if let Some((_, st)) = cur.as_mut() {
                            let id = st.num.as_ref().map(|n| n.0.clone()).unwrap_or_default();
                            st.num = Some((id, t.val().parse().unwrap_or(0)));
                        }
                    }
                    "b" | "bCs" if in_rpr => {
                        if let Some((_, st)) = cur.as_mut() {
                            if t.name == "b" || t.on() {
                                st.bold = Some(t.on() || st.bold == Some(true));
                            }
                        }
                    }
                    "i" | "iCs" if in_rpr => {
                        if let Some((_, st)) = cur.as_mut() {
                            if t.name == "i" || t.on() {
                                st.italic = Some(t.on() || st.italic == Some(true));
                            }
                        }
                    }
                    "sz" if in_rpr => {
                        let v = t.val().parse::<u32>().ok();
                        if let Some((_, st)) = cur.as_mut() {
                            st.size = v;
                        } else if in_defaults {
                            if let Some(v) = v {
                                out.size = v;
                            }
                        }
                    }
                    _ => {}
                },
                Ev::End(n) => match n {
                    "style" => {
                        if let Some((id, st)) = cur.take() {
                            out.map.insert(id, st);
                        }
                        if out.map.len() > 20_000 {
                            break;
                        }
                    }
                    "docDefaults" => in_defaults = false,
                    "pPr" => in_ppr = false,
                    "rPr" => in_rpr = false,
                    _ => {}
                },
                Ev::Text(_) => {}
            }
        }
        if out.size == 0 {
            out.size = 22;
        }
        out
    }

    /// A style and those it is based on.
    fn chain(&self, id: &str) -> Vec<&Style> {
        let mut out = Vec::new();
        let mut id = id.to_string();
        while out.len() < 10 {
            let Some(st) = self.map.get(&id) else { break };
            out.push(st);
            if st.based.is_empty() || st.based == id {
                break;
            }
            id = st.based.clone();
        }
        out
    }

    fn level(&self, id: &str) -> u8 {
        for st in self.chain(id) {
            if let Some(d) = st.name.strip_prefix("heading ") {
                if let Ok(l) = d.trim().parse::<u8>() {
                    return l.clamp(1, 6);
                }
            }
            match st.name.as_str() {
                "title" => return 1,
                "subtitle" => return 3,
                _ => {}
            }
            if let Some(o) = st.outline {
                if o < 9 {
                    return (o + 1).min(6);
                }
            }
        }
        0
    }

    fn bold(&self, id: &str) -> Option<bool> {
        self.chain(id).into_iter().find_map(|s| s.bold)
    }

    fn italic(&self, id: &str) -> Option<bool> {
        self.chain(id).into_iter().find_map(|s| s.italic)
    }

    fn size(&self, id: &str) -> Option<u32> {
        self.chain(id).into_iter().find_map(|s| s.size)
    }

    fn num(&self, id: &str) -> Option<(String, u8)> {
        self.chain(id).into_iter().find_map(|s| s.num.clone())
    }

    /// A run size as a percentage of the body size; 0 when close to it.
    fn rel(&self, size: Option<u32>) -> u16 {
        let Some(s) = size else { return 0 };
        let z = (s * 100 + self.size / 2) / self.size.max(1);
        if (86..=114).contains(&z) {
            0
        } else {
            z.clamp(50, 300) as u16
        }
    }
}

#[derive(Clone, Default)]
struct Level {
    fmt: String,
    text: String,
    start: i32,
    legal: bool,
}

#[derive(Default)]
struct Numbering {
    abs: HashMap<String, Vec<Level>>,
    nums: HashMap<String, (String, HashMap<u8, i32>)>,
    counters: HashMap<String, [Option<i32>; 9]>,
}

impl Numbering {
    fn parse(s: &str) -> Numbering {
        let mut n = Numbering::default();
        let mut x = Xml::new(s);
        let mut abs: Option<(String, Vec<Level>)> = None;
        let mut lvl: Option<(usize, Level)> = None;
        let mut num: Option<(String, String, HashMap<u8, i32>)> = None;
        let mut over: Option<u8> = None;
        while let Some(ev) = x.next() {
            match ev {
                Ev::Start(t) => match t.name {
                    "abstractNum" if !t.empty => abs = Some((t.attr("abstractNumId").unwrap_or_default().into_owned(), vec![Level::default(); 9])),
                    "lvl" if !t.empty && num.is_none() => {
                        let i = t.attr("ilvl").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0).min(8);
                        lvl = Some((i, Level { start: 1, ..Level::default() }));
                    }
                    "lvl" => x.skip(&t),
                    "start" => {
                        if let Some((_, l)) = lvl.as_mut() {
                            l.start = t.val().parse().unwrap_or(1);
                        }
                    }
                    "numFmt" => {
                        if let Some((_, l)) = lvl.as_mut() {
                            l.fmt = t.val().into_owned();
                        }
                    }
                    "lvlText" => {
                        if let Some((_, l)) = lvl.as_mut() {
                            l.text = t.val().chars().take(24).collect();
                        }
                    }
                    "isLgl" => {
                        if let Some((_, l)) = lvl.as_mut() {
                            l.legal = t.on();
                        }
                    }
                    "num" if !t.empty => num = Some((t.attr("numId").unwrap_or_default().into_owned(), String::new(), HashMap::new())),
                    "abstractNumId" => {
                        if let Some(m) = num.as_mut() {
                            m.1 = t.val().into_owned();
                        }
                    }
                    "lvlOverride" => over = t.attr("ilvl").and_then(|v| v.parse().ok()),
                    "startOverride" => {
                        if let (Some(m), Some(o)) = (num.as_mut(), over) {
                            m.2.insert(o, t.val().parse().unwrap_or(1));
                        }
                    }
                    _ => {}
                },
                Ev::End(e) => match e {
                    "lvl" => {
                        if let (Some((_, levels)), Some((i, l))) = (abs.as_mut(), lvl.take()) {
                            levels[i] = l;
                        }
                    }
                    "abstractNum" => {
                        if let Some((id, levels)) = abs.take() {
                            n.abs.insert(id, levels);
                        }
                        if n.abs.len() > 5000 {
                            break;
                        }
                    }
                    "num" => {
                        if let Some((id, a, o)) = num.take() {
                            n.nums.insert(id, (a, o));
                        }
                        if n.nums.len() > 20_000 {
                            break;
                        }
                    }
                    _ => {}
                },
                Ev::Text(_) => {}
            }
        }
        n
    }

    /// The label of the next item of list `num` at `ilvl` ("1.", "أ)", "•").
    fn label(&mut self, num: &str, ilvl: u8) -> String {
        let Numbering { abs, nums, counters } = self;
        let Some((abs_id, starts)) = nums.get(num) else { return String::new() };
        let Some(levels) = abs.get(abs_id) else { return String::new() };
        let lv = (ilvl as usize).min(8);
        let level = &levels[lv];
        let c = counters.entry(num.to_string()).or_insert([None; 9]);
        let start = starts.get(&(lv as u8)).copied().unwrap_or(level.start);
        c[lv] = Some(match c[lv] {
            Some(v) => v.saturating_add(1),
            None => start,
        });
        for d in c.iter_mut().skip(lv + 1) {
            *d = None;
        }
        match level.fmt.as_str() {
            "none" => return String::new(),
            "bullet" => return bullet(&level.text),
            _ => {}
        }
        let mut out = String::new();
        let mut it = level.text.chars().peekable();
        while let Some(ch) = it.next() {
            if ch == '%' {
                if let Some(d) = it.peek().and_then(|d| d.to_digit(10)).filter(|d| (1..=9).contains(d)) {
                    it.next();
                    let k = d as usize - 1;
                    let v = c[k].unwrap_or(levels[k].start);
                    let f = if level.legal { "decimal" } else { levels[k].fmt.as_str() };
                    out.push_str(&number(v, f));
                    continue;
                }
            }
            out.push(ch);
        }
        out
    }
}

fn bullet(text: &str) -> String {
    let c = text.chars().next().unwrap_or('•');
    let m = match c as u32 {
        0xF0B7 | 0xB7 => '•',
        0xF0A7 | 0xA7 => '▪',
        0xF0D8 | 0xD8 => '➢',
        0xF0FC | 0xFC => '✓',
        0xF076 | 0x76 => '❖',
        0xF06E | 0x6E => '■',
        0xF071 | 0x71 => '❑',
        0x6F => '◦',
        0xF000..=0xF0FF => '•',
        _ => c,
    };
    m.to_string()
}

const ABJAD: [&str; 28] = ["أ", "ب", "ج", "د", "هـ", "و", "ز", "ح", "ط", "ي", "ك", "ل", "م", "ن", "س", "ع", "ف", "ص", "ق", "ر", "ش", "ت", "ث", "خ", "ذ", "ض", "ظ", "غ"];
const ALPHA: [&str; 28] = ["أ", "ب", "ت", "ث", "ج", "ح", "خ", "د", "ذ", "ر", "ز", "س", "ش", "ص", "ض", "ط", "ظ", "ع", "غ", "ف", "ق", "ك", "ل", "م", "ن", "هـ", "و", "ي"];

fn number(n: i32, fmt: &str) -> String {
    let letters = |upper: bool| {
        if !(1..=780).contains(&n) {
            return n.to_string();
        }
        let k = (n - 1) as usize;
        let c = (b'a' + (k % 26) as u8) as char;
        let c = if upper { c.to_ascii_uppercase() } else { c };
        std::iter::repeat(c).take(k / 26 + 1).collect::<String>()
    };
    match fmt {
        "decimalZero" => format!("{n:02}"),
        "lowerLetter" => letters(false),
        "upperLetter" => letters(true),
        "lowerRoman" => roman(n).to_lowercase(),
        "upperRoman" => roman(n),
        "arabicAbjad" if n >= 1 => ABJAD[(n as usize - 1) % ABJAD.len()].to_string(),
        "arabicAlpha" if n >= 1 => ALPHA[(n as usize - 1) % ALPHA.len()].to_string(),
        "hindiNumbers" | "arabicIndic" => n.to_string().chars().map(|d| d.to_digit(10).and_then(|v| char::from_u32(0x0660 + v)).unwrap_or(d)).collect(),
        _ => n.to_string(),
    }
}

fn roman(n: i32) -> String {
    if !(1..4000).contains(&n) {
        return n.to_string();
    }
    let mut n = n;
    let mut s = String::new();
    for (v, r) in [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")] {
        while n >= v {
            s.push_str(r);
            n -= v;
        }
    }
    s
}

struct Word {
    styles: Styles,
    numbering: Numbering,
}

fn docx(zip: &Zip, main: &str) -> Result<Vec<u8>, &'static str> {
    let rs = rels(zip, main);
    let part = |kind: &str| rs.iter().find(|r| r.kind == kind).map(|r| r.target.clone());
    let styles = part("styles").and_then(|p| zip.read(&p, MAX_PART)).map(|(b, _)| Styles::parse(&text_of(&Plain(b).0))).unwrap_or_else(|| Styles { size: 22, ..Styles::default() });
    let numbering = part("numbering").and_then(|p| zip.read(&p, MAX_PART)).map(|(b, _)| Numbering::parse(&text_of(&Plain(b).0))).unwrap_or_default();
    let mut w = Word { styles, numbering };
    let (b, cut) = zip.read(main, MAX_PART).ok_or("damaged")?;
    let b = Plain(b);
    let s = text_of(&b.0);
    let mut c = Ctx::new(zip);
    c.rels = rel_map(&rs);
    c.more = cut;
    let mut blocks = Vec::new();
    let mut x = Xml::new(&s);
    while let Some(ev) = x.next() {
        if let Ev::Start(t) = ev {
            if t.name == "body" && !t.empty {
                let mut span = 1;
                word_blocks(&mut x, &mut c, &mut w, &mut blocks, 0, &mut span);
                break;
            }
        }
    }
    let mut json = String::from("{\"ok\":true,\"kind\":\"doc\",\"format\":\"docx\",\"blocks\":");
    write_blocks(&mut json, &blocks);
    json.push_str(&format!(",\"pics\":{},\"more\":{}}}", pics_json(&c.pics), c.more));
    Ok(package(&json, &c.pics))
}

/// Block content (body, cell, text box) up to the end of its element.
/// `span` takes a cell's width when the element is a cell.
fn word_blocks(x: &mut Xml, c: &mut Ctx, w: &mut Word, out: &mut Vec<Block>, depth: usize, span: &mut u32) {
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => return,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        if c.more {
            x.skip(&t);
            continue;
        }
        match t.name {
            "p" if t.empty => {
                out.push(Block::P(Para::default()));
                c.count(1);
            }
            "p" => word_para(x, c, w, out, depth),
            "tbl" if !t.empty && depth < MAX_TABLE_DEPTH => word_table(x, c, w, out, depth + 1),
            // Tables deeper than that: their text, as paragraphs.
            "tbl" | "tr" | "tc" if !t.empty && depth < MAX_DEPTH => word_blocks(x, c, w, out, depth + 1, span),
            "tcPr" if !t.empty => {
                let mut level = 1;
                while let Some(ev) = x.next() {
                    match ev {
                        Ev::Start(t) => {
                            if t.name == "gridSpan" {
                                *span = t.val().parse::<u32>().unwrap_or(1).clamp(1, 64);
                            }
                            if !t.empty {
                                level += 1;
                            }
                        }
                        Ev::End(_) => {
                            level -= 1;
                            if level == 0 {
                                break;
                            }
                        }
                        Ev::Text(_) => {}
                    }
                }
            }
            "sdt" | "sdtContent" | "customXml" | "ins" | "moveTo" | "smartTag" | "AlternateContent" | "Choice" | "txbxContent" if !t.empty && depth < MAX_DEPTH => {
                word_blocks(x, c, w, out, depth + 1, span)
            }
            _ => x.skip(&t),
        }
    }
}

fn word_table(x: &mut Xml, c: &mut Ctx, w: &mut Word, out: &mut Vec<Block>, depth: usize) {
    let mut rtl = false;
    let mut rows: Vec<Vec<Cell>> = Vec::new();
    word_rows(x, c, w, &mut rows, &mut rtl, depth);
    out.push(Block::Table { rtl, rows });
}

fn word_rows(x: &mut Xml, c: &mut Ctx, w: &mut Word, rows: &mut Vec<Vec<Cell>>, rtl: &mut bool, depth: usize) {
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => return,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        match t.name {
            "tblPr" if !t.empty => {
                let mut level = 1;
                while let Some(ev) = x.next() {
                    match ev {
                        Ev::Start(t) => {
                            if t.name == "bidiVisual" {
                                *rtl = t.on();
                            }
                            if !t.empty {
                                level += 1;
                            }
                        }
                        Ev::End(_) => {
                            level -= 1;
                            if level == 0 {
                                break;
                            }
                        }
                        Ev::Text(_) => {}
                    }
                }
            }
            "tr" if !t.empty => {
                if rows.len() >= MAX_TABLE_ROWS || c.more {
                    c.more = true;
                    x.skip(&t);
                    continue;
                }
                let mut row = Vec::new();
                word_cells(x, c, w, &mut row, depth);
                rows.push(row);
            }
            "sdt" | "sdtContent" | "customXml" | "ins" | "moveTo" if !t.empty && depth < MAX_DEPTH => word_rows(x, c, w, rows, rtl, depth + 1),
            _ => x.skip(&t),
        }
    }
}

fn word_cells(x: &mut Xml, c: &mut Ctx, w: &mut Word, row: &mut Vec<Cell>, depth: usize) {
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => return,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        match t.name {
            "tc" if !t.empty => {
                if row.len() >= MAX_COLS {
                    x.skip(&t);
                    continue;
                }
                let mut span = 1;
                let mut blocks = Vec::new();
                word_blocks(x, c, w, &mut blocks, depth, &mut span);
                row.push(Cell { span, blocks });
                c.count(1);
            }
            "sdt" | "sdtContent" | "customXml" | "ins" | "moveTo" if !t.empty && depth < MAX_DEPTH => word_cells(x, c, w, row, depth + 1),
            _ => x.skip(&t),
        }
    }
}

fn word_para(x: &mut Xml, c: &mut Ctx, w: &mut Word, out: &mut Vec<Block>, depth: usize) {
    let mut pb = PB::new();
    word_inline(x, c, w, &mut pb, false, depth);
    let before = out.len();
    pb.finish(out);
    c.count(out.len() - before);
}

/// The paragraph properties: heading level, alignment, direction, list label.
fn word_ppr(x: &mut Xml, c: &mut Ctx, w: &mut Word, pb: &mut PB) {
    let mut style = String::new();
    let mut num: Option<String> = None;
    let mut ilvl: Option<u8> = None;
    let mut outline: Option<u8> = None;
    let mut page = false;
    let mut level = 1;
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => {
                match t.name {
                    "pStyle" => style = t.val().into_owned(),
                    "jc" => {
                        pb.tpl.a = match t.val().as_ref() {
                            "center" => 1,
                            "right" | "end" => 2,
                            "both" | "distribute" | "thaiDistribute" | "lowKashida" | "mediumKashida" | "highKashida" => 3,
                            _ => 0,
                        }
                    }
                    "bidi" => pb.tpl.d = Some(t.on()),
                    "numId" => num = Some(t.val().into_owned()),
                    "ilvl" => ilvl = t.val().parse().ok(),
                    "outlineLvl" => outline = t.val().parse().ok(),
                    "pageBreakBefore" => page = t.on(),
                    "rPr" | "sectPr" | "pPrChange" | "tabs" | "framePr" => {
                        x.skip(&t);
                        continue;
                    }
                    _ => {}
                }
                if !t.empty {
                    level += 1;
                }
            }
            Ev::End(_) => {
                level -= 1;
                if level == 0 {
                    break;
                }
            }
            Ev::Text(_) => {}
        }
    }
    let st = &w.styles;
    pb.tpl.h = match outline {
        Some(o) if o < 9 => (o + 1).min(6),
        _ => st.level(&style),
    };
    if st.bold(&style) == Some(true) {
        pb.base |= BOLD;
    }
    if st.italic(&style) == Some(true) {
        pb.base |= ITALIC;
    }
    pb.size = st.size(&style);
    let list = match num {
        Some(n) => Some((n, ilvl.unwrap_or(0))),
        None => st.num(&style).map(|(n, l)| (n, ilvl.unwrap_or(l))),
    };
    if let Some((n, l)) = list.filter(|(n, _)| !n.is_empty() && n != "0") {
        pb.tpl.li = w.numbering.label(&n, l);
        pb.tpl.lv = l.min(8);
    }
    if page {
        pb.block(Block::Page);
        pb.emitted = false;
    }
    let _ = c;
}

/// Run-level content of a paragraph (or of a link, an insertion…).
fn word_inline(x: &mut Xml, c: &mut Ctx, w: &mut Word, pb: &mut PB, link: bool, depth: usize) {
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => return,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        if c.more {
            x.skip(&t);
            continue;
        }
        match t.name {
            "pPr" if !t.empty => word_ppr(x, c, w, pb),
            "r" if !t.empty => {
                let mut fmt = (pb.base | if link { LINK } else { 0 }, None, pb.size);
                word_run(x, c, w, pb, &mut fmt, depth);
            }
            "hyperlink" if !t.empty && depth < MAX_DEPTH => word_inline(x, c, w, pb, true, depth + 1),
            "ins" | "moveTo" | "smartTag" | "customXml" | "sdt" | "sdtContent" | "fldSimple" | "dir" | "bdo" | "AlternateContent" | "Choice" if !t.empty && depth < MAX_DEPTH => {
                word_inline(x, c, w, pb, link, depth + 1)
            }
            "oMath" | "oMathPara" => {
                let s = x.text(&t);
                pb.text(c, &s, ITALIC, None, 0);
            }
            _ => x.skip(&t),
        }
    }
}

/// A run: its properties, then its text, tabs, breaks and drawings.
fn word_run(x: &mut Xml, c: &mut Ctx, w: &mut Word, pb: &mut PB, fmt: &mut (u8, Option<u32>, Option<u32>), depth: usize) {
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => return,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        let z = w.styles.rel(fmt.2);
        match t.name {
            "rPr" if !t.empty => word_rpr(x, w, fmt),
            "t" => {
                let s = x.text(&t);
                pb.text(c, &s, fmt.0, fmt.1, z);
            }
            "tab" | "ptab" => pb.text(c, "\t", fmt.0, fmt.1, z),
            "br" => {
                if t.attr("type").as_deref() == Some("page") {
                    pb.block(Block::Page);
                } else {
                    pb.text(c, "\n", fmt.0, fmt.1, z);
                }
                x.skip(&t);
            }
            "cr" => pb.text(c, "\n", fmt.0, fmt.1, z),
            "noBreakHyphen" => pb.text(c, "\u{2011}", fmt.0, fmt.1, z),
            "sym" => {
                let ch = t.attr("char").and_then(|h| u32::from_str_radix(&h, 16).ok()).map(|u| if (0xF000..=0xF0FF).contains(&u) { u - 0xF000 } else { u }).and_then(char::from_u32);
                if let Some(ch) = ch.filter(|c| !c.is_control()) {
                    pb.text(c, &ch.to_string(), fmt.0, fmt.1, z);
                }
                x.skip(&t);
            }
            "drawing" | "pict" | "object" if !t.empty => word_drawing(x, c, w, pb, depth),
            "AlternateContent" | "Choice" if !t.empty && depth < MAX_DEPTH => word_run(x, c, w, pb, fmt, depth + 1),
            _ => x.skip(&t),
        }
    }
}

fn word_rpr(x: &mut Xml, w: &Word, fmt: &mut (u8, Option<u32>, Option<u32>)) {
    let mut level = 1;
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => {
                let flag = |f: &mut u8, bit: u8, on: bool| if on { *f |= bit } else { *f &= !bit };
                match t.name {
                    "rStyle" => {
                        let id = t.val();
                        if let Some(b) = w.styles.bold(&id) {
                            flag(&mut fmt.0, BOLD, b);
                        }
                        if let Some(i) = w.styles.italic(&id) {
                            flag(&mut fmt.0, ITALIC, i);
                        }
                        if let Some(s) = w.styles.size(&id) {
                            fmt.2 = Some(s);
                        }
                    }
                    "b" => flag(&mut fmt.0, BOLD, t.on()),
                    "bCs" if t.on() => fmt.0 |= BOLD,
                    "i" => flag(&mut fmt.0, ITALIC, t.on()),
                    "iCs" if t.on() => fmt.0 |= ITALIC,
                    "u" => flag(&mut fmt.0, UNDER, t.attr("val").as_deref() != Some("none")),
                    "strike" | "dstrike" => flag(&mut fmt.0, STRUCK, t.on()),
                    "vanish" | "specVanish" => flag(&mut fmt.0, HIDDEN, t.on()),
                    "color" => fmt.1 = ink(&t.val()),
                    "sz" => fmt.2 = t.val().parse().ok().or(fmt.2),
                    "vertAlign" => {
                        fmt.0 &= !(RAISED | LOWERED);
                        match t.val().as_ref() {
                            "superscript" => fmt.0 |= RAISED,
                            "subscript" => fmt.0 |= LOWERED,
                            _ => {}
                        }
                    }
                    "rPrChange" => {
                        x.skip(&t);
                        continue;
                    }
                    _ => {}
                }
                if !t.empty {
                    level += 1;
                }
            }
            Ev::End(_) => {
                level -= 1;
                if level == 0 {
                    return;
                }
            }
            Ev::Text(_) => {}
        }
    }
}

/// A drawing: its pictures (at the drawing's size), charts, and the
/// paragraphs of text boxes (shown after the paragraph).
fn word_drawing(x: &mut Xml, c: &mut Ctx, w: &mut Word, pb: &mut PB, depth: usize) {
    let (mut wd, mut ht) = (0u32, 0u32);
    let mut ids: Vec<String> = Vec::new();
    let mut charts = 0;
    let mut level = 1;
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => {
                match t.name {
                    "extent" if wd == 0 => {
                        wd = emu(t.attr("cx"));
                        ht = emu(t.attr("cy"));
                    }
                    "ext" if wd == 0 && t.attr("cx").is_some() => {
                        wd = emu(t.attr("cx"));
                        ht = emu(t.attr("cy"));
                    }
                    "blip" => {
                        if let Some(id) = t.attr("embed") {
                            ids.push(id.into_owned());
                        }
                    }
                    "imagedata" => {
                        if let Some(id) = t.attr("id") {
                            ids.push(id.into_owned());
                        }
                    }
                    "shape" | "rect" | "roundrect" if wd == 0 => {
                        if let Some(style) = t.attr("style") {
                            (wd, ht) = vml_size(&style);
                        }
                    }
                    "chart" => charts += 1,
                    "txbxContent" if !t.empty => {
                        if depth < MAX_DEPTH {
                            let mut inner = Vec::new();
                            let mut span = 1;
                            word_blocks(x, c, w, &mut inner, depth + 1, &mut span);
                            pb.after.append(&mut inner);
                        } else {
                            x.skip(&t);
                        }
                        continue;
                    }
                    "Fallback" => {
                        x.skip(&t);
                        continue;
                    }
                    _ => {}
                }
                if !t.empty {
                    level += 1;
                }
            }
            Ev::End(_) => {
                level -= 1;
                if level == 0 {
                    break;
                }
            }
            Ev::Text(_) => {}
        }
    }
    for id in ids {
        let b = c.picture(&id, wd, ht);
        pb.block(b);
    }
    for _ in 0..charts {
        pb.block(Block::NoPic("chart"));
    }
}

/// `width:120pt;height:80pt` (VML) in pixels.
fn vml_size(style: &str) -> (u32, u32) {
    let mut wh = (0u32, 0u32);
    for part in style.split(';') {
        let Some((k, v)) = part.split_once(':') else { continue };
        let v = v.trim();
        let num: String = v.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        let Ok(n) = num.parse::<f64>() else { continue };
        let px = match &v[num.len()..] {
            "pt" => n * 96.0 / 72.0,
            "in" => n * 96.0,
            "cm" => n * 96.0 / 2.54,
            "mm" => n * 96.0 / 25.4,
            _ => n,
        };
        let px = px.clamp(0.0, 8192.0) as u32;
        match k.trim() {
            "width" => wh.0 = px,
            "height" => wh.1 = px,
            _ => {}
        }
    }
    wh
}

// ------------------------------------------------------------------ powerpoint

fn pptx(zip: &Zip, main: &str) -> Result<Vec<u8>, &'static str> {
    let rs = rels(zip, main);
    let map = rel_map(&rs);
    let (b, _) = zip.read(main, MAX_PART).ok_or("damaged")?;
    let b = Plain(b);
    let s = text_of(&b.0);
    let mut slides = Vec::new();
    let mut x = Xml::new(&s);
    while let Some(ev) = x.next() {
        if let Ev::Start(t) = ev {
            if t.name == "sldId" {
                if let Some(p) = rel_id(&t).and_then(|id| map.get(&id).cloned()) {
                    slides.push(p);
                }
            }
        }
    }
    let mut c = Ctx::new(zip);
    let mut blocks = Vec::new();
    let mut budget = MAX_READ;
    for (n, part) in slides.iter().enumerate() {
        if n >= MAX_SLIDES || c.more {
            c.more = true;
            break;
        }
        blocks.push(Block::Slide(n + 1));
        c.rels = rel_map(&rels(zip, part));
        let Some((b, _)) = zip.read(part, MAX_PART.min(budget)) else { continue };
        budget = budget.saturating_sub(b.len());
        if budget == 0 {
            c.more = true;
        }
        let b = Plain(b);
        let s = text_of(&b.0);
        let mut x = Xml::new(&s);
        while let Some(ev) = x.next() {
            if let Ev::Start(t) = ev {
                if t.name == "spTree" && !t.empty {
                    let mut title = Vec::new();
                    let mut body = Vec::new();
                    slide_shapes(&mut x, &mut c, &mut title, &mut body, 0);
                    blocks.append(&mut title);
                    blocks.append(&mut body);
                    break;
                }
            }
        }
    }
    let mut json = String::from("{\"ok\":true,\"kind\":\"doc\",\"format\":\"pptx\",\"blocks\":");
    write_blocks(&mut json, &blocks);
    json.push_str(&format!(",\"pics\":{},\"more\":{}}}", pics_json(&c.pics), c.more));
    Ok(package(&json, &c.pics))
}

/// The `r:id` of an element (not its plain `id`).
fn rel_id(t: &Tag) -> Option<String> {
    let s = t.attrs;
    // The plain `id` of <p:sldId id="256" r:id="rId2"/> must not be taken.
    let mut rest = s;
    while let Some(p) = rest.find(":id") {
        let before = &rest[..p];
        let after = &rest[p + 3..];
        let after = after.trim_start();
        if before.chars().last().is_some_and(|c| c.is_ascii_alphanumeric()) {
            if let Some(v) = after.strip_prefix('=') {
                let v = v.trim_start();
                let q = v.chars().next()?;
                if q == '"' || q == '\'' {
                    let end = v[1..].find(q)?;
                    return Some(unescape(&v[1..1 + end]).into_owned());
                }
            }
        }
        rest = &rest[p + 3..];
    }
    None
}

#[derive(Clone, Copy, PartialEq)]
enum Ph {
    None,
    Title,
    Sub,
    Body,
    Skip,
}

fn slide_shapes(x: &mut Xml, c: &mut Ctx, title: &mut Vec<Block>, body: &mut Vec<Block>, depth: usize) {
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => return,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        if t.empty {
            continue;
        }
        if c.more {
            x.skip(&t);
            continue;
        }
        match t.name {
            "sp" => slide_sp(x, c, title, body, depth),
            "pic" => slide_pic(x, c, body),
            "graphicFrame" => slide_frame(x, c, body, depth),
            "grpSp" | "AlternateContent" | "Choice" if depth < MAX_DEPTH => slide_shapes(x, c, title, body, depth + 1),
            _ => x.skip(&t),
        }
    }
}

fn slide_sp(x: &mut Xml, c: &mut Ctx, title: &mut Vec<Block>, body: &mut Vec<Block>, depth: usize) {
    let mut kind = Ph::None;
    let mut paras = Vec::new();
    let mut level = 1;
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => {
                match t.name {
                    "ph" => {
                        kind = match t.attr("type").as_deref() {
                            Some("title" | "ctrTitle") => Ph::Title,
                            Some("subTitle") => Ph::Sub,
                            Some("sldNum" | "dt" | "ftr" | "hdr") => Ph::Skip,
                            _ => Ph::Body,
                        }
                    }
                    "txBody" if !t.empty => {
                        paras = slide_text(x, c, kind, depth);
                        continue;
                    }
                    "spPr" | "style" => {
                        x.skip(&t);
                        continue;
                    }
                    _ => {}
                }
                if !t.empty {
                    level += 1;
                }
            }
            Ev::End(_) => {
                level -= 1;
                if level == 0 {
                    break;
                }
            }
            Ev::Text(_) => {}
        }
    }
    for mut p in paras {
        match kind {
            Ph::Skip => {}
            Ph::Title => {
                p.h = 2;
                title.push(Block::P(p));
            }
            Ph::Sub => {
                p.h = 3;
                title.push(Block::P(p));
            }
            _ => body.push(Block::P(p)),
        }
    }
}

/// The paragraphs of a text body (empty ones left out).
fn slide_text(x: &mut Xml, c: &mut Ctx, kind: Ph, depth: usize) -> Vec<Para> {
    let mut out = Vec::new();
    let mut numbered = 0;
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => break,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        if t.name == "p" && !t.empty && !c.more {
            let p = slide_para(x, c, kind, &mut numbered, depth);
            if !p.runs.is_empty() {
                out.push(p);
                c.count(1);
            }
        } else {
            x.skip(&t);
        }
    }
    out
}

fn slide_para(x: &mut Xml, c: &mut Ctx, kind: Ph, numbered: &mut i32, depth: usize) -> Para {
    let mut pb = PB::new();
    let mut bullet: Option<String> = None;
    let mut none = false;
    let mut auto = false;
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => break,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        match t.name {
            "pPr" => {
                pb.tpl.lv = t.attr("lvl").and_then(|v| v.parse::<u8>().ok()).unwrap_or(0).min(8);
                pb.tpl.a = match t.attr("algn").as_deref() {
                    Some("ctr") => 1,
                    Some("r") => 2,
                    Some("just" | "dist") => 3,
                    _ => 0,
                };
                if let Some(r) = t.attr("rtl") {
                    pb.tpl.d = Some(r == "1" || r == "true");
                }
                if !t.empty {
                    let mut level = 1;
                    while let Some(ev) = x.next() {
                        match ev {
                            Ev::Start(t) => {
                                match t.name {
                                    "buNone" => none = true,
                                    "buChar" => bullet = t.attr("char").map(|s| bullet_char(&s)),
                                    "buAutoNum" => auto = true,
                                    _ => {}
                                }
                                if !t.empty {
                                    level += 1;
                                }
                            }
                            Ev::End(_) => {
                                level -= 1;
                                if level == 0 {
                                    break;
                                }
                            }
                            Ev::Text(_) => {}
                        }
                    }
                }
            }
            "r" | "fld" if !t.empty => slide_run(x, c, &mut pb, depth),
            "br" => {
                pb.text(c, "\n", 0, None, 0);
                x.skip(&t);
            }
            _ => x.skip(&t),
        }
    }
    let mut p = pb.tpl.clone();
    p.runs = pb.runs;
    if !none && !p.runs.is_empty() {
        if auto {
            *numbered += 1;
            p.li = format!("{numbered}.");
        } else if let Some(b) = bullet {
            p.li = b;
        } else if kind == Ph::Body {
            p.li = "•".into();
        }
    }
    p
}

fn bullet_char(s: &str) -> String {
    bullet(s)
}

fn slide_run(x: &mut Xml, c: &mut Ctx, pb: &mut PB, depth: usize) {
    let mut f = 0u8;
    let mut color = None;
    let mut level = 1;
    let mut in_rpr = false;
    let mut in_fill = false;
    let _ = depth;
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => {
                match t.name {
                    "rPr" => {
                        if t.attr("b").as_deref() == Some("1") {
                            f |= BOLD;
                        }
                        if t.attr("i").as_deref() == Some("1") {
                            f |= ITALIC;
                        }
                        if t.attr("u").is_some_and(|u| u != "none") {
                            f |= UNDER;
                        }
                        if t.attr("strike").is_some_and(|s| s != "noStrike") {
                            f |= STRUCK;
                        }
                        match t.attr("baseline").and_then(|b| b.parse::<i32>().ok()) {
                            Some(b) if b > 0 => f |= RAISED,
                            Some(b) if b < 0 => f |= LOWERED,
                            _ => {}
                        }
                        in_rpr = !t.empty;
                    }
                    "solidFill" if in_rpr => in_fill = !t.empty,
                    "srgbClr" if in_fill => color = ink(&t.val()),
                    "hlinkClick" if in_rpr => f |= LINK,
                    "t" => {
                        let s = x.text(&t);
                        pb.text(c, &s, f, color, 0);
                        continue;
                    }
                    _ => {}
                }
                if !t.empty {
                    level += 1;
                }
            }
            Ev::End(n) => {
                match n {
                    "rPr" => in_rpr = false,
                    "solidFill" => in_fill = false,
                    _ => {}
                }
                level -= 1;
                if level == 0 {
                    break;
                }
            }
            Ev::Text(_) => {}
        }
    }
}

fn slide_pic(x: &mut Xml, c: &mut Ctx, body: &mut Vec<Block>) {
    let mut id = None;
    let (mut w, mut h) = (0, 0);
    let mut level = 1;
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => {
                match t.name {
                    "blip" => id = t.attr("embed").map(|s| s.into_owned()),
                    "ext" if w == 0 && t.attr("cx").is_some() => {
                        w = emu(t.attr("cx"));
                        h = emu(t.attr("cy"));
                    }
                    _ => {}
                }
                if !t.empty {
                    level += 1;
                }
            }
            Ev::End(_) => {
                level -= 1;
                if level == 0 {
                    break;
                }
            }
            Ev::Text(_) => {}
        }
    }
    if let Some(id) = id {
        body.push(c.picture(&id, w, h));
    }
}

fn slide_frame(x: &mut Xml, c: &mut Ctx, body: &mut Vec<Block>, depth: usize) {
    let mut level = 1;
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => {
                match t.name {
                    "tbl" if !t.empty && depth < MAX_DEPTH => {
                        body.push(slide_table(x, c, depth + 1));
                        continue;
                    }
                    "chart" => body.push(Block::NoPic("chart")),
                    _ => {}
                }
                if !t.empty {
                    level += 1;
                }
            }
            Ev::End(_) => {
                level -= 1;
                if level == 0 {
                    break;
                }
            }
            Ev::Text(_) => {}
        }
    }
}

fn slide_table(x: &mut Xml, c: &mut Ctx, depth: usize) -> Block {
    let mut rtl = false;
    let mut rows = Vec::new();
    while let Some(ev) = x.next() {
        let t = match ev {
            Ev::End(_) => break,
            Ev::Text(_) => continue,
            Ev::Start(t) => t,
        };
        match t.name {
            "tblPr" => {
                rtl = t.attr("rtl").is_some_and(|v| v == "1" || v == "true");
                x.skip(&t);
            }
            "tr" if !t.empty => {
                let mut row = Vec::new();
                while let Some(ev) = x.next() {
                    let t = match ev {
                        Ev::End(_) => break,
                        Ev::Text(_) => continue,
                        Ev::Start(t) => t,
                    };
                    if t.name != "tc" || t.empty {
                        x.skip(&t);
                        continue;
                    }
                    let merged = t.attr("hMerge").is_some_and(|v| v == "1" || v == "true");
                    let span = t.attr("gridSpan").and_then(|v| v.parse::<u32>().ok()).unwrap_or(1).clamp(1, 64);
                    let mut blocks = Vec::new();
                    while let Some(ev) = x.next() {
                        let t = match ev {
                            Ev::End(_) => break,
                            Ev::Text(_) => continue,
                            Ev::Start(t) => t,
                        };
                        if t.name == "txBody" && !t.empty {
                            blocks.extend(slide_text(x, c, Ph::None, depth).into_iter().map(Block::P));
                        } else {
                            x.skip(&t);
                        }
                    }
                    if !merged && row.len() < MAX_COLS {
                        row.push(Cell { span, blocks });
                    }
                }
                rows.push(row);
            }
            _ => x.skip(&t),
        }
    }
    Block::Table { rtl, rows }
}

// ------------------------------------------------------------------ excel

struct Sheet {
    name: String,
    rtl: bool,
    rows: Vec<Vec<String>>,
    more: bool,
}

impl Sheet {
    fn json(&self) -> String {
        let mut s = format!("{{\"n\":{},\"d\":\"{}\",\"r\":[", escape(&self.name), if self.rtl { "r" } else { "l" });
        for (i, row) in self.rows.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push('[');
            for (j, cell) in row.iter().enumerate() {
                if j > 0 {
                    s.push(',');
                }
                s.push_str(&escape(cell));
            }
            s.push(']');
        }
        s.push_str(&format!("],\"more\":{}}}", self.more));
        s
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Num {
    General,
    Fixed(u8, bool),
    Percent(u8),
    Sci,
    Date,
    Time(bool),
    DateTime,
    Text,
}

#[derive(Default)]
struct Book {
    xf: Vec<u32>,
    custom: HashMap<u32, String>,
    kinds: HashMap<u32, Num>,
    d1904: bool,
}

impl Book {
    fn styles(&mut self, s: &str) {
        let mut x = Xml::new(s);
        let mut in_xfs = false;
        while let Some(ev) = x.next() {
            match ev {
                Ev::Start(t) => match t.name {
                    "numFmt" => {
                        if let (Some(id), Some(code)) = (t.attr("numFmtId").and_then(|v| v.parse().ok()), t.attr("formatCode")) {
                            self.custom.insert(id, code.into_owned());
                        }
                    }
                    "cellXfs" => in_xfs = !t.empty,
                    "xf" if in_xfs => {
                        self.xf.push(t.attr("numFmtId").and_then(|v| v.parse().ok()).unwrap_or(0));
                        x.skip(&t);
                    }
                    _ => {}
                },
                Ev::End("cellXfs") => in_xfs = false,
                _ => {}
            }
        }
    }

    fn kind(&mut self, style: usize) -> Num {
        let id = self.xf.get(style).copied().unwrap_or(0);
        if let Some(k) = self.kinds.get(&id) {
            return *k;
        }
        let k = match self.custom.get(&id) {
            Some(code) => classify(code),
            None => builtin(id),
        };
        self.kinds.insert(id, k);
        k
    }
}

fn builtin(id: u32) -> Num {
    match id {
        1 | 37 | 38 => Num::Fixed(0, id != 1),
        2 => Num::Fixed(2, false),
        3 | 5 | 6 | 41 | 42 => Num::Fixed(0, true),
        4 | 7 | 8 | 39 | 40 | 43 | 44 => Num::Fixed(2, true),
        9 => Num::Percent(0),
        10 => Num::Percent(2),
        11 | 48 => Num::Sci,
        14..=17 | 27..=31 | 34..=36 | 50..=58 => Num::Date,
        18 | 20 => Num::Time(false),
        19 | 21 | 45..=47 | 32 | 33 => Num::Time(true),
        22 => Num::DateTime,
        49 => Num::Text,
        _ => Num::General,
    }
}

/// What a custom number format shows: a date, a time, a fixed number...
fn classify(code: &str) -> Num {
    let mut plain = String::new();
    let mut elapsed = false;
    let mut it = code.chars();
    while let Some(ch) = it.next() {
        match ch {
            ';' => break,
            '"' => {
                for c in it.by_ref() {
                    if c == '"' {
                        break;
                    }
                }
            }
            '\\' | '_' | '*' => {
                it.next();
            }
            '[' => {
                let mut inner = String::new();
                for c in it.by_ref() {
                    if c == ']' {
                        break;
                    }
                    inner.push(c);
                }
                let l = inner.to_ascii_lowercase();
                if !l.is_empty() && l.chars().all(|c| c == 'h' || c == 'm' || c == 's') {
                    elapsed = true;
                    plain.push_str(&l);
                }
            }
            c => plain.push(c.to_ascii_lowercase()),
        }
    }
    let p = plain.trim();
    if p.is_empty() || p == "general" {
        return Num::General;
    }
    let digits = p.contains('0') || p.contains('#') || p.contains('?');
    if p.contains('@') && !digits {
        return Num::Text;
    }
    let (y, d, h, s, m) = (p.contains('y'), p.contains('d'), p.contains('h') || elapsed, p.contains('s'), p.contains('m'));
    if y || d || (m && !digits && !h && !s) {
        return if h || s { Num::DateTime } else { Num::Date };
    }
    if h || s {
        return Num::Time(s);
    }
    let dec = p.split_once('.').map(|(_, f)| f.chars().take_while(|c| matches!(c, '0' | '#' | '?')).count()).unwrap_or(0).min(10) as u8;
    if p.contains('e') && digits {
        return Num::Sci;
    }
    if p.contains('%') {
        return Num::Percent(dec);
    }
    if digits {
        return Num::Fixed(dec, p.contains(','));
    }
    Num::General
}

fn group3(int: &str) -> String {
    let n = int.len();
    let mut out = String::with_capacity(n + n / 3);
    for (i, c) in int.chars().enumerate() {
        if i > 0 && (n - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn fixed(v: f64, dec: u8, group: bool) -> String {
    // Half away from zero, as Excel rounds (0.125 -> 0.13).
    let s = format!("{:.*}", dec as usize, v.abs() * (1.0 + 4.0 * f64::EPSILON));
    let (int, frac) = match s.split_once('.') {
        Some((a, b)) => (a.to_string(), Some(b.to_string())),
        None => (s.clone(), None),
    };
    let mut out = String::new();
    if v < 0.0 && s.chars().any(|c| c.is_ascii_digit() && c != '0') {
        out.push('-');
    }
    out.push_str(&if group { group3(&int) } else { int });
    if let Some(f) = frac {
        out.push('.');
        out.push_str(&f);
    }
    out
}

fn trim_zeros(s: String) -> String {
    if !s.contains('.') {
        return s;
    }
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn sci(v: f64, dec: usize) -> String {
    let s = format!("{:.*e}", dec, v);
    let Some((m, e)) = s.split_once('e') else { return s };
    let e: i32 = e.parse().unwrap_or(0);
    format!("{}E{}{:02}", m, if e < 0 { '-' } else { '+' }, e.abs())
}

/// Excel's "General": up to 11 significant digits.
fn general(v: f64) -> String {
    if !v.is_finite() {
        return String::new();
    }
    if v == v.trunc() && v.abs() < 1e15 {
        return format!("{}", v as i64);
    }
    let a = v.abs();
    if a >= 1e11 || a < 1e-9 {
        let s = sci(v, 5);
        return match s.split_once('E') {
            Some((m, e)) => format!("{}E{}", trim_zeros(m.to_string()), e),
            None => s,
        };
    }
    let int_digits = if a < 1.0 { 1 } else { a.log10().floor() as i32 + 1 };
    trim_zeros(format!("{:.*}", (11 - int_digits).clamp(0, 10) as usize, v))
}

fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// An Excel serial as a date and time.
fn serial(v: f64, d1904: bool) -> Option<(i64, u32, u32, u32, u32, u32)> {
    if !(0.0..2_958_466.0).contains(&v) {
        return None;
    }
    let total = (v * 86_400.0).round() as i64;
    let (days, secs) = (total.div_euclid(86_400), total.rem_euclid(86_400) as u32);
    let (y, m, d) = if d1904 {
        civil(days - 24_107)
    } else if days >= 61 {
        civil(days - 25_569)
    } else if days == 60 {
        (1900, 2, 29)
    } else if days >= 1 {
        civil(days - 25_568)
    } else {
        (1900, 1, 0)
    };
    Some((y, m, d, secs / 3600, secs / 60 % 60, secs % 60))
}

fn render(k: Num, v: f64, d1904: bool) -> String {
    match k {
        Num::General | Num::Text => general(v),
        Num::Fixed(d, g) => fixed(v, d, g),
        Num::Percent(d) => format!("{}%", fixed(v * 100.0, d, false)),
        Num::Sci => sci(v, 2),
        Num::Date | Num::Time(_) | Num::DateTime => match serial(v, d1904) {
            None => general(v),
            Some((y, m, d, hh, mm, ss)) => match k {
                Num::Date => format!("{y:04}-{m:02}-{d:02}"),
                Num::Time(true) => format!("{hh:02}:{mm:02}:{ss:02}"),
                Num::Time(false) => format!("{hh:02}:{mm:02}"),
                _ => format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}"),
            },
        },
    }
}

/// Excel's `_x000D_` escapes in strings.
fn unx(s: &str) -> String {
    if !s.contains("_x") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find("_x") {
        out.push_str(&rest[..p]);
        let after = &rest[p..];
        let code = after.get(2..6).filter(|h| h.chars().all(|c| c.is_ascii_hexdigit()) && after.get(6..7) == Some("_"));
        match code.and_then(|h| u32::from_str_radix(h, 16).ok()).and_then(char::from_u32) {
            Some(c) => {
                if c != '\r' && (!c.is_control() || c == '\n' || c == '\t') {
                    out.push(c);
                }
                rest = &after[7..];
            }
            None => {
                out.push_str("_x");
                rest = &after[2..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn clip(s: String) -> String {
    match s.char_indices().nth(MAX_CELL) {
        Some((i, _)) => {
            let mut s = s;
            s.truncate(i);
            s.push('…');
            s
        }
        None => s,
    }
}

/// Column number (0-based) of a reference like "AB12".
fn col_of(r: &str) -> Option<usize> {
    let mut n = 0usize;
    let mut any = false;
    for c in r.chars() {
        if c.is_ascii_alphabetic() {
            n = n.checked_mul(26)?.checked_add((c.to_ascii_uppercase() as u8 - b'A') as usize + 1)?;
            any = true;
        } else {
            break;
        }
    }
    if any {
        Some(n - 1)
    } else {
        None
    }
}

fn xlsx(zip: &Zip, main: &str) -> Result<Vec<u8>, &'static str> {
    let rs = rels(zip, main);
    let map = rel_map(&rs);
    let (b, _) = zip.read(main, MAX_PART).ok_or("damaged")?;
    let b = Plain(b);
    let s = text_of(&b.0);
    let mut book = Book::default();
    let mut list: Vec<(String, String)> = Vec::new();
    let mut x = Xml::new(&s);
    while let Some(ev) = x.next() {
        if let Ev::Start(t) = ev {
            match t.name {
                "workbookPr" => book.d1904 = t.attr("date1904").is_some_and(|v| v == "1" || v == "true"),
                "sheet" => {
                    let hidden = t.attr("state").is_some_and(|v| v != "visible");
                    let part = rel_id(&t).and_then(|id| map.get(&id).cloned());
                    if let (false, Some(part)) = (hidden, part) {
                        list.push((t.attr("name").unwrap_or_default().into_owned(), part));
                    }
                }
                _ => {}
            }
        }
    }
    let strings = rs
        .iter()
        .find(|r| r.kind == "sharedStrings")
        .and_then(|r| zip.read(&r.target, MAX_PART))
        .map(|(b, _)| shared_strings(&text_of(&Plain(b).0)))
        .unwrap_or_default();
    if let Some((b, _)) = rs.iter().find(|r| r.kind == "styles").and_then(|r| zip.read(&r.target, MAX_PART)) {
        book.styles(&text_of(&Plain(b).0));
    }
    let mut left = MAX_CELLS;
    let mut sheets = Vec::new();
    let mut more = false;
    let mut budget = MAX_READ;
    for (name, part) in list {
        if budget == 0 || left == 0 {
            more = true;
            break;
        }
        let kind = rs.iter().find(|r| r.target == part).map(|r| r.kind.as_str()).unwrap_or("worksheet");
        if kind != "worksheet" {
            continue; // a chart sheet
        }
        let Some((b, cut)) = zip.read(&part, MAX_SHEET_XML.min(budget)) else { continue };
        budget = budget.saturating_sub(b.len());
        let b = Plain(b);
        let mut sheet = read_sheet(&text_of(&b.0), &strings, &mut book, &mut left);
        sheet.name = name;
        sheet.more |= cut;
        more |= sheet.more;
        sheets.push(sheet);
    }
    let body: Vec<String> = sheets.iter().map(Sheet::json).collect();
    let json = format!("{{\"ok\":true,\"kind\":\"sheet\",\"format\":\"xlsx\",\"sheets\":[{}],\"more\":{more}}}", body.join(","));
    Ok(package(&json, &[]))
}

fn shared_strings(s: &str) -> Vec<String> {
    let mut x = Xml::new(s);
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut in_si, mut in_t) = (false, false);
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => match t.name {
                "si" => {
                    cur.clear();
                    if t.empty {
                        out.push(String::new());
                    }
                    in_si = !t.empty;
                }
                "t" if in_si => in_t = !t.empty,
                "rPh" => x.skip(&t),
                _ => {}
            },
            Ev::Text(s) => {
                if in_t && cur.len() < MAX_CELL * 4 {
                    cur.push_str(&s);
                }
            }
            Ev::End(n) => match n {
                "t" => in_t = false,
                "si" => {
                    in_si = false;
                    out.push(clip(unx(&cur)));
                }
                _ => {}
            },
        }
        if out.len() >= 1_000_000 {
            break;
        }
    }
    out
}

fn read_sheet(s: &str, strings: &[String], book: &mut Book, left: &mut usize) -> Sheet {
    let mut x = Xml::new(s);
    let mut sheet = Sheet { name: String::new(), rtl: false, rows: Vec::new(), more: false };
    let mut row = 0usize;
    let mut next_row = 0usize;
    let mut next_col = 0usize;
    let mut cur: Vec<String> = Vec::new();
    let (mut col, mut ty, mut style) = (0usize, String::new(), 0usize);
    let (mut v, mut inline, mut formula) = (String::new(), String::new(), String::new());
    let (mut in_c, mut in_v, mut in_is, mut in_t, mut in_f) = (false, false, false, false, false);
    while let Some(ev) = x.next() {
        match ev {
            Ev::Start(t) => match t.name {
                "sheetView" => {
                    if t.attr("rightToLeft").is_some_and(|v| v == "1" || v == "true") {
                        sheet.rtl = true;
                    }
                }
                "row" => {
                    row = t.attr("r").and_then(|r| r.trim().parse::<usize>().ok()).map(|r| r.saturating_sub(1)).unwrap_or(next_row);
                    next_row = row + 1;
                    next_col = 0;
                    cur.clear();
                }
                "c" => {
                    col = t.attr("r").and_then(|r| col_of(&r)).unwrap_or(next_col);
                    next_col = col + 1;
                    ty = t.attr("t").unwrap_or_default().into_owned();
                    style = t.attr("s").and_then(|s| s.parse().ok()).unwrap_or(0);
                    v.clear();
                    inline.clear();
                    formula.clear();
                    in_c = !t.empty;
                }
                "v" if in_c => in_v = !t.empty,
                "is" if in_c => in_is = !t.empty,
                "t" if in_is => in_t = !t.empty,
                "rPh" => x.skip(&t),
                "f" if in_c => in_f = !t.empty,
                _ => {}
            },
            Ev::Text(s) => {
                if in_v {
                    v.push_str(&s);
                } else if in_t {
                    if inline.len() < MAX_CELL * 4 {
                        inline.push_str(&s);
                    }
                } else if in_f && formula.len() < MAX_CELL {
                    formula.push_str(&s);
                }
            }
            Ev::End(n) => match n {
                "v" => in_v = false,
                "t" => in_t = false,
                "is" => in_is = false,
                "f" => in_f = false,
                "c" => {
                    in_c = false;
                    let text = cell_text(&ty, style, &v, &inline, &formula, strings, book);
                    if !text.is_empty() {
                        if row >= MAX_ROWS {
                            sheet.more = true;
                            break;
                        } else if col >= MAX_COLS {
                            sheet.more = true;
                        } else if *left == 0 {
                            sheet.more = true;
                            break;
                        } else {
                            *left -= 1;
                            if cur.len() <= col {
                                cur.resize(col + 1, String::new());
                            }
                            cur[col] = text;
                        }
                    }
                }
                "row" => {
                    if !cur.is_empty() {
                        let cells = std::mem::take(&mut cur);
                        if row < sheet.rows.len() {
                            let r = &mut sheet.rows[row];
                            for (i, c) in cells.into_iter().enumerate() {
                                if !c.is_empty() {
                                    if r.len() <= i {
                                        r.resize(i + 1, String::new());
                                    }
                                    r[i] = c;
                                }
                            }
                        } else {
                            sheet.rows.resize(row, Vec::new());
                            sheet.rows.push(cells);
                        }
                    }
                }
                "sheetData" => break,
                _ => {}
            },
        }
    }
    sheet
}

fn cell_text(ty: &str, style: usize, v: &str, inline: &str, formula: &str, strings: &[String], book: &mut Book) -> String {
    let out = match ty {
        "s" => v.trim().parse::<usize>().ok().and_then(|i| strings.get(i)).cloned().unwrap_or_default(),
        "inlineStr" => unx(inline),
        "str" | "e" => unx(v),
        "b" => if v.trim() == "1" { "TRUE" } else { "FALSE" }.to_string(),
        "d" => v.trim().trim_end_matches('Z').replace('T', " "),
        _ if v.trim().is_empty() && !inline.is_empty() => unx(inline),
        _ if v.trim().is_empty() => {
            if formula.is_empty() {
                String::new()
            } else {
                format!("={formula}")
            }
        }
        _ => match v.trim().parse::<f64>() {
            Ok(n) => {
                let k = book.kind(style);
                render(k, n, book.d1904)
            }
            Err(_) => v.to_string(),
        },
    };
    clip(out)
}

// ------------------------------------------------------------------ csv

const CP1256: [u16; 128] = [
    0x20AC, 0x067E, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0679, 0x2039, 0x0152, 0x0686, 0x0698, 0x0688,
    0x06AF, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x06A9, 0x2122, 0x0691, 0x203A, 0x0153, 0x200C, 0x200D, 0x06BA,
    0x00A0, 0x060C, 0x00A2, 0x00A3, 0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x06BE, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x061B, 0x00BB, 0x00BC, 0x00BD, 0x00BE, 0x061F,
    0x06C1, 0x0621, 0x0622, 0x0623, 0x0624, 0x0625, 0x0626, 0x0627, 0x0628, 0x0629, 0x062A, 0x062B, 0x062C, 0x062D, 0x062E, 0x062F,
    0x0630, 0x0631, 0x0632, 0x0633, 0x0634, 0x0635, 0x0636, 0x00D7, 0x0637, 0x0638, 0x0639, 0x063A, 0x0640, 0x0641, 0x0642, 0x0643,
    0x00E0, 0x0644, 0x00E2, 0x0645, 0x0646, 0x0647, 0x0648, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x0649, 0x064A, 0x00EE, 0x00EF,
    0x064B, 0x064C, 0x064D, 0x064E, 0x00F4, 0x064F, 0x0650, 0x00F7, 0x0651, 0x00F9, 0x0652, 0x00FB, 0x00FC, 0x200E, 0x200F, 0x06D2,
];

/// A text file's characters: UTF-8 or UTF-16 by their marks, UTF-8 when
/// valid, otherwise Windows Arabic (what older Excel saves as "CSV").
fn decode_text(b: &[u8]) -> String {
    if b.starts_with(&[0xEF, 0xBB, 0xBF]) || b.starts_with(&[0xFF, 0xFE]) || b.starts_with(&[0xFE, 0xFF]) {
        return text_of(b).into_owned();
    }
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => b.iter().map(|&c| if c < 0x80 { c as char } else { char::from_u32(CP1256[(c - 0x80) as usize] as u32).unwrap_or('\u{FFFD}') }).collect(),
    }
}

fn csv(data: &[u8], ext: &str, name: &str) -> Sheet {
    let text = decode_text(data);
    let delim = if ext == "tsv" || ext == "tab" {
        '\t'
    } else {
        // The separator used most outside quotes near the top.
        let head: String = text.chars().take(64 * 1024).collect();
        let mut counts = [(',', 0usize), (';', 0), ('\t', 0), ('|', 0)];
        let mut quoted = false;
        for c in head.chars() {
            if c == '"' {
                quoted = !quoted;
            } else if !quoted {
                for k in counts.iter_mut() {
                    if k.0 == c {
                        k.1 += 1;
                    }
                }
            }
        }
        counts.iter().max_by_key(|k| k.1).filter(|k| k.1 > 0).map(|k| k.0).unwrap_or(',')
    };
    let mut sheet = Sheet { name: name.rsplit('/').next().unwrap_or(name).to_string(), rtl: false, rows: Vec::new(), more: false };
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut cells = 0usize;
    let mut it = text.chars().peekable();
    let end_row = |row: &mut Vec<String>, field: &mut String, sheet: &mut Sheet, cells: &mut usize| -> bool {
        row.push(clip(std::mem::take(field)));
        while row.last().is_some_and(|c| c.is_empty()) {
            row.pop();
        }
        row.truncate(MAX_COLS);
        *cells += row.len();
        sheet.rows.push(std::mem::take(row));
        sheet.rows.len() < MAX_ROWS && *cells < MAX_CELLS
    };
    while let Some(ch) = it.next() {
        if quoted {
            if ch == '"' {
                if it.peek() == Some(&'"') {
                    field.push('"');
                    it.next();
                } else {
                    quoted = false;
                }
            } else if field.len() < MAX_CELL * 4 {
                field.push(ch);
            }
        } else if ch == '"' && field.is_empty() {
            quoted = true;
        } else if ch == delim {
            row.push(clip(std::mem::take(&mut field)));
        } else if ch == '\n' || ch == '\r' {
            if ch == '\r' && it.peek() == Some(&'\n') {
                it.next();
            }
            if !end_row(&mut row, &mut field, &mut sheet, &mut cells) {
                sheet.more = it.peek().is_some();
                break;
            }
        } else if field.len() < MAX_CELL * 4 {
            field.push(ch);
        }
    }
    if !field.is_empty() || !row.is_empty() {
        end_row(&mut row, &mut field, &mut sheet, &mut cells);
    }
    while sheet.rows.last().is_some_and(|r| r.is_empty()) {
        sheet.rows.pop();
    }
    // Right to left when most of the first cells with letters are Arabic.
    let (mut ar, mut other) = (0, 0);
    for c in sheet.rows.iter().take(50).flatten() {
        match rtl_text(c) {
            Some(true) => ar += 1,
            Some(false) => other += 1,
            None => {}
        }
    }
    sheet.rtl = ar > other;
    sheet
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    /// A ZIP of deflated parts (what Office writes).
    pub(crate) fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let packed = miniz_oxide::deflate::compress_to_vec(data, 6);
            let offset = out.len() as u32;
            let head = |sig: u32, central: bool| {
                let mut h = Vec::new();
                h.extend_from_slice(&sig.to_le_bytes());
                if central {
                    h.extend_from_slice(&20u16.to_le_bytes());
                }
                h.extend_from_slice(&20u16.to_le_bytes());
                h.extend_from_slice(&0u16.to_le_bytes());
                h.extend_from_slice(&8u16.to_le_bytes());
                h.extend_from_slice(&[0, 0, 0, 0]);
                h.extend_from_slice(&0u32.to_le_bytes());
                h.extend_from_slice(&(packed.len() as u32).to_le_bytes());
                h.extend_from_slice(&(data.len() as u32).to_le_bytes());
                h.extend_from_slice(&(name.len() as u16).to_le_bytes());
                h.extend_from_slice(&0u16.to_le_bytes());
                if central {
                    // Comment length, disk, internal and external attributes.
                    h.extend_from_slice(&[0; 10]);
                    h.extend_from_slice(&offset.to_le_bytes());
                }
                h.extend_from_slice(name.as_bytes());
                h
            };
            out.extend(head(0x0403_4b50, false));
            out.extend_from_slice(&packed);
            central.extend(head(0x0201_4b50, true));
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn unpack(p: &[u8]) -> (qscrypt_core::json::Value, Vec<u8>) {
        assert_eq!(&p[..4], b"QSDV");
        let n = u32::from_le_bytes([p[4], p[5], p[6], p[7]]) as usize;
        let json = std::str::from_utf8(&p[8..8 + n]).unwrap();
        (qscrypt_core::json::parse(json).unwrap_or_else(|e| panic!("{e}: {json}")), p[8 + n..].to_vec())
    }

    const W: &str = r#"xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n0000IHDR fake picture";

    fn word(body: &str) -> Vec<u8> {
        let doc = format!(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document {W}><w:body>{body}<w:sectPr/></w:body></w:document>"#);
        let styles = format!(
            r#"<w:styles {W}><w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults><w:latentStyles><w:lsdException w:name="heading 1"/></w:latentStyles><w:style w:type="paragraph" w:styleId="1"><w:name w:val="heading 1"/><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="32"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Sub"><w:name w:val="My heading"/><w:basedOn w:val="1"/></w:style><w:style w:type="paragraph" w:styleId="ListBullet"><w:name w:val="List Bullet"/><w:pPr><w:numPr><w:numId w:val="2"/></w:numPr></w:pPr></w:style></w:styles>"#
        );
        let numbering = format!(
            r#"<w:numbering {W}><w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/></w:lvl><w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="arabicAlpha"/><w:lvlText w:val="%1.%2)"/></w:lvl></w:abstractNum><w:abstractNum w:abstractNumId="1"><w:lvl w:ilvl="0"><w:numFmt w:val="bullet"/><w:lvlText w:val="&#xF0B7;"/></w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num><w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num></w:numbering>"#
        );
        let rels = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/><Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image1.png"/><Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/image2.emf"/></Relationships>"#;
        let root = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
        zip(&[
            ("[Content_Types].xml", br#"<Types><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#),
            ("_rels/.rels", root.as_bytes()),
            ("word/document.xml", doc.as_bytes()),
            ("word/styles.xml", styles.as_bytes()),
            ("word/numbering.xml", numbering.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            ("word/media/image1.png", PNG),
            ("word/media/image2.emf", b"\x01\x00\x00\x00emf"),
        ])
    }

    #[test]
    fn a_word_document_becomes_paragraphs_tables_and_pictures() {
        let body = r#"
          <w:p><w:pPr><w:pStyle w:val="1"/><w:bidi/><w:jc w:val="center"/></w:pPr><w:r><w:t>العنوان</w:t></w:r></w:p>
          <w:p><w:pPr><w:bidi/></w:pPr><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">نص </w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>عريض</w:t></w:r><w:r><w:t xml:space="preserve"> وعادي &amp; </w:t></w:r><w:hyperlink r:id="rId9"><w:r><w:t>رابط</w:t></w:r></w:hyperlink><w:del><w:r><w:delText>محذوف</w:delText></w:r></w:del><w:ins><w:r><w:t>مضاف</w:t></w:r></w:ins></w:p>
          <w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>first</w:t></w:r></w:p>
          <w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>second</w:t></w:r></w:p>
          <w:p><w:pPr><w:numPr><w:ilvl w:val="1"/><w:numId w:val="1"/></w:numPr></w:pPr><w:r><w:t>inner</w:t></w:r></w:p>
          <w:p><w:pPr><w:pStyle w:val="ListBullet"/></w:pPr><w:r><w:t>bullet</w:t></w:r></w:p>
          <w:p><w:pPr><w:pStyle w:val="Sub"/></w:pPr><w:r><w:t>based on heading 1</w:t></w:r></w:p>
          <w:tbl><w:tblPr><w:bidiVisual/></w:tblPr><w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p><w:r><w:t>خلية</w:t></w:r></w:p></w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>a</w:t></w:r></w:p></w:tc><w:tc><w:tbl><w:tr><w:tc><w:p><w:r><w:t>nested</w:t></w:r></w:p></w:tc></w:tr></w:tbl><w:p/></w:tc></w:tr></w:tbl>
          <w:p><w:r><w:t>before</w:t></w:r><w:r><w:drawing><wp:inline xmlns:wp="x"><wp:extent cx="1905000" cy="952500"/><a:graphic xmlns:a="y"><a:graphicData><pic:pic xmlns:pic="z"><pic:blipFill><a:blip r:embed="rId5"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r><w:r><w:t>after</w:t></w:r></w:p>
          <w:p><w:r><w:pict><v:shape xmlns:v="v" style="width:72pt;height:36pt"><v:imagedata r:id="rId6"/></v:shape></w:pict></w:r></w:p>
          <w:p><w:r><w:br w:type="page"/></w:r></w:p>
          <w:p><w:r><mc:AlternateContent xmlns:mc="m"><mc:Choice Requires="wps"><w:drawing><wps:txbx xmlns:wps="s"><w:txbxContent><w:p><w:r><w:t>in a box</w:t></w:r></w:p></w:txbxContent></wps:txbx></w:drawing></mc:Choice><mc:Fallback><w:pict><w:txbxContent><w:p><w:r><w:t>in a box</w:t></w:r></w:p></w:txbxContent></w:pict></mc:Fallback></mc:AlternateContent></w:r><w:r><w:rPr><w:sz w:val="44"/><w:color w:val="C00000"/></w:rPr><w:t>big red</w:t></w:r><w:r><w:rPr><w:color w:val="FFFFFF"/><w:vanish w:val="0"/></w:rPr><w:t>white</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden</w:t></w:r></w:p>"#;
        let (v, tail) = unpack(&view("a.docx", &word(body)));
        assert!(v.get("ok").bool_or(false), "{v:?}");
        assert_eq!(v.get("kind").str_or(""), "doc");
        let b = v.get("blocks").as_arr();
        let text = |i: usize| b[i].get("p").as_arr().iter().map(|r| r.as_arr()[0].str_or("").to_string()).collect::<String>();
        assert_eq!(text(0), "العنوان");
        assert_eq!(b[0].get("h").i64_or(0), 1);
        assert_eq!(b[0].get("a").str_or(""), "c");
        assert_eq!(b[0].get("d").str_or(""), "r");
        // Runs of the same look merge; deleted text is gone, inserted text stays.
        let runs = b[1].get("p").as_arr();
        assert_eq!(runs[0].as_arr()[0].str_or(""), "نص عريض");
        assert_eq!(runs[0].as_arr()[1].i64_or(0), 1);
        assert_eq!(text(1), "نص عريض وعادي & رابطمضاف");
        assert_eq!(runs[2].as_arr()[1].i64_or(0), 16, "a link");
        assert_eq!(b[2].get("li").str_or(""), "1.");
        assert_eq!(b[3].get("li").str_or(""), "2.");
        assert_eq!(b[4].get("li").str_or(""), "2.أ)");
        assert_eq!(b[4].get("lv").i64_or(0), 1);
        assert_eq!(b[5].get("li").str_or(""), "•");
        assert_eq!(b[6].get("h").i64_or(0), 1, "a style based on a heading");
        let t = &b[7];
        assert_eq!(t.get("d").str_or(""), "r");
        let rows = t.get("t").as_arr();
        assert_eq!(rows[0].as_arr()[0].get("s").i64_or(1), 2);
        let nested = &rows[1].as_arr()[1].get("b").as_arr()[0];
        assert_eq!(nested.get("t").as_arr()[0].as_arr()[0].get("b").as_arr()[0].get("p").as_arr()[0].as_arr()[0].str_or(""), "nested");
        // A picture cuts its paragraph where it stands.
        assert_eq!(text(8), "before");
        assert_eq!(b[9].get("i").i64_or(-1), 0);
        assert_eq!((b[9].get("w").i64_or(0), b[9].get("h").i64_or(0)), (200, 100));
        assert_eq!(text(10), "after");
        assert_eq!(b[11].get("x").str_or(""), "emf");
        assert_eq!(b[12].get("pg").i64_or(0), 1);
        // The text box comes after its paragraph, once (not its fallback copy).
        let rest: Vec<String> = b[13..].iter().map(|x| x.get("p").as_arr().iter().map(|r| r.as_arr()[0].str_or("").to_string()).collect()).collect();
        assert_eq!(rest.iter().filter(|s| s.contains("in a box")).count(), 1, "{rest:?}");
        let last = b.iter().rev().find(|x| x.get("p").as_arr().iter().any(|r| r.as_arr()[0].str_or("") == "big red")).expect("big red");
        let big = last.get("p").as_arr().iter().find(|r| r.as_arr()[0].str_or("") == "big red").unwrap().as_arr().to_vec();
        assert_eq!(big[2].str_or(""), "#c00000");
        assert_eq!(big[3].i64_or(0), 200);
        let all = format!("{v:?}");
        assert!(all.contains("white") && !all.contains("hidden") && !all.contains("محذوف"));
        assert!(!all.contains("#ffffff"), "white text is drawn in the paper's ink");
        let pics = v.get("pics").as_arr();
        assert_eq!(pics.len(), 1);
        assert_eq!(pics[0].get("m").str_or(""), "image/png");
        assert_eq!(&tail[..], PNG);
    }

    #[test]
    fn a_workbook_becomes_sheets_of_text() {
        let wb = r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><workbookPr/><sheets><sheet name="البيانات" sheetId="1" r:id="rId1"/><sheet name="Hidden" sheetId="2" state="hidden" r:id="rId2"/><sheet name="Second" sheetId="3" r:id="rId3"/></sheets></workbook>"#;
        let rels = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="/xl/worksheets/sheet3.xml"/><Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/><Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"#;
        let ss = r#"<sst><si><t>الاسم</t></si><si><r><t>مب</t></r><r><t>لغ</t></r><rPh><t>x</t></rPh></si><si><t>line_x000D__x000A_two</t></si></sst>"#;
        let styles = r##"<styleSheet><numFmts count="2"><numFmt numFmtId="164" formatCode="yyyy/mm/dd"/><numFmt numFmtId="165" formatCode="#,##0.00 &quot;ر.س&quot;"/></numFmts><cellStyleXfs><xf numFmtId="14"/></cellStyleXfs><cellXfs count="6"><xf numFmtId="0"/><xf numFmtId="164"/><xf numFmtId="165"/><xf numFmtId="10"/><xf numFmtId="14"/><xf numFmtId="20"/></cellXfs></styleSheet>"##;
        let sheet1 = r#"<worksheet><sheetViews><sheetView rightToLeft="1" workbookViewId="0"/></sheetViews><sheetData>
            <row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="D1" t="inlineStr"><is><t>مضمّن</t></is></c></row>
            <row r="3"><c r="A3"><v>0.30000000000000004</v></c><c r="B3" s="2"><v>1234567.891</v></c><c r="C3" s="1"><v>46373</v></c><c r="D3" s="3"><v>0.125</v></c><c r="E3" t="b"><v>1</v></c><c r="F3" s="4"><v>60</v></c><c r="G3" s="5"><v>0.75</v></c><c r="H3"><f>SUM(A1:A2)</f></c><c r="I3" t="str"><f>A1</f><v>text result</v></c><c r="J3" t="s"><v>2</v></c><c r="K3"><v>12345678901234</v></c><c r="L3" s="9"/></row>
          </sheetData><mergeCells><mergeCell ref="A1:B1"/></mergeCells></worksheet>"#;
        let sheet3 = r#"<worksheet><sheetData><row><c><v>1</v></c><c><v>2</v></c></row><row><c t="e"><v>#DIV/0!</v></c></row></sheetData></worksheet>"#;
        let root = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
        let data = zip(&[
            ("_rels/.rels", root.as_bytes()),
            ("xl/workbook.xml", wb.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
            ("xl/sharedStrings.xml", ss.as_bytes()),
            ("xl/styles.xml", styles.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
            ("xl/worksheets/sheet2.xml", b"<worksheet><sheetData><row><c><v>9</v></c></row></sheetData></worksheet>"),
            ("xl/worksheets/sheet3.xml", sheet3.as_bytes()),
        ]);
        let (v, _) = unpack(&view("b.xlsx", &data));
        assert!(v.get("ok").bool_or(false), "{v:?}");
        let sheets = v.get("sheets").as_arr();
        assert_eq!(sheets.len(), 2, "the hidden sheet stays hidden");
        assert_eq!(sheets[0].get("n").str_or(""), "البيانات");
        assert_eq!(sheets[0].get("d").str_or(""), "r");
        let rows = sheets[0].get("r").as_arr();
        let row = |i: usize| rows[i].as_arr().iter().map(|c| c.str_or("").to_string()).collect::<Vec<_>>();
        assert_eq!(row(0), vec!["الاسم", "مبلغ", "", "مضمّن"]);
        assert!(row(1).is_empty());
        assert_eq!(row(2), vec!["0.3", "1,234,567.89", "2026-12-17", "12.50%", "TRUE", "1900-02-29", "18:00", "=SUM(A1:A2)", "text result", "line\ntwo", "12345678901234"]);
        assert_eq!(sheets[1].get("d").str_or(""), "l");
        let rows = sheets[1].get("r").as_arr();
        assert_eq!(rows[0].as_arr().len(), 2);
        assert_eq!(rows[1].as_arr()[0].str_or(""), "#DIV/0!");
    }

    #[test]
    fn slides_become_titles_text_and_pictures() {
        let pres = r#"<p:presentation xmlns:p="p" xmlns:r="r"><p:sldIdLst><p:sldId id="257" r:id="rId3"/><p:sldId id="256" r:id="rId2"/></p:sldIdLst></p:presentation>"#;
        let rels = r#"<Relationships><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/></Relationships>"#;
        let s1 = r#"<p:sld xmlns:p="p" xmlns:a="a" xmlns:r="r"><p:cSld><p:spTree><p:nvGrpSpPr/><p:sp><p:nvSpPr><p:nvPr><p:ph idx="1"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:t>point one</a:t></a:r></a:p><a:p><a:pPr lvl="1"/><a:r><a:rPr b="1"/><a:t>sub point</a:t></a:r></a:p><a:p><a:pPr><a:buNone/></a:pPr><a:r><a:t>no bullet</a:t></a:r></a:p><a:p/></p:txBody></p:sp><p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:t>الشريحة الأولى</a:t></a:r></a:p></p:txBody></p:sp><p:pic><p:blipFill><a:blip r:embed="rId7"/></p:blipFill><p:spPr><a:xfrm><a:ext cx="952500" cy="952500"/></a:xfrm></p:spPr></p:pic><p:sp><p:nvSpPr><p:nvPr><p:ph type="sldNum"/></p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:t>7</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let s1rels = r#"<Relationships><Relationship Id="rId7" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../media/image1.png"/></Relationships>"#;
        let s2 = r#"<p:sld xmlns:p="p" xmlns:a="a"><p:cSld><p:spTree><p:graphicFrame><a:graphic><a:graphicData><a:tbl><a:tblPr rtl="1"/><a:tr><a:tc gridSpan="2"><a:txBody><a:p><a:r><a:t>head</a:t></a:r></a:p></a:txBody></a:tc><a:tc hMerge="1"><a:txBody><a:p/></a:txBody></a:tc></a:tr></a:tbl></a:graphicData></a:graphic></p:graphicFrame></p:spTree></p:cSld></p:sld>"#;
        let root = r#"<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#;
        let data = zip(&[
            ("_rels/.rels", root.as_bytes()),
            ("ppt/presentation.xml", pres.as_bytes()),
            ("ppt/_rels/presentation.xml.rels", rels.as_bytes()),
            ("ppt/slides/slide1.xml", s1.as_bytes()),
            ("ppt/slides/_rels/slide1.xml.rels", s1rels.as_bytes()),
            ("ppt/slides/slide2.xml", s2.as_bytes()),
            ("ppt/media/image1.png", PNG),
        ]);
        let (v, tail) = unpack(&view("c.pptx", &data));
        assert!(v.get("ok").bool_or(false), "{v:?}");
        let b = v.get("blocks").as_arr();
        // Slides in the presentation's order (not by their ids).
        assert_eq!(b[0].get("sl").i64_or(0), 1);
        assert_eq!(b[1].get("t").as_arr()[0].as_arr().len(), 1, "merged cell dropped");
        assert_eq!(b[1].get("d").str_or(""), "r");
        assert_eq!(b[2].get("sl").i64_or(0), 2);
        let text = |i: usize| b[i].get("p").as_arr().iter().map(|r| r.as_arr()[0].str_or("").to_string()).collect::<String>();
        assert_eq!(text(3), "الشريحة الأولى", "the title first");
        assert_eq!(b[3].get("h").i64_or(0), 2);
        assert_eq!(text(4), "point one");
        assert_eq!(b[4].get("li").str_or(""), "•");
        assert_eq!(b[5].get("lv").i64_or(0), 1);
        assert_eq!(b[5].get("p").as_arr()[0].as_arr()[1].i64_or(0), 1);
        assert_eq!(b[6].get("li").str_or("none"), "none");
        assert_eq!(b[7].get("i").i64_or(-1), 0);
        assert_eq!(b.len(), 8, "slide number and empty paragraphs left out");
        assert_eq!(&tail[..], PNG);
    }

    #[test]
    fn csv_in_any_encoding_and_separator() {
        let (v, _) = unpack(&view("a.csv", "name,amount\n\"Smith, J\",\"1\"\"2\"\r\nx,\n\n".as_bytes()));
        let rows = v.get("sheets").as_arr()[0].get("r").as_arr().to_vec();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].as_arr()[0].str_or(""), "Smith, J");
        assert_eq!(rows[1].as_arr()[1].str_or(""), "1\"2");
        assert_eq!(rows[2].as_arr().len(), 1);
        // Excel's Arabic "CSV": Windows-1256 and semicolons.
        let ansi: Vec<u8> = vec![0xC7, 0xE1, 0xC7, 0xD3, 0xE3, b';', 0xC7, 0xE1, 0xE3, 0xC8, 0xE1, 0xDB, b'\n', b'1', b';', b'2'];
        let (v, _) = unpack(&view("b.csv", &ansi));
        let s = &v.get("sheets").as_arr()[0];
        assert_eq!(s.get("r").as_arr()[0].as_arr()[0].str_or(""), "الاسم");
        assert_eq!(s.get("r").as_arr()[0].as_arr()[1].str_or(""), "المبلغ");
        assert_eq!(s.get("d").str_or(""), "r");
        let mut u16le = vec![0xFF, 0xFE];
        for u in "a\tب\n".encode_utf16() {
            u16le.extend_from_slice(&u.to_le_bytes());
        }
        let (v, _) = unpack(&view("c.tsv", &u16le));
        assert_eq!(v.get("sheets").as_arr()[0].get("r").as_arr()[0].as_arr()[1].str_or(""), "ب");
    }

    #[test]
    fn what_the_viewer_refuses() {
        let code = |d: &[u8], n: &str| unpack(&view(n, d)).0.get("code").str_or("").to_string();
        assert_eq!(code(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], "old.doc"), "old_format");
        assert_eq!(code(b"PK\x03\x04 not really", "x.docx"), "damaged");
        assert_eq!(code(b"{\\rtf1 hello}", "x.rtf"), "unsupported");
        let odt = zip(&[("mimetype", b"application/vnd.oasis.opendocument.text"), ("content.xml", b"<x/>")]);
        assert_eq!(code(&odt, "x.odt"), "unsupported");
    }

    #[test]
    fn hostile_files_cost_nothing() {
        let rels: &[u8] = br#"<Relationships><Relationship Id="a" Type="x/officeDocument" Target="word/document.xml"/></Relationships>"#;
        // Nesting far deeper than the reader goes.
        let deep = format!("<w:document><w:body>{}<w:p><w:r><w:t>deep</w:t></w:r></w:p>{}</w:body></w:document>", "<w:tbl><w:tr><w:tc>".repeat(5000), "</w:tc></w:tr></w:tbl>".repeat(5000));
        let (v, _) = unpack(&view("x.docx", &zip(&[("_rels/.rels", rels), ("word/document.xml", deep.as_bytes())])));
        assert!(v.get("ok").bool_or(false));
        let shallow = format!("<w:document><w:body>{}<w:p><w:r><w:t>deep</w:t></w:r></w:p>{}</w:body></w:document>", "<w:tbl><w:tr><w:tc>".repeat(10), "</w:tc></w:tr></w:tbl>".repeat(10));
        let (v, _) = unpack(&view("x.docx", &zip(&[("_rels/.rels", rels), ("word/document.xml", shallow.as_bytes())])));
        assert!(format!("{v:?}").contains("deep"), "the text of tables nested too deep is kept");
        // Far more text than the cap: what fits is read, and the reply says so.
        let mut big = String::from("<w:document><w:body>");
        while big.len() < 60 << 20 {
            big.push_str("<w:p><w:r><w:t>xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx</w:t></w:r></w:p>");
        }
        let (v, _) = unpack(&view("x.docx", &zip(&[("_rels/.rels", rels), ("word/document.xml", big.as_bytes())])));
        assert!(v.get("ok").bool_or(false) && v.get("more").bool_or(false));
        // A million empty paragraphs: cut at the block cap.
        let empty = format!("<w:document><w:body>{}</w:body></w:document>", "<w:p/>".repeat(1_000_000));
        let (v, _) = unpack(&view("x.docx", &zip(&[("_rels/.rels", rels), ("word/document.xml", empty.as_bytes())])));
        assert!(v.get("more").bool_or(false));
        assert!(v.get("blocks").as_arr().len() <= MAX_BLOCKS + 1);
        // A list numbered from two billion, in letters.
        let n = r#"<w:numbering><w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="2147483646"/><w:numFmt w:val="lowerLetter"/><w:lvlText w:val="%1."/></w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>"#;
        let mut num = Numbering::parse(n);
        for _ in 0..4 {
            assert!(num.label("1", 0).len() < 16);
        }
        // Garbage of every kind never panics.
        let mut seed = 7u32;
        for n in 0..300 {
            let mut d = word("<w:p><w:r><w:t>x</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p/></w:tc></w:tr></w:tbl>");
            for _ in 0..(n % 20 + 1) {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let i = (seed as usize) % d.len();
                d[i] = (seed >> 16) as u8;
            }
            let _ = view("x.docx", &d);
            let _ = view("x.docx", &d[..(seed as usize) % d.len()]);
        }
    }

    /// Real files: `QS_DOCS=<folder> cargo test -p qscrypt-ffi real_files -- --ignored --nocapture`
    /// writes each file's reply next to it (`.qsdv`) and prints its JSON.
    #[test]
    #[ignore]
    fn real_files() {
        let Ok(dir) = std::env::var("QS_DOCS") else { return };
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if p.is_dir() || name.ends_with(".qsdv") || name.ends_with(".png") {
                continue;
            }
            let data = std::fs::read(&p).unwrap();
            let t = std::time::Instant::now();
            let out = view(&name, &data);
            let (v, tail) = unpack(&out);
            let n = u32::from_le_bytes([out[4], out[5], out[6], out[7]]) as usize;
            let json = std::str::from_utf8(&out[8..8 + n]).unwrap();
            println!("== {name}: {:?}, {} bytes of pictures\n{}\n", t.elapsed(), tail.len(), &json[..json.len().min(6000)]);
            assert!(v.get("ok").bool_or(false) || name.ends_with(".doc"));
            std::fs::write(p.with_extension(format!("{}.qsdv", p.extension().unwrap().to_string_lossy())), &out).unwrap();
        }
    }

    #[test]
    fn numbers_as_excel_shows_them() {
        assert_eq!(general(1.0 / 3.0), "0.3333333333");
        assert_eq!(general(-2.5), "-2.5");
        assert_eq!(general(1e20), "1E+20");
        assert_eq!(general(123456789.123456), "123456789.12");
        assert_eq!(fixed(-1234.5, 2, true), "-1,234.50");
        assert_eq!(fixed(-0.001, 2, false), "0.00");
        assert_eq!(classify("[$-ar-SA]dd/mm/yyyy"), Num::Date);
        assert_eq!(classify("[h]:mm:ss"), Num::Time(true));
        assert_eq!(classify("0.0%"), Num::Percent(1));
        assert_eq!(classify("#,##0;[Red]-#,##0"), Num::Fixed(0, true));
        assert_eq!(classify("@"), Num::Text);
        assert_eq!(classify("mmm-yy"), Num::Date);
        assert_eq!(classify("General"), Num::General);
        assert_eq!(render(Num::Date, 1.0, false), "1900-01-01");
        assert_eq!(render(Num::Date, 0.0, true), "1904-01-01");
        assert_eq!(render(Num::DateTime, 46373.5, false), "2026-12-17 12:00");
        assert_eq!(col_of("A1"), Some(0));
        assert_eq!(col_of("AB12"), Some(27));
        assert_eq!(number(3, "upperRoman"), "III");
        assert_eq!(number(28, "lowerLetter"), "bb");
        assert_eq!(number(12, "hindiNumbers"), "١٢");
    }
}
