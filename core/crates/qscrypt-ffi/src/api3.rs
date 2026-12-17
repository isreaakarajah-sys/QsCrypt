//! Engine API, tools: plain (unencrypted) volumes, background filling of
//! free space, moving and copying between volumes, checks, the speed test,
//! pictures that carry an encrypted file, and secret messages.
//!
//! Same calling convention as `api2` (JSON args, secrets as blobs, files as
//! descriptors); `api2::call` hands over the methods it does not know.

use crate::api::{self, backend, file_from_fd, ok, register, Vault};
use crate::api2::{self, Call};
use qscrypt_core::crypto::Prf;
use qscrypt_core::disk::Disk;
use qscrypt_core::part::DiskView;
use qscrypt_core::disguise;
use qscrypt_core::fs::{self, CheckReport, FileSystem};
use qscrypt_core::identity::PublicIdentity;
use qscrypt_core::link;
use qscrypt_core::json::{array, escape, Obj};
use qscrypt_core::card::{self, Card, Kind};
use qscrypt_core::pair;
use qscrypt_core::qsc::{Meta, Params};
use qscrypt_core::qsc2::{self, Options, Policy, Verdict};
use qscrypt_core::util::{base45_decode, base45_encode, wipe};
use qscrypt_core::vc::{CipherChain, Ea};
use qscrypt_core::{Error, Result};
use std::io::{BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// One code holds a whole message (versions before 1.1 made these up to 2250
/// bytes: QR version 40; they are still read).
pub const MESSAGE_PREFIX: &str = "QSMSG1:";
/// A longer message is split over several QR codes ("QSMP1:<id>:<i>:<n>:" +
/// base45), up to MAX_MESSAGE_PARTS of them, read in any order. Parts of up
/// to MAX_PART_BYTES are read (what older versions made); new ones are smaller,
/// see Density.
pub const MULTI_PREFIX: &str = "QSMP1:";
pub const MAX_PART_BYTES: usize = 2200;
pub const MAX_MESSAGE_PARTS: usize = 99;

/// How much one code of a message holds. Small codes are read easily (by a
/// webcam, an old phone, a photo of a screen, a printout); large ones are
/// fewer. A message that fits one part is a single "QSMSG1:" code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Density {
    /// 500 bytes a code: about QR version 18.
    Low,
    /// 900 bytes a code: about QR version 22.
    Normal,
    /// 1500 bytes a code: about QR version 29.
    High,
}

impl Density {
    pub fn parse(s: &str) -> Self {
        match s {
            "low" => Self::Low,
            "high" => Self::High,
            _ => Self::Normal,
        }
    }
    pub fn part_bytes(self) -> usize {
        match self {
            Self::Low => 500,
            Self::Normal => 900,
            Self::High => 1500,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
        }
    }
}
/// Compressed text inside a message starts with these bytes (text never
/// starts with NUL), then raw deflate.
const PACKED: [u8; 3] = [0, b'Z', 1];
/// Largest text a message may unpack to.
const MAX_UNPACKED: usize = 4 << 20;

/// The text to seal: compressed when that makes it shorter.
fn pack_text(text: &[u8]) -> Vec<u8> {
    let z = miniz_oxide::deflate::compress_to_vec(text, 10);
    if z.len() + PACKED.len() < text.len() {
        let mut out = PACKED.to_vec();
        out.extend_from_slice(&z);
        out
    } else {
        text.to_vec()
    }
}

fn unpack_text(data: Vec<u8>) -> Result<Vec<u8>> {
    if !data.starts_with(&PACKED) {
        return Ok(data);
    }
    let r = miniz_oxide::inflate::decompress_to_vec_with_limit(&data[PACKED.len()..], MAX_UNPACKED).map_err(|_| Error::corrupt("damaged message"));
    let mut d = data;
    wipe(&mut d);
    r
}

/// The QR texts of a sealed message: one "QSMSG1:" code, or several parts.
fn message_codes(sealed: &[u8], density: Density) -> Result<Vec<String>> {
    codes_of(sealed, density.part_bytes())
}

/// Parts of at most `part` bytes, all about the same size.
fn codes_of(sealed: &[u8], part: usize) -> Result<Vec<String>> {
    if sealed.len() <= part {
        return Ok(vec![format!("{MESSAGE_PREFIX}{}", base45_encode(sealed))]);
    }
    if sealed.len().div_ceil(part) > MAX_MESSAGE_PARTS {
        return Err(Error::invalid("too_long"));
    }
    let size = sealed.len().div_ceil(sealed.len().div_ceil(part));
    let chunks: Vec<&[u8]> = sealed.chunks(size).collect();
    let n = chunks.len();
    let id: String = crate::random_bytes(4).ok_or_else(|| Error::Crypto("no randomness".into()))?.iter().map(|b| format!("{b:02X}")).collect();
    Ok(chunks.iter().enumerate().map(|(i, c)| format!("{MULTI_PREFIX}{id}:{}:{n}:{}", i + 1, base45_encode(c))).collect())
}

/// Parts found in `raw`, grouped by message: id -> (count, part number -> bytes).
fn message_parts(raw: &str) -> std::collections::HashMap<String, (usize, std::collections::BTreeMap<usize, Vec<u8>>)> {
    let mut found: std::collections::HashMap<String, (usize, std::collections::BTreeMap<usize, Vec<u8>>)> = Default::default();
    // Each part runs from its prefix to the next prefix (parts may be pasted together).
    for seg in raw.split(MULTI_PREFIX).skip(1) {
        let mut head = seg.splitn(4, ':');
        let (Some(id), Some(i), Some(n), Some(tail)) = (head.next(), head.next(), head.next(), head.next()) else { continue };
        let (Ok(i), Ok(n)) = (i.trim().parse::<usize>(), n.trim().parse::<usize>()) else { continue };
        if id.len() != 8 || n == 0 || n > MAX_MESSAGE_PARTS || i == 0 || i > n {
            continue;
        }
        let body: String = tail
            .chars()
            .filter(|c| !matches!(c, '\r' | '\n' | '\t'))
            .take_while(|c| matches!(c, '0'..='9' | 'A'..='Z' | ' ' | '$' | '%' | '*' | '+' | '-' | '.' | '/' | ':'))
            .collect();
        if let Some(bytes) = base45_decode(body.trim_end()).filter(|b| b.len() <= MAX_PART_BYTES) {
            let e = found.entry(id.to_string()).or_insert((n, Default::default()));
            if e.0 == n {
                e.1.insert(i, bytes);
            }
        }
    }
    found
}

/// Methods of this module; `None` if the method is not one of them.
pub fn call(method: &str, c: &Call, progress: &mut dyn FnMut(u64, u64) -> bool) -> Option<Result<String>> {
    Some(match method {
        "volume.openPlain" => open_plain(c),
        "vault.zeroFree" => zero_free(c),
        "vault.check" => check(c, progress),
        "fs.move" => {
            let h = c.args.get("handle").i64_or(0);
            api::changing(h, |v| {
                api::check_pinned(v, c.args.get("path").str_or(""))?;
                v.fs.move_item(c.args.get("path").str_or(""), c.args.get("dest").str_or("/")).map(|_| ok())
            })
        }
        "fs.copy" => copy(c, progress),
        "fs.tree" => tree(c),
        "fs.find" => find(c, progress),
        "fs.put" => put_blob(c),
        "bench.run" => bench(progress),
        "disguise.wrap" => disguise_wrap(c, progress),
        "disguise.unwrap" => disguise_unwrap(c, progress),
        "disguise.probe" => disguise_probe(c),
        "disguise.carry" => carry(c, progress),
        "disguise.uncarry" => uncarry(c, progress),
        "msg.seal" => msg_seal(c),
        "msg.open" => msg_open(c),
        "msg.hidePdf" => msg_hide_pdf(c),
        "msg.findPdf" => msg_find_pdf(c),
        "link.offer" => link_offer(c),
        "link.answer" => link_answer(c),
        "link.accept" => link_accept(c),
        "link.confirm" => link_confirm(c),
        "link.complete" => link_complete(c),
        "pair.offer" => pair_offer(c),
        "pair.accept" => pair_accept(c),
        "pair.check" => pair_check(c),
        "card.new" => card_new(c),
        "card.read" => card_read(c),
        "card.reply" => card_reply(c),
        "card.check" => card_check(c),
        _ => return None,
    })
}

/// Methods of this file that return bytes (None on any error).
pub fn call_bytes(method: &str, c: &Call) -> Option<Vec<u8>> {
    match method {
        "backup.seal" => backup_seal(c).ok(),
        "backup.open" => backup_open(c).ok(),
        "pair.key" => pair_key(c).ok(),
        "card.key" => card_key(c).ok(),
        "doc.view" => Some(crate::docview::call(c)),
        _ => None,
    }
}

// ------------------------------------------------------------ app backups

/// The name stored inside a backup file (QsCrypt v2, password only).
const BACKUP_NAME: &str = "QsCrypt backup.json";

/// Seals the app's backup bundle (identity, contacts, vault list) with a password.
fn backup_seal(c: &Call) -> Result<Vec<u8>> {
    let data = c.blob("data").filter(|d| !d.is_empty()).ok_or_else(|| Error::invalid("nothing to back up"))?;
    let pw = c.blob("password").filter(|p| !p.is_empty()).ok_or_else(|| Error::invalid("a password is needed"))?;
    let opts = Options {
        password: Some(pw),
        duress: None,
        recovery: None,
        recipients: &[],
        shared: &[],
        signer: None,
        policy: Policy::default(),
        params: Params::default(),
    };
    let now = c.args.get("now").i64_or(0);
    let meta = Meta { name: BACKUP_NAME.into(), modified: now, size: data.len() as u64 };
    let mut out = Vec::with_capacity(data.len() + 4096);
    qsc2::encrypt(backend(), &opts, &meta, now, &mut &data[..], &mut out, &mut |_, _| true)?;
    Ok(out)
}

/// Opens a backup made by [backup_seal]; refuses any other QsCrypt file.
fn backup_open(c: &Call) -> Result<Vec<u8>> {
    let data = c.blob("data").ok_or_else(|| Error::invalid("missing backup"))?;
    let pw = c.blob("password").filter(|p| !p.is_empty()).ok_or(Error::WrongPassword)?;
    let mut input = Cursor::new(data);
    let h = qsc2::read_header(&mut input)?;
    if h.flags & qsc2::FLAG_CONTAINER != 0 {
        return Err(Error::corrupt("not a QsCrypt backup"));
    }
    let u = qsc2::unlock(backend(), &h, &qsc2::Unlock::Password(pw))?;
    if u.duress {
        return Err(Error::WrongPassword);
    }
    let mut out = Vec::new();
    let d = qsc2::decrypt(backend(), &h, &u.file_key, &mut input, Some(&mut out), &mut |_, _| true)?;
    if d.meta.name != BACKUP_NAME {
        wipe(&mut out);
        return Err(Error::corrupt("not a QsCrypt backup"));
    }
    Ok(out)
}

// ------------------------------------------------------------ plain volumes

/// An unencrypted FAT, exFAT or NTFS partition (a flash drive), opened like
/// a vault so files can be copied to and from encrypted volumes.
fn open_plain(c: &Call) -> Result<String> {
    let want_ro = c.args.get("readOnly").bool_or(false);
    let tz = c.args.get("tz").i64_or(0) as i32;
    let (disk, ro) = api2::source(c, want_ro)?;
    let f = fs::mount(disk, ro, tz)?;
    let src = c.args.get("src");
    let origin = src.get("usb").as_i64().map(|h| (h, src.get("start").u64_or(0), src.get("size").u64_or(0)));
    let v = Vault { kind: "Plain".into(), cipher: String::new(), prf: String::new(), hidden: false, protected: false, extra: "{}".into(), fs: f, pinned: Default::default(), origin };
    Ok(register(v).1)
}

// ------------------------------------------------------------ containers inside a partition

/// A volume stored as a file inside an opened plain USB partition (a
/// VeraCrypt container or BitLocker VHD on a stick's FAT, exFAT or NTFS
/// partition). Its bytes are the file's own clusters, read and written in
/// place on the drive; the partition's file system records never change.
/// The drive is reached directly (not through the partition's lock), so
/// copying between the partition and the container cannot deadlock. The file
/// stays pinned in the partition until this volume closes.
pub(crate) struct NestedDisk {
    disk: Box<dyn Disk>,
    /// (offset in the file, offset in the partition, length), in file order.
    map: Vec<(u64, u64, u64)>,
    len: u64,
    read_only: bool,
    outer: i64,
    key: String,
}

impl NestedDisk {
    /// (partition offset, buffer offset, length) pieces of a file range.
    fn pieces(&self, offset: u64, len: usize) -> Result<Vec<(u64, usize, usize)>> {
        let end = offset.checked_add(len as u64).filter(|e| *e <= self.len).ok_or_else(|| Error::invalid("beyond the end of the container"))?;
        let mut i = self.map.partition_point(|&(fo, _, l)| fo + l <= offset);
        let mut pos = offset;
        let mut out = Vec::new();
        while pos < end {
            let &(fo, vo, l) = self.map.get(i).ok_or_else(|| Error::corrupt("container map ends early"))?;
            let take = (fo + l).min(end) - pos;
            out.push((vo + (pos - fo), (pos - offset) as usize, take as usize));
            pos += take;
            i += 1;
        }
        Ok(out)
    }
}

impl Disk for NestedDisk {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        for (vo, bo, n) in self.pieces(offset, buf.len())? {
            self.disk.read_at(vo, &mut buf[bo..bo + n])?;
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        for (vo, bo, n) in self.pieces(offset, buf.len())? {
            self.disk.write_at(vo, &buf[bo..bo + n])?;
        }
        Ok(())
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn flush(&mut self) -> Result<()> {
        self.disk.flush()
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

impl Drop for NestedDisk {
    fn drop(&mut self) {
        let key = std::mem::take(&mut self.key);
        let _ = api::with_vault(self.outer, |v| {
            v.pinned.remove(&key);
            Ok(())
        });
    }
}

/// The disk of `"src": {"inside": {"handle": partition, "path": "/x.hc"}}`.
pub(crate) fn nested_source(outer: i64, path: &str, want_read_only: bool) -> Result<(Box<dyn Disk>, bool)> {
    let key = path.trim_end_matches('/').to_lowercase();
    let (map, len, origin) = api::with_vault(outer, |v| {
        let origin = v.origin.ok_or_else(|| Error::unsupported("containers inside this kind of volume (only plain USB partitions)"))?;
        let st = v.fs.stat(path)?;
        if st.is_dir {
            return Err(Error::invalid("a folder is not a container"));
        }
        if v.pinned.contains(&key) {
            return Err(Error::invalid("this container is already open"));
        }
        let mut map = Vec::new();
        let mut fo = 0u64;
        for (vo, l) in v.fs.extents(path)? {
            map.push((fo, vo, l));
            fo += l;
        }
        if fo != st.size || st.size < 512 {
            return Err(Error::corrupt("the file's clusters do not match its size"));
        }
        Ok((map, st.size, origin))
    })?;
    let (usb_handle, start, size) = origin;
    let view = {
        let reg = api2::usb().lock().unwrap_or_else(|e| e.into_inner());
        let dev = reg.get(&usb_handle).ok_or_else(|| Error::invalid("the USB drive was disconnected"))?;
        let ro = want_read_only || dev.info.write_protected;
        (DiskView::new(dev.disk.clone(), start, size, ro)?, ro)
    };
    let read_only = view.1;
    api::with_vault(outer, |v| {
        v.pinned.insert(key.clone());
        Ok(())
    })?;
    Ok((Box::new(NestedDisk { disk: Box::new(view.0), map, len, read_only, outer, key }), read_only))
}

// ------------------------------------------------------------ free space

/// One step of filling free space with encrypted zeros (resumable: the app
/// keeps the cursor and continues later, even after a restart).
fn zero_free(c: &Call) -> Result<String> {
    let h = c.args.get("handle").i64_or(0);
    let cursor = c.args.get("cursor").u64_or(0);
    let max = c.args.get("max").u64_or(64 << 20).clamp(1 << 20, 1 << 30);
    api::with_vault(h, |v| {
        if v.protected {
            // Free space of the outer volume holds the hidden one.
            return Err(Error::HiddenProtected);
        }
        let total = v.fs.total_bytes();
        let (next, done) = v.fs.zero_free(cursor, max)?;
        Ok(Obj::new().bool("ok", true).uint("cursor", next).bool("done", done).uint("total", total).end())
    })
}

// ------------------------------------------------------------ checks

fn report_json(r: &CheckReport, unreadable: u64) -> String {
    Obj::new()
        .bool("ok", true)
        .bool("clean", r.clean() && unreadable == 0)
        .uint("files", r.files)
        .uint("dirs", r.dirs)
        .uint("usedBytes", r.used_bytes)
        .uint("lostClusters", r.lost_clusters)
        .uint("crossLinked", r.cross_linked)
        .uint("badChains", r.bad_chains)
        .uint("sizeMismatches", r.size_mismatches)
        .uint("bitmapErrors", r.bitmap_errors)
        .uint("checksumErrors", r.checksum_errors)
        .bool("freeCountWrong", r.free_count_wrong)
        .uint("repaired", r.repaired)
        .uint("unreadable", unreadable)
        .raw("issues", &array(r.issues.iter().map(|s| escape(s))))
        .end()
}

/// Everything under `dir`, depth first: (path, is_dir, size).
fn walk(fs: &mut dyn FileSystem, dir: &str, out: &mut Vec<(String, bool, u64)>) -> Result<()> {
    for e in fs.list(dir)? {
        let p = join(dir, &e.name);
        out.push((p.clone(), e.is_dir, e.size));
        if e.is_dir && out.len() < 2_000_000 {
            walk(fs, &p, out)?;
        }
    }
    Ok(())
}

/// Writes bytes held in memory as a file: photos from the in-app camera go
/// straight into the vault, never through a plain file.
fn put_blob(c: &Call) -> Result<String> {
    let h = c.args.get("handle").i64_or(0);
    let path = c.args.get("path").str_or("").to_string();
    let overwrite = c.args.get("overwrite").bool_or(false);
    let data = c.blob("data").ok_or_else(|| Error::invalid("missing data"))?;
    if path.is_empty() || path == "/" {
        return Err(Error::invalid("missing path"));
    }
    api::changing(h, |v| {
        v.fs.write_file(&path, &mut &data[..], data.len() as u64, overwrite, &mut |_| true)?;
        Ok(Obj::new().bool("ok", true).uint("size", data.len() as u64).end())
    })
}

/// Items whose name contains the query (ignoring case), in a folder and
/// every folder below it. Stops after `max` matches; reports `truncated`.
fn find(c: &Call, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<String> {
    let h = c.args.get("handle").i64_or(0);
    let path = c.args.get("path").str_or("/").to_string();
    let query = c.args.get("query").str_or("").trim().to_lowercase();
    let max = c.args.get("max").u64_or(500).clamp(1, 5000) as usize;
    if query.is_empty() {
        return Err(Error::invalid("empty query"));
    }
    api::with_vault(h, |v| {
        let mut found = Vec::new();
        let mut scanned = 0u64;
        let mut truncated = false;
        let mut dirs = vec![path.clone()];
        while let Some(dir) = dirs.pop() {
            let mut entries = v.fs.list(&dir)?;
            // Visit sub-folders in name order (the stack pops the last one first).
            entries.sort_by(|a, b| b.name.to_lowercase().cmp(&a.name.to_lowercase()));
            for e in entries {
                scanned += 1;
                let p = join(&dir, &e.name);
                if e.is_dir {
                    dirs.push(p.clone());
                }
                if e.name.to_lowercase().contains(&query) {
                    if found.len() >= max {
                        truncated = true;
                        break;
                    }
                    found.push((p, e));
                }
            }
            if truncated {
                break;
            }
            if !progress(scanned, 0) {
                return Err(Error::Cancelled);
            }
        }
        let items = found.iter().map(|(p, e)| {
            Obj::new().str("path", p).str("name", &e.name).bool("dir", e.is_dir).uint("size", e.size).int("mtime", e.modified).end()
        });
        Ok(Obj::new().bool("ok", true).raw("entries", &array(items)).bool("truncated", truncated).uint("scanned", scanned).end())
    })
}

fn check(c: &Call, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<String> {
    let h = c.args.get("handle").i64_or(0);
    let repair = c.args.get("repair").bool_or(false);
    let deep = c.args.get("deep").bool_or(false);
    api::with_vault(h, |v| {
        if repair && v.fs.read_only() {
            return Err(Error::ReadOnly);
        }
        if repair && v.protected {
            return Err(Error::invalid("repairs are not available while the hidden volume is protected"));
        }
        let checked = v.fs.check(repair);
        if repair {
            api::touched(h);
        }
        let mut r = checked?;
        let mut unreadable = 0u64;
        if deep {
            // Read every file to the end: finds sectors the drive cannot read.
            let mut items = Vec::new();
            walk(v.fs.as_mut(), "/", &mut items)?;
            let total: u64 = items.iter().filter(|i| !i.1).map(|i| i.2).sum();
            let mut done = 0u64;
            for (path, is_dir, size) in items {
                if is_dir {
                    continue;
                }
                let start = done;
                match v.fs.read_file(&path, &mut std::io::sink(), &mut |n| progress(start + n, total)) {
                    Ok(_) => {}
                    Err(Error::Cancelled) => return Err(Error::Cancelled),
                    Err(e) => {
                        unreadable += 1;
                        if r.issues.len() < 50 {
                            r.issues.push(format!("{path}: {e}"));
                        }
                    }
                }
                done = start + size;
                if !progress(done, total) {
                    return Err(Error::Cancelled);
                }
            }
        }
        Ok(report_json(&r, unreadable))
    })
}

// ------------------------------------------------------------ moving and copying

fn join(dir: &str, name: &str) -> String {
    let d = dir.trim_end_matches('/');
    format!("{d}/{name}")
}

fn leaf(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

/// Files and folders under a path, with the total size of the files.
fn tree(c: &Call) -> Result<String> {
    let h = c.args.get("handle").i64_or(0);
    let path = c.args.get("path").str_or("/").to_string();
    api::with_vault(h, |v| {
        let mut items = Vec::new();
        if path.trim_end_matches('/').is_empty() {
            walk(v.fs.as_mut(), "/", &mut items)?;
        } else {
            let st = v.fs.stat(&path)?;
            items.push((path.clone(), st.is_dir, st.size));
            if st.is_dir {
                walk(v.fs.as_mut(), &path, &mut items)?;
            }
        }
        let total: u64 = items.iter().filter(|i| !i.1).map(|i| i.2).sum();
        let files = items.iter().filter(|i| !i.1).count() as u64;
        Ok(Obj::new().bool("ok", true).uint("total", total).uint("files", files).uint("items", items.len() as u64).end())
    })
}

/// Hands 1 MiB blocks to the thread that writes them.
struct ChanWriter {
    tx: SyncSender<std::io::Result<Vec<u8>>>,
    buf: Vec<u8>,
}

impl ChanWriter {
    fn send(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let block = std::mem::replace(&mut self.buf, Vec::with_capacity(1 << 20));
        self.tx.send(Ok(block)).map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the copy stopped"))
    }
}

impl Write for ChanWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= 1 << 20 {
            self.send()?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.send()
    }
}

struct ChanReader {
    rx: Receiver<std::io::Result<Vec<u8>>>,
    cur: Vec<u8>,
    pos: usize,
}

impl Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.cur.len() {
            match self.rx.recv() {
                Ok(Ok(block)) => {
                    wipe(&mut self.cur);
                    self.cur = block;
                    self.pos = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.cur.len() - self.pos);
        out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Drop for ChanReader {
    fn drop(&mut self) {
        wipe(&mut self.cur);
    }
}

const SPOOL_CHUNK: usize = 1 << 20;

/// A temporary file encrypted with a key that only lives in memory, for
/// copies inside one volume (it cannot be read and written at once).
struct Spool {
    file: std::fs::File,
    path: std::path::PathBuf,
    key: [u8; 32],
    salt: [u8; 16],
    chunks: u64,
    buf: Vec<u8>,
}

impl Spool {
    fn new(dir: &str) -> Result<Spool> {
        let mut id = [0u8; 8];
        backend().fill_random(&mut id)?;
        let name: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::path::Path::new(dir).join(format!("copy-{name}.tmp"));
        let file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
        let mut key = [0u8; 32];
        let mut salt = [0u8; 16];
        backend().fill_random(&mut key)?;
        backend().fill_random(&mut salt)?;
        Ok(Spool { file, path, key, salt, chunks: 0, buf: Vec::with_capacity(SPOOL_CHUNK) })
    }

    fn nonce(&self, i: u64) -> [u8; 24] {
        let mut n = [0u8; 24];
        n[..16].copy_from_slice(&self.salt);
        n[16..].copy_from_slice(&i.to_le_bytes());
        n
    }

    fn seal(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let n = self.nonce(self.chunks);
        let tag = backend().xchacha_seal(&self.key, &n, &[], &mut self.buf).map_err(|e| std::io::Error::other(e.to_string()))?;
        self.file.write_all(&(self.buf.len() as u32).to_le_bytes())?;
        self.file.write_all(&self.buf)?;
        self.file.write_all(&tag)?;
        self.chunks += 1;
        self.buf.clear();
        Ok(())
    }

    /// Ends writing; the spool is then read from the start.
    fn rewind(&mut self) -> Result<SpoolReader<'_>> {
        self.seal()?;
        self.file.seek(SeekFrom::Start(0))?;
        Ok(SpoolReader { s: self, index: 0, cur: Vec::new(), pos: 0 })
    }
}

impl Write for Spool {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut rest = data;
        while !rest.is_empty() {
            let n = rest.len().min(SPOOL_CHUNK - self.buf.len());
            self.buf.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
            if self.buf.len() == SPOOL_CHUNK {
                self.seal()?;
            }
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        wipe(&mut self.key);
        wipe(&mut self.buf);
        let _ = std::fs::remove_file(&self.path);
    }
}

struct SpoolReader<'a> {
    s: &'a mut Spool,
    index: u64,
    cur: Vec<u8>,
    pos: usize,
}

impl Read for SpoolReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.cur.len() {
            if self.index >= self.s.chunks {
                return Ok(0);
            }
            let mut len = [0u8; 4];
            self.s.file.read_exact(&mut len)?;
            let len = u32::from_le_bytes(len) as usize;
            if len > SPOOL_CHUNK {
                return Err(std::io::Error::other("damaged copy buffer"));
            }
            let mut data = vec![0u8; len];
            self.s.file.read_exact(&mut data)?;
            let mut tag = [0u8; 16];
            self.s.file.read_exact(&mut tag)?;
            let n = self.s.nonce(self.index);
            backend().xchacha_open(&self.s.key, &n, &[], &mut data, &tag).map_err(|_| std::io::Error::other("the copy buffer was modified"))?;
            wipe(&mut self.cur);
            self.cur = data;
            self.pos = 0;
            self.index += 1;
        }
        let n = out.len().min(self.cur.len() - self.pos);
        out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl Drop for SpoolReader<'_> {
    fn drop(&mut self) {
        wipe(&mut self.cur);
    }
}

/// What to do when the destination already has an item of that name.
#[derive(Clone, Copy, PartialEq)]
enum Existing {
    Fail,
    Overwrite,
    /// Skip files of the same size (copied by an earlier, interrupted run).
    Resume,
}

/// Copies between two volumes hold both of them; one copy at a time keeps
/// two copies in opposite directions from waiting on each other.
static COPY: Mutex<()> = Mutex::new(());

fn lock(v: &Arc<Mutex<Vault>>) -> std::sync::MutexGuard<'_, Vault> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}

#[allow(clippy::too_many_arguments)]
fn copy_file(
    src: &Arc<Mutex<Vault>>,
    dst: &Arc<Mutex<Vault>>,
    same: bool,
    from: &str,
    to: &str,
    size: u64,
    existing: Existing,
    spool_dir: &str,
    progress: &mut dyn FnMut(u64) -> bool,
) -> Result<bool> {
    {
        let mut d = lock(dst);
        if size > d.fs.max_file_size() {
            return Err(Error::unsupported(format!("{from}: files over 4 GB on {}", d.fs.kind())));
        }
        if let Ok(st) = d.fs.stat(to) {
            match existing {
                Existing::Fail => return Err(Error::AlreadyExists),
                Existing::Resume if !st.is_dir && st.size == size => return Ok(false),
                _ if st.is_dir => return Err(Error::IsADirectory),
                _ => {}
            }
        }
    }
    let overwrite = existing != Existing::Fail;
    if same {
        // Through an encrypted spool: read it all, then write it back.
        let mut spool = Spool::new(spool_dir)?;
        lock(src).fs.read_file(from, &mut spool, &mut |n| progress(n / 2))?;
        let mut r = spool.rewind()?;
        lock(dst).fs.write_file(to, &mut r, size, overwrite, &mut |n| progress(size / 2 + n - n / 2))?;
        return Ok(true);
    }
    // Two volumes: one thread reads and decrypts while this one encrypts and writes.
    let (tx, rx) = sync_channel::<std::io::Result<Vec<u8>>>(3);
    let src2 = Arc::clone(src);
    let from2 = from.to_string();
    let reader = std::thread::spawn(move || {
        let mut v = lock(&src2);
        let mut w = ChanWriter { tx: tx.clone(), buf: Vec::with_capacity(1 << 20) };
        let r = v.fs.read_file(&from2, &mut w, &mut |_| true).and_then(|_| w.flush().map_err(Error::from));
        wipe(&mut w.buf);
        if let Err(e) = r {
            let _ = tx.send(Err(std::io::Error::other(e.to_string())));
        }
    });
    let result = {
        let mut r = ChanReader { rx, cur: Vec::new(), pos: 0 };
        let mut d = lock(dst);
        d.fs.write_file(to, &mut r, size, overwrite, progress)
        // `r` is dropped here, which stops a reader that is still sending.
    };
    let _ = reader.join();
    result.map(|_| true)
}

/// Copies a file or a folder (with everything in it) into a folder of the
/// same or another open volume.
fn copy(c: &Call, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<String> {
    let from = c.args.get("from").i64_or(0);
    let to = c.args.get("to").i64_or(0);
    let path = c.args.get("path").str_or("").trim_end_matches('/').to_string();
    let dest = c.args.get("dest").str_or("/").to_string();
    let spool_dir = c.args.get("spool").str_or("").to_string();
    let existing = match c.args.get("existing").str_or("fail") {
        "overwrite" => Existing::Overwrite,
        "resume" => Existing::Resume,
        _ => Existing::Fail,
    };
    if path.is_empty() {
        return Err(Error::invalid("choose the files or folders to copy"));
    }
    let src = api::vault(from)?;
    let dst = api::vault(to)?;
    let same = from == to;
    if same && spool_dir.is_empty() {
        return Err(Error::invalid("a spool folder is needed to copy inside one volume"));
    }
    if same && (dest.trim_end_matches('/') == path || dest.starts_with(&format!("{path}/"))) {
        return Err(Error::invalid("cannot copy a folder into itself"));
    }
    let _one_at_a_time = COPY.lock().unwrap_or_else(|e| e.into_inner());
    // Declared after the lock guards' owners: runs once the copy is over.
    let _touch = api::Touch(to);
    let mut items = Vec::new();
    {
        let mut v = lock(&src);
        let st = v.fs.stat(&path)?;
        items.push((path.clone(), st.is_dir, st.size));
        if st.is_dir {
            walk(v.fs.as_mut(), &path, &mut items)?;
        }
    }
    let total: u64 = items.iter().filter(|i| !i.1).map(|i| i.2).sum();
    let name = match c.args.get("name").str_or("") {
        "" => leaf(&path).to_string(),
        n => n.to_string(),
    };
    let base = join(&dest, &name);
    {
        let mut d = lock(&dst);
        if d.fs.read_only() {
            return Err(Error::ReadOnly);
        }
        if existing == Existing::Fail && d.fs.stat(&base).is_ok() {
            return Err(Error::AlreadyExists);
        }
        if existing != Existing::Resume && d.fs.free_bytes()? < total {
            return Err(Error::NoSpace);
        }
    }
    let mut done = 0u64;
    let (mut files, mut skipped) = (0u64, 0u64);
    let r = (|| -> Result<()> {
        for (p, is_dir, size) in items {
            let target = format!("{base}{}", &p[path.len()..]);
            if is_dir {
                match lock(&dst).fs.mkdir(&target) {
                    Ok(()) | Err(Error::AlreadyExists) => {}
                    Err(e) => return Err(e),
                }
                continue;
            }
            let start = done;
            if !progress(start, total) {
                return Err(Error::Cancelled);
            }
            let copied = copy_file(&src, &dst, same, &p, &target, size, existing, &spool_dir, &mut |n| progress(start + n, total))?;
            if copied {
                files += 1;
            } else {
                skipped += 1;
            }
            done += size;
        }
        Ok(())
    })();
    // Flushed even when stopped part-way: what was copied stays complete.
    let flushed = lock(&dst).fs.flush();
    r?;
    flushed?;
    progress(total, total);
    Ok(Obj::new().bool("ok", true).uint("files", files).uint("skipped", skipped).uint("bytes", done).str("path", &base).end())
}

// ------------------------------------------------------------ speed test

/// Speeds of the ciphers on this device and the time key derivation takes.
fn bench(progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<String> {
    let b = backend();
    let mut key = [0u8; 192];
    b.fill_random(&mut key)?;
    let mut buf = vec![0u8; 1 << 20];
    b.fill_random(&mut buf)?;
    let steps = Ea::ALL.len() as u64 + 3;
    let mut ciphers = Vec::new();
    for (i, ea) in Ea::ALL.iter().enumerate() {
        if !progress(i as u64, steps) {
            return Err(Error::Cancelled);
        }
        let chain = CipherChain::new(b, *ea, &key)?;
        let start = Instant::now();
        let mut bytes = 0u64;
        let mut unit = 0u64;
        while start.elapsed().as_millis() < 350 {
            chain.encrypt(&mut buf, 512, unit);
            unit += (buf.len() / 512) as u64;
            bytes += buf.len() as u64;
        }
        let secs = start.elapsed().as_secs_f64();
        let start = Instant::now();
        let mut dbytes = 0u64;
        while start.elapsed().as_millis() < 150 {
            chain.decrypt(&mut buf, 512, 0);
            dbytes += buf.len() as u64;
        }
        let enc = bytes as f64 / secs / 1e6;
        let dec = dbytes as f64 / start.elapsed().as_secs_f64() / 1e6;
        ciphers.push(Obj::new().str("name", ea.name()).raw("encrypt", &format!("{enc:.1}")).raw("decrypt", &format!("{dec:.1}")).end());
    }
    // QsCrypt files: AES and Twofish streams, then XChaCha20-Poly1305.
    if !progress(Ea::ALL.len() as u64, steps) {
        return Err(Error::Cancelled);
    }
    let data = vec![7u8; 24 << 20];
    let opts = Options {
        password: Some(b"speed test"),
        duress: None,
        recovery: None,
        recipients: &[],
        shared: &[],
        signer: None,
        policy: Policy::default(),
        params: Params { memory_kib: 64, iterations: 1, lanes: 1, ..Params::default() },
    };
    let meta = Meta { name: "speed".into(), modified: 0, size: data.len() as u64 };
    let start = Instant::now();
    qsc2::encrypt(b, &opts, &meta, 0, &mut &data[..], &mut std::io::sink(), &mut |_, _| true)?;
    let qsc = data.len() as f64 / start.elapsed().as_secs_f64() / 1e6;
    // Key derivation when opening: QsCrypt (Argon2id) and VeraCrypt (PBKDF2).
    if !progress(Ea::ALL.len() as u64 + 1, steps) {
        return Err(Error::Cancelled);
    }
    let start = Instant::now();
    let mut out = [0u8; 32];
    let p = Params::default();
    b.argon2id(b"speed test", &[1u8; 16], p.memory_kib, p.iterations, p.lanes, &mut out)?;
    let argon = start.elapsed().as_millis() as u64;
    if !progress(Ea::ALL.len() as u64 + 2, steps) {
        return Err(Error::Cancelled);
    }
    let start = Instant::now();
    let mut header_key = [0u8; 192];
    qscrypt_core::kdf::pbkdf2(b, Prf::Sha512, b"speed test", &[2u8; 64], 500_000, &mut header_key, &AtomicBool::new(false))?;
    let pbkdf2 = start.elapsed().as_millis() as u64;
    wipe(&mut header_key);
    progress(steps, steps);
    Ok(Obj::new()
        .bool("ok", true)
        .raw("ciphers", &array(ciphers))
        .raw("qscrypt", &format!("{qsc:.1}"))
        .uint("argon2Ms", argon)
        .uint("pbkdf2Ms", pbkdf2)
        .uint("threads", std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(1))
        .str("backend", b.name())
        .end())
}

// ------------------------------------------------------------ pictures

/// A picture that opens normally and carries an encrypted file after its end.
fn disguise_wrap(c: &Call, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<String> {
    let pw = c.blob("password").unwrap_or(&[]);
    let mut cover = Vec::new();
    api2::reader(c, "cover")?.take(disguise::MAX_COVER + 1).read_to_end(&mut cover)?;
    if cover.len() as u64 > disguise::MAX_COVER {
        return Err(Error::invalid("the cover picture is too large"));
    }
    let mut input = api2::reader(c, "in")?;
    let len = match c.args.get("size").u64_or(0) {
        0 => input.get_ref().metadata().map(|m| m.len()).unwrap_or(0),
        n => n,
    };
    let out_fd = c.fd("out").ok_or_else(|| Error::invalid("missing output"))?;
    let out_file = file_from_fd(out_fd)?;
    let _ = out_file.set_len(0);
    let mut out = BufWriter::with_capacity(1 << 20, out_file);
    let kind = disguise::wrap(backend(), &cover, &mut input, len, &mut out, pw, progress)?;
    out.flush()?;
    let _ = out.get_ref().sync_all();
    Ok(Obj::new().bool("ok", true).str("kind", kind.name()).end())
}

fn disguise_unwrap(c: &Call, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<String> {
    let pw = c.blob("password").unwrap_or(&[]);
    let fd = c.fd("in").ok_or_else(|| Error::invalid("missing input"))?;
    let mut input = file_from_fd(fd)?;
    let out_fd = c.fd("out").ok_or_else(|| Error::invalid("missing output"))?;
    let out_file = file_from_fd(out_fd)?;
    let _ = out_file.set_len(0);
    let mut out = BufWriter::with_capacity(1 << 20, out_file);
    let n = disguise::unwrap(backend(), &mut input, &mut out, pw, progress)?;
    out.flush()?;
    let _ = out.get_ref().sync_all();
    Ok(Obj::new().bool("ok", true).uint("bytes", n).end())
}

/// Whether a file is a picture with data after its end (not proof of a
/// hidden file: some cameras append data too).
fn disguise_probe(c: &Call) -> Result<String> {
    let fd = c.fd("in").ok_or_else(|| Error::invalid("missing input"))?;
    let mut input = file_from_fd(fd)?;
    let (kind, end, trailing) = match disguise::probe(&mut input)? {
        Some((k, end, trailing)) => (k.name(), end, trailing),
        None => ("", 0, 0),
    };
    Ok(Obj::new().bool("ok", true).str("kind", kind).uint("end", end).uint("trailing", trailing).end())
}

// ------------------------------------------------------------ messages

/// Seals a short text for contacts (their cards, or keys shared with contacts
/// paired by a short code) and/or with a password, as "QSMSG1:" + base45 of a
/// QsCrypt file: it fits one QR code. A shared key takes 76 bytes, a card 1196.
fn msg_seal(c: &Call) -> Result<String> {
    let text = c.blob("text").unwrap_or(&[]);
    if text.is_empty() {
        return Err(Error::invalid("the message is empty"));
    }
    let recipients = api2::recipient_devices(c)?;
    let shared = api2::shared_keys(c)?;
    let pw = c.blob("password").filter(|p| !p.is_empty());
    if pw.is_none() && recipients.is_empty() && shared.is_empty() {
        return Err(Error::invalid("a password or a contact is needed"));
    }
    let signer = if c.args.get("sign").bool_or(false) { Some(api2::identity(c)?) } else { None };
    let opts = Options {
        password: pw,
        duress: None,
        recovery: None,
        recipients: &recipients,
        shared: &shared,
        signer: signer.as_ref(),
        policy: Policy::default(),
        params: Params { chunk_size: 4096, ..Params::default() },
    };
    let mut packed = pack_text(text);
    let meta = Meta { name: String::new(), modified: 0, size: packed.len() as u64 };
    let mut out = Vec::new();
    let r = qsc2::encrypt(backend(), &opts, &meta, 0, &mut &packed[..], &mut out, &mut |_, _| true);
    wipe(&mut packed);
    r?;
    let density = Density::parse(c.args.get("density").str_or("normal"));
    let codes = match message_codes(&out, density) {
        Ok(c) => c,
        Err(_) => {
            let over = out.len().saturating_sub(density.part_bytes() * MAX_MESSAGE_PARTS);
            return Ok(Obj::new()
                .bool("ok", false)
                .str("code", "too_long")
                .str("message", "the message does not fit 99 QR codes")
                .uint("over", over as u64)
                .uint("max", (density.part_bytes() * MAX_MESSAGE_PARTS) as u64)
                .end());
        }
    };
    let parts = array(codes.iter().map(|t| escape(t)));
    Ok(Obj::new()
        .bool("ok", true)
        .str("text", &codes.join("\n"))
        .raw("parts", &parts)
        .uint("bytes", out.len() as u64)
        .uint("plain", text.len() as u64)
        .str("density", density.name())
        .uint("partBytes", density.part_bytes() as u64)
        .end())
}

/// The base45 text after the prefix, wherever the prefix is in `raw`.
fn message_body(raw: &str) -> Option<String> {
    let i = raw.find(MESSAGE_PREFIX)?;
    let mut body = String::new();
    for ch in raw[i + MESSAGE_PREFIX.len()..].chars() {
        match ch {
            '\r' | '\n' | '\t' => continue,
            '0'..='9' | 'A'..='Z' | ' ' | '$' | '%' | '*' | '+' | '-' | '.' | '/' | ':' => body.push(ch),
            _ => break,
        }
    }
    Some(body)
}

fn msg_open(c: &Call) -> Result<String> {
    let raw = c.args.get("text").str_or("");
    let bytes = if raw.contains(MULTI_PREFIX) {
        // Several codes: all parts of one message are needed.
        let found = message_parts(raw);
        let Some((_, (n, parts))) = found.into_iter().max_by_key(|(_, (_, p))| p.len()) else {
            return Err(Error::corrupt("damaged message"));
        };
        if parts.len() < n {
            let missing = array((1..=n).filter(|i| !parts.contains_key(i)).map(|i| i.to_string()));
            let have = array(parts.keys().map(|i| i.to_string()));
            return Ok(Obj::new().bool("ok", false).str("code", "parts_missing").str("message", "some codes of this message are missing").uint("count", n as u64).raw("have", &have).raw("missing", &missing).end());
        }
        parts.into_values().flatten().collect::<Vec<u8>>()
    } else {
        let body = message_body(raw).ok_or_else(|| Error::invalid("not a QsCrypt message"))?;
        base45_decode(&body).ok_or_else(|| Error::corrupt("damaged message"))?
    };
    let mut input = Cursor::new(&bytes[..]);
    let h = qsc2::read_header(&mut input)?;
    if h.flags & qsc2::FLAG_CONTAINER != 0 {
        return Err(Error::corrupt("not a QsCrypt message"));
    }
    if !matches!(h.evaluate(&api2::context(c)), Verdict::Allow) {
        return Err(Error::invalid("this message cannot be opened here"));
    }
    let u = api2::unlock_and(c, |how| qsc2::unlock(backend(), &h, how))?;
    if u.duress {
        return Err(Error::WrongPassword);
    }
    let mut out = Vec::new();
    let d = qsc2::decrypt(backend(), &h, &u.file_key, &mut input, Some(&mut out), &mut |_, _| true)?;
    let out = unpack_text(out)?;
    let text = String::from_utf8(out).map_err(|e| {
        let mut b = e.into_bytes();
        wipe(&mut b);
        Error::corrupt("the message is not text")
    })?;
    let signer = d.signer.map(|k| k.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap_or_default();
    let json = Obj::new()
        .bool("ok", true)
        .str("text", &text)
        .bool("password", h.password_slots > 0)
        .uint("recipients", h.recipients as u64)
        .uint("shared", h.shared as u64)
        .bool("signed", h.signed())
        .bool("signatureValid", d.signature_valid)
        .str("signer", &signer)
        .int("sealed", h.created)
        .end();
    let mut t = text.into_bytes();
    wipe(&mut t);
    Ok(json)
}

// ------------------------------------------------------------ a container carried by a real file

/// A container after a real file (a video, a picture, a PDF...): the file
/// still plays or opens as before, since players stop at the end of their
/// own data, and QsCrypt opens the container inside it in place (adding,
/// copying, deleting) whatever the file's extension. Layout:
/// `file | zeros to 4 KiB | container | MAGIC start size MAGIC`.
pub const CARRY_MAGIC: &[u8; 8] = b"QSCARRY1";
pub const CARRY_TRAILER: u64 = 32;

/// (start, size) of a container carried by the file `f`, if it is one.
pub fn carried(f: &mut std::fs::File) -> Option<(u64, u64)> {
    let len = f.seek(SeekFrom::End(0)).ok()?;
    if len < CARRY_TRAILER {
        return None;
    }
    let mut t = [0u8; 32];
    f.seek(SeekFrom::Start(len - CARRY_TRAILER)).ok()?;
    f.read_exact(&mut t).ok()?;
    if &t[..8] != CARRY_MAGIC || &t[24..] != CARRY_MAGIC {
        return None;
    }
    let start = u64::from_le_bytes(t[8..16].try_into().ok()?);
    let size = u64::from_le_bytes(t[16..24].try_into().ok()?);
    if start % 4096 != 0 || start.checked_add(size)? != len - CARRY_TRAILER {
        return None;
    }
    let mut head = [0u8; 512];
    f.seek(SeekFrom::Start(start)).ok()?;
    f.read_exact(&mut head).ok()?;
    let _ = f.seek(SeekFrom::Start(0));
    qscrypt_core::qvol::is_container(&head).then_some((start, size))
}

/// Copies a real file (a video, a picture, a PDF) to the start of `out`, to
/// its end whatever its announced size: one from a gallery app may be a pipe
/// with no size that cannot seek. Refuses one that already carries a
/// container, and pads with zeros to 4 KiB. The container's start in `out`.
pub(crate) fn copy_cover(cover: &mut dyn Read, out: &mut BufWriter<std::fs::File>, total: u64, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<u64> {
    let mut buf = vec![0u8; 1 << 20];
    let mut len = 0u64;
    loop {
        let n = match cover.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        out.write_all(&buf[..n])?;
        len += n as u64;
        if !progress(len, total.max(len)) {
            return Err(Error::Cancelled);
        }
    }
    out.flush()?;
    if len == 0 {
        return Err(Error::invalid("the chosen file is empty"));
    }
    if carried(out.get_mut()).is_some() {
        return Err(Error::invalid("this file already carries a container"));
    }
    out.get_mut().seek(SeekFrom::End(0))?;
    let start = len.div_ceil(4096) * 4096;
    out.write_all(&vec![0u8; (start - len) as usize])?;
    Ok(start)
}

fn carry(c: &Call, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<String> {
    let mut cover = api2::reader(c, "cover")?;
    let mut input = api2::reader(c, "in")?;
    let cover_hint = cover.get_ref().metadata().map(|m| m.len()).unwrap_or(0);
    let size = input.get_ref().metadata().map(|m| m.len()).unwrap_or(0);
    {
        let mut head = [0u8; 512];
        input.read_exact(&mut head).map_err(|_| Error::invalid("not a QsCrypt container"))?;
        if !qscrypt_core::qvol::is_container(&head) {
            return Err(Error::invalid("only QsCrypt containers can be carried"));
        }
        input.seek(SeekFrom::Start(0))?;
    }
    let out_fd = c.fd("out").ok_or_else(|| Error::invalid("missing output"))?;
    let out_file = file_from_fd(out_fd)?;
    let _ = out_file.set_len(0);
    let mut out = BufWriter::with_capacity(1 << 20, out_file);
    let total = cover_hint + size;
    let start = copy_cover(&mut cover, &mut out, total, progress)?;
    let mut done = start;
    let mut buf = vec![0u8; 1 << 20];
    let mut left = size;
    while left > 0 {
        let want = (left as usize).min(buf.len());
        input.read_exact(&mut buf[..want])?;
        out.write_all(&buf[..want])?;
        left -= want as u64;
        done += want as u64;
        if !progress(done, total.max(done)) {
            return Err(Error::Cancelled);
        }
    }
    let mut t = Vec::with_capacity(32);
    t.extend_from_slice(CARRY_MAGIC);
    t.extend_from_slice(&start.to_le_bytes());
    t.extend_from_slice(&size.to_le_bytes());
    t.extend_from_slice(CARRY_MAGIC);
    out.write_all(&t)?;
    out.flush()?;
    let _ = out.get_ref().sync_all();
    Ok(Obj::new().bool("ok", true).uint("start", start).uint("size", size).end())
}

/// The container a file carries, back as a container file of its own.
fn uncarry(c: &Call, progress: &mut dyn FnMut(u64, u64) -> bool) -> Result<String> {
    let fd = c.fd("in").ok_or_else(|| Error::invalid("missing input"))?;
    let mut input = file_from_fd(fd)?;
    let (start, size) = carried(&mut input).ok_or_else(|| Error::invalid("this file carries no container"))?;
    input.seek(SeekFrom::Start(start))?;
    let out_fd = c.fd("out").ok_or_else(|| Error::invalid("missing output"))?;
    let out_file = file_from_fd(out_fd)?;
    let _ = out_file.set_len(0);
    let mut out = BufWriter::with_capacity(1 << 20, out_file);
    let mut r = input.take(size);
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        done += n as u64;
        if !progress(done, size) {
            return Err(Error::Cancelled);
        }
    }
    out.flush()?;
    let _ = out.get_ref().sync_all();
    Ok(Obj::new().bool("ok", true).uint("size", done).end())
}

// ------------------------------------------------------------ a message inside a PDF

/// Each code of the message is one PDF comment line after the end of the
/// file, then the file's own `startxref` and `%%EOF` again, so readers that
/// look for the trailer at the very end still open the PDF as before. The
/// codes are sealed already: only QsCrypt (and the right key) opens them.
const PDF_LINE: &str = "%QSM1 ";
const PDF_TAIL: u64 = 256 << 10;

fn msg_hide_pdf(c: &Call) -> Result<String> {
    let text = c.args.get("text").str_or("");
    let codes: Vec<&str> = text.lines().map(str::trim).filter(|l| l.starts_with(MESSAGE_PREFIX) || l.starts_with(MULTI_PREFIX)).collect();
    if codes.is_empty() || codes.iter().any(|l| !l.chars().all(|ch| matches!(ch, '0'..='9' | 'A'..='Z' | ' ' | '$' | '%' | '*' | '+' | '-' | '.' | '/' | ':'))) {
        return Err(Error::invalid("not a QsCrypt message"));
    }
    let mut input = api2::reader(c, "cover")?;
    let len = input.get_ref().metadata().map(|m| m.len()).unwrap_or(0);
    // The last startxref of the original, to repeat it at the new end.
    let tail_at = len.saturating_sub(4096);
    let mut tail = Vec::new();
    {
        use std::io::{Seek, SeekFrom};
        let f = input.get_mut();
        let mut head = [0u8; 5];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut head).map_err(|_| Error::invalid("not a PDF"))?;
        if &head != b"%PDF-" {
            return Err(Error::invalid("not a PDF"));
        }
        f.seek(SeekFrom::Start(tail_at))?;
        f.take(4096).read_to_end(&mut tail)?;
        f.seek(SeekFrom::Start(0))?;
    }
    let t = String::from_utf8_lossy(&tail);
    let xref = t.rfind("startxref").and_then(|i| t[i + 9..].split_whitespace().next()).and_then(|v| v.parse::<u64>().ok()).ok_or_else(|| Error::invalid("not a complete PDF"))?;
    let out_fd = c.fd("out").ok_or_else(|| Error::invalid("missing output"))?;
    let out_file = file_from_fd(out_fd)?;
    let _ = out_file.set_len(0);
    let mut out = BufWriter::with_capacity(1 << 20, out_file);
    std::io::copy(&mut input, &mut out)?;
    let mut add = String::from("\n");
    for code in &codes {
        add.push_str(PDF_LINE);
        add.push_str(code);
        add.push('\n');
    }
    add.push_str(&format!("startxref\n{xref}\n%%EOF\n"));
    out.write_all(add.as_bytes())?;
    out.flush()?;
    let _ = out.get_ref().sync_all();
    Ok(Obj::new().bool("ok", true).uint("added", add.len() as u64).end())
}

/// The codes hidden in a PDF by [msg_hide_pdf] (empty text when there are none).
fn msg_find_pdf(c: &Call) -> Result<String> {
    use std::io::{Seek, SeekFrom};
    let mut input = api2::reader(c, "in")?;
    let len = input.get_ref().metadata().map(|m| m.len()).unwrap_or(0);
    let f = input.get_mut();
    f.seek(SeekFrom::Start(len.saturating_sub(PDF_TAIL)))?;
    let mut tail = Vec::new();
    f.take(PDF_TAIL).read_to_end(&mut tail)?;
    let t = String::from_utf8_lossy(&tail);
    let codes: Vec<&str> = t.lines().filter_map(|l| l.strip_prefix(PDF_LINE)).map(str::trim).collect();
    Ok(Obj::new().bool("ok", true).str("text", &codes.join("\n")).uint("count", codes.len() as u64).end())
}

// ------------------------------------------------------------ adding a friend with a short code

/// The QR code a device without a camera shows (see qscrypt_core::pair):
/// `card` is the card it shares (its own, or its linked identity's).
fn pair_offer(c: &Call) -> Result<String> {
    let card = c.args.get("card").str_or("");
    // The card must be this device's own, or a linked identity that includes it.
    let me = api2::identity(c)?;
    let mine = me.public.fingerprint(backend());
    if !link::parse_any(backend(), card)?.1.iter().any(|d| d.fingerprint(backend()) == mine) {
        return Err(Error::invalid("this card is not this device's"));
    }
    let offer = pair::Offer::new(backend(), card)?;
    Ok(Obj::new().bool("ok", true).str("text", &offer.text()).end())
}

/// The phone read an offer: the other device's card, and a fresh code to
/// type there. The key comes from `pair.key` with this code.
fn pair_accept(c: &Call) -> Result<String> {
    let offer = pair::Offer::parse(backend(), c.args.get("offer").str_or(""))?;
    let code = offer.new_code(backend())?;
    Ok(api2::card_obj(&offer.card)?.str("code", &code).end())
}

/// Whether a typed code belongs to this offer (fast; the key itself is slow).
fn pair_check(c: &Call) -> Result<String> {
    let offer = pair::Offer::parse(backend(), c.args.get("offer").str_or(""))?;
    let typed = std::str::from_utf8(c.blob("code").unwrap_or(&[])).unwrap_or("").to_string();
    if offer.parse_code(backend(), &typed).is_none() {
        return Ok(Obj::new().bool("ok", false).str("code", "bad_code").str("message", "this is not the code of this pairing").end());
    }
    Ok(ok())
}

/// The key both devices share (Argon2id with 128 MiB: slow on purpose).
fn pair_key(c: &Call) -> Result<Vec<u8>> {
    let offer = pair::Offer::parse(backend(), c.args.get("offer").str_or(""))?;
    let typed = std::str::from_utf8(c.blob("code").unwrap_or(&[])).map_err(|_| Error::invalid("bad code"))?.to_string();
    let code = offer.parse_code(backend(), &typed).ok_or_else(|| Error::invalid("bad code"))?;
    Ok(offer.key(backend(), &code)?.to_vec())
}

// ------------------------------------------------------------ cards: friends and my own devices

fn digits_str(d: &[u8]) -> String {
    d.iter().map(|x| char::from(b'0' + x)).collect()
}

fn card_json(c: &Card) -> Obj {
    Obj::new()
        .bool("ok", true)
        .str("kind", c.kind.name())
        .str("text", &c.text())
        .str("number", &digits_str(&c.number))
        .str("display", &c.display())
        .str("name", &c.name)
}

/// The card this device shows (see qscrypt_core::card): `kind` is friend or
/// link; the QR code text, and the twelve digits for a device without a camera.
fn card_new(c: &Call) -> Result<String> {
    let kind = Kind::from_name(c.args.get("kind").str_or("")).ok_or_else(|| Error::invalid("kind is friend or link"))?;
    Ok(card_json(&Card::new(backend(), kind, c.args.get("name").str_or(""))?).end())
}

/// Reads a card's QR code, or its typed digits. With `kind`, a card of the
/// other kind is refused with code `wrong_kind` (and the kind it is).
fn card_read(c: &Call) -> Result<String> {
    let text = c.args.get("text").str_or("");
    let found = match Card::read(text) {
        Ok(found) => found,
        Err(_) => {
            let code = if text.contains(card::PREFIX) {
                "damaged"
            } else if card::digits_of(text).is_some() {
                "bad_digit"
            } else if text.chars().any(|ch| ch.is_numeric()) && !text.chars().any(|ch| ch.is_alphabetic()) {
                "bad_length"
            } else {
                "not_a_card"
            };
            return Ok(Obj::new().bool("ok", false).str("code", code).str("message", "this is not a QsCrypt card").end());
        }
    };
    if let Some(want) = Kind::from_name(c.args.get("kind").str_or("")) {
        if want != found.kind {
            return Ok(Obj::new().bool("ok", false).str("code", "wrong_kind").str("kind", found.kind.name()).str("message", "a card of the other kind").end());
        }
    }
    Ok(card_json(&found).end())
}

/// The card a call names: `kind` and `number` (its twelve digits).
fn card_of(c: &Call) -> Result<Card> {
    let kind = Kind::from_name(c.args.get("kind").str_or("")).ok_or_else(|| Error::invalid("kind is friend or link"))?;
    let number = card::digits_of(c.args.get("number").str_or("")).ok_or_else(|| Error::invalid("a card number has twelve digits"))?;
    let found = Card::from_number(number)?;
    if found.kind != kind {
        return Err(Error::invalid("a card of the other kind"));
    }
    Ok(found)
}

/// On the device that read a card: the twelve digits to type on the other one.
fn card_reply(c: &Call) -> Result<String> {
    let found = card_of(c)?;
    let r = found.reply(backend())?;
    Ok(Obj::new().bool("ok", true).str("reply", &digits_str(&r)).str("display", &card::display(&r)).end())
}

/// On the device that showed the card: whether the typed reply is right (fast).
fn card_check(c: &Call) -> Result<String> {
    let found = card_of(c)?;
    Ok(match found.read_reply(c.args.get("reply").str_or("")) {
        Some(r) => Obj::new().bool("ok", true).str("reply", &digits_str(&r)).end(),
        None => Obj::new().bool("ok", false).str("code", "bad_reply").str("message", "a digit of the reply is wrong").end(),
    })
}

/// The key both devices share (Argon2id with 128 MiB: slow on purpose).
fn card_key(c: &Call) -> Result<Vec<u8>> {
    let found = card_of(c)?;
    let r = found.read_reply(c.args.get("reply").str_or("")).ok_or_else(|| Error::invalid("a digit of the reply is wrong"))?;
    Ok(found.key(backend(), &r)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qscrypt_core::util::Secret;
    use std::fs::File;
    use std::os::fd::AsRawFd;

    fn tmp(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("qscrypt-api3-{}-{name}", std::process::id()));
        p
    }

    fn handle(json: &str) -> i64 {
        json.split("\"handle\":").nth(1).unwrap().split(',').next().unwrap().parse().unwrap()
    }

    fn field<'a>(json: &'a str, key: &str) -> &'a str {
        let k = format!("\"{key}\":");
        let rest = json.split(&k).nth(1).unwrap_or_else(|| panic!("{key} missing in {json}"));
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        rest.split(['"', ',', '}']).next().unwrap()
    }

    /// A VeraCrypt volume file, opened; returns (path, handle).
    fn volume(name: &str, mib: u64, fs: &str) -> (std::path::PathBuf, i64) {
        let path = tmp(name);
        let f = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        let blobs = [Secret::from_slice(b"pw")];
        let args = format!("{{\"src\":{{\"fd\":0}},\"format\":\"veracrypt\",\"size\":{},\"password\":0,\"ea\":1,\"prf\":1,\"fs\":\"{fs}\",\"quick\":true}}", mib << 20);
        let r = api2::call("volume.create", &args, &blobs, &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let r = api2::call("volume.open", "{\"src\":{\"fd\":0},\"password\":0}", &blobs, &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        (path, handle(&r))
    }

    fn put(h: i64, path: &str, data: &[u8]) {
        api::with_vault(h, |v| v.fs.write_file(path, &mut &data[..], data.len() as u64, false, &mut |_| true)).unwrap();
    }

    fn get(h: i64, path: &str) -> Vec<u8> {
        api::read_file(h, path, 1 << 30).unwrap()
    }

    fn pattern(n: usize, seed: u8) -> Vec<u8> {
        (0..n).map(|i| (i as u32).wrapping_mul(2654435761).rotate_left(seed as u32) as u8 ^ seed).collect()
    }

    #[test]
    fn change_counter_and_bounded_wait() {
        let (pa, a) = volume("gen.hc", 8, "fat");
        let (pb, b) = volume("gen2.hc", 8, "fat");
        let g = api::generation(a);
        let start = g.load(std::sync::atomic::Ordering::SeqCst);
        // Reads leave it; every change moves it.
        let _ = api::list(a, "/");
        assert_eq!(g.load(std::sync::atomic::Ordering::SeqCst), start);
        assert!(api::mkdir(a, "/d").contains("\"ok\":true"));
        let after_mkdir = g.load(std::sync::atomic::Ordering::SeqCst);
        assert!(after_mkdir > start);
        api::change_fs_waiting(a, &["/d/x"], &mut || true, |fs| fs.mkdir("/d/x")).unwrap();
        let after_mount = g.load(std::sync::atomic::Ordering::SeqCst);
        assert!(after_mount > after_mkdir);
        // A copy into the vault moves it too.
        put(b, "/f.bin", b"abc");
        let r = api2::call("fs.copy", &format!("{{\"from\":{b},\"path\":\"/f.bin\",\"to\":{a},\"dest\":\"/\"}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        assert!(g.load(std::sync::atomic::Ordering::SeqCst) > after_mount);

        // While the vault is held elsewhere, a mount's wait gives up as told.
        let v = api::vault(a).unwrap();
        let held = v.lock().unwrap();
        let mut asked = 0;
        let r = api::with_fs_waiting(a, &mut || {
            asked += 1;
            asked < 3
        }, |fs| fs.list("/"));
        assert!(matches!(&r, Err(e) if api::is_busy(e)));
        assert_eq!(asked, 3);
        assert!(api::check_writable(a, "/f.bin", &mut || false).is_err_and(|e| api::is_busy(&e)));
        drop(held);
        assert!(api::with_fs_waiting(a, &mut || false, |fs| fs.list("/")).is_ok());

        api::close_volume(a);
        api::close_volume(b);
        let _ = std::fs::remove_file(pa);
        let _ = std::fs::remove_file(pb);
    }

    #[test]
    fn copy_between_volumes_and_inside_one() {
        let (pa, a) = volume("a.hc", 24, "fat");
        let (pb, b) = volume("b.hc", 24, "exfat");
        let big = pattern(3 << 20 | 12345, 7);
        api::with_vault(a, |v| v.fs.mkdir("/docs")).unwrap();
        api::with_vault(a, |v| v.fs.mkdir("/docs/sub")).unwrap();
        put(a, "/docs/big.bin", &big);
        put(a, "/docs/sub/note.txt", "ملاحظة".as_bytes());
        put(a, "/docs/empty", b"");

        // Between two volumes, a whole folder.
        let r = api2::call("fs.copy", &format!("{{\"from\":{a},\"path\":\"/docs\",\"to\":{b},\"dest\":\"/\"}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        assert_eq!(field(&r, "files"), "3");
        assert_eq!(get(b, "/docs/big.bin"), big);
        assert_eq!(get(b, "/docs/sub/note.txt"), "ملاحظة".as_bytes());
        assert_eq!(get(b, "/docs/empty"), b"");

        // Again: refused, then resumed (everything skipped), then overwritten.
        let r = api2::call("fs.copy", &format!("{{\"from\":{a},\"path\":\"/docs\",\"to\":{b},\"dest\":\"/\"}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"code\":\"exists\""), "{r}");
        let r = api2::call("fs.copy", &format!("{{\"from\":{a},\"path\":\"/docs\",\"to\":{b},\"dest\":\"/\",\"existing\":\"resume\"}}"), &[], &[], &mut |_, _| true);
        assert_eq!(field(&r, "skipped"), "3", "{r}");
        let r = api2::call("fs.copy", &format!("{{\"from\":{a},\"path\":\"/docs/big.bin\",\"to\":{b},\"dest\":\"/docs\",\"existing\":\"overwrite\"}}"), &[], &[], &mut |_, _| true);
        assert_eq!(field(&r, "files"), "1", "{r}");
        assert_eq!(get(b, "/docs/big.bin"), big);

        // Cancelled midway: no partial file is left.
        let r = api2::call("fs.copy", &format!("{{\"from\":{a},\"path\":\"/docs/big.bin\",\"to\":{b},\"dest\":\"/\"}}"), &[], &[], &mut |d, _| d < (1 << 20));
        assert!(r.contains("\"code\":\"cancelled\""), "{r}");
        assert!(api::with_vault(b, |v| v.fs.stat("/big.bin")).is_err());

        // Inside one volume, through the encrypted spool.
        let spool = std::env::temp_dir();
        let r = api2::call("fs.copy", &format!("{{\"from\":{a},\"path\":\"/docs\",\"to\":{a},\"dest\":\"/\",\"name\":\"docs copy\",\"spool\":{}}}", escape(spool.to_str().unwrap())), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        assert_eq!(get(a, "/docs copy/big.bin"), big);
        assert_eq!(get(a, "/docs copy/sub/note.txt"), "ملاحظة".as_bytes());
        let r = api2::call("fs.copy", &format!("{{\"from\":{a},\"path\":\"/docs\",\"to\":{a},\"dest\":\"/docs/sub\",\"spool\":{}}}", escape(spool.to_str().unwrap())), &[], &[], &mut |_, _| true);
        assert!(r.contains("into itself"), "{r}");
        let leftovers = std::fs::read_dir(&spool).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with("copy-")).count();
        assert_eq!(leftovers, 0);

        // Move inside a volume, then check both volumes.
        let r = api2::call("fs.move", &format!("{{\"handle\":{a},\"path\":\"/docs copy/sub\",\"dest\":\"/\"}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        assert_eq!(get(a, "/sub/note.txt"), "ملاحظة".as_bytes());
        for h in [a, b] {
            let r = api2::call("vault.check", &format!("{{\"handle\":{h},\"deep\":true}}"), &[], &[], &mut |_, _| true);
            assert!(r.contains("\"clean\":true"), "{r}");
        }
        let r = api2::call("fs.tree", &format!("{{\"handle\":{b},\"path\":\"/\"}}"), &[], &[], &mut |_, _| true);
        assert_eq!(field(&r, "files"), "3", "{r}");
        api::close_volume(a);
        api::close_volume(b);
        let _ = std::fs::remove_file(pa);
        let _ = std::fs::remove_file(pb);
    }

    #[test]
    fn backups_open_only_with_their_password() {
        let pw = [Secret::from_slice(b"backup pass"), Secret::from_slice(b"{\"qscryptBackup\":1}")];
        let sealed = api2::call_bytes("backup.seal", "{\"password\":0,\"data\":1,\"now\":1700000000}", &pw, &[]).expect("sealed");
        let back = api2::call_bytes("backup.open", "{\"password\":0,\"data\":1}", &[Secret::from_slice(b"backup pass"), Secret::from_slice(&sealed)], &[]).expect("opened");
        assert_eq!(back, b"{\"qscryptBackup\":1}");
        assert!(api2::call_bytes("backup.open", "{\"password\":0,\"data\":1}", &[Secret::from_slice(b"wrong"), Secret::from_slice(&sealed)], &[]).is_none());
    }

    #[test]
    fn containers_open_inside_a_plain_usb_partition() {
        use qscrypt_core::disk::MemDisk;
        use qscrypt_core::fs::FsChoice;
        use qscrypt_core::usb::DriveInfo;
        // A 40 MiB "USB stick" with a plain FAT partition from byte 1 MiB.
        let size = 40u64 << 20;
        let (start, part) = (1u64 << 20, 39u64 << 20);
        let mut mem = MemDisk::new(size as usize);
        for (off, bytes) in FsChoice::Fat.plan(part, "STICK", 7).unwrap().patches {
            let o = (start + off) as usize;
            mem.data[o..o + bytes.len()].copy_from_slice(&bytes);
        }
        let info = DriveInfo { vendor: "T".into(), product: "Stick".into(), revision: "1".into(), block_size: 512, blocks: size / 512, write_protected: false, removable: true };
        api2::usb().lock().unwrap().insert(9001, api2::Usb { disk: Arc::new(Mutex::new(Box::new(mem))), info });
        let r = api2::call("volume.openPlain", &format!("{{\"src\":{{\"usb\":9001,\"start\":{start},\"size\":{part}}}}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let stick = handle(&r);

        // A VeraCrypt container made on the side, then copied onto the stick.
        let (p, h) = volume("nested.hc", 12, "fat");
        put(h, "/inside.txt", b"hello from inside");
        api::close_volume(h);
        let f = File::open(&p).unwrap();
        let len = f.metadata().unwrap().len();
        let r = api::import_file(stick, f.as_raw_fd(), len, "/Backup.hc", false, &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");

        // Opened from inside the partition, written to, closed, opened again.
        let pw = [Secret::from_slice(b"pw")];
        let open = format!("{{\"src\":{{\"inside\":{{\"handle\":{stick},\"path\":\"/Backup.hc\"}}}},\"password\":0}}");
        let r = api2::call("volume.open", &open, &pw, &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let inner = handle(&r);
        assert_eq!(get(inner, "/inside.txt"), b"hello from inside");
        put(inner, "/new.bin", &pattern(300_000, 3));
        // While open, the file cannot be removed from the stick.
        assert!(!api::remove(stick, "/Backup.hc").contains("\"ok\":true"));
        // Copying from the stick into the container (two locks) does not deadlock.
        put(stick, "/photo.jpg", &pattern(200_000, 9));
        let r = api2::call("fs.copy", &format!("{{\"from\":{stick},\"path\":\"/photo.jpg\",\"to\":{inner},\"dest\":\"/\"}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        api::close_volume(inner);
        let r = api2::call("volume.open", &open, &pw, &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let again = handle(&r);
        assert_eq!(get(again, "/new.bin"), pattern(300_000, 3));
        assert_eq!(get(again, "/photo.jpg"), pattern(200_000, 9));
        api::close_volume(again);
        // Closed: the stick lets it go.
        assert!(api::remove(stick, "/Backup.hc").contains("\"ok\":true"));
        api::close_volume(stick);
        api2::usb().lock().unwrap().remove(&9001);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn put_writes_memory_as_a_file() {
        let (p, h) = volume("put.hc", 8, "fat");
        let photo = [Secret::from_slice(&[0xFFu8, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4])];
        let r = api2::call("fs.put", &format!("{{\"handle\":{h},\"path\":\"/IMG_1.jpg\",\"data\":0}}"), &photo, &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let again = api2::call("fs.put", &format!("{{\"handle\":{h},\"path\":\"/IMG_1.jpg\",\"data\":0}}"), &photo, &[], &mut |_, _| true);
        assert!(!again.contains("\"ok\":true"), "{again}");
        assert_eq!(api::read_range(h, "/IMG_1.jpg", 0, 8).unwrap(), vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4]);
        api::close_volume(h);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn find_searches_every_folder() {
        let (p, h) = volume("f.hc", 12, "exfat");
        for (dir, name) in [("/", "Report 2026.pdf"), ("/a", "report-old.txt"), ("/a/b", "photo.jpg"), ("/a/b", "REPORT final.docx")] {
            if dir != "/" {
                let _ = api::mkdir(h, dir);
            }
            put(h, &format!("{}/{}", dir.trim_end_matches('/'), name), b"x");
        }
        let r = api2::call("fs.find", &format!("{{\"handle\":{h},\"path\":\"/\",\"query\":\"report\"}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        assert_eq!(r.matches("\"path\"").count(), 3, "{r}");
        assert!(r.contains("/a/b/REPORT final.docx"), "{r}");
        let r = api2::call("fs.find", &format!("{{\"handle\":{h},\"path\":\"/a\",\"query\":\"report\",\"max\":1}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"truncated\":true"), "{r}");
        api::close_volume(h);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn zero_free_steps_until_done() {
        let (p, h) = volume("z.hc", 12, "exfat");
        put(h, "/keep.bin", &pattern(200_000, 3));
        let mut cursor = 0u64;
        let mut steps = 0;
        loop {
            let r = api2::call("vault.zeroFree", &format!("{{\"handle\":{h},\"cursor\":{cursor},\"max\":1048576}}"), &[], &[], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "{r}");
            cursor = field(&r, "cursor").parse().unwrap();
            steps += 1;
            if field(&r, "done") == "true" {
                break;
            }
            assert!(steps < 100, "{r}");
        }
        assert!(steps > 3);
        assert_eq!(get(h, "/keep.bin"), pattern(200_000, 3));
        api::close_volume(h);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn messages_for_a_password_and_for_contacts() {
        let pw = Secret::from_slice(b"meet at 5");
        let text = Secret::from_slice("السلام عليكم — the plan is on".as_bytes());
        let r = api2::call("msg.seal", "{\"text\":0,\"password\":1}", &[text.clone(), pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let sealed = field(&r, "text").to_string();
        assert!(sealed.starts_with(MESSAGE_PREFIX));
        assert!(sealed.len() < 600, "{}", sealed.len());
        // Pasted with a newline and surrounding words.
        let pasted = format!("look: {}\n", sealed);
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"password\":0}}", escape(&pasted)), &[pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("السلام عليكم"), "{r}");
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"password\":0}}", escape(&sealed)), &[Secret::from_slice(b"wrong")], &[], &mut |_, _| true);
        assert!(r.contains("wrong_password"), "{r}");

        // For a contact, signed by the sender.
        let sender = api2::call_bytes("id.generate", "{\"name\":\"S\"}", &[], &[]).unwrap();
        let friend = api2::call_bytes("id.generate", "{\"name\":\"F\"}", &[], &[]).unwrap();
        let card = field(&api2::call("id.public", "{\"identity\":0}", &[Secret::from_slice(&friend)], &[], &mut |_, _| true), "card").to_string();
        let r = api2::call("msg.seal", &format!("{{\"text\":0,\"recipients\":[{}],\"sign\":true,\"identity\":1}}", escape(&card)), &[text.clone(), Secret::from_slice(&sender)], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let sealed = field(&r, "text").to_string();
        eprintln!("message for one contact: {} bytes, {} characters", field(&r, "bytes"), sealed.len());
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"unlock\":\"identity\",\"identity\":0}}", escape(&sealed)), &[Secret::from_slice(&friend)], &[], &mut |_, _| true);
        assert!(r.contains("the plan is on") && r.contains("\"signatureValid\":true"), "{r}");
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"unlock\":\"identity\",\"identity\":0}}", escape(&sealed)), &[Secret::from_slice(&sender)], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":false"), "{r}");

        // Repetitive text compresses: 3000 bytes still fit one code.
        let long = Secret::from_slice(&vec![b'x'; 3000]);
        let r = api2::call("msg.seal", "{\"text\":0,\"password\":1}", &[long, pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true") && field(&r, "text").starts_with(MESSAGE_PREFIX), "{r}");

        // Text that does not compress goes over several codes.
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let noisy: Vec<u8> = (0..6000).map(|_| b"abcdefghijklmnopqrstuvwxyz0123456789"[(rnd() % 36) as usize]).collect();
        let r = api2::call("msg.seal", "{\"text\":0,\"password\":1}", &[Secret::from_slice(&noisy), pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let all = r.split("\"text\":\"").nth(1).unwrap().split('"').next().unwrap().replace("\\n", "\n");
        let parts: Vec<&str> = all.lines().collect();
        assert!(parts.len() >= 2 && parts.iter().all(|p| p.starts_with(MULTI_PREFIX)), "{}", parts.len());
        // In any order, pasted together: it opens.
        let mixed: String = parts.iter().rev().cloned().collect::<Vec<_>>().join(" ");
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"password\":0}}", escape(&mixed)), &[pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true") && r.contains(std::str::from_utf8(&noisy[..40]).unwrap()), "{}", &r[..r.len().min(300)]);
        // One missing: says which.
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"password\":0}}", escape(parts[0])), &[pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("parts_missing") && r.contains("\"missing\":[2"), "{r}");

        // Past 16 codes (what older versions allowed): fine, in smaller codes.
        let big: Vec<u8> = (0..30000).map(|_| b"abcdefghijklmnopqrstuvwxyz0123456789"[(rnd() % 36) as usize]).collect();
        let r = api2::call("msg.seal", "{\"text\":0,\"password\":1}", &[Secret::from_slice(&big), pw.clone()], &[], &mut |_, _| true);
        let all = r.split("\"text\":\"").nth(1).unwrap().split('"').next().unwrap().replace("\\n", "\n");
        let parts: Vec<&str> = all.lines().collect();
        assert!(parts.len() > 16 && parts.iter().all(|p| p.len() < 1400 + 30), "{} parts", parts.len());
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"password\":0}}", escape(&all)), &[pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true") && r.contains(std::str::from_utf8(&big[..40]).unwrap()), "{}", &r[..r.len().min(200)]);
        // Each density: codes of its size, and they open.
        for (d, most) in [("low", 500usize), ("high", 1500)] {
            let r = api2::call("msg.seal", &format!("{{\"text\":0,\"password\":1,\"density\":\"{d}\"}}"), &[Secret::from_slice(&noisy), pw.clone()], &[], &mut |_, _| true);
            assert!(r.contains(&format!("\"density\":\"{d}\"")), "{r}");
            let all = r.split("\"text\":\"").nth(1).unwrap().split('"').next().unwrap().replace("\\n", "\n");
            let sealed: Vec<u8> = message_parts(&all).into_values().next().unwrap().1.into_values().flatten().collect();
            assert!(message_parts(&all).values().next().unwrap().1.values().all(|p| p.len() <= most));
            let r = api2::call("msg.open", &format!("{{\"text\":{},\"password\":0}}", escape(&all)), &[pw.clone()], &[], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "{d}: {}", &r[..r.len().min(200)]);
            // The same message as an older version made it (parts of 2200 bytes) still opens.
            let old = codes_of(&sealed, MAX_PART_BYTES).unwrap().join("\n");
            let r = api2::call("msg.open", &format!("{{\"text\":{},\"password\":0}}", escape(&old)), &[pw.clone()], &[], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "old parts: {}", &r[..r.len().min(200)]);
        }

        // Past 99 codes: refused.
        let huge: Vec<u8> = (0..200_000).map(|_| b"abcdefghijklmnopqrstuvwxyz0123456789"[(rnd() % 36) as usize]).collect();
        let r = api2::call("msg.seal", "{\"text\":0,\"password\":1}", &[Secret::from_slice(&huge), pw], &[], &mut |_, _| true);
        assert!(r.contains("too_long"), "{}", &r[..r.len().min(200)]);
    }

    #[test]
    fn a_usb_stick_encrypted_in_place_keeps_its_files() {
        use qscrypt_core::disk::MemDisk;
        use qscrypt_core::fs::FsChoice;
        use qscrypt_core::usb::DriveInfo;
        let size = 24u64 << 20;
        let (start, part) = (1u64 << 20, 23u64 << 20);
        let mut mem = MemDisk::new(size as usize);
        for (off, bytes) in FsChoice::Fat.plan(part, "STICK", 7).unwrap().patches {
            let o = (start + off) as usize;
            mem.data[o..o + bytes.len()].copy_from_slice(&bytes);
        }
        let info = DriveInfo { vendor: "T".into(), product: "Stick".into(), revision: "1".into(), block_size: 512, blocks: size / 512, write_protected: false, removable: true };
        api2::usb().lock().unwrap().insert(9002, api2::Usb { disk: Arc::new(Mutex::new(Box::new(mem))), info });
        let src = format!(r#""src":{{"usb":9002,"start":{start},"size":{part}}}"#);
        // A file on the plain stick.
        let r = api2::call("volume.openPlain", &format!("{{{src}}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let h = handle(&r);
        let photo = pattern(700_000, 3);
        put(h, "/photo.jpg", &photo);
        api::close_volume(h);
        // Can be encrypted in place; begin; run (paused once, then to the end).
        let r = api2::call("inplace.probe", &format!("{{{src}}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"possible\":true"), "{r}");
        let pw = Secret::from_slice(b"stick pw");
        let r = api2::call("inplace.begin", &format!("{{{src},\"password\":0}}"), &[pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let mut n = 0;
        let r = api2::call("inplace.run", &format!("{{{src},\"password\":0}}"), &[pw.clone()], &[], &mut |_, _| { n += 1; n < 5 });
        assert!(r.contains("\"finished\":false"), "{r}");
        let r = api2::call("inplace.probe", &format!("{{{src}}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"why\":\"running\""), "{r}");
        let r = api2::call("inplace.run", &format!("{{{src},\"password\":0}}"), &[pw.clone()], &[], &mut |_, _| true);
        assert!(r.contains("\"finished\":true"), "{r}");
        // Plain, it is now unreadable; as a container, the file is there.
        let r = api2::call("volume.openPlain", &format!("{{{src}}}"), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":false"), "{r}");
        let isrc = format!(r#""src":{{"usb":9002,"start":{start},"size":{part},"inplace":true}}"#);
        let r = api2::call("volume.open", &format!("{{{isrc},\"password\":0}}"), &[Secret::from_slice(b"wrong")], &[], &mut |_, _| true);
        assert!(r.contains("wrong_password"), "{r}");
        let r = api2::call("volume.open", &format!("{{{isrc},\"password\":0}}"), &[pw], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true") && r.contains("QsCrypt"), "{r}");
        let h = handle(&r);
        assert_eq!(get(h, "/photo.jpg"), photo);
        put(h, "/new.txt", b"added after");
        assert_eq!(get(h, "/new.txt"), b"added after");
        api::close_volume(h);
        api2::usb().lock().unwrap().remove(&9002);
    }

    #[test]
    fn the_owner_seal_shows_changes_by_others() {
        let pc = tmp("sealed.qsv");
        let owner = api2::call_bytes("id.generate", "{\"name\":\"O\"}", &[], &[]).unwrap();
        let other = api2::call_bytes("id.generate", "{\"name\":\"X\"}", &[], &[]).unwrap();
        let r = api2::call("id.public", "{\"identity\":0}", &[Secret::from_slice(&owner)], &[], &mut |_, _| true);
        let sign_key = field(&r, "signKey").to_string();
        let pw = Secret::from_slice(b"pw");
        let f = File::options().read(true).write(true).create(true).truncate(true).open(&pc).unwrap();
        let r = api2::call("volume.create", &format!("{{\"src\":{{\"fd\":0}},\"format\":\"qscrypt\",\"size\":{},\"password\":0,\"fs\":\"fat\",\"quick\":true,\"policy\":{{\"owner\":\"{sign_key}\"}}}}", 4 << 20), &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let verify = || {
            let f = File::open(&pc).unwrap();
            api2::call("qvol.verify", "{\"src\":{\"fd\":0}}", &[], &[f.as_raw_fd()], &mut |_, _| true)
        };
        let seal = |id: &[u8]| {
            let f = File::options().read(true).write(true).open(&pc).unwrap();
            api2::call("qvol.seal", "{\"src\":{\"fd\":0},\"identity\":0}", &[Secret::from_slice(id)], &[f.as_raw_fd()], &mut |_, _| true)
        };
        assert!(verify().contains("\"sealed\":false"));
        assert!(seal(&owner).contains("\"ok\":true"));
        assert!(verify().contains("\"intact\":true"), "{}", verify());
        // Someone else cannot seal it.
        assert!(seal(&other).contains("\"ok\":false"));
        // A change by anyone: seen, until the owner seals again.
        let f = File::options().read(true).write(true).open(&pc).unwrap();
        let r = api2::call("volume.open", "{\"src\":{\"fd\":0},\"password\":0}", &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        let h = handle(&r);
        put(h, "/changed.txt", b"by a friend");
        api::close_volume(h);
        let v = verify();
        assert!(v.contains("\"intact\":false") && v.contains("\"sameContent\":false"), "{v}");
        assert!(seal(&owner).contains("\"counter\":2"));
        assert!(verify().contains("\"intact\":true"));
        let _ = std::fs::remove_file(pc);
    }

    /// Where the time of an import goes: writing (progress) or the flush after it.
    #[test]
    #[ignore]
    fn import_timing() {
        for fs in ["exfat", "fat", "ntfs"] {
            let (p, h) = volume(&format!("timing-{fs}.hc"), 600, fs);
            let src = tmp(&format!("timing-{fs}.bin"));
            std::fs::write(&src, pattern(200 << 20, 9)).unwrap();
            let f = File::open(&src).unwrap();
            let t0 = std::time::Instant::now();
            let mut at_full = None;
            let mut calls = 0u32;
            let r = api::import_file(h, f.as_raw_fd(), 200 << 20, "/big.bin", false, &mut |d, t| {
                calls += 1;
                if d >= t && at_full.is_none() {
                    at_full = Some(t0.elapsed());
                }
                true
            });
            let total = t0.elapsed();
            assert!(r.contains("\"ok\":true"), "{r}");
            eprintln!("{fs}: progress reached 100% at {:?}, import returned at {:?} ({calls} progress calls)", at_full, total);
            let t1 = std::time::Instant::now();
            let _ = api::list(h, "/");
            eprintln!("{fs}: list after import {:?}", t1.elapsed());
            api::close_volume(h);
            let _ = std::fs::remove_file(p);
            let _ = std::fs::remove_file(src);
        }
    }

    #[test]
    fn qscrypt_containers_with_every_cipher() {
        let pw = Secret::from_slice(b"pw");
        let names = ["AES", "Serpent", "Twofish", "AES-Twofish", "AES-Twofish-Serpent", "Serpent-AES", "Serpent-Twofish-AES", "Twofish-Serpent"];
        for (i, name) in names.iter().enumerate() {
            let ea = i + 1;
            let p = tmp(&format!("cipher{ea}.qsv"));
            let f = File::options().read(true).write(true).create(true).truncate(true).open(&p).unwrap();
            let kdf = if ea == 2 { "strong" } else { "normal" };
            let r = api2::call("volume.create", &format!("{{\"src\":{{\"fd\":0}},\"format\":\"qscrypt\",\"size\":{},\"password\":0,\"fs\":\"fat\",\"quick\":true,\"ea\":{ea},\"kdf\":\"{kdf}\"}}", 4 << 20), &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
            assert!(r.contains(&format!("\"ea\":\"{name}\"")), "{r}");
            // The original cipher leaves no trace in the header (older versions open it).
            let head = std::fs::read(&p).unwrap();
            let h = qscrypt_core::qsc2::read_header(&mut &head[..]).unwrap();
            assert_eq!(h.policy.cipher, if ea == 5 { None } else { Some(ea as u8) });
            let f = File::options().read(true).write(true).open(&p).unwrap();
            let r = api2::call("volume.open", "{\"src\":{\"fd\":0},\"password\":0}", &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "{r}");
            let hd = handle(&r);
            assert!(api::volume_info(hd).contains(&format!("\"ea\":\"{name}\"")), "{}", api::volume_info(hd));
            let data = pattern(300_000, ea as u8);
            put(hd, "/x.bin", &data);
            api::close_volume(hd);
            let f = File::options().read(true).write(true).open(&p).unwrap();
            let r = api2::call("volume.open", "{\"src\":{\"fd\":0},\"password\":0}", &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
            let hd = handle(&r);
            assert_eq!(get(hd, "/x.bin"), data, "{name}");
            api::close_volume(hd);
            let _ = std::fs::remove_file(p);
        }
    }

    /// The calls the Android app makes, in its order, on a QsCrypt container
    /// made as the PC makes it and as the phone makes it: sniff (on the same
    /// descriptor), probe, inspect, then open with every argument it sends.
    #[test]
    fn a_container_opens_the_way_the_phone_opens_it() {
        let pw_text = "كلمة-سر 123 Aa!";
        let ctx = r#""context":{"now":1765800000,"maxSeen":1765800000,"online":false}"#;
        let made = [
            // As the phone makes it (NewScreens.kt).
            r#"{"format":"qscrypt","size":16777216,"fs":"fat","label":"x","quick":true,"password":0,"recovery":false,"recipients":[],"policy":{},"ea":5,"kdf":"normal","src":{"fd":0}}"#,
            // As the PC makes it, another cipher and a stronger key derivation.
            r#"{"format":"qscrypt","size":16777216,"fs":"fat","label":"x","quick":true,"password":0,"recovery":true,"recipients":[],"policy":{"padding":true},"ea":1,"kdf":"strong","src":{"fd":0}}"#,
        ];
        for (k, args) in made.iter().enumerate() {
            let path = tmp(&format!("phone-open-{k}.qsv"));
            let f = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
            let r = api2::call("volume.create", args, &[Secret::from_slice(pw_text.as_bytes())], &[f.as_raw_fd()], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "create {k}: {r}");
            drop(f);
            // srcFile: sniff, then the same descriptor for the call.
            let f = File::open(&path).unwrap();
            let sn = api::sniff(f.as_raw_fd());
            assert!(sn.contains("\"container\""), "{sn}");
            let r = api2::call("volume.probe", r#"{"src":{"fd":0}}"#, &[], &[f.as_raw_fd()], &mut |_, _| true);
            assert!(r.contains("\"kind\":\"qscrypt\""), "probe {k}: {r}");
            let f = File::open(&path).unwrap();
            let r = api2::call("qsc.inspect", r#"{"in":0}"#, &[], &[f.as_raw_fd()], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "inspect {k}: {r}");
            let f = File::options().read(true).write(true).open(&path).unwrap();
            let _ = api::sniff(f.as_raw_fd());
            let open = format!(r#"{{"src":{{"fd":0}},"readOnly":false,"tz":120,"format":"auto","pim":0,"prf":0,"useBackup":false,"protectHidden":false,"hiddenPim":0,"unlock":"password","password":0,{ctx}}}"#);
            let r = api2::call("volume.open", &open, &[Secret::from_slice(pw_text.as_bytes())], &[f.as_raw_fd()], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "open {k}: {r}");
            api::close_volume(handle(&r));
            // And a wrong one is refused as such.
            let r = api2::call("volume.open", &open, &[Secret::from_slice(b"nope")], &[f.as_raw_fd()], &mut |_, _| true);
            assert!(r.contains("wrong_password"), "{r}");
            let _ = std::fs::remove_file(path);
        }
    }

    /// A password made on a PC left on the Arabic keyboard ("ضصثقفغ" for the
    /// keys "qwerty"), typed on a phone's US keyboard, with Arabic-Indic digits.
    #[test]
    fn a_password_from_the_other_keyboard_still_opens() {
        let path = tmp("retyped.qsv");
        let made = "ضصثقفغ2026";
        let f = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        let r = api2::call("volume.create", r#"{"format":"qscrypt","size":16777216,"fs":"fat","label":"x","quick":true,"password":0,"src":{"fd":0}}"#, &[Secret::from_slice(made.as_bytes())], &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let open = |pw: &str| api2::call("volume.open", r#"{"src":{"fd":0},"format":"auto","unlock":"password","password":0}"#, &[Secret::from_slice(pw.as_bytes())], &[f.as_raw_fd()], &mut |_, _| true);
        for (typed, retyped) in [(made, false), ("qwerty2026", true), ("ضصثقفغ٢٠٢٦", true), ("qwerty٢٠٢٦", true)] {
            let r = open(typed);
            assert!(r.contains("\"ok\":true"), "{typed}: {r}");
            assert_eq!(r.contains("\"retyped\":true"), retyped, "{typed}: {r}");
            api::close_volume(handle(&r));
        }
        assert!(open("qwerty2025").contains("wrong_password"));
        let _ = std::fs::remove_file(path);
    }

    /// A gallery app may hand over a picture as a pipe: no size, no seeking.
    #[test]
    fn a_container_made_inside_a_piped_picture() {
        let po = tmp("piped-out.jpg");
        let picture: Vec<u8> = (0..50_000u32).map(|i| (i * 7) as u8).collect();
        let (rd, mut wr) = std::io::pipe().unwrap();
        let feed = picture.clone();
        let writer = std::thread::spawn(move || {
            use std::io::Write as _;
            wr.write_all(&feed).unwrap();
        });
        let out = File::options().read(true).write(true).create(true).truncate(true).open(&po).unwrap();
        let pw = Secret::from_slice(b"pw");
        let r = api2::call(
            "volume.create",
            r#"{"src":{"fd":0},"cover":1,"format":"qscrypt","size":4194304,"password":0,"fs":"fat","quick":true}"#,
            &[pw.clone()],
            &[out.as_raw_fd(), rd.as_raw_fd()],
            &mut |_, _| true,
        );
        writer.join().unwrap();
        assert!(r.contains("\"ok\":true") && r.contains("\"start\":53248"), "{r}");
        let bytes = std::fs::read(&po).unwrap();
        assert_eq!(&bytes[..picture.len()], &picture[..]);
        let mut f = File::open(&po).unwrap();
        assert_eq!(carried(&mut f), Some((53248, 4 << 20)));
        let _ = std::fs::remove_file(po);
    }

    /// Offline only, destroy if opened online: the app's own first opening,
    /// right after making it, only refuses ("noDestroy"); a later one destroys.
    #[test]
    fn the_first_opening_after_making_never_destroys() {
        let path = tmp("offline-only.qsv");
        let pw = Secret::from_slice(b"pw");
        let f = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        let r = api2::call("volume.create", r#"{"format":"qscrypt","size":16777216,"fs":"fat","quick":true,"password":0,"policy":{"offlineOnly":"destroy"},"src":{"fd":0}}"#, &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let online = r#""context":{"online":true}"#;
        let r = api2::call("volume.open", &format!(r#"{{"src":{{"fd":0}},"format":"auto","unlock":"password","password":0,"noDestroy":true,{online}}}"#), &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"code\":\"policy\"") && r.contains("\"action\":\"refuse\""), "{r}");
        // Still whole: offline, it opens.
        let r = api2::call("volume.open", r#"{"src":{"fd":0},"format":"auto","unlock":"password","password":0,"context":{"online":false}}"#, &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        api::close_volume(handle(&r));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_container_made_inside_a_video() {
        let (pv, po) = (tmp("made-cover.mp4"), tmp("made-out.mp4"));
        let pw = Secret::from_slice(b"pw");
        let video: Vec<u8> = (0..70_001u32).map(|i| (i * 13) as u8).collect();
        std::fs::write(&pv, &video).unwrap();
        let (cover, out) = (File::open(&pv).unwrap(), File::options().read(true).write(true).create(true).truncate(true).open(&po).unwrap());
        let r = api2::call(
            "volume.create",
            &format!("{{\"src\":{{\"fd\":0}},\"cover\":1,\"format\":\"qscrypt\",\"size\":{},\"password\":0,\"fs\":\"fat\",\"quick\":true}}", 4 << 20),
            &[pw.clone()],
            &[out.as_raw_fd(), cover.as_raw_fd()],
            &mut |_, _| true,
        );
        assert!(r.contains("\"ok\":true") && r.contains("\"start\":73728") && r.contains(&format!("\"containerSize\":{}", 4 << 20)), "{r}");
        // The video is still the video, the container sits after it and is found.
        let bytes = std::fs::read(&po).unwrap();
        assert_eq!(&bytes[..video.len()], &video[..]);
        assert_eq!(bytes.len() as u64, 73728 + (4 << 20) + CARRY_TRAILER);
        let mut f = File::open(&po).unwrap();
        assert_eq!(carried(&mut f), Some((73728, 4 << 20)));
        assert!(api::sniff(File::open(&po).unwrap().as_raw_fd()).contains("\"carrier\""));
        // It opens in place, takes a file, and keeps it.
        let src = format!("\"src\":{{\"fd\":0,\"start\":73728,\"size\":{}}}", 4 << 20);
        let f = File::options().read(true).write(true).open(&po).unwrap();
        let r = api2::call("volume.open", &format!("{{{src},\"password\":0}}"), &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let h = handle(&r);
        let data = pattern(200_000, 9);
        put(h, "/in-the-video.bin", &data);
        api::close_volume(h);
        let f = File::options().read(true).write(true).open(&po).unwrap();
        let r = api2::call("volume.open", &format!("{{{src},\"password\":0}}"), &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        let h = handle(&r);
        assert_eq!(get(h, "/in-the-video.bin"), data);
        api::close_volume(h);
        assert_eq!(&std::fs::read(&po).unwrap()[..video.len()], &video[..]);
        // A file that already carries one is refused as a cover.
        let (again, out2) = (File::open(&po).unwrap(), File::options().read(true).write(true).create(true).truncate(true).open(tmp("made-out2.mp4")).unwrap());
        let r = api2::call(
            "volume.create",
            &format!("{{\"src\":{{\"fd\":0}},\"cover\":1,\"format\":\"qscrypt\",\"size\":{},\"password\":0,\"fs\":\"fat\",\"quick\":true}}", 4 << 20),
            &[pw],
            &[out2.as_raw_fd(), again.as_raw_fd()],
            &mut |_, _| true,
        );
        assert!(r.contains("\"ok\":false"), "{r}");
        let _ = (std::fs::remove_file(pv), std::fs::remove_file(po));
    }

    #[test]
    fn a_container_carried_by_a_video() {
        let (pc, pv, po, pu) = (tmp("box.qsv"), tmp("clip.mp4"), tmp("clip2.mp4"), tmp("back.qsv"));
        let pw = Secret::from_slice(b"pw");
        let f = File::options().read(true).write(true).create(true).truncate(true).open(&pc).unwrap();
        let r = api2::call("volume.create", &format!("{{\"src\":{{\"fd\":0}},\"format\":\"qscrypt\",\"size\":{},\"password\":0,\"fs\":\"fat\",\"quick\":true}}", 4 << 20), &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let video: Vec<u8> = (0..100_003u32).map(|i| (i * 7) as u8).collect();
        std::fs::write(&pv, &video).unwrap();
        let (cover, inp) = (File::open(&pv).unwrap(), File::open(&pc).unwrap());
        let out = File::options().read(true).write(true).create(true).truncate(true).open(&po).unwrap();
        let r = api2::call("disguise.carry", "{\"cover\":0,\"in\":1,\"out\":2}", &[], &[cover.as_raw_fd(), inp.as_raw_fd(), out.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let start: u64 = field(&r, "start").parse().unwrap();
        let size: u64 = field(&r, "size").parse().unwrap();
        assert_eq!(start, 102_400);
        // The video bytes are untouched at the start.
        assert!(std::fs::read(&po).unwrap().starts_with(&video));
        // Recognised whatever its name.
        let s = api::sniff(File::open(&po).unwrap().as_raw_fd());
        assert!(s.contains("\"kind\":\"carrier\""), "{s}");
        // Opened in place, written to, closed.
        let f = File::options().read(true).write(true).open(&po).unwrap();
        let r = api2::call("volume.open", &format!("{{\"src\":{{\"fd\":0,\"start\":{start},\"size\":{size}}},\"password\":0}}"), &[pw.clone()], &[f.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let h = handle(&r);
        put(h, "/secret.txt", b"inside the video");
        api::close_volume(h);
        assert!(std::fs::read(&po).unwrap().starts_with(&video));
        // Taken back out: the same container, with the new file.
        let (inp, out) = (File::open(&po).unwrap(), File::options().read(true).write(true).create(true).truncate(true).open(&pu).unwrap());
        let r = api2::call("disguise.uncarry", "{\"in\":0,\"out\":1}", &[], &[inp.as_raw_fd(), out.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let f = File::options().read(true).write(true).open(&pu).unwrap();
        let r = api2::call("volume.open", "{\"src\":{\"fd\":0},\"password\":0}", &[pw], &[f.as_raw_fd()], &mut |_, _| true);
        let h = handle(&r);
        assert_eq!(get(h, "/secret.txt"), b"inside the video");
        api::close_volume(h);
        for p in [pc, pv, po, pu] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn a_message_inside_a_pdf() {
        let pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\nxref\n0 1\n0000000000 65535 f \ntrailer<<>>\nstartxref\n17\n%%EOF\n".to_vec();
        let (pin, pout) = (tmp("c.pdf"), tmp("o.pdf"));
        std::fs::write(&pin, &pdf).unwrap();
        let pw = Secret::from_slice(b"pw");
        let r = api2::call("msg.seal", "{\"text\":0,\"password\":1}", &[Secret::from_slice("رسالة في PDF".as_bytes()), pw.clone()], &[], &mut |_, _| true);
        let code = field(&r, "text").to_string();
        let fin = File::open(&pin).unwrap();
        let fout = File::options().read(true).write(true).create(true).truncate(true).open(&pout).unwrap();
        let r = api2::call("msg.hidePdf", &format!("{{\"cover\":0,\"out\":1,\"text\":{}}}", escape(&code)), &[], &[fin.as_raw_fd(), fout.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let got = std::fs::read(&pout).unwrap();
        assert!(got.starts_with(&pdf) && got.ends_with(b"startxref\n17\n%%EOF\n"));
        let fin = File::open(&pout).unwrap();
        let r = api2::call("msg.findPdf", "{\"in\":0}", &[], &[fin.as_raw_fd()], &mut |_, _| true);
        assert_eq!(field(&r, "count"), "1", "{r}");
        let found = field(&r, "text").to_string();
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"password\":0}}", escape(&found)), &[pw], &[], &mut |_, _| true);
        assert!(r.contains("رسالة في PDF"), "{r}");
        // Not a PDF: refused.
        let fin = File::open(&pout).unwrap();
        let r = api2::call("msg.hidePdf", "{\"cover\":0,\"out\":0,\"text\":\"hello\"}", &[], &[fin.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":false"), "{r}");
        let _ = std::fs::remove_file(pin);
        let _ = std::fs::remove_file(pout);
    }

    #[test]
    fn adding_a_friend_or_a_device_with_a_card() {
        for kind in ["friend", "link"] {
            // The PC shows its card.
            let r = api2::call("card.new", &format!("{{\"kind\":\"{kind}\",\"name\":\"حاسوب ساجد\"}}"), &[], &[], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "{r}");
            let text = field(&r, "text").to_string();
            let number = field(&r, "number").to_string();
            let shown = field(&r, "display").to_string();
            assert!(text.starts_with(card::PREFIX) && text.len() < 90, "{text}");
            assert_eq!((number.len(), shown.len()), (12, 14));
            // The phone scans it (or types the digits, in Arabic digits).
            let r = api2::call("card.read", &format!("{{\"text\":{},\"kind\":\"{kind}\"}}", escape(&text)), &[], &[], &mut |_, _| true);
            assert!(r.contains("\"name\":\"حاسوب ساجد\"") && r.contains(&number), "{r}");
            let arabic: String = shown.chars().map(|ch| if ch.is_ascii_digit() { char::from_u32(0x0660 + (ch as u32 - 48)).unwrap() } else { ch }).collect();
            let r = api2::call("card.read", &format!("{{\"text\":{}}}", escape(&arabic)), &[], &[], &mut |_, _| true);
            assert!(r.contains(&format!("\"kind\":\"{kind}\"")) && r.contains(&number), "{r}");
            // A card of the other kind is named, not taken.
            let other = if kind == "friend" { "link" } else { "friend" };
            let r = api2::call("card.read", &format!("{{\"text\":{},\"kind\":\"{other}\"}}", escape(&text)), &[], &[], &mut |_, _| true);
            assert!(r.contains("wrong_kind") && r.contains(&format!("\"kind\":\"{kind}\"")), "{r}");
            let r = api2::call("card.read", "{\"text\":\"1234 5678\"}", &[], &[], &mut |_, _| true);
            assert!(r.contains("bad_length"), "{r}");
            // Its reply, typed on the PC.
            let args = format!("{{\"kind\":\"{kind}\",\"number\":\"{number}\"}}");
            let r = api2::call("card.reply", &args, &[], &[], &mut |_, _| true);
            let reply = field(&r, "display").to_string();
            assert_eq!(reply.len(), 14, "{r}");
            let with = |typed: &str| format!("{{\"kind\":\"{kind}\",\"number\":\"{number}\",\"reply\":{}}}", escape(typed));
            assert!(api2::call("card.check", &with(&reply), &[], &[], &mut |_, _| true).contains("\"ok\":true"));
            let mut wrong = reply.clone().into_bytes();
            wrong[0] = if wrong[0] == b'9' { b'0' } else { wrong[0] + 1 };
            let wrong = String::from_utf8(wrong).unwrap();
            assert!(api2::call("card.check", &with(&wrong), &[], &[], &mut |_, _| true).contains("bad_reply"));
            assert!(api2::call_bytes("card.key", &with(&wrong), &[], &[]).is_none());
            let on_phone = api2::call_bytes("card.key", &with(&reply), &[], &[]).unwrap();
            let on_pc = api2::call_bytes("card.key", &with(&reply.replace(' ', "-")), &[], &[]).unwrap();
            assert_eq!(on_phone.len(), 32);
            assert_eq!(on_phone, on_pc);
            // What one seals with that key, the other opens.
            let msg = Secret::from_slice("من الجوال".as_bytes());
            let r = api2::call("msg.seal", "{\"text\":0,\"shared\":[1]}", &[msg, Secret::from_slice(&on_phone)], &[], &mut |_, _| true);
            let sealed = field(&r, "text").to_string();
            let r = api2::call("msg.open", &format!("{{\"text\":{},\"unlock\":\"identity\",\"shared\":[0]}}", escape(&sealed)), &[Secret::from_slice(&on_pc)], &[], &mut |_, _| true);
            assert!(r.contains("\"ok\":true"), "{r}");
        }
    }

    #[test]
    fn adding_a_friend_with_a_short_code() {
        let laptop = api2::call_bytes("id.generate", "{\"name\":\"Laptop\"}", &[], &[]).unwrap();
        let phone = api2::call_bytes("id.generate", "{\"name\":\"Phone\"}", &[], &[]).unwrap();
        // The laptop shows its offer.
        let laptop_own = field(&api2::call("id.public", "{\"identity\":0}", &[Secret::from_slice(&laptop)], &[], &mut |_, _| true), "card").to_string();
        let r = api2::call("pair.offer", &format!("{{\"card\":{},\"identity\":0}}", escape(&laptop_own)), &[Secret::from_slice(&phone)], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":false"), "another device's card is refused: {r}");
        let r = api2::call("pair.offer", &format!("{{\"card\":{},\"identity\":0}}", escape(&laptop_own)), &[Secret::from_slice(&laptop)], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let offer = field(&r, "text").to_string();
        assert!(offer.starts_with(pair::OFFER_PREFIX));
        eprintln!("pairing QR code: {} characters", offer.len());
        // The phone reads it: the laptop's card, and a code for the laptop.
        let r = api2::call("pair.accept", &format!("{{\"offer\":{}}}", escape(&offer)), &[], &[], &mut |_, _| true);
        assert!(r.contains("\"name\":\"Laptop\"") && r.contains("\"card\":\"QSID1:"), "{r}");
        let code = field(&r, "code").to_string();
        assert_eq!(code.len(), 9, "{r}");
        let laptop_card = field(&r, "card").to_string();
        let key_args = format!("{{\"offer\":{},\"code\":0}}", escape(&offer));
        let on_phone = api2::call_bytes("pair.key", &key_args, &[Secret::from_slice(code.as_bytes())], &[]).unwrap();
        assert_eq!(on_phone.len(), 32);
        // Typed on the laptop, in lower case without the dash: the same key.
        let typed = code.to_lowercase().replace('-', "");
        let r = api2::call("pair.check", &key_args, &[Secret::from_slice(typed.as_bytes())], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let on_laptop = api2::call_bytes("pair.key", &key_args, &[Secret::from_slice(typed.as_bytes())], &[]).unwrap();
        assert_eq!(on_phone, on_laptop);
        // A typo is caught before the slow key.
        let mut wrong = code.clone().into_bytes();
        wrong[0] = if wrong[0] == b'A' { b'B' } else { b'A' };
        let r = api2::call("pair.check", &key_args, &[Secret::from_slice(&wrong)], &[], &mut |_, _| true);
        assert!(r.contains("bad_code"), "{r}");
        assert!(api2::call_bytes("pair.key", &key_args, &[Secret::from_slice(&wrong)], &[]).is_none());

        // Laptop to phone, with the shared key only (76 bytes in the QR code, not 1196).
        let text = Secret::from_slice("من الحاسوب".as_bytes());
        let r = api2::call("msg.seal", "{\"text\":0,\"shared\":[1],\"sign\":true,\"identity\":2}", &[text.clone(), Secret::from_slice(&on_laptop), Secret::from_slice(&laptop)], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        let sealed = field(&r, "text").to_string();
        eprintln!("message for a paired contact: {} bytes", field(&r, "bytes"));
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"unlock\":\"identity\",\"identity\":0,\"shared\":[1,2]}}", escape(&sealed)), &[Secret::from_slice(&phone), Secret::from_slice(&[7u8; 32]), Secret::from_slice(&on_phone)], &[], &mut |_, _| true);
        assert!(r.contains("من الحاسوب") && r.contains("\"signatureValid\":true") && r.contains("\"shared\":1"), "{r}");
        // Without an identity of its own, the shared key alone opens it.
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"unlock\":\"identity\",\"shared\":[0]}}", escape(&sealed)), &[Secret::from_slice(&on_phone)], &[], &mut |_, _| true);
        assert!(r.contains("من الحاسوب"), "{r}");
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"unlock\":\"identity\",\"identity\":0}}", escape(&sealed)), &[Secret::from_slice(&phone)], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":false"), "{r}");
        // Phone to laptop: the card that came in the offer.
        let r = api2::call("msg.seal", &format!("{{\"text\":0,\"recipients\":[{}]}}", escape(&laptop_card)), &[text.clone()], &[], &mut |_, _| true);
        let sealed = field(&r, "text").to_string();
        let r = api2::call("msg.open", &format!("{{\"text\":{},\"unlock\":\"identity\",\"identity\":0}}", escape(&sealed)), &[Secret::from_slice(&laptop)], &[], &mut |_, _| true);
        assert!(r.contains("من الحاسوب"), "{r}");
    }

    #[test]
    fn pictures_carry_files() {
        // A real (tiny) PNG made by hand: signature, IHDR, IDAT, IEND.
        let png = {
            let mut p = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
            for (ty, data) in [(&b"IHDR"[..], &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0][..]), (&b"IDAT"[..], &[0x78, 0x9C, 0x63, 0, 0, 0, 1, 0, 1][..]), (&b"IEND"[..], &[][..])] {
                p.extend_from_slice(&(data.len() as u32).to_be_bytes());
                p.extend_from_slice(ty);
                p.extend_from_slice(data);
                p.extend_from_slice(&[0, 0, 0, 0]);
            }
            p
        };
        let (cover, plain, out, back) = (tmp("cover.png"), tmp("plain.bin"), tmp("out.png"), tmp("back.bin"));
        std::fs::write(&cover, &png).unwrap();
        let data = pattern(2_500_000, 9);
        std::fs::write(&plain, &data).unwrap();
        let (fc, fp, fo) = (File::open(&cover).unwrap(), File::open(&plain).unwrap(), File::create(&out).unwrap());
        let pw = Secret::from_slice(b"picture pw");
        let r = api2::call("disguise.wrap", "{\"cover\":0,\"in\":1,\"out\":2,\"password\":0}", &[pw.clone()], &[fc.as_raw_fd(), fp.as_raw_fd(), fo.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"kind\":\"png\""), "{r}");
        let wrapped = std::fs::read(&out).unwrap();
        assert_eq!(&wrapped[..png.len()], &png[..]);
        let fo = File::open(&out).unwrap();
        let r = api2::call("disguise.probe", "{\"in\":0}", &[], &[fo.as_raw_fd()], &mut |_, _| true);
        assert_eq!(field(&r, "end"), png.len().to_string(), "{r}");
        let (fo, fb) = (File::open(&out).unwrap(), File::create(&back).unwrap());
        let r = api2::call("disguise.unwrap", "{\"in\":0,\"out\":1,\"password\":0}", &[pw], &[fo.as_raw_fd(), fb.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("\"ok\":true"), "{r}");
        assert_eq!(std::fs::read(&back).unwrap(), data);
        let (fo, fb) = (File::open(&out).unwrap(), File::create(&back).unwrap());
        let r = api2::call("disguise.unwrap", "{\"in\":0,\"out\":1,\"password\":0}", &[Secret::from_slice(b"nope")], &[fo.as_raw_fd(), fb.as_raw_fd()], &mut |_, _| true);
        assert!(r.contains("wrong_password"), "{r}");
        for p in [cover, plain, out, back] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn bench_reports_every_cipher() {
        let r = api2::call("bench.run", "{}", &[], &[], &mut |_, _| true);
        assert!(r.contains("\"ok\":true") && r.contains("Serpent-Twofish-AES") && r.contains("pbkdf2Ms"), "{r}");
        eprintln!("{r}");
    }
}


// ------------------------------------------------------------ linking the phone and the PC

fn device_json(p: &PublicIdentity) -> Obj {
    Obj::new().str("name", &p.name).str("safety", &p.safety_number(backend())).str("fingerprint", &hex_str(&p.fingerprint(backend())))
}

fn hex_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn group_json(g: &link::Group) -> Obj {
    let keys = g.devices.iter().map(|d| format!("\"{}\"", hex_str(&d.ed25519)));
    Obj::new()
        .str("group", &g.card())
        .str("name", &g.name)
        .str("safety", &g.safety_number(backend()))
        .str("fingerprint", &hex_str(&g.fingerprint(backend())))
        .uint("devices", g.devices.len() as u64)
        .raw("signKeys", &format!("[{}]", keys.collect::<Vec<_>>().join(",")))
}

/// Device A (the PC): its first linking QR code.
fn link_offer(c: &Call) -> Result<String> {
    let me = api2::identity(c)?;
    let offer = link::Offer::new(backend(), &me)?;
    Ok(Obj::new().bool("ok", true).str("qr", &offer.text()).end())
}

/// Device B (the phone) reads A's code: its answer QR and the 6-digit code.
fn link_answer(c: &Call) -> Result<String> {
    let me = api2::identity(c)?;
    let offer = link::Offer::parse(c.args.get("offer").str_or(""))?;
    let (answer, code, _) = link::Answer::new(backend(), &me, &offer)?;
    Ok(Obj::new().bool("ok", true).str("qr", &answer.text()).str("code", &code).raw("device", &device_json(&offer.device).end()).end())
}

/// Device A reads B's answer: the 6-digit code to compare.
fn link_accept(c: &Call) -> Result<String> {
    let me = api2::identity(c)?;
    let offer = link::Offer::parse(c.args.get("offer").str_or(""))?;
    let answer = link::Answer::parse(c.args.get("answer").str_or(""))?;
    let (code, _) = link::accept(backend(), &me, &offer, &answer)?;
    Ok(Obj::new().bool("ok", true).str("code", &code).raw("device", &device_json(&answer.device).end()).end())
}

/// Device A, after the user saw the same code on both screens: the group
/// card, and the last QR code for device B.
fn link_confirm(c: &Call) -> Result<String> {
    let me = api2::identity(c)?;
    let offer = link::Offer::parse(c.args.get("offer").str_or(""))?;
    let answer = link::Answer::parse(c.args.get("answer").str_or(""))?;
    let (_, group) = link::accept(backend(), &me, &offer, &answer)?;
    let (group, final_qr) = link::confirm(backend(), &me, group)?;
    Ok(group_json(&group).bool("ok", true).str("qr", &final_qr).end())
}

/// Device B reads A's last code: the same group card.
fn link_complete(c: &Call) -> Result<String> {
    let me = api2::identity(c)?;
    let offer = link::Offer::parse(c.args.get("offer").str_or(""))?;
    let (_, _, group) = link::Answer::new(backend(), &me, &offer)?;
    let group = link::complete(backend(), &offer, group, c.args.get("final").str_or(""))?;
    Ok(group_json(&group).bool("ok", true).end())
}
