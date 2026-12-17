//! The `qs` scheme (`http://qs.localhost/...` inside WebView2): how the UI
//! reaches what does not fit the IPC.
//!
//! - `GET /<token>/font/<name>`: the unlocked fonts, from memory.
//! - `GET /<token>/v/<handle>/<path>`: a file of an open vault, streamed with
//!   range requests, so pictures, video, audio and PDF play straight from the
//!   vault and no unencrypted copy is ever written.
//! - `POST /<token>/call`: an engine call whose last blob is the body (a
//!   camera photo for `fs.put`).
//! - `POST /<token>/write`: bytes to a file of this computer (a QR picture).
//! - `POST /<token>/stego-hide`, `/stego-reveal`: data in a picture's pixels.
//!
//! The token is random per run and only the UI knows it. Nothing here goes
//! near a network: the scheme is answered inside this process.

use crate::files::percent_decode;
use std::sync::OnceLock;
use tauri::http::{Request, Response};
use tauri::AppHandle;

static TOKEN: OnceLock<String> = OnceLock::new();
static APP: OnceLock<AppHandle> = OnceLock::new();

pub fn init(app: &AppHandle) {
    let t: String = qscrypt_ffi::random_bytes(16).unwrap_or_else(|| vec![7; 16]).iter().map(|b| format!("{b:02x}")).collect();
    let _ = TOKEN.set(t);
    let _ = APP.set(app.clone());
}

pub fn token() -> String {
    TOKEN.get().cloned().unwrap_or_default()
}

type Reply = Response<Vec<u8>>;

fn reply(status: u16, kind: &str, body: Vec<u8>, extra: &[(&str, String)]) -> Reply {
    let mut b = Response::builder()
        .status(status)
        .header("Content-Type", kind)
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("Access-Control-Allow-Origin", "*")
        .header("Access-Control-Allow-Headers", "*")
        .header("Access-Control-Expose-Headers", "Content-Range, Content-Length");
    for (k, v) in extra {
        b = b.header(*k, v.as_str());
    }
    b.body(body).unwrap_or_else(|_| Response::new(Vec::new()))
}

fn text(status: u16, s: &str) -> Reply {
    reply(status, "text/plain; charset=utf-8", s.as_bytes().to_vec(), &[])
}

fn json(s: String) -> Reply {
    reply(200, "application/json", s.into_bytes(), &[])
}

/// Called by the scheme for every request; the work runs off the UI thread.
pub fn handle(request: Request<Vec<u8>>, responder: tauri::UriSchemeResponder) {
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| route(&request))).unwrap_or_else(|_| text(500, "internal error"));
        responder.respond(r);
    });
}

fn route(req: &Request<Vec<u8>>) -> Reply {
    if req.method() == "OPTIONS" {
        return reply(204, "text/plain", Vec::new(), &[("Access-Control-Allow-Methods", "GET, POST, OPTIONS".into())]);
    }
    let path = req.uri().path().trim_start_matches('/').to_string();
    let mut parts = path.splitn(3, '/');
    let token = parts.next().unwrap_or("");
    let kind = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    if token.is_empty() || token != self::token() {
        return text(403, "forbidden");
    }
    match (req.method().as_str(), kind) {
        ("GET", "font") => match crate::fonts::font(&percent_decode(rest)) {
            Some(b) => reply(200, "font/ttf", b, &[]),
            None => text(404, "locked"),
        },
        ("GET", "v") => vault_file(req, rest),
        ("POST", "call") => call(req),
        ("POST", "bytes") => bytes(req),
        ("POST", "write") => write(req),
        ("POST", "stego-hide") => stego_hide(req),
        ("POST", "stego-reveal") => stego_reveal(req),
        _ => text(404, "not found"),
    }
}

fn header(req: &Request<Vec<u8>>, name: &str) -> Option<String> {
    req.headers().get(name).and_then(|v| v.to_str().ok()).map(percent_decode)
}

pub fn mime(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "jfif" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "svg" => "image/svg+xml",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mkv" => "video/x-matroska",
        "avi" => "video/x-msvideo",
        "3gp" => "video/3gpp",
        "mp3" => "audio/mpeg",
        "m4a" | "aac" => "audio/mp4",
        "wav" => "audio/wav",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "txt" | "log" | "md" | "csv" | "ini" | "cfg" | "json" | "xml" | "html" | "htm" | "js" | "css" | "kt" | "rs" | "py" | "java" | "c" | "h" | "cpp" | "sh" | "bat" | "ps1" | "srt" | "vtt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// `bytes=a-b` / `bytes=a-` / `bytes=-n` against a size: (start, end inclusive).
pub fn parse_range(h: &str, size: u64) -> Option<(u64, u64)> {
    let r = h.trim().strip_prefix("bytes=")?;
    let r = r.split(',').next()?.trim();
    let (a, b) = r.split_once('-')?;
    if size == 0 {
        return None;
    }
    let (start, end) = if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        (size.saturating_sub(n), size - 1)
    } else {
        let s: u64 = a.parse().ok()?;
        let e = if b.is_empty() { size - 1 } else { b.parse::<u64>().ok()?.min(size - 1) };
        (s, e)
    };
    (start <= end && start < size).then_some((start, end))
}

const CHUNK: u64 = 4 << 20;

fn read_span(handle: i64, path: &str, start: u64, len: u64) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len as usize);
    let mut off = start;
    while (out.len() as u64) < len {
        let want = (len - out.len() as u64).min(8 << 20) as usize;
        let part = qscrypt_ffi::read_range(handle, path, off, want)?;
        if part.is_empty() {
            break;
        }
        off += part.len() as u64;
        out.extend_from_slice(&part);
    }
    Some(out)
}

fn vault_file(req: &Request<Vec<u8>>, rest: &str) -> Reply {
    let (h, p) = match rest.split_once('/') {
        Some(x) => x,
        None => return text(400, "bad path"),
    };
    let Ok(handle) = h.parse::<i64>() else {
        return text(400, "bad handle");
    };
    let path = percent_decode(p);
    let Some(size) = qscrypt_ffi::file_size(handle, &path) else {
        return text(404, "not found");
    };
    let kind = mime(&path);
    let mut extra: Vec<(&str, String)> = vec![("Accept-Ranges", "bytes".into())];
    if kind == "image/svg+xml" || path.to_ascii_lowercase().ends_with(".html") || path.to_ascii_lowercase().ends_with(".htm") {
        // A picture or page from inside a vault never runs code in the app.
        extra.push(("Content-Security-Policy", "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'".into()));
    }
    if let Some(range) = header(req, "range") {
        let Some((start, end)) = parse_range(&range, size) else {
            extra.push(("Content-Range", format!("bytes */{size}")));
            return reply(416, kind, Vec::new(), &extra);
        };
        let end = end.min(start + CHUNK - 1);
        let Some(body) = read_span(handle, &path, start, end - start + 1) else {
            return text(500, "read failed");
        };
        extra.push(("Content-Range", format!("bytes {}-{}/{}", start, start + body.len() as u64 - 1, size)));
        return reply(206, kind, body, &extra);
    }
    if size > 1 << 30 {
        return text(413, "too large without a range");
    }
    match read_span(handle, &path, 0, size) {
        Some(body) => reply(200, kind, body, &extra),
        None => text(500, "read failed"),
    }
}

#[derive(serde::Deserialize)]
struct CallHead {
    method: String,
    args: String,
    #[serde(default)]
    blobs: Vec<Vec<u8>>,
    #[serde(default)]
    files: Vec<crate::engine::FileSpec>,
    job: Option<u64>,
}

fn call(req: &Request<Vec<u8>>) -> Reply {
    let Some(app) = APP.get() else {
        return text(500, "not ready");
    };
    let Some(head) = header(req, "x-call") else {
        return text(400, "missing x-call");
    };
    let head: CallHead = match serde_json::from_str(&head) {
        Ok(h) => h,
        Err(e) => return text(400, &e.to_string()),
    };
    let mut blobs = head.blobs;
    blobs.push(req.body().clone());
    match crate::engine::run_call(app, &head.method, &head.args, blobs, &head.files, head.job) {
        Ok(s) => json(s),
        Err(e) => json(format!("{{\"ro\":[],\"reply\":{}}}", qscrypt_ffi::err_json("io", &e))),
    }
}

/// An engine call that answers bytes, its last blob the body (a view-only
/// document shown from memory: `doc.view`).
fn bytes(req: &Request<Vec<u8>>) -> Reply {
    let Some(head) = header(req, "x-call") else {
        return text(400, "missing x-call");
    };
    let head: CallHead = match serde_json::from_str(&head) {
        Ok(h) => h,
        Err(e) => return text(400, &e.to_string()),
    };
    let mut blobs: Vec<qscrypt_core::util::Secret> = head.blobs.iter().map(|b| qscrypt_core::util::Secret::from_slice(b)).collect();
    blobs.push(qscrypt_core::util::Secret::from_slice(req.body()));
    let opened = match crate::engine::open_files(&head.files) {
        Ok(o) => o,
        Err(e) => return text(400, &e),
    };
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| qscrypt_ffi::call_bytes(&head.method, &head.args, &blobs, &opened.fds))).ok().flatten();
    reply(200, "application/octet-stream", out.unwrap_or_default(), &[])
}

fn write(req: &Request<Vec<u8>>) -> Reply {
    let Some(path) = header(req, "x-path") else {
        return text(400, "missing x-path");
    };
    let overwrite = header(req, "x-mode").as_deref() == Some("trunc");
    let r = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true);
        if overwrite {
            o.create(true).truncate(true);
        } else {
            o.create_new(true);
        }
        let mut f = o.open(&path)?;
        f.write_all(req.body())?;
        f.sync_all()
    })();
    match r {
        Ok(()) => json("{\"ok\":true}".into()),
        Err(e) => json(qscrypt_ffi::err_json(if e.kind() == std::io::ErrorKind::AlreadyExists { "exists" } else { "io" }, &e.to_string())),
    }
}

fn to_argb(rgba: &[u8]) -> Vec<u32> {
    rgba.chunks_exact(4).map(|p| (p[3] as u32) << 24 | (p[0] as u32) << 16 | (p[1] as u32) << 8 | p[2] as u32).collect()
}

/// Body: u32 little-endian length of the RGBA pixels, the pixels, then the payload.
fn stego_hide(req: &Request<Vec<u8>>) -> Reply {
    let body = req.body();
    if body.len() < 4 {
        return text(400, "short body");
    }
    let n = u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if body.len() < 4 + n || n % 4 != 0 {
        return text(400, "bad body");
    }
    let mut px = to_argb(&body[4..4 + n]);
    let payload = &body[4 + n..];
    let mut pw = header(req, "x-password").unwrap_or_default().into_bytes();
    let r = qscrypt_ffi::stego_hide(&mut px, &pw, payload);
    qscrypt_core::util::wipe(&mut pw);
    match r {
        Ok(()) => {
            let mut out = Vec::with_capacity(px.len() * 4);
            for v in px {
                out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8, (v >> 24) as u8]);
            }
            reply(200, "application/octet-stream", out, &[])
        }
        Err(e) => reply(422, "application/json", qscrypt_ffi::err_json(e.code(), &e.to_string()).into_bytes(), &[]),
    }
}

fn stego_reveal(req: &Request<Vec<u8>>) -> Reply {
    let px = to_argb(req.body());
    let mut pw = header(req, "x-password").unwrap_or_default().into_bytes();
    let r = qscrypt_ffi::stego_reveal(&px, &pw);
    qscrypt_core::util::wipe(&mut pw);
    match r {
        Ok(data) => reply(200, "application/octet-stream", data, &[]),
        Err(_) => text(404, "nothing"),
    }
}
