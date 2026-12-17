// QsCrypt desktop: the bridge to the Rust side, engine calls, Arabic texts,
// formatting, persistence, jobs, dialogs. Every screen imports from here.

import { reactive, markRaw } from './vendor/vue.esm-browser.prod.js';

const T = window.__TAURI__;

export const invoke = (cmd, args = {}) => T.core.invoke(cmd, args);
export const on = (event, fn) => T.event.listen(event, (e) => fn(e.payload));
export const appWindow = () => T.window.getCurrentWindow();
export const webview = () => T.webviewWindow.getCurrentWebviewWindow();

// ------------------------------------------------------------------ global state

export const S = reactive({
  info: null, // app_info
  screen: 'boot', // boot | splash | activation | locksetup | lock | main | calc
  tab: 'home', // home | drives | contacts | tools | settings
  stack: [], // sub-views over the tab: { name, props, key }
  sessions: [], // open vaults
  jobs: [],
  toasts: [],
  dialogs: [],
  profile: 'main', // 'decoy' after the duress code
  global: {}, // settings shared by both profiles (lock, disguise, protection)
  prefs: {}, // settings of the current profile
  containers: [], // known containers of the current profile
  contacts: [],
  favorites: {}, // container key -> { hello: base64 blob }
  attempts: [],
  dragging: false,
  busy: '',
  now: Date.now(),
});
setInterval(() => (S.now = Date.now()), 30_000);

// ------------------------------------------------------------------ Arabic texts

/** Why "online": the connection Windows says reaches the internet, and what to do. */
export function onlineText(lead, then = 'ثم حاول') {
  const via = (S.netVia || []).filter(Boolean);
  const where = via.length ? ` (ويندوز يرى أن «${via.join('» و«')}» يصل إلى الإنترنت)` : '';
  return `${lead}${where}. افصله أو أطفئ الواي فاي ${then}. الشبكة التي لا إنترنت فيها لا تُحسب.`;
}

export function policyText(reason) {
  switch (reason) {
    case 'online': return onlineText('هذا الملف لا يُفتح والجهاز متصل بالإنترنت');
    case 'expired': return 'انتهت صلاحية هذا الملف.';
    case 'clock': return 'ساعة الجهاز أُرجعت إلى الوراء، لذلك يُعامل الملف كمنتهي الصلاحية.';
    case 'device': return 'هذا الملف مربوط بجهاز آخر، ولا يُفتح إلا عليه.';
    default: return 'سياسة الملف تمنع فتحه الآن.';
  }
}

export function errorText(code, message = '') {
  const m = message || '';
  switch (code) {
    case 'wrong_password': case 'duress': return 'كلمة المرور أو الـ PIM أو ملفات المفاتيح غير صحيحة، أو أن الملف ليس حاوية مشفّرة.';
    case 'hidden_protected': return 'مُنعت الكتابة لأنها كانت ستقع فوق المجلد المخفي. حماية المجلد المخفي تعمل، وكل كتابة أخرى موقوفة حتى تُغلق الخزنة.';
    case 'policy': return policyText(m);
    case 'unsupported':
      if (m.includes('hard links')) return 'لهذا الملف على NTFS أكثر من اسم (روابط صلبة)، فلا يُحذف أو يُنقل من هنا.';
      if (m.includes('reparse point')) return 'هذا رابط ويندوز أو ملف سحابي غير منزَّل (OneDrive مثلاً)، ولا يُعدَّل من هنا.';
      if (m.includes('too fragmented')) return 'المساحة الحرة على قرص NTFS هذا مجزّأة أكثر من اللازم لهذا الملف. شغّل «إلغاء التجزئة» أو احذف بعض الملفات.';
      if (m.includes('folder this large') || m.includes('record is full')) return 'مجلد NTFS هذا كبير جداً ليُعدَّل من هنا. قسّمه إلى مجلدات أصغر.';
      if (m.includes('heavily fragmented NTFS')) return 'هذا الملف مجزّأ جداً على NTFS، فلا يُعاد تسميته من هنا. انسخه باسم جديد ثم احذف القديم.';
      if (m.includes('repairing NTFS')) return 'إصلاح NTFS يتم من ويندوز: خصائص القرص ← أدوات ← «فحص»، أو chkdsk /f.';
      if (m.includes('4 GB') || m.includes('files over')) return 'نظام FAT لا يقبل ملفاً أكبر من 4GB. أنشئ الحاوية بنظام exFAT.';
      if (m.includes('system encryption')) return 'هذا قرص نظام مشفّر (قرص الإقلاع)، ولا يُفتح كحاوية.';
      if (m.includes('TPM')) return 'قرص BitLocker هذا يُفتح بشريحة TPM أو مفتاح بدء أو بطاقة ذكية فقط. استخدم مفتاح الاسترداد المكوّن من 48 رقماً.';
      if (m.includes('in progress')) return 'تشفير BitLocker أو فكّه لم يكتمل على ويندوز. أكمله هناك أولاً.';
      if (m.includes('Vista')) return 'صيغة BitLocker القديمة من ويندوز فيستا غير مدعومة.';
      if (m.includes('ReFS')) return 'نظام ملفات ReFS غير مدعوم.';
      return 'ميزة غير مدعومة: ' + m;
    case 'corrupt': return 'البيانات تالفة أو غير مكتملة.';
    case 'tampered': return 'الملف معدّل أو ناقص، لذلك رُفض فكّه حفاظاً على سلامة بياناتك.';
    case 'no_space': return 'لا توجد مساحة كافية داخل الخزنة.';
    case 'exists': return 'يوجد عنصر بالاسم نفسه.';
    case 'invalid_name': return 'الاسم يحتوي على رموز غير مسموحة: " * / : < > ? \\ |';
    case 'read_only': return 'الخزنة مفتوحة للقراءة فقط.';
    case 'not_found': return 'العنصر غير موجود.';
    case 'not_a_directory': return 'هذا ليس مجلداً.';
    case 'is_a_directory': return 'هذا مجلد وليس ملفاً.';
    case 'cancelled': return 'تم الإلغاء.';
    case 'io': return 'تعذّرت القراءة أو الكتابة. تأكد أن الملف ما زال موجوداً وأن القرص متصل.';
    case 'busy': return 'الملف مستخدم من برنامج آخر. أغلقه ثم حاول.';
    case 'denied': return 'ويندوز رفض الوصول إلى الملف. جرّب مكاناً آخر، أو شغّل البرنامج كمدير.';
    case 'invalid_argument': return m.includes('closed') ? 'الخزنة مقفلة. افتحها من جديد.' : 'مدخلات غير صالحة: ' + m;
    default: return m || 'حدث خطأ غير متوقع.';
  }
}

export function readOnlyText(info) {
  const r = (info && info.roReason) || '';
  if (!r) return '';
  if (r.includes('chkdsk')) return 'ويندوز علّم هذا القرص للفحص، فيُفتح للقراءة فقط. من خصائص القرص ← أدوات ← «فحص» (أو chkdsk /f)، ثم افتحه هنا للكتابة.';
  if (r.includes('hibernated')) return 'ويندوز في وضع السبات على هذا القرص، فيُفتح للقراءة فقط. شغّل ويندوز وأغلقه إغلاقاً كاملاً أولاً.';
  if (r.includes('did not close')) return 'ويندوز لم يُغلق هذا القرص كاملاً (بدء التشغيل السريع، أو نزعه دون «إخراج»)، فيُفتح للقراءة فقط.';
  if (r.includes('older than')) return 'إصدار NTFS على هذا القرص قديم، فيُفتح للقراءة فقط.';
  if (r.includes('drive itself')) return 'القرص نفسه محميّ من الكتابة.';
  return 'يُفتح NTFS هذا للقراءة فقط: ' + r;
}

/** Texts of the Rust side's own refusals (`"code|detail"` strings). */
export function hostError(e) {
  const s = String(e && e.message ? e.message : e || '');
  const code = s.split('|')[0];
  switch (code) {
    case 'needs_admin': return 'هذه العملية تحتاج تشغيل QsCrypt كمدير.';
    case 'busy': return 'القرص مستخدم الآن من ويندوز أو برنامج آخر. أغلق النوافذ والبرامج التي تستخدمه ثم حاول.';
    case 'dokany_missing': return 'لفتح الحاويات كأقراص يلزم تثبيت Dokany مرة واحدة (DokanSetup.exe بجانب البرنامج).';
    case 'dokany_driver': return 'برنامج تشغيل Dokany غير مثبّت أو متوقف. أعد تثبيت DokanSetup.exe ثم أعد تشغيل الجهاز.';
    case 'dokany_version': return 'إصدار Dokany المثبّت قديم. ثبّت الإصدار 2.3 أو أحدث.';
    case 'letter_taken': return 'حرف القرص هذا مستخدم. اختر حرفاً آخر.';
    case 'no_letter': return 'لا يوجد حرف قرص متاح.';
    case 'mount_failed': return 'تعذّر تركيب الحاوية كقرص.';
    case 'cancelled': return 'تم الإلغاء.';
    case 'unavailable': return 'Windows Hello غير مفعّل على هذا الجهاز. فعّله من إعدادات ويندوز ← الحسابات ← خيارات تسجيل الدخول.';
    case 'dpapi': return 'تعذّر فك البيانات المحفوظة لهذا الحساب على ويندوز.';
    default: {
      const parts = s.split('|');
      if (parts.length >= 3 && /^(not_found|denied|busy|exists|io|disk_full)$/.test(parts[0])) {
        const why = { not_found: 'غير موجود', denied: 'الوصول مرفوض', busy: 'مستخدم من برنامج آخر', exists: 'موجود مسبقاً', io: 'خطأ قراءة/كتابة', disk_full: 'القرص ممتلئ' }[parts[0]];
        return `«${baseName(parts[1])}»: ${why}`;
      }
      return s || 'حدث خطأ غير متوقع.';
    }
  }
}

// ------------------------------------------------------------------ formatting

export const iso = (s) => '⁨' + s + '⁩';

export function size(n) {
  n = Number(n) || 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  const v = i === 0 ? String(n) : n >= 100 ? n.toFixed(0) : n >= 10 ? n.toFixed(1) : n.toFixed(2).replace(/0$/, '');
  return iso(v + ' ' + u[i]);
}

export function pad2(n) { return String(n).padStart(2, '0'); }

export function date(sec) {
  if (!sec) return '';
  const d = new Date(sec * 1000);
  return iso(`${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`);
}

/** Arabic counted noun: count(3, ['ملف واحد', 'ملفان', 'ملفات', 'ملفاً']). */
export function count(n, [one, two, few, many]) {
  if (n === 1) return one;
  if (n === 2) return two;
  if (n >= 3 && n <= 10) return `${n} ${few}`;
  return `${n} ${many}`;
}

export function ago(ms) {
  if (!Number.isFinite(ms) || ms <= 0) return '';
  const s = Math.max(0, Math.round((S.now - ms) / 1000));
  if (s < 60) return 'الآن';
  const m = Math.round(s / 60);
  if (m < 60) return 'منذ ' + count(m, ['دقيقة', 'دقيقتين', 'دقائق', 'دقيقة']);
  const h = Math.round(m / 60);
  if (h < 24) return 'منذ ' + count(h, ['ساعة', 'ساعتين', 'ساعات', 'ساعة']);
  const d = Math.round(h / 24);
  if (d === 1) return 'أمس';
  if (d < 30) return 'قبل ' + count(d, ['يوم', 'يومين', 'أيام', 'يوماً']);
  const mo = Math.round(d / 30);
  return 'قبل ' + count(mo, ['شهر', 'شهرين', 'أشهر', 'شهراً']);
}

export function duration(sec) {
  sec = Math.max(0, Math.round(sec));
  if (sec < 60) return count(sec, ['ثانية', 'ثانيتين', 'ثوانٍ', 'ثانية']);
  const m = Math.floor(sec / 60), s = sec % 60;
  if (m < 60) return `${m}:${pad2(s)} دقيقة`;
  return `${Math.floor(m / 60)}:${pad2(m % 60)}:${pad2(s)} ساعة`;
}

export function baseName(p) { return String(p || '').split(/[\\/]/).filter(Boolean).pop() || String(p || ''); }
export function dirName(p) { const s = String(p || ''); const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')); return i > 0 ? s.slice(0, i) : s; }
export function ext(name) { const i = String(name).lastIndexOf('.'); return i > 0 ? String(name).slice(i + 1).toLowerCase() : ''; }
export function joinPath(dir, name) { return dir === '/' ? '/' + name : dir + '/' + name; }
export function parentPath(p) { const i = p.lastIndexOf('/'); return i <= 0 ? '/' : p.slice(0, i); }
export function winJoin(dir, name) { return dir.endsWith('\\') ? dir + name : dir + '\\' + name; }

export const IMAGE = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'avif', 'svg', 'ico', 'heic'];
export const VIDEO = ['mp4', 'm4v', 'webm', 'mov', 'mkv', 'ogv', '3gp'];
export const AUDIO = ['mp3', 'm4a', 'aac', 'wav', 'ogg', 'oga', 'opus', 'flac', 'weba'];
export const TEXT = ['txt', 'md', 'log', 'csv', 'json', 'xml', 'ini', 'cfg', 'conf', 'yaml', 'yml', 'js', 'ts', 'py', 'rs', 'kt', 'java', 'c', 'h', 'cpp', 'cs', 'html', 'css', 'sql', 'sh', 'bat', 'ps1', 'srt', 'vtt', 'toml', 'gradle'];
export const CONTAINERS = ['hc', 'tc', 'vc', 'vhd', 'vhdx', 'qsv', 'bek'];

export function kindOf(name, dir) {
  if (dir) return 'dir';
  const e = ext(name);
  if (IMAGE.includes(e)) return 'img';
  if (VIDEO.includes(e)) return 'vid';
  if (AUDIO.includes(e)) return 'aud';
  if (e === 'pdf') return 'pdf';
  if (TEXT.includes(e)) return 'txt';
  if (['zip', 'rar', '7z', 'tar', 'gz', 'xz', 'bz2', 'iso'].includes(e)) return 'zip';
  if (e === 'qsc') return 'qsc';
  if (CONTAINERS.includes(e)) return 'vault';
  if (['doc', 'docx', 'docm', 'dotx', 'odt', 'rtf', 'xls', 'xlsx', 'xlsm', 'xltx', 'ods', 'ppt', 'pptx', 'pptm', 'ppsx', 'potx', 'odp', 'tsv'].includes(e)) return 'doc';
  return 'file';
}

/** What the simple document viewer reads (old .doc/.xls/.ppt go to their programs). */
export const DOCS = ['docx', 'docm', 'dotx', 'dotm', 'xlsx', 'xlsm', 'xltx', 'xltm', 'pptx', 'pptm', 'ppsx', 'ppsm', 'potx', 'csv', 'tsv'];
export const canViewDoc = (name) => DOCS.includes(ext(name));

export const ICON = { dir: 'i-folder', img: 'i-image', vid: 'i-video', aud: 'i-music', pdf: 'i-doc', txt: 'i-doc', zip: 'i-archive', qsc: 'i-shield', vault: 'i-vault', doc: 'i-doc', file: 'i-file' };

// ------------------------------------------------------------------ bytes

export const utf8 = (s) => new TextEncoder().encode(String(s));
export const fromUtf8 = (b) => new TextDecoder().decode(b);
export function b64(bytes) { let s = ''; const b = new Uint8Array(bytes); for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); }
export function unb64(s) { try { const t = atob(s); const b = new Uint8Array(t.length); for (let i = 0; i < t.length; i++) b[i] = t.charCodeAt(i); return b; } catch { return null; } }
export function hex(bytes) { return Array.from(new Uint8Array(bytes), (x) => x.toString(16).padStart(2, '0')).join(''); }
export function wipe(b) { if (b && b.fill) b.fill(0); }
export async function randomBytes(n) { return new Uint8Array(await invoke('random_bytes', { n })); }
export function sameBytes(a, b) { if (!a || !b || a.length !== b.length) return false; let x = 0; for (let i = 0; i < a.length; i++) x |= a[i] ^ b[i]; return x === 0; }

// ------------------------------------------------------------------ engine calls

export function parseJson(s) { try { return typeof s === 'string' ? JSON.parse(s) : s || {}; } catch { return { ok: false, code: 'internal', message: String(s) }; } }

export class Reply {
  constructor(json, ro = []) { this.json = json || {}; this.ro = ro; }
  get ok() { return this.json.ok === true; }
  get code() { return this.json.code || ''; }
  get message() { return this.json.message || ''; }
  get error() { return errorText(this.code, this.message); }
  static fail(code, message = '') { return new Reply({ ok: false, code, message }); }
}

let jobSeq = 1;
export const newJobId = () => jobSeq++;

const progressFns = new Map();
on('qs-progress', (p) => { const f = progressFns.get(p.job); if (f) f(p.done, p.total); });
export function onProgress(job, fn) { progressFns.set(job, fn); return () => progressFns.delete(job); }

/** One engine call: non-secret arguments as JSON, secrets as blobs, files by index. */
export class Call {
  constructor(method) { this.method = method; this.args = {}; this.blobs = []; this.files = []; }
  put(k, v) { if (v !== undefined && v !== null) this.args[k] = v; return this; }
  blob(k, bytes) {
    if (bytes && bytes.length !== undefined) { this.args[k] = this.blobs.length; this.blobs.push(Array.from(bytes)); }
    return this;
  }
  blobIndex(bytes) { if (!bytes) return -1; this.blobs.push(Array.from(bytes)); return this.blobs.length - 1; }
  file(k, path, mode = 'r') { this.args[k] = this.files.length; this.files.push({ path, mode }); return this; }
  /** A file; `region` ({start, size}) for a container carried inside another file. */
  src(path, mode = 'rw?', region = null) { this.args.src = { fd: this.files.length, ...(region ? { start: region.start, size: region.size } : {}) }; this.files.push({ path, mode }); return this; }
  srcUsb(t) { this.args.src = { usb: t.handle, start: t.start, size: t.size, ...(t.inplace ? { inplace: true } : {}) }; return this; }
  srcInside(handle, path) { this.args.src = { inside: { handle, path } }; return this; }
  context() {
    const now = Math.floor(Date.now() / 1000);
    noteTime(now);
    this.args.context = { now, maxSeen: S.global.maxSeen || 0, online: false, device: S.deviceId || '' };
    this.needOnline = true;
    return this;
  }
  async run({ job, progress } = {}) {
    // Whether Windows reports a working internet connection (a local query, no traffic).
    if (this.needOnline) await this.checkOnline();
    const id = job || (progress ? newJobId() : undefined);
    const off = id && progress ? onProgress(id, progress) : null;
    try {
      const out = parseJson(await invoke('engine_call', { method: this.method, args: JSON.stringify(this.args), blobs: this.blobs, files: this.files, job: id ?? null }));
      if (out.reply) return new Reply(out.reply, out.ro || []);
      return new Reply(out);
    } catch (e) {
      return Reply.fail('host', hostError(e));
    } finally {
      if (off) off();
      for (const b of this.blobs) b.fill(0);
    }
  }
  async checkOnline() {
    try { this.args.context.online = await invoke('net_online'); } catch { this.args.context.online = false; }
    S.netVia = this.args.context.online ? await invoke('net_via').catch(() => []) : [];
  }
  async bytes() {
    if (this.needOnline) await this.checkOnline();
    try {
      const r = await invoke('engine_bytes', { method: this.method, args: JSON.stringify(this.args), blobs: this.blobs, files: this.files });
      const b = new Uint8Array(r);
      return b.length ? b : null;
    } catch {
      return null;
    } finally {
      for (const b of this.blobs) b.fill(0);
    }
  }
}

/** Calls through the qs scheme: big bodies without the JSON IPC. */
export function qsUrl(path) { return `http://qs.localhost/${S.info.token}/${path}`; }
export function vaultUrl(handle, path) { return qsUrl(`v/${handle}/${encodeURIComponent(path)}`); }

/** A bytes-answering call with a big body (its last blob), through the qs scheme. */
export async function callBytesWithBody(method, args, body) {
  const head = encodeURIComponent(JSON.stringify({ method, args: JSON.stringify(args), blobs: [], files: [], job: null }));
  try {
    const r = await fetch(qsUrl('bytes'), { method: 'POST', headers: { 'x-call': head }, body });
    return new Uint8Array(await r.arrayBuffer());
  } catch { return null; }
}

export async function callWithBody(method, args, body, blobs = []) {
  const head = encodeURIComponent(JSON.stringify({ method, args: JSON.stringify(args), blobs: blobs.map((b) => Array.from(b)), files: [], job: null }));
  try {
    const r = await fetch(qsUrl('call'), { method: 'POST', headers: { 'x-call': head }, body });
    const out = parseJson(await r.text());
    return new Reply(out.reply || out, out.ro || []);
  } catch (e) {
    return Reply.fail('io', String(e));
  }
}

export function noteTime(now) {
  if ((S.global.maxSeen || 0) < now) { S.global.maxSeen = now; saveGlobal(); }
}

export const tz = () => -new Date().getTimezoneOffset();

// ------------------------------------------------------------------ persistence

async function readState(name) {
  try { const t = await invoke('state_read', { name }); return t ? JSON.parse(t) : null; } catch { return null; }
}
async function writeState(name, value) {
  try { await invoke('state_write', { name, text: JSON.stringify(value) }); } catch (e) { console.warn('state', name, e); }
}

const pfx = () => (S.profile === 'decoy' ? 'decoy-' : 'main-');
let globalTimer = null, profileTimer = null;
export function saveGlobal() { clearTimeout(globalTimer); globalTimer = setTimeout(() => writeState('global.json', S.global), 150); }
export function saveProfile() {
  clearTimeout(profileTimer);
  profileTimer = setTimeout(() => {
    writeState(pfx() + 'prefs.json', S.prefs);
    writeState(pfx() + 'containers.json', S.containers);
    writeState(pfx() + 'contacts.json', S.contacts);
    writeState(pfx() + 'favorites.json', S.favorites);
    writeState(pfx() + 'attempts.json', S.attempts);
  }, 150);
}

export const GLOBAL_DEFAULTS = {
  uiZoom: 1, // the size of everything in the window (Settings, Ctrl +/-/0)
  secretKind: '', // 'pin' | 'pattern' | 'password' | 'none' ('' = not set up yet)
  pinSalt: '', pinHash: '', duressSalt: '', duressHash: '',
  failCount: 0, lockUntil: 0,
  activationFails: 0, activationLockUntil: 0,
  autoLockMs: 5 * 60_000, lockOnLeave: false, lockOnWindowsLock: true, closeVaultsOnLock: true,
  idleCloseMinutes: 0, protectScreen: true, disguised: false, calcCode: '',
  logAttempts: true, maxSeen: 0, helloLock: false, helloLockBlob: '',
  closeToTray: false, askOnClose: true, splashSeen: false,
};
export const PREFS_DEFAULTS = { sortBy: 'name', sortDesc: false, gridView: false, showHidden: true, recentFirst: true };

export async function loadGlobal() {
  S.global = Object.assign({}, GLOBAL_DEFAULTS, (await readState('global.json')) || {});
}

export async function loadProfile(profile) {
  S.profile = profile;
  const p = pfx();
  S.prefs = Object.assign({}, PREFS_DEFAULTS, (await readState(p + 'prefs.json')) || {});
  S.containers = (await readState(p + 'containers.json')) || [];
  S.contacts = (await readState(p + 'contacts.json')) || [];
  S.favorites = (await readState(p + 'favorites.json')) || {};
  S.attempts = (await readState(p + 'attempts.json')) || [];
}

export async function secretRead(name) {
  try { const b = new Uint8Array(await invoke('secret_read', { name: pfx() + name })); return b.length ? b : null; } catch { return null; }
}
export async function secretWrite(name, data) { await invoke('secret_write', { name: pfx() + name, data: Array.from(data) }); }
export async function secretRemove(name) { try { await invoke('secret_remove', { name: pfx() + name }); } catch { /* none */ } }

export function logAttempt(kind, target = '') {
  if (!S.global.logAttempts) return;
  S.attempts.unshift({ t: Date.now(), k: kind, n: target });
  S.attempts.splice(200);
  saveProfile();
}

// ------------------------------------------------------------------ known containers

/** A container known to the app: a file of this PC, or a partition of a USB drive. */
export function rememberContainer(c) {
  const i = S.containers.findIndex((x) => x.key === c.key);
  const now = Date.now();
  const entry = Object.assign({ added: now }, i >= 0 ? S.containers[i] : {}, c, { opened: now });
  if (i >= 0) S.containers.splice(i, 1);
  S.containers.unshift(entry);
  S.containers.splice(100);
  saveProfile();
  return entry;
}
export function forgetContainer(key) {
  const i = S.containers.findIndex((x) => x.key === key);
  if (i >= 0) S.containers.splice(i, 1);
  delete S.favorites[key];
  saveProfile();
}
export const fileKey = (path) => 'file:' + String(path).toLowerCase();

// ------------------------------------------------------------------ toasts and dialogs

let toastSeq = 1;
export function toast(text, kind = 'info', ms = 3800) {
  const id = toastSeq++;
  S.toasts.push({ id, text, kind });
  setTimeout(() => { const i = S.toasts.findIndex((t) => t.id === id); if (i >= 0) S.toasts.splice(i, 1); }, ms);
}
export const fail = (text) => toast(text, 'error', 6000);

let dlgSeq = 1;
/** A dialog drawn by App: resolves with the button's value (or null). */
export function dialog(opts) {
  return new Promise((resolve) => {
    S.dialogs.push(Object.assign({ id: dlgSeq++, resolve, buttons: [] }, opts));
  });
}
export function closeDialog(d, value) {
  const i = S.dialogs.indexOf(d);
  if (i >= 0) S.dialogs.splice(i, 1);
  d.resolve(value);
}
export async function ask(title, text, ok = 'متابعة', { danger = false, cancel = 'إلغاء', icon = '' } = {}) {
  const v = await dialog({ title, text, icon, buttons: [{ label: cancel, value: false, kind: 'secondary' }, { label: ok, value: true, kind: danger ? 'danger' : 'primary' }] });
  return v === true;
}
export async function inform(title, text, ok = 'حسناً') {
  await dialog({ title, text, buttons: [{ label: ok, value: true, kind: 'primary' }] });
}
/** A text field in a dialog. */
export async function promptText(title, { label = '', value = '', password = false, ok = 'حفظ', placeholder = '', text = '', validate = null } = {}) {
  const v = await dialog({ title, text, input: { label, value, password, placeholder, validate }, buttons: [{ label: 'إلغاء', value: null, kind: 'secondary' }, { label: ok, value: 'ok', kind: 'primary' }] });
  return v;
}

// ------------------------------------------------------------------ native file pickers

const D = () => T.dialog;
export async function pickFiles({ multiple = true, title = 'اختر ملفات', filters } = {}) {
  const r = await D().open({ multiple, directory: false, title, filters });
  if (!r) return [];
  return Array.isArray(r) ? r : [r];
}
export async function pickFolder(title = 'اختر مجلداً') {
  const r = await D().open({ multiple: false, directory: true, title });
  return r || null;
}
export async function saveAs({ defaultPath = '', title = 'حفظ باسم', filters } = {}) {
  const r = await D().save({ defaultPath, title, filters });
  return r || null;
}

// ------------------------------------------------------------------ jobs

/** A long operation in the jobs list: `work(job)` gets the job (its id for engine calls). */
export function startJob(title, work, { kind = 'copy', total = 0, quiet = false } = {}) {
  const job = reactive({ id: newJobId(), title, kind, done: 0, total, state: 'running', error: '', detail: '', started: Date.now(), result: null });
  S.jobs.unshift(job);
  job.samples = markRaw([]);
  const off = onProgress(job.id, (d, t) => { job.done = job.base + d; if (t && !job.fixedTotal) job.total = Math.max(job.total, job.base + t); sampleJob(job); });
  job.base = 0;
  const p = (async () => {
    try {
      const r = await work(job);
      if (job.state === 'cancelled') return null;
      job.state = 'done';
      job.result = r ?? null;
      if (!quiet) toast(`اكتمل: ${title}`, 'ok');
      return r;
    } catch (e) {
      if (job.state === 'cancelled' || (e && e.code === 'cancelled')) { job.state = 'cancelled'; return null; }
      job.state = 'failed';
      job.error = e && e.text ? e.text : String(e && e.message ? e.message : e);
      fail(`${title}: ${job.error}`);
      return null;
    } finally {
      off();
      setTimeout(() => { if (job.state === 'done') { const i = S.jobs.indexOf(job); if (i >= 0) S.jobs.splice(i, 1); } }, 60_000);
    }
  })();
  job.promise = markRaw(p);
  return job;
}
/** Remembers (time, bytes) about twice a second, for the speed of the last seconds. */
export function sampleJob(job) {
  const now = Date.now(), a = job.samples;
  if (!a) return;
  if (!a.length || now - a[a.length - 1].t >= 400) a.push({ t: now, d: job.done });
  while (a.length > 2 && now - a[0].t > 8000) a.shift();
}

/** Percent, bytes per second (over the last seconds) and seconds left of a job. */
export function jobStats(job) {
  const pct = job.total ? Math.min(100, Math.floor((job.done / job.total) * 100)) : 0;
  const a = job.samples || [];
  let bps = 0;
  if (job.state === 'running' && a.length >= 2) {
    const first = a[0], dt = (Date.now() - first.t) / 1000;
    if (dt > 0.5) bps = Math.max(0, (job.done - first.d) / dt);
  }
  if (!bps && job.state === 'running') {
    const sec = (Date.now() - job.started) / 1000;
    if (sec >= 1 && job.done) bps = job.done / sec;
  }
  const left = bps && job.total > job.done ? (job.total - job.done) / bps : 0;
  return { pct, bps, left };
}

export async function pauseJob(job, paused) { job.state = paused ? 'paused' : 'running'; await invoke('job_pause', { job: job.id, paused }); }
export async function cancelJob(job) { job.state = 'cancelled'; await invoke('job_cancel', { job: job.id }); }
export const runningJobs = () => S.jobs.filter((j) => j.state === 'running' || j.state === 'paused');

/** Throws a job-friendly error from a failed reply. */
export function check(r) {
  if (r.ok) return r;
  const e = new Error(r.error);
  e.code = r.code;
  e.text = r.error;
  throw e;
}

// ------------------------------------------------------------------ navigation

let viewSeq = 1;
export function go(name, props = {}) { S.stack.push({ name, props, key: viewSeq++ }); }
export function back() { S.stack.pop(); }
export function replace(name, props = {}) { S.stack.pop(); go(name, props); }
export function tab(name) { S.tab = name; S.stack = []; }
export function top() { return S.stack[S.stack.length - 1] || null; }

// ------------------------------------------------------------------ sessions (open vaults)

export function sessionOf(handle) { return S.sessions.find((s) => s.handle === handle) || null; }

export async function refreshInfo(s) {
  try {
    const j = parseJson(await invoke('vault_info', { handle: s.handle }));
    if (j.ok) s.info = j;
  } catch { /* closed */ }
}

// ------------------------------------------------------------------ self-destruct

/** Counters this device keeps per protected file (by its id): openings and wrong passwords. */
function fileCounts(id) {
  S.global.fileCounts = S.global.fileCounts || {};
  return (S.global.fileCounts[id] = S.global.fileCounts[id] || { opens: 0, fails: 0 });
}

/** Overwrites a QsCrypt file's or container's header: nothing in it can be opened again. */
export async function destroyFile(path, why = '') {
  try {
    const r = await new Call('qsc.destroy').file('fd', path, 'rw').run();
    if (r.ok) { toast(why || 'أُتلف الملف حسب سياسته', 'ok'); return true; }
  } catch { /* read-only medium */ }
  fail('تعذّر إتلاف الملف (للقراءة فقط؟).');
  return false;
}

/** After a wrong password on a file with "destroy after N attempts": true if it was destroyed. */
export async function countFailure(path, policy) {
  if (!policy || !policy.fileId || !policy.maxAttempts) return false;
  const c = fileCounts(policy.fileId);
  c.fails += 1; saveGlobal();
  if (c.fails >= policy.maxAttempts && policy.attemptsAction !== 'refuse') return destroyFile(path, `أُتلف الملف بعد ${policy.maxAttempts} محاولات خاطئة`);
  return false;
}

/** After a successful opening: true if the file must now be destroyed (open once / N openings). */
export function countOpening(policy) {
  if (!policy || !policy.fileId) return false;
  const c = fileCounts(policy.fileId);
  c.fails = 0; c.opens += 1; saveGlobal();
  const max = policy.openOnce ? 1 : policy.maxOpens || 0;
  return max > 0 && c.opens >= max;
}

/** The engine said the policy destroys this file (expired, online...). */
export async function policyDestroy(path, r) {
  if (r && r.code === 'policy' && r.json && r.json.action === 'destroy') await destroyFile(path, 'أُتلف الملف حسب سياسته');
}

// ------------------------------------------------------------------ the owner's seal

const sealSrc = (c, where, mode) => (where.usb ? c.srcUsb(where.usb) : c.src(where.path, mode, where.carrier || null));

/** The owner signs the container's content as it is now (it must be closed). */
export async function sealContainer(where, quiet = false) {
  const id = await secretRead('identity');
  if (!id) return false;
  const job = startJob('توقيع الحاوية باسمك', async (job) => {
    const r = await sealSrc(new Call('qvol.seal').blob('identity', id), where, 'rw').run({ job: job.id });
    check(r);
    return {};
  }, { kind: 'encrypt', quiet: true });
  await job.promise;
  if (job.state === 'done' && !quiet) toast('وُقّعت تغييراتك على الحاوية', 'ok');
  return job.state === 'done';
}

/** Checks an open vault against its owner's seal (in the background). */
export async function verifySeal(s, where) {
  const pol = sessionPolicy(s);
  if (!pol.owner) return;
  const before = S.vaultChanged || 0;
  s.seal = { checking: true };
  try {
    const r = await sealSrc(new Call('qvol.verify'), where, 'r').run({ progress: () => {} });
    if (!r.ok) { s.seal = null; return; }
    // Changed here meanwhile: the check no longer says anything.
    if ((S.vaultChanged || 0) !== before && S.vaultChangedHandle === s.handle) { s.seal = null; return; }
    s.seal = r.json;
  } catch { s.seal = null; }
}

/** Whether this PC's identity is the container's owner. */
export async function isOwner(s) {
  const pol = sessionPolicy(s);
  if (!pol.owner) return false;
  const id = await secretRead('identity');
  if (!id) return false;
  const r = await new Call('id.public').blob('identity', id).run();
  return r.ok && (r.json.signKey || '').toLowerCase() === pol.owner.toLowerCase();
}

/** The size of everything in the window: 0.7 to 1.5, kept in the settings. */
export async function setUiZoom(z) {
  const v = Math.round(Math.min(1.5, Math.max(0.7, Number(z) || 1)) * 100) / 100;
  S.global.uiZoom = v;
  saveGlobal();
  try { await invoke('set_ui_zoom', { zoom: v }); } catch { /* older build */ }
  return v;
}

/** The protection policy of an open vault (QsCrypt containers). */
export function sessionPolicy(s) { return (s && s.info && s.info.extra && s.info.extra.policy) || {}; }
export const isViewOnly = (s) => !!sessionPolicy(s).viewOnly;

/** Screenshots hidden while a view-only vault is open (or always, per settings). */
export async function updateScreenProtection() {
  const on = !!S.global.protectScreen || S.sessions.some(isViewOnly);
  try { await invoke('set_protected', { on }); } catch { /* not supported */ }
}

export async function closeSession(s, { quiet = false } = {}) {
  // The owner's changes are sealed once the vault is closed.
  let reseal = false;
  if (sessionPolicy(s).owner && !s.inside) {
    try {
      const g = await new Call('vault.generation').put('handle', s.handle).run();
      const gen = g.ok ? g.json.generation : s.generation0;
      reseal = gen !== s.generation0 && (await isOwner(s));
    } catch { reseal = false; }
  }
  try {
    if (s.mount) await invoke('unmount_vault', { handle: s.handle, force: true });
    await invoke('vault_close', { handle: s.handle });
    if (s.usbHandle && s.ownsUsb) await new Call('usb.close').put('handle', s.usbHandle).run();
  } catch { /* already closed */ }
  const i = S.sessions.indexOf(s);
  if (i >= 0) S.sessions.splice(i, 1);
  if (isViewOnly(s)) updateScreenProtection();
  if (s.destroyOnClose) await destroyFile(s.destroyOnClose, 'أُتلفت الحاوية: كانت تلك آخر مرة تُفتح فيها.');
  else if (reseal) sealContainer(s.usb ? { usb: s.usb } : { path: s.path, carrier: s.carrier });
  S.stack = S.stack.filter((v) => !(v.props && v.props.handle === s.handle));
  if (!quiet) toast(`أُقفلت «${s.title}»`);
}

export async function closeAllSessions() {
  try { await invoke('vault_close_all'); } catch { /* none */ }
  S.sessions.splice(0);
  S.stack = S.stack.filter((v) => !(v.props && v.props.handle));
  updateScreenProtection();
}

// ------------------------------------------------------------------ lock codes

export async function hashSecret(secret, saltB64) {
  const salt = saltB64 ? unb64(saltB64) : await randomBytes(32);
  const h = new Uint8Array(await invoke('pin_hash', { pin: Array.from(utf8(secret)), salt: Array.from(salt) }));
  return { salt: b64(salt), hash: b64(h) };
}

export async function setSecret(kind, secret) {
  const { salt, hash } = await hashSecret(secret);
  // A new main code equal to the duress code would make the duress code useless.
  if (S.global.duressHash && (await checkHash(secret, S.global.duressSalt, S.global.duressHash))) { S.global.duressSalt = ''; S.global.duressHash = ''; }
  // Whether it can be typed into the calculator disguise (digits only).
  Object.assign(S.global, { secretKind: kind, pinSalt: salt, pinHash: hash, failCount: 0, lockUntil: 0, secretDigits: kind === 'pin' || /^\d{6,}$/.test(secret) });
  saveGlobal();
}

export async function checkHash(secret, salt, hash) {
  if (!salt || !hash) return false;
  const h = await hashSecret(secret, salt);
  return sameBytes(unb64(h.hash), unb64(hash));
}

/** 'main', 'duress' or '' (wrong). */
export async function whichCode(secret) {
  if (await checkHash(secret, S.global.pinSalt, S.global.pinHash)) return 'main';
  if (await checkHash(secret, S.global.duressSalt, S.global.duressHash)) return 'duress';
  return '';
}

/** Seconds to wait after `fails` wrong codes (as on Android). */
export function lockDelay(fails) {
  if (fails < 5) return 0;
  return Math.min(3600, 30 * 2 ** Math.min(fails - 5, 7));
}

// ------------------------------------------------------------------ misc

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

export async function copyText(text, clearAfter = 0) {
  try {
    await navigator.clipboard.writeText(text);
    toast('نُسخ إلى الحافظة');
    if (clearAfter) setTimeout(async () => { try { if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText(''); } catch { /* lost focus */ } }, clearAfter);
  } catch { fail('تعذّر النسخ إلى الحافظة'); }
}

function makeQr(text) {
  // Cards, links and messages are base45: alphanumeric mode holds them compactly.
  // Long codes use level L: fewer, bigger modules, which a phone reads off a
  // screen far more easily (a screen shows them undamaged anyway).
  const alnum = /^[0-9A-Z $%*+\-./:]*$/.test(text);
  const qr = window.qrcode(0, text.length > 1000 ? 'L' : 'M');
  if (alnum) qr.addData(text, 'Alphanumeric');
  else {
    let s = '';
    for (const b of utf8(text)) s += String.fromCharCode(b);
    qr.addData(s, 'Byte');
  }
  qr.make();
  return qr;
}

function qrOnCanvas(qr, cell, margin) {
  const n = qr.getModuleCount();
  const size = (n + margin * 2) * cell;
  const c = document.createElement('canvas');
  c.width = c.height = size;
  const g = c.getContext('2d');
  g.fillStyle = '#fff';
  g.fillRect(0, 0, size, size);
  g.fillStyle = '#000';
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (qr.isDark(y, x)) g.fillRect((x + margin) * cell, (y + margin) * cell, cell, cell);
  return c;
}
function drawQr(qr, cell, margin) {
  return qrOnCanvas(qr, cell, margin).toDataURL('image/png');
}

/** A QR code drawn on a canvas, `cell` pixels a module. */
export function qrCanvas(text, cell = 6, margin = 4) {
  return qrOnCanvas(makeQr(text), cell, margin);
}

/** A QR picture (data: URL) for text, with the vendored generator. */
export function qrDataUrl(text, cell = 6, margin = 4) {
  return drawQr(makeQr(text), cell, margin);
}

/** A QR picture for this screen, about `css` CSS pixels wide, with a whole
 *  number of device pixels per module (sharp, never resampled). Show it at
 *  exactly `css` pixels: { url, css }. */
export function qrFit(text, css, margin = 4) {
  const qr = makeQr(text);
  const n = qr.getModuleCount() + margin * 2;
  const dpr = window.devicePixelRatio || 1;
  const cell = Math.max(1, Math.floor((css * dpr) / n));
  return { url: drawQr(qr, cell, margin), css: (n * cell) / dpr };
}

/** Text of a QR code in a picture file of this PC (or null): a photo or a
 *  screenshot, tried at several sizes like the phone does. */
export async function readQrFromFile(path) {
  try {
    const bytes = new Uint8Array(await invoke('fs_read', { path, max: 32 << 20 }));
    const img = await createImageBitmap(new Blob([bytes]));
    const big = Math.max(img.width, img.height);
    const c = document.createElement('canvas');
    const g = c.getContext('2d', { willReadFrequently: true });
    for (const side of [1600, 2400, 1000, 3200]) {
      const scale = Math.min(1, side / big);
      c.width = Math.max(1, Math.round(img.width * scale)); c.height = Math.max(1, Math.round(img.height * scale));
      g.drawImage(img, 0, 0, c.width, c.height);
      const d = g.getImageData(0, 0, c.width, c.height);
      const r = window.jsQR(d.data, d.width, d.height, { inversionAttempts: 'attemptBoth' });
      if (r && r.data) return r.data;
      if (big <= side) break;
    }
    return null;
  } catch { return null; }
}

/** Where the codes are in a small copy of a picture: blobs of dark cells,
 *  joined across the gaps between modules but not across the white margin
 *  around each code. Boxes in the copy's pixels, largest first. */
function qrRegions(d) {
  const W = d.width, H = d.height, S = 3;
  const gw = Math.ceil(W / S), gh = Math.ceil(H / S);
  const dark = new Uint16Array(gw * gh);
  for (let y = 0; y < H; y++) {
    const row = ((y / S) | 0) * gw;
    for (let x = 0; x < W; x++) {
      const i = (y * W + x) * 4;
      if (d.data[i] * 299 + d.data[i + 1] * 587 + d.data[i + 2] * 114 < 110000) dark[row + ((x / S) | 0)]++;
    }
  }
  const on = new Uint8Array(gw * gh);
  for (let k = 0; k < on.length; k++) on[k] = dark[k] >= 2 ? 1 : 0;
  // Close the gaps inside a code: grow each dark cell by two cells.
  const grow = (src, horizontal) => {
    const out = new Uint8Array(src.length);
    for (let y = 0; y < gh; y++) for (let x = 0; x < gw; x++) {
      let v = 0;
      for (let t = -2; t <= 2 && !v; t++) {
        const xx = horizontal ? x + t : x, yy = horizontal ? y : y + t;
        if (xx >= 0 && yy >= 0 && xx < gw && yy < gh) v = src[yy * gw + xx];
      }
      out[y * gw + x] = v;
    }
    return out;
  };
  const m = grow(grow(on, true), false);
  const seen = new Uint8Array(gw * gh), boxes = [], stack = [];
  for (let k0 = 0; k0 < m.length; k0++) {
    if (!m[k0] || seen[k0]) continue;
    let x0 = gw, y0 = gh, x1 = 0, y1 = 0, n = 0;
    stack.push(k0); seen[k0] = 1;
    while (stack.length) {
      const k = stack.pop(), x = k % gw, y = (k / gw) | 0;
      n++; if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
      for (const q of [k - 1, k + 1, k - gw, k + gw]) {
        if (q < 0 || q >= m.length || seen[q] || !m[q]) continue;
        if ((q === k - 1 && x === 0) || (q === k + 1 && x === gw - 1)) continue;
        seen[q] = 1; stack.push(q);
      }
    }
    const w = (x1 - x0 + 1) * S, h = (y1 - y0 + 1) * S;
    if (w >= 24 && h >= 24 && w / h < 2.2 && h / w < 2.2 && n > 0.35 * (x1 - x0 + 1) * (y1 - y0 + 1)) boxes.push({ x: x0 * S, y: y0 * S, w, h });
  }
  return boxes.sort((p, q) => q.w * q.h - p.w * p.h).slice(0, 150);
}

/** Every QR code in a picture file: a sheet of a message's codes, a
 *  screenshot with several. Each dark blob is read on its own at full size,
 *  and the whole picture if that finds nothing. `onFound(count)` reports. */
export async function readQrsFromFile(path, onFound) {
  const found = [];
  const add = (t) => { if (t && !found.includes(t)) { found.push(t); if (onFound) onFound(found.length); } };
  try {
    const bytes = new Uint8Array(await invoke('fs_read', { path, max: 64 << 20 }));
    const img = await createImageBitmap(new Blob([bytes]));
    const k = Math.min(1, 900 / Math.max(img.width, img.height));
    const c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(img.width * k)); c.height = Math.max(1, Math.round(img.height * k));
    const g = c.getContext('2d', { willReadFrequently: true });
    g.drawImage(img, 0, 0, c.width, c.height);
    const boxes = qrRegions(g.getImageData(0, 0, c.width, c.height));
    const f = document.createElement('canvas');
    const fg = f.getContext('2d', { willReadFrequently: true });
    // A blob's box already has a margin (the cells it grew by); a little more,
    // then exactly the box if that fails (a neighbour's edge in the crop).
    const readBox = (b, padBy) => {
      const pad = padBy * Math.max(b.w, b.h);
      const x = Math.max(0, (b.x - pad) / k), y = Math.max(0, (b.y - pad) / k);
      const w = Math.min(img.width - x, (b.w + 2 * pad) / k), h = Math.min(img.height - y, (b.h + 2 * pad) / k);
      const s = Math.min(1, 1400 / Math.max(w, h));
      f.width = Math.max(1, Math.round(w * s)); f.height = Math.max(1, Math.round(h * s));
      fg.fillStyle = '#fff'; fg.fillRect(0, 0, f.width, f.height);
      fg.drawImage(img, x, y, w, h, 0, 0, f.width, f.height);
      const d = fg.getImageData(0, 0, f.width, f.height);
      const r = window.jsQR(d.data, d.width, d.height, { inversionAttempts: 'dontInvert' });
      return r && r.data ? r.data : null;
    };
    for (const b of boxes.length > 1 ? boxes : []) {
      add(readBox(b, 0.04) || readBox(b, 0));
      await new Promise((ok) => setTimeout(ok, 0));
    }
    if (!found.length) add(await readQrFromFile(path));
  } catch { /* not a picture */ }
  return found;
}

/** Packs keyfiles for the engine: (u32 length | bytes)* of each file's contents. */
export async function packKeyfiles(paths) {
  if (!paths || !paths.length) return null;
  const parts = [];
  for (const p of paths) {
    const st = await invoke('fs_stat', { path: p });
    if (st.dir) {
      const w = await invoke('fs_walk', { path: p, max: 2000 });
      for (const it of w.items) if (!it.dir) parts.push(new Uint8Array(await invoke('fs_read', { path: winJoin(p, it.rel.replaceAll('/', '\\')), max: 1 << 20 })));
    } else parts.push(new Uint8Array(await invoke('fs_read', { path: p, max: 1 << 20 })));
  }
  let len = 0;
  for (const b of parts) len += 4 + b.length;
  const out = new Uint8Array(len);
  const dv = new DataView(out.buffer);
  let o = 0;
  for (const b of parts) { dv.setUint32(o, b.length, true); o += 4; out.set(b, o); o += b.length; wipe(b); }
  return out;
}
