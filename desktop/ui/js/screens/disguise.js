// Disguising a container: a different extension (Windows shows the icon of
// that type by itself), or carried inside a real file (a video still plays,
// a picture or a PDF still opens) and opened in place by QsCrypt, whatever
// its name.

import * as C from '../core.js';
import { S, invoke } from '../core.js';

const CARRIERS = ['mp4', 'mkv', 'mov', 'avi', 'webm', 'mp3', 'm4a', 'wav', 'jpg', 'jpeg', 'png', 'gif', 'pdf', 'zip'];
const COMMON = ['mp4', 'mkv', 'jpg', 'png', 'pdf', 'docx', 'zip', 'dat', 'bin', 'iso'];

const isOpen = (path) => S.sessions.some((s) => s.key === C.fileKey(path));

/** Renames the container's file with another extension, and follows it in the list. */
export async function changeExtension(c) {
  if (!c.path) return;
  if (isOpen(c.path)) { C.fail('أقفل الخزنة أولاً.'); return; }
  const cur = C.ext(c.path);
  const v = await C.dialog({
    title: 'تغيير الامتداد', icon: 'mask',
    text: `الامتداد الحالي: .${cur || '—'}\nتتغير أيقونة الملف في ويندوز تلقائياً حسب الامتداد، ويبقى QsCrypt يتعرّف على الحاوية مهما كان امتدادها.\nأمثلة: ${COMMON.join('، ')}`,
    input: { label: 'الامتداد الجديد', value: cur === 'qsv' ? 'dat' : 'qsv', placeholder: 'مثل mp4' },
    buttons: [{ label: 'إلغاء', value: null, kind: 'secondary' }, { label: 'غيّر', value: 'ok', kind: 'primary' }],
  });
  if (!v) return;
  const ext = String(v).trim().replace(/^\.+/, '').toLowerCase();
  if (!/^[a-z0-9]{1,8}$/.test(ext)) { C.fail('امتداد غير صالح (حروف إنجليزية وأرقام فقط).'); return; }
  const dir = C.dirName(c.path), base = C.baseName(c.path).replace(/\.[^.]*$/, '');
  const name = await invoke('fs_free_name', { dir, name: `${base}.${ext}` });
  const to = C.winJoin(dir, name);
  try { await invoke('fs_rename', { from: c.path, to }); } catch (e) { C.fail(C.hostError(e)); return; }
  C.forgetContainer(c.key);
  C.rememberContainer({ ...c, key: C.fileKey(to), path: to, name: C.baseName(to) });
  C.toast(`صارت «${C.baseName(to)}»`, 'ok');
}

/** Puts the container inside a real file chosen by the user, as a new file. */
export async function carryIn(c) {
  if (!c.path) return;
  if (isOpen(c.path)) { C.fail('أقفل الخزنة أولاً.'); return; }
  const sn = C.parseJson(await invoke('engine_sniff', { path: c.path }));
  if (sn.kind !== 'container') { C.fail('التمويه داخل ملف حقيقي متاح لحاويات QsCrypt (.qsv) فقط.'); return; }
  const ok = await C.ask('تمويه داخل ملف حقيقي',
    'اختر فيديو أو صورة أو ملف PDF. يُنشأ ملف جديد يعمل عادياً عند فتحه (يُشغَّل الفيديو وتُعرض الصورة)، وفي آخره الحاوية كاملة.\nيفتحه QsCrypt كحاوية: إضافة ونسخ وقص وحذف كالمعتاد، حسب الصلاحيات.\nالحاوية الأصلية تبقى كما هي؛ احذفها أنت بعد التأكد.', 'اختر الملف', { icon: 'mask' });
  if (!ok) return;
  const g = await C.pickFiles({ multiple: false, title: 'الملف الذي يحمل الحاوية', filters: [{ name: 'فيديو وصور وPDF', extensions: CARRIERS }] });
  if (!g.length) return;
  const cover = g[0];
  const dest = await C.saveAs({ defaultPath: C.baseName(cover), title: 'حفظ الملف الجديد' });
  if (!dest) return;
  if ([cover, c.path].some((p) => p.toLowerCase() === dest.toLowerCase())) { C.fail('اختر اسماً جديداً للملف الناتج.'); return; }
  C.startJob(`تمويه «${c.name}» في «${C.baseName(cover)}»`, async (job) => {
    const r = await new C.Call('disguise.carry').file('cover', cover, 'r').file('in', c.path, 'r').file('out', dest, 'trunc').run({ job: job.id });
    C.check(r);
    C.rememberContainer({ key: C.fileKey(dest), path: dest, name: C.baseName(dest), format: c.format || 'QsCrypt', carrier: true });
    return { dest };
  }, { kind: 'encrypt' });
}

/** Takes the container out of the file that carries it, as a .qsv file. */
export async function takeOut(c) {
  if (!c.path) return;
  if (isOpen(c.path)) { C.fail('أقفل الخزنة أولاً.'); return; }
  const dest = await C.saveAs({ defaultPath: C.baseName(c.path).replace(/\.[^.]*$/, '') + '.qsv', title: 'حفظ الحاوية', filters: [{ name: 'QsCrypt', extensions: ['qsv'] }] });
  if (!dest) return;
  C.startJob(`إخراج الحاوية من «${c.name}»`, async (job) => {
    const r = await new C.Call('disguise.uncarry').file('in', c.path, 'r').file('out', dest, 'trunc').run({ job: job.id });
    C.check(r);
    C.rememberContainer({ key: C.fileKey(dest), path: dest, name: C.baseName(dest), format: 'QsCrypt' });
    return { dest };
  }, { kind: 'export' });
}

/** Whether a file carries a container: {start, size} or null. */
export async function carrierOf(path) {
  try {
    const sn = C.parseJson(await invoke('engine_sniff', { path }));
    return sn.kind === 'carrier' ? { start: sn.start, size: sn.containerSize } : null;
  } catch { return null; }
}
