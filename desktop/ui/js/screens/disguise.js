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

// ------------------------------------------------------------------ the screen

import { ref, computed, onMounted } from '../vendor/vue.esm-browser.prod.js';

const LOOKS = [
  { ext: 'mp4', label: 'فيديو', icon: 'video' },
  { ext: 'jpg', label: 'صورة', icon: 'image' },
  { ext: 'pdf', label: 'مستند PDF', icon: 'file' },
  { ext: 'docx', label: 'مستند Word', icon: 'file' },
  { ext: 'zip', label: 'أرشيف', icon: 'archive' },
  { ext: 'dat', label: 'ملف بيانات', icon: 'hdd' },
];

/** Disguising a container: pick it, then another extension, or hide it inside a real file. */
export const DisguiseView = {
  props: { path: String },
  setup(props) {
    const path = ref(props.path || '');
    const kind = ref('');
    const custom = ref('');
    const busy = ref(false);
    // Only QsCrypt containers can be disguised (others are recognised by their name).
    const known = computed(() => S.containers.filter((c) => c.kind !== 'usb' && c.path && (!c.format || c.format === 'QsCrypt')));
    async function inspect() {
      kind.value = '';
      if (!path.value) return;
      try { kind.value = C.parseJson(await invoke('engine_sniff', { path: path.value })).kind || 'unknown'; } catch { kind.value = 'unknown'; }
    }
    onMounted(inspect);
    const record = () => known.value.find((c) => c.path === path.value) || { key: C.fileKey(path.value), path: path.value, name: C.baseName(path.value), format: 'QsCrypt' };
    const pick = async () => {
      const g = await C.pickFiles({ multiple: false, title: 'اختر الحاوية' });
      if (g.length) { path.value = g[0]; inspect(); }
    };
    const choose = (p) => { path.value = p; inspect(); };
    const open = computed(() => path.value && isOpen(path.value));
    const cur = computed(() => C.ext(path.value));
    async function setExt(ext) {
      ext = String(ext || '').trim().replace(/^\.+/, '').toLowerCase();
      if (!/^[a-z0-9]{1,8}$/.test(ext)) { C.fail('امتداد غير صالح (حروف إنجليزية وأرقام فقط).'); return; }
      if (open.value) { C.fail('أقفل الخزنة أولاً.'); return; }
      busy.value = true;
      try {
        const dir = C.dirName(path.value), base = C.baseName(path.value).replace(/\.[^.]*$/, '');
        const name = await invoke('fs_free_name', { dir, name: `${base}.${ext}` });
        const to = C.winJoin(dir, name);
        await invoke('fs_rename', { from: path.value, to });
        const c = record();
        C.forgetContainer(c.key);
        C.rememberContainer({ ...c, key: C.fileKey(to), path: to, name: C.baseName(to) });
        path.value = to;
        C.toast(`صارت «${C.baseName(to)}»، وأيقونتها في ويندوز أيقونة ${ext.toUpperCase()}`, 'ok');
      } catch (e) { C.fail(C.hostError(e)); } finally { busy.value = false; }
    }
    const carry = async () => { await carryIn(record()); };
    const out = async () => { await takeOut(record()); };
    return { S, C, path, kind, custom, busy, known, pick, choose, open, cur, setExt, carry, out, LOOKS };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">تمويه حاوية</h1><div class="t-small">تبدو ملفاً عادياً، ويفتحها QsCrypt وحده مهما كان امتدادها</div></div></div>
    <div class="card" style="margin-top:12px">
      <div class="t-label">الحاوية</div>
      <div style="display:flex;gap:8px;align-items:center;margin-top:8px">
        <div class="grow ell t-item" dir="auto">{{ path ? C.baseName(path) : 'لم تُختر بعد' }}</div>
        <button class="btn secondary sm" @click="pick"><i class="ic i-folder"></i>اختر ملفاً…</button>
      </div>
      <div v-if="known.length" class="chips" style="margin-top:10px"><button v-for="c in known.slice(0, 8)" :key="c.key" class="chip" :class="{on: c.path === path}" @click="choose(c.path)">{{ c.name }}</button></div>
      <div v-if="path && kind === 'unknown'" class="note coral" style="margin-top:10px"><i class="ic i-alert"></i><span>هذا الملف ليس حاوية QsCrypt.</span></div>
      <div v-if="open" class="note" style="margin-top:10px"><i class="ic i-lock"></i><span>الحاوية مفتوحة الآن: أقفلها أولاً.</span></div>
    </div>
    <template v-if="!path || !(kind === 'container' || kind === 'carrier')">
      <div class="grid2" style="margin-top:12px">
        <div class="card dg-how"><div class="tile"><i class="ic i-edit"></i></div><div class="t-item-l">امتداد آخر</div><div class="t-small">تصير «خزنتي.qsv» مثلاً «رحلة.mp4» بأيقونة فيديو. لا يتغير فيها شيء، وQsCrypt يعرفها من محتواها لا من اسمها.</div></div>
        <div class="card dg-how"><div class="tile"><i class="ic i-mask"></i></div><div class="t-item-l">داخل ملف حقيقي</div><div class="t-small">فيديو يُشغَّل أو صورة تُعرض أو PDF يُفتح كالمعتاد، وفي آخره الحاوية كاملة تُفتح في QsCrypt وحده.</div></div>
      </div>
      <div class="note" style="margin-top:12px"><i class="ic i-info"></i><span>لحاويات QsCrypt. اختر الحاوية أعلاه، أو من «خزناتي»: قائمة الحاوية ← تمويه.</span></div>
    </template>
    <template v-if="path && (kind === 'container' || kind === 'carrier')">
      <div class="card" style="margin-top:12px">
        <div class="t-item-l">امتداد آخر</div>
        <div class="t-small" style="margin-top:4px">يتغير الامتداد فتتغير أيقونة الملف في ويندوز تلقائياً. الامتداد الآن: <b dir="ltr">.{{ cur || '—' }}</b></div>
        <div class="looks">
          <button v-for="l in LOOKS" :key="l.ext" class="look" :class="{on: cur === l.ext}" :disabled="busy || open" @click="setExt(l.ext)"><i class="ic s20" :class="'i-' + l.icon"></i><span>{{ l.label }}</span><span class="t-mono">.{{ l.ext }}</span></button>
        </div>
        <div style="display:flex;gap:8px;margin-top:10px;align-items:center"><qs-field v-model="custom" mono placeholder="امتداد آخر، مثل mkv" style="width:200px"></qs-field><button class="btn secondary sm" :disabled="busy || open || !custom" @click="setExt(custom)">طبّق</button>
          <button v-if="cur !== 'qsv'" class="btn ghost sm" :disabled="busy || open" @click="setExt('qsv')">أرجعها .qsv</button></div>
      </div>
      <div class="card" style="margin-top:12px">
        <div class="t-item-l">داخل ملف حقيقي</div>
        <div class="t-small" style="margin-top:4px;line-height:1.8">يُنشأ ملف جديد: فيديو يُشغَّل، أو صورة تُعرض، أو PDF يُفتح كالمعتاد، وفي آخره الحاوية كاملة. يفتحه QsCrypt كحاوية فيها إضافة ونسخ وقص وحذف حسب الصلاحيات.</div>
        <div style="display:flex;gap:8px;margin-top:10px">
          <button v-if="kind === 'container'" class="btn primary sm" :disabled="busy || open" @click="carry"><i class="ic i-mask"></i>اختر فيديو أو صورة أو PDF…</button>
          <button v-else class="btn secondary sm" :disabled="busy || open" @click="out"><i class="ic i-export"></i>إخراج الحاوية من هذا الملف…</button>
        </div>
        <div v-if="kind === 'carrier'" class="note mint" style="margin-top:10px"><i class="ic i-check"></i><span>هذا الملف يحمل حاوية بالفعل.</span></div>
      </div>
    </template>
  </div>`,
};
