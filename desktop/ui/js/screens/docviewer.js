// The simple document viewer: Word, Excel, PowerPoint and CSV drawn by
// QsCrypt itself from the engine's reading (doc.view), straight from the
// vault and in memory only. Nothing in a document runs. "Open in its
// program" hands the file to Word, Excel… through the vault's drive letter,
// where it stays encrypted on the disk.

import { ref, shallowRef, computed, onMounted, onBeforeUnmount, h, watch, nextTick } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';

/** The engine's reply: its JSON, with the pictures as object URLs (`freeDoc` lets them go). */
export function unpackDoc(bytes) {
  if (!bytes || bytes.length < 8 || bytes[0] !== 0x51 || bytes[1] !== 0x53) return { ok: false, code: 'unreadable' };
  const n = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(4, true);
  let doc;
  try { doc = JSON.parse(new TextDecoder().decode(bytes.subarray(8, 8 + n))); } catch { return { ok: false, code: 'damaged' }; }
  const tail = 8 + n;
  doc.urls = (doc.pics || []).map((p) => URL.createObjectURL(new Blob([bytes.slice(tail + p.o, tail + p.o + p.n)], { type: p.m })));
  return doc;
}

export function freeDoc(doc) { for (const u of (doc && doc.urls) || []) URL.revokeObjectURL(u); }

export const DOC_ERRORS = {
  too_large: 'الملف أكبر من أن يعرضه العارض البسيط.',
  old_format: 'هذه صيغة Office القديمة (.doc أو .xls أو .ppt) أو مستند محمي بكلمة مرور، والعارض البسيط يقرأ الصيغ الحديثة فقط.',
  unsupported: 'لا يقرأ العارض البسيط هذا النوع من الملفات.',
  damaged: 'تعذّرت قراءة المستند، وقد يكون تالفاً.',
  unreadable: 'تعذّرت قراءة الملف من الخزنة.',
};

const FORMAT = { docx: 'Word', xlsx: 'Excel', pptx: 'PowerPoint', csv: 'CSV' };

const NOPIC = {
  emf: 'صورة بصيغة EMF/WMF لا يعرضها العارض البسيط',
  chart: 'مخطط بياني: يظهر عند فتح الملف ببرنامجه',
  big: 'صورة كبيرة لم تُعرض هنا',
};

const NUMERIC = /^([-+]?[\d٠-٩][\d٠-٩,]*(\.\d+)?%?|[-+]?\d(\.\d+)?E[-+]\d+|\d{4}-\d\d-\d\d( \d\d:\d\d)?|\d\d:\d\d(:\d\d)?)$/;

export function colName(i) {
  let s = '';
  for (let n = i + 1; n > 0; n = Math.floor((n - 1) / 26)) s = String.fromCharCode(65 + ((n - 1) % 26)) + s;
  return s;
}

function run(r, heading) {
  const [t, f = 0, color, z] = r;
  const st = {};
  if (f & 1) st.fontWeight = 700;
  if (f & 2) st.fontStyle = 'italic';
  const deco = [];
  if (f & 4 || f & 16) deco.push('underline');
  if (f & 8) deco.push('line-through');
  if (deco.length) st.textDecoration = deco.join(' ');
  if (color) st.color = color; else if (f & 16) st.color = '#1F5BB5';
  if (z && !heading) st.fontSize = (z / 100) + 'em';
  if (f & 32) { st.verticalAlign = 'super'; st.fontSize = '.72em'; }
  if (f & 64) { st.verticalAlign = 'sub'; st.fontSize = '.72em'; }
  return Object.keys(st).length ? h('span', { style: st }, t) : t;
}

function para(p, key) {
  const tag = p.h ? 'h' + Math.min(6, p.h) : 'p';
  const runs = p.p.map((r) => run(r, !!p.h));
  const kids = p.li ? [h('span', { class: 'li' }, p.li), ...runs] : runs;
  const style = { textAlign: { c: 'center', e: 'end', j: 'justify' }[p.a] || 'start' };
  if (p.lv) style.paddingInlineStart = (p.lv * 1.5) + 'em';
  return h(tag, { key, dir: p.d === 'r' ? 'rtl' : p.d === 'l' ? 'ltr' : 'auto', style, class: { empty: !p.p.length && !p.li } }, kids.length ? kids : '\u00a0');
}

function blocks(list, urls, keyBase = '') {
  return list.map((b, i) => {
    const key = keyBase + i;
    if (b.p) return para(b, key);
    if (b.t) {
      const rows = b.t.map((row, r) => h('tr', { key: r }, row.map((c, k) => h('td', { key: k, colspan: c.s || 1 }, blocks(c.b || [], urls, key + '.' + r + '.' + k + '.')))));
      return h('div', { key, class: 'dtbl-wrap' }, [h('table', { class: 'dtbl', dir: b.d === 'r' ? 'rtl' : 'ltr' }, [h('tbody', rows)])]);
    }
    if (b.i !== undefined) {
      const url = urls[b.i];
      return h('div', { key, class: 'dpic' }, [h('img', { src: url, alt: '', draggable: false, style: b.w ? { width: `min(100%, ${b.w}px)` } : {} })]);
    }
    if (b.x) return h('div', { key, class: 'dnopic' }, [h('i', { class: 'ic i-image s16' }), NOPIC[b.x] || 'صورة لا تُعرض هنا']);
    if (b.pg) return h('div', { key, class: 'dpage' });
    return null;
  });
}

/** A document or a workbook as the engine read it. */
export const DocBody = {
  props: { doc: Object, secure: Boolean, zoom: { type: Number, default: 1 } },
  setup(props) {
    const shown = ref(240);
    const sheet = ref(0);
    const rows = ref(300);
    const cell = ref(null);
    const scroller = ref(null);
    const sentinel = ref(null);
    // More of a long document as its end comes near (the observer reports
    // at once when watching starts, so it is started again after each step).
    let io = null;
    const observe = () => {
      if (io) io.disconnect();
      if (!sentinel.value || !scroller.value) return;
      io = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) more(); }, { root: scroller.value, rootMargin: '900px' });
      io.observe(sentinel.value);
    };
    function more() {
      const d = props.doc;
      if (!d) return;
      let grew = false;
      if (d.kind === 'sheet') {
        const n = ((d.sheets[sheet.value] || {}).r || []).length;
        if (rows.value < n) { rows.value += 600; grew = true; }
      } else {
        const n = d.format === 'pptx' ? slides.value.length * 8 : d.blocks.length;
        if (shown.value < n) { shown.value += 240; grew = true; }
      }
      if (grew) nextTick(observe);
    }
    onMounted(observe);
    watch([sentinel, scroller], observe, { flush: 'post' });
    onBeforeUnmount(() => { if (io) io.disconnect(); });
    watch(sheet, () => { rows.value = 300; cell.value = null; if (scroller.value) scroller.value.scrollTop = 0; nextTick(observe); });

    // Slides, each with the blocks that follow its marker.
    const slides = computed(() => {
      const d = props.doc;
      if (!d || d.format !== 'pptx') return [];
      const out = [];
      for (const b of d.blocks) { if (b.sl) out.push({ n: b.sl, blocks: [] }); else if (out.length) out[out.length - 1].blocks.push(b); }
      return out;
    });
    const guard = { onCopy: (e) => { if (props.secure) e.preventDefault(); }, onContextmenu: (e) => { if (props.secure) e.preventDefault(); } };

    function docView() {
      const d = props.doc;
      const note = d.more ? h('div', { class: 'dmore' }, 'المستند طويل: يعرض العارض البسيط جزأه الأول فقط. افتحه ببرنامجه لرؤيته كاملاً.') : null;
      let body;
      if (d.format === 'pptx') {
        body = slides.value.slice(0, Math.ceil(shown.value / 8)).map((s) => h('section', { key: 's' + s.n, class: 'dslide' }, [h('div', { class: 'sno' }, 'الشريحة ' + s.n), ...blocks(s.blocks, d.urls, s.n + ':')]));
      } else {
        body = [h('article', { class: 'paper' }, blocks(d.blocks.slice(0, shown.value), d.urls))];
      }
      return h('div', { class: ['docv', d.format === 'pptx' ? 'deck' : '', props.secure ? 'secure' : ''], ref: scroller, ...guard },
        [h('div', { class: 'zoomer', style: { zoom: props.zoom } }, [note, ...body, h('div', { ref: sentinel, class: 'sentinel' })])]);
    }

    function sheetView() {
      const d = props.doc;
      const sh = d.sheets[Math.min(sheet.value, d.sheets.length - 1)];
      if (!sh) return h('div', { class: 'sheetv' }, [h('div', { class: 'empty' }, [h('div', { class: 't-title' }, 'لا توجد أوراق ظاهرة في هذا الملف')])]);
      const all = sh.r;
      const cols = Math.max(1, ...all.map((r) => r.length));
      const show = all.slice(0, rows.value);
      const head = h('thead', [h('tr', [h('th', { class: 'corner' }), ...Array.from({ length: cols }, (_, c) => h('th', { key: c }, colName(c)))])]);
      const body = h('tbody', show.map((r, i) => h('tr', { key: i }, [
        h('th', String(i + 1)),
        ...Array.from({ length: cols }, (_, c) => {
          const t = r[c] || '';
          const num = t && NUMERIC.test(t);
          const on = cell.value && cell.value.r === i && cell.value.c === c;
          const ltr = num || t.startsWith('=');
          return h('td', { key: c, class: { n: num, sel: on }, title: t.length > 40 ? t : null, onClick: () => { cell.value = { r: i, c, t }; } }, ltr ? [h('span', { dir: 'ltr' }, t)] : t);
        }),
      ])));
      const note = sh.more ? h('div', { class: 'dmore' }, 'الورقة كبيرة: عُرضت أول 3000 صف و160 عموداً منها. افتح الملف ببرنامجه لرؤيتها كاملة.') : null;
      const bar = h('div', { class: 'cellbar' }, cell.value
        ? [h('span', { class: 'ref t-mono' }, colName(cell.value.c) + (cell.value.r + 1)), h('span', { class: 'txt', dir: 'auto' }, cell.value.t || '—')]
        : [h('span', { class: 'hint' }, 'اضغط خلية لترى محتواها كاملاً')]);
      const tabs = d.sheets.length > 1 ? h('div', { class: 'tabs' }, d.sheets.map((s, i) => h('button', { key: i, class: { on: i === sheet.value }, onClick: () => { sheet.value = i; } }, [h('i', { class: 'ic i-grid s14' }), s.n || ('ورقة ' + (i + 1))]))) : null;
      return h('div', { class: ['sheetv', props.secure ? 'secure' : ''], ...guard }, [
        bar, note,
        h('div', { class: 'grid-wrap', ref: scroller }, [
          h('div', { class: 'zoomer', style: { zoom: props.zoom } }, [h('table', { class: 'dgrid', dir: sh.d === 'r' ? 'rtl' : 'ltr' }, [head, body])]),
          h('div', { ref: sentinel, class: 'sentinel' }),
        ]),
        tabs,
      ]);
    }

    return () => (!props.doc ? null : props.doc.kind === 'sheet' ? sheetView() : docView());
  },
};

/** Viewable here: the formats the engine reads (old .doc/.xls/.ppt are not). */
export const canViewDoc = C.canViewDoc;

/** A document of an open vault, in the simple viewer. */
export const DocViewer = {
  components: { DocBody },
  props: { handle: Number, path: String, title: String, size: Number },
  setup(props) {
    const doc = shallowRef(null);
    const err = ref('');
    const zoom = ref(1);
    const name = computed(() => C.baseName(props.path));
    const s = computed(() => C.sessionOf(props.handle));
    const viewOnly = computed(() => C.isViewOnly(s.value));
    const watermark = computed(() => C.sessionPolicy(s.value).watermark || '');
    const fmt = computed(() => (doc.value && FORMAT[doc.value.format]) || C.ext(name.value).toUpperCase());

    onMounted(async () => {
      const bytes = await new C.Call('doc.view').put('src', { handle: props.handle, path: props.path }).put('name', name.value).bytes();
      const d = unpackDoc(bytes);
      if (!d.ok) { err.value = DOC_ERRORS[d.code] || DOC_ERRORS.damaged; return; }
      doc.value = d;
    });
    onBeforeUnmount(() => freeDoc(doc.value));

    const openExternal = async () => {
      const { mountSession } = await import('./vault.js');
      await mountSession(s.value, { openPath: props.path });
    };
    const save = async () => {
      const dest = await C.saveAs({ defaultPath: name.value, title: 'حفظ نسخة غير مشفّرة' });
      if (!dest) return;
      C.startJob(`حفظ «${name.value}»`, async (job) => {
        const r = C.parseJson(await invoke('vault_export', { handle: props.handle, path: props.path, dest, overwrite: true, job: job.id }));
        if (!r.ok) throw Object.assign(new Error(C.errorText(r.code, r.message)), { text: C.errorText(r.code, r.message) });
      }, { kind: 'export' });
    };
    const zoomBy = (k) => { zoom.value = Math.max(0.5, Math.min(2.5, Math.round(zoom.value * k * 100) / 100)); };
    const key = (e) => {
      if (S.dialogs.length) return;
      if (e.key === 'Escape') C.back();
      else if (e.ctrlKey && (e.key === '+' || e.key === '=')) { e.preventDefault(); e.stopPropagation(); zoomBy(1.15); }
      else if (e.ctrlKey && e.key === '-') { e.preventDefault(); e.stopPropagation(); zoomBy(1 / 1.15); }
      else if (e.ctrlKey && e.key === '0') { e.preventDefault(); e.stopPropagation(); zoom.value = 1; }
    };
    const wheel = (e) => { if (!e.ctrlKey) return; e.preventDefault(); zoomBy(e.deltaY < 0 ? 1.1 : 1 / 1.1); };
    onMounted(() => window.addEventListener('keydown', key, true));
    onBeforeUnmount(() => window.removeEventListener('keydown', key, true));
    const fullscreen = async () => { const w = C.appWindow(); await w.setFullscreen(!(await w.isFullscreen())); };
    return { doc, err, zoom, name, fmt, viewOnly, watermark, openExternal, save, zoomBy, wheel, fullscreen, C, mounted: computed(() => s.value && s.value.mount) };
  },
  template: `<div class="vbar">
    <button class="back" title="رجوع" @click="C.back()"><i class="ic i-back"></i></button>
    <div class="crumbs"><span class="c cur">{{ name }}</span><span class="tag neutral">{{ fmt }}</span></div>
    <template v-if="doc">
      <button class="iconbtn" title="تصغير (Ctrl -)" @click="zoomBy(1 / 1.15)"><i class="ic i-zoom" style="transform:scale(.8)"></i></button>
      <span class="t-mono" style="min-width:40px;text-align:center">{{ Math.round(zoom * 100) }}%</span>
      <button class="iconbtn" title="تكبير (Ctrl +)" @click="zoomBy(1.15)"><i class="ic i-zoom"></i></button>
    </template>
    <button class="iconbtn" title="ملء الشاشة" @click="fullscreen"><i class="ic i-monitor"></i></button>
    <button v-if="!viewOnly" class="btn secondary sm" :title="mounted ? 'يفتح الملف من القرص ' + mounted + ' ببرنامجه (Word، Excel…)، ويبقى مشفّراً في الخزنة' : 'تُركَّب الخزنة كقرص ثم يُفتح الملف ببرنامجه، ويبقى مشفّراً في الخزنة'" @click="openExternal"><i class="ic i-open"></i>افتح ببرنامجه</button>
    <button v-if="!viewOnly" class="iconbtn" title="حفظ نسخة غير مشفّرة على الحاسوب" @click="save"><i class="ic i-download"></i></button>
  </div>
  <div class="docpane" @wheel="wheel">
    <doc-body v-if="doc" :doc="doc" :zoom="zoom" :secure="viewOnly"></doc-body>
    <div v-else-if="err" class="empty"><div class="tile" style="width:64px;height:64px;border-radius:20px"><i class="ic i-doc" style="width:30px;height:30px"></i></div>
      <div class="t-title" style="margin-top:14px">لا يعرضه العارض البسيط</div><div class="t-body muted" style="max-width:440px;text-align:center">{{ err }}</div>
      <div v-if="!viewOnly" style="display:flex;gap:10px;margin-top:16px"><button class="btn primary" @click="openExternal"><i class="ic i-open"></i>افتح ببرنامجه</button><button class="btn secondary" @click="save"><i class="ic i-download"></i>حفظ نسخة…</button></div>
    </div>
    <div v-else class="empty"><div class="dspin"></div><div class="t-small muted" style="margin-top:12px">جارٍ قراءة المستند…</div></div>
    <div v-if="watermark && doc" class="sv-marks" aria-hidden="true"><span v-for="i in 24" :key="i">{{ watermark }}</span></div>
  </div>`,
};
