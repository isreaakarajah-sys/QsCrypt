// The picture viewer: a dark stage, soft cross-fades, a strip of
// thumbnails, arrows / swipe, zoom and pan, slideshow, rotation and an
// information panel. The next and previous pictures are decoded ahead of
// time, so moving between them is immediate. Everything streams from the
// vault through the qs scheme; nothing is decrypted to the disk.

import { ref, computed, watch, nextTick, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';

const SLIDE_MS = 4000;
const MAX_ZOOM = 8;

export const ImageViewer = {
  props: { handle: Number, path: String, list: Array },
  setup(props) {
    const items = computed(() => (props.list && props.list.length ? props.list : [{ path: props.path, name: C.baseName(props.path), size: 0 }]));
    const idx = ref(Math.max(0, items.value.findIndex((x) => x.path === props.path)));
    const cur = computed(() => items.value[idx.value] || items.value[0]);
    const urlOf = (it) => C.vaultUrl(props.handle, it.path);

    // ---- decoding ahead: a few decoded pictures around the current one.
    const cache = new Map(); // url -> Promise<HTMLImageElement>
    function decoded(url) {
      if (cache.has(url)) return cache.get(url);
      const img = new Image();
      img.decoding = 'async';
      img.src = url;
      const p = img.decode().then(() => img);
      p.catch(() => cache.delete(url));
      cache.set(url, p);
      // Keep the cache small (pictures can be large).
      while (cache.size > 7) cache.delete(cache.keys().next().value);
      return p;
    }
    function preload() {
      const n = items.value.length;
      for (const d of [1, -1, 2]) if (n > 1) decoded(urlOf(items.value[(idx.value + d + n) % n]));
    }

    // ---- two layers: the picture shown, and the one fading in over it.
    const layers = ref([{ key: 0, url: '', w: 0, h: 0, on: true }]);
    let seq = 1, ticket = 0;
    const failed = ref(false);
    const loading = ref(false);
    const dims = ref({ w: 0, h: 0 });
    async function show() {
      const it = cur.value, url = urlOf(it), mine = ++ticket;
      failed.value = false;
      const slow = setTimeout(() => { if (mine === ticket) loading.value = true; }, 150);
      try {
        const img = await decoded(url);
        if (mine !== ticket) return;
        dims.value = { w: img.naturalWidth, h: img.naturalHeight };
        resetView();
        const layer = { key: seq++, url, on: false };
        layers.value = [...layers.value.slice(-1), layer];
        await nextTick();
        requestAnimationFrame(() => { layer.on = true; layers.value = [...layers.value]; });
        setTimeout(() => { if (mine === ticket) layers.value = layers.value.filter((l) => l.key === layer.key); }, 400);
      } catch {
        if (mine === ticket) { failed.value = true; layers.value = []; }
      } finally {
        clearTimeout(slow);
        if (mine === ticket) loading.value = false;
      }
      preload();
      scrollStrip();
    }
    watch(idx, show);

    // ---- moving
    const count = computed(() => items.value.length);
    const go = (d) => { const n = count.value; if (n > 1) idx.value = (idx.value + d + n) % n; };
    const goTo = (i) => { idx.value = i; };

    // ---- zoom, pan, rotation
    const zoom = ref(1), tx = ref(0), ty = ref(0), rot = ref(0);
    function resetView() { zoom.value = 1; tx.value = 0; ty.value = 0; rot.value = 0; }
    const stage = ref(null);
    function zoomAt(factor, cx, cy) {
      const el = stage.value; if (!el) return;
      const r = el.getBoundingClientRect();
      const px = (cx ?? r.left + r.width / 2) - (r.left + r.width / 2);
      const py = (cy ?? r.top + r.height / 2) - (r.top + r.height / 2);
      const z0 = zoom.value, z1 = Math.max(1, Math.min(MAX_ZOOM, z0 * factor));
      if (z1 === z0) return;
      // Keep the point under the cursor where it is.
      tx.value = px - ((px - tx.value) * z1) / z0;
      ty.value = py - ((py - ty.value) * z1) / z0;
      zoom.value = z1;
      if (z1 === 1) { tx.value = 0; ty.value = 0; }
    }
    const wheel = (e) => { e.preventDefault(); zoomAt(e.deltaY < 0 ? 1.18 : 1 / 1.18, e.clientX, e.clientY); };
    const dbl = (e) => { if (zoom.value > 1) resetView(); else zoomAt(2.5, e.clientX, e.clientY); };
    const rotate = (d) => { rot.value = (rot.value + d + 360) % 360; };

    // Dragging: pans when zoomed in, otherwise a swipe to the next picture.
    let drag = null;
    const swipeX = ref(0);
    const down = (e) => {
      if (e.button !== 0) return;
      drag = { x: e.clientX, y: e.clientY, tx: tx.value, ty: ty.value, t: Date.now() };
      e.currentTarget.setPointerCapture(e.pointerId);
    };
    const move = (e) => {
      poke();
      if (!drag) return;
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (zoom.value > 1) { tx.value = drag.tx + dx; ty.value = drag.ty + dy; }
      else swipeX.value = dx;
    };
    const up = (e) => {
      if (!drag) return;
      const dx = e.clientX - drag.x, fast = Date.now() - drag.t < 300;
      if (zoom.value === 1 && (Math.abs(dx) > 90 || (fast && Math.abs(dx) > 40))) go(dx < 0 ? 1 : -1); // RTL: drag left = next
      swipeX.value = 0;
      drag = null;
    };

    const imgStyle = computed(() => ({
      transform: `translate(${tx.value + swipeX.value}px, ${ty.value}px) scale(${zoom.value}) rotate(${rot.value}deg)`,
      cursor: zoom.value > 1 ? (drag ? 'grabbing' : 'grab') : 'default',
      transition: drag ? 'none' : undefined,
    }));

    // ---- slideshow
    const playing = ref(false);
    const slidePct = ref(0);
    let timer = null, started = 0;
    function tick() {
      const p = (Date.now() - started) / SLIDE_MS;
      slidePct.value = Math.min(100, p * 100);
      if (p >= 1) { started = Date.now(); go(1); }
      timer = requestAnimationFrame(tick);
    }
    function play(on = !playing.value) {
      playing.value = on;
      cancelAnimationFrame(timer);
      slidePct.value = 0;
      if (on) { started = Date.now(); timer = requestAnimationFrame(tick); }
    }
    watch(idx, () => { if (playing.value) started = Date.now(); });

    // ---- chrome that fades when the mouse rests
    const idle = ref(false);
    let idleT = null;
    function poke() { idle.value = false; clearTimeout(idleT); idleT = setTimeout(() => { idle.value = true; }, 2600); }

    // ---- thumbnails (only those near the current one get an image)
    const strip = ref(null);
    const near = (i) => Math.abs(i - idx.value) <= 40;
    function scrollStrip() {
      nextTick(() => {
        const el = strip.value && strip.value.querySelector('.th.cur');
        if (el) el.scrollIntoView({ block: 'nearest', inline: 'center', behavior: 'smooth' });
      });
    }

    // ---- information
    const info = ref(false);
    const ext = computed(() => { const n = cur.value.name, i = n.lastIndexOf('.'); return i > 0 ? n.slice(i + 1).toUpperCase() : ''; });
    const mp = computed(() => (dims.value.w ? ((dims.value.w * dims.value.h) / 1e6).toFixed(1) : ''));

    // ---- keys
    const key = (e) => {
      if (S.dialogs.length) return;
      poke();
      const k = e.key;
      if (k === 'ArrowLeft') go(1);
      else if (k === 'ArrowRight') go(-1);
      else if (k === 'Home') goTo(0);
      else if (k === 'End') goTo(count.value - 1);
      else if (k === '+' || k === '=') zoomAt(1.25);
      else if (k === '-') zoomAt(1 / 1.25);
      else if (k === '0') resetView();
      else if (k === 'r' || k === 'R' || k === 'ق') rotate(e.shiftKey ? -90 : 90);
      else if (k === ' ') { e.preventDefault(); play(); }
      else if (k === 'i' || k === 'I' || k === 'ه') info.value = !info.value;
      else if (k === 'f' || k === 'F' || k === 'ب') fullscreen();
      else if (k === 'Escape') { if (zoom.value > 1) resetView(); else C.back(); }
      else return;
      e.stopPropagation();
    };
    onMounted(() => { window.addEventListener('keydown', key, true); show(); poke(); });
    onBeforeUnmount(() => { window.removeEventListener('keydown', key, true); play(false); clearTimeout(idleT); cache.clear(); });

    const save = async () => {
      const it = cur.value;
      const dest = await C.saveAs({ defaultPath: it.name, title: 'حفظ نسخة غير مشفّرة' });
      if (!dest) return;
      C.startJob(`حفظ «${it.name}»`, async (job) => {
        const r = C.parseJson(await invoke('vault_export', { handle: props.handle, path: it.path, dest, overwrite: true, job: job.id }));
        if (!r.ok) throw Object.assign(new Error(C.errorText(r.code, r.message)), { text: C.errorText(r.code, r.message) });
      }, { kind: 'export' });
    };
    const fullscreen = async () => { const w = C.appWindow(); await w.setFullscreen(!(await w.isFullscreen())); };

    const session = computed(() => C.sessionOf(props.handle));
    const viewOnly = computed(() => C.isViewOnly(session.value));
    const watermark = computed(() => C.sessionPolicy(session.value).watermark || '');
    return { viewOnly, watermark, C, items, idx, cur, count, layers, failed, loading, dims, go, goTo, zoom, rot, stage, wheel, dbl, rotate, resetView, zoomAt,
      down, move, up, imgStyle, playing, play, slidePct, idle, poke, strip, near, urlOf, info, ext, mp, save, fullscreen };
  },
  template: `<div class="iv" :class="{idle: idle && !info}" @mousemove="poke">
    <div class="iv-top">
      <button class="iv-btn" title="رجوع (Esc)" @click="C.back()"><i class="ic i-back"></i></button>
      <div class="iv-name"><span class="ell">{{ cur.name }}</span><span v-if="count > 1" class="t-mono">{{ idx + 1 }} / {{ count }}</span></div>
      <button class="iv-btn" title="تصغير (-)" @click="zoomAt(1 / 1.25)"><i class="ic i-zoom" style="transform:scale(.8)"></i></button>
      <span class="t-mono iv-z" @click="resetView" title="ملاءمة (0)">{{ Math.round(zoom * 100) }}%</span>
      <button class="iv-btn" title="تكبير (+)" @click="zoomAt(1.25)"><i class="ic i-zoom"></i></button>
      <button class="iv-btn" title="تدوير (R)" @click="rotate(90)"><i class="ic i-refresh"></i></button>
      <button v-if="count > 1" class="iv-btn" :class="{on: playing}" :title="playing ? 'إيقاف العرض (مسافة)' : 'عرض شرائح (مسافة)'" @click="play()"><i class="ic" :class="playing ? 'i-pause' : 'i-play'"></i></button>
      <button class="iv-btn" :class="{on: info}" title="معلومات (I)" @click="info = !info"><i class="ic i-info"></i></button>
      <button class="iv-btn" title="ملء الشاشة (F)" @click="fullscreen"><i class="ic i-monitor"></i></button>
      <button v-if="!viewOnly" class="iv-btn" title="حفظ نسخة على الحاسوب" @click="save"><i class="ic i-download"></i></button>
      <i v-if="playing" class="iv-slide" :style="{width: slidePct + '%'}"></i>
    </div>
    <div class="iv-stage" ref="stage" @wheel="wheel" @dblclick="dbl" @pointerdown="down" @pointermove="move" @pointerup="up" @pointercancel="up">
      <img v-for="l in layers" :key="l.key" :src="l.url" class="iv-img" :class="{on: l.on}" :style="imgStyle" draggable="false" alt="">
      <div v-if="loading" class="iv-spin"></div>
      <div v-if="watermark" class="sv-marks" aria-hidden="true"><span v-for="i in 24" :key="i">{{ watermark }}</span></div>
      <div v-if="failed" class="empty"><div class="t-title">تعذّر عرض الصورة</div><div class="t-body muted">صيغة لا يعرضها عارض ويندوز المدمج (مثل HEIC). احفظ نسخة أو ركّب الخزنة كقرص.</div></div>
      <button v-if="count > 1" class="iv-nav prev" title="السابق (→)" @click.stop="go(-1)" @pointerdown.stop @dblclick.stop><i class="ic i-chev" style="transform:scaleX(-1)"></i></button>
      <button v-if="count > 1" class="iv-nav next" title="التالي (←)" @click.stop="go(1)" @pointerdown.stop @dblclick.stop><i class="ic i-chev"></i></button>
    </div>
    <div v-if="count > 1" class="iv-strip" ref="strip">
      <button v-for="(it, i) in items" :key="it.path" class="th" :class="{cur: i === idx}" :title="it.name" @click="goTo(i)">
        <img v-if="near(i)" :src="urlOf(it)" loading="lazy" decoding="async" alt="" draggable="false">
      </button>
    </div>
    <transition name="iv-panel"><aside v-if="info" class="iv-info">
      <div class="t-title" style="margin-bottom:12px">معلومات الصورة</div>
      <dl>
        <dt>الاسم</dt><dd class="ell" :title="cur.name">{{ cur.name }}</dd>
        <dt>المكان</dt><dd class="ell" dir="ltr" :title="cur.path">{{ C.parentPath(cur.path) }}</dd>
        <dt>الحجم</dt><dd>{{ cur.size ? C.size(cur.size) : '—' }}</dd>
        <dt>الأبعاد</dt><dd dir="ltr">{{ dims.w ? dims.w + ' × ' + dims.h : '—' }}<span v-if="mp" class="t-mono"> · {{ mp }} MP</span></dd>
        <dt>النوع</dt><dd>{{ ext || '—' }}</dd>
        <dt v-if="cur.mtime">آخر تعديل</dt><dd v-if="cur.mtime">{{ C.date(cur.mtime) }}</dd>
        <dt>الترتيب</dt><dd>{{ idx + 1 }} من {{ count }}</dd>
      </dl>
      <div class="t-small muted" style="margin-top:14px;line-height:1.9">← → للتنقل · عجلة الفأرة للتكبير · نقرتان للتكبير السريع · اسحب للتحريك أو للتبديل · R تدوير · مسافة عرض شرائح · F ملء الشاشة</div>
    </aside></transition>
  </div>`,
};
