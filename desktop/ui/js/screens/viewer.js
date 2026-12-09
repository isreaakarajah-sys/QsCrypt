// Viewers: pictures, video, audio, PDF and text, streamed from the vault
// through the qs scheme. Nothing is decrypted to the disk.

import { ref, computed, watch, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { ImageViewer } from './imageviewer.js';

export const Viewer = {
  components: { ImageViewer },
  props: { handle: Number, path: String, list: Array, kind: String, title: String },
  setup(props) {
    const idx = ref(Math.max(0, (props.list || []).findIndex((x) => x.path === props.path)));
    const cur = computed(() => (props.list && props.list[idx.value]) || { path: props.path, name: C.baseName(props.path) });
    const url = computed(() => C.vaultUrl(props.handle, cur.value.path));
    const zoom = ref(1);
    const text = ref('');
    const textErr = ref('');
    const imgErr = ref(false);
    const k = computed(() => C.kindOf(cur.value.name));

    async function loadText() {
      if (k.value !== 'txt') return;
      text.value = ''; textErr.value = '';
      try {
        const r = await fetch(url.value, { headers: { Range: 'bytes=0-2097151' } });
        const b = new Uint8Array(await r.arrayBuffer());
        let t = new TextDecoder('utf-8', { fatal: false }).decode(b);
        if (cur.value.size > b.length) t += '\n\n… (عُرضت أول 2MB فقط)';
        text.value = t;
      } catch (e) { textErr.value = String(e); }
    }
    watch(cur, () => { zoom.value = 1; imgErr.value = false; loadText(); }, { immediate: true });

    const next = (d) => { const n = (props.list || []).length; if (n > 1) idx.value = (idx.value + d + n) % n; };
    const key = (e) => {
      if (S.dialogs.length || props.kind === 'img') return;
      if (e.key === 'ArrowLeft') next(1);
      else if (e.key === 'ArrowRight') next(-1);
      else if (e.key === 'Escape') C.back();
      else if (k.value === 'img' && (e.key === '+' || e.key === '=')) zoom.value = Math.min(6, zoom.value * 1.25);
      else if (k.value === 'img' && e.key === '-') zoom.value = Math.max(0.2, zoom.value / 1.25);
    };
    onMounted(() => window.addEventListener('keydown', key));
    onBeforeUnmount(() => window.removeEventListener('keydown', key));
    const wheel = (e) => { if (k.value !== 'img' || !e.ctrlKey) return; e.preventDefault(); zoom.value = Math.max(0.2, Math.min(6, zoom.value * (e.deltaY < 0 ? 1.15 : 1 / 1.15))); };

    const save = async () => {
      const dest = await C.saveAs({ defaultPath: cur.value.name, title: 'حفظ نسخة غير مشفّرة' });
      if (!dest) return;
      C.startJob(`حفظ «${cur.value.name}»`, async (job) => {
        const r = C.parseJson(await invoke('vault_export', { handle: props.handle, path: cur.value.path, dest, overwrite: true, job: job.id }));
        if (!r.ok) throw Object.assign(new Error(C.errorText(r.code, r.message)), { text: C.errorText(r.code, r.message) });
      }, { kind: 'export' });
    };
    const fullscreen = async () => { const w = C.appWindow(); await w.setFullscreen(!(await w.isFullscreen())); };
    const viewOnly = computed(() => C.isViewOnly(C.sessionOf(props.handle)));
    const watermark = computed(() => C.sessionPolicy(C.sessionOf(props.handle)).watermark || '');
    return { viewOnly, watermark, props, idx, cur, url, zoom, text, textErr, imgErr, k, next, wheel, save, fullscreen, C,
      count: computed(() => (props.list || []).length) };
  },
  template: `<image-viewer v-if="props.kind === 'img'" :handle="props.handle" :path="props.path" :list="props.list"></image-viewer>
  <template v-else><div class="vbar">
    <button class="back" title="رجوع" @click="C.back()"><i class="ic i-back"></i></button>
    <div class="crumbs"><span class="c cur">{{ cur.name }}</span><span v-if="count > 1" class="t-mono">{{ idx + 1 }} / {{ count }}</span></div>
    <template v-if="k === 'img'">
      <button class="iconbtn" title="تصغير" @click="zoom = Math.max(.2, zoom / 1.25)"><i class="ic i-zoom" style="transform:scale(.8)"></i></button>
      <span class="t-mono" style="min-width:40px;text-align:center">{{ Math.round(zoom * 100) }}%</span>
      <button class="iconbtn" title="تكبير" @click="zoom = Math.min(6, zoom * 1.25)"><i class="ic i-zoom"></i></button>
    </template>
    <button class="iconbtn" title="ملء الشاشة" @click="fullscreen"><i class="ic i-monitor"></i></button>
    <button v-if="!viewOnly" class="iconbtn" title="حفظ نسخة على الحاسوب" @click="save"><i class="ic i-download"></i></button>
  </div>
  <div class="viewer" :class="'k-' + k" @wheel="wheel">
    <button v-if="count > 1" class="nav prev" @click="next(-1)" title="السابق"><i class="ic i-chev" style="transform:scaleX(-1)"></i></button>
    <template v-if="k === 'img'">
      <img v-if="!imgErr" :src="url" :style="{transform: 'scale(' + zoom + ')'}" draggable="false" @error="imgErr = true">
      <div v-else class="empty"><div class="t-title">تعذّر عرض الصورة</div><div class="t-body muted">صيغة غير مدعومة في عارض ويندوز المدمج (مثل HEIC بلا امتداد HEIF). احفظ نسخة أو ركّب الخزنة كقرص.</div></div>
    </template>
    <video v-else-if="k === 'vid'" :src="url" controls autoplay controlslist="nodownload noremoteplayback" disablepictureinpicture></video>
    <div v-else-if="k === 'aud'" class="audio"><div class="tile" style="width:84px;height:84px;border-radius:24px"><i class="ic i-music" style="width:40px;height:40px"></i></div><div class="t-title" style="margin:14px 0 10px">{{ cur.name }}</div><audio :src="url" controls autoplay controlslist="nodownload"></audio></div>
    <iframe v-else-if="k === 'pdf'" :src="viewOnly ? url + '#toolbar=0&navpanes=0' : url" title="PDF"></iframe>
    <pre v-else-if="k === 'txt'" class="text" dir="auto">{{ textErr || text }}</pre>
    <button v-if="count > 1" class="nav next" @click="next(1)" title="التالي"><i class="ic i-chev"></i></button>
    <div v-if="watermark" class="sv-marks" aria-hidden="true"><span v-for="i in 24" :key="i">{{ watermark }}</span></div>
  </div></template>`,
};
