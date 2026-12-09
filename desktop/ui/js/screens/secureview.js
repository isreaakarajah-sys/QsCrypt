// Showing a view-only file: from memory only (never a plain copy on disk),
// without a save button, hidden from screenshots while open, and with the
// recipient's name over it when the file asks for a watermark.

import { computed, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';

const TYPES = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp', mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime', mp3: 'audio/mpeg', m4a: 'audio/mp4', wav: 'audio/wav', ogg: 'audio/ogg', pdf: 'application/pdf', txt: 'text/plain' };

/** Opens the viewer on bytes already decrypted in memory. */
export function showSecure({ name, bytes, watermark = '', signature = '' }) {
  const ext = C.ext(name);
  const url = URL.createObjectURL(new Blob([bytes], { type: TYPES[ext] || 'application/octet-stream' }));
  let text = '';
  if (C.kindOf(name) === 'txt') text = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 2 << 20));
  S.secureView = { name, url, kind: C.kindOf(name), text, watermark, signature };
}

export const SecureView = {
  setup() {
    const v = computed(() => S.secureView);
    let before = false;
    const close = () => {
      if (v.value) URL.revokeObjectURL(v.value.url);
      S.secureView = null;
    };
    const key = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } else if (e.ctrlKey && ['s', 'p'].includes(e.key.toLowerCase())) e.preventDefault(); };
    onMounted(async () => {
      window.addEventListener('keydown', key, true);
      before = !!S.global.protectScreen;
      if (!before) await invoke('set_protected', { on: true }).catch(() => {});
    });
    onBeforeUnmount(async () => {
      window.removeEventListener('keydown', key, true);
      if (!before) await invoke('set_protected', { on: false }).catch(() => {});
    });
    // The watermark: the name repeated across the whole picture.
    const marks = computed(() => (v.value && v.value.watermark ? Array.from({ length: 24 }, (_, i) => i) : []));
    return { v, close, marks, C };
  },
  template: `<div class="secureview" @contextmenu.prevent>
    <div class="sv-top">
      <i class="ic i-eye" style="color:var(--brass)"></i>
      <div class="grow" style="min-width:0"><div class="t-item ell">{{ v.name }}</div><div class="t-small muted">عرض فقط · لا يُحفظ منه شيء على الحاسوب، ولقطات الشاشة تظهر سوداء</div></div>
      <span v-if="v.signature" class="sigbadge" :class="{bad: v.signature.startsWith('!')}"><i class="ic s16" :class="v.signature.startsWith('!') ? 'i-alert' : 'i-check'"></i>{{ v.signature.replace(/^!/, '') }}</span>
      <button class="btn secondary sm" @click="close"><i class="ic i-close"></i>إغلاق</button>
    </div>
    <div class="sv-body">
      <img v-if="v.kind === 'img'" :src="v.url" draggable="false" alt="">
      <video v-else-if="v.kind === 'vid'" :src="v.url" controls autoplay controlslist="nodownload noremoteplayback" disablepictureinpicture></video>
      <audio v-else-if="v.kind === 'aud'" :src="v.url" controls autoplay controlslist="nodownload"></audio>
      <iframe v-else-if="v.kind === 'pdf'" :src="v.url + '#toolbar=0&navpanes=0'" title="PDF"></iframe>
      <pre v-else-if="v.kind === 'txt'" class="text" dir="auto">{{ v.text }}</pre>
      <div v-else class="empty"><div class="t-title">لا يمكن عرض هذا النوع داخل QsCrypt</div><div class="t-body muted">صاحب الملف جعله «عرض فقط»، فلا يُحفظ منه نسخة.</div></div>
      <div v-if="marks.length" class="sv-marks" aria-hidden="true"><span v-for="i in marks" :key="i">{{ v.watermark }}</span></div>
    </div>
  </div>`,
};
