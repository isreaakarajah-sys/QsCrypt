// The secure camera (the laptop's webcam): photos go straight into an open
// vault, never to the disk unencrypted. Also reads QR codes (contacts,
// messages) with the vendored jsQR.

import { ref, computed, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S } from '../core.js';

export const Camera = {
  props: { handle: Number, path: String, scan: Boolean, onCode: Function },
  setup(props) {
    const video = ref(null);
    const err = ref('');
    const ready = ref(false);
    const shots = ref(0);
    const flash = ref(false);
    const target = ref(props.handle || (S.sessions.find((s) => !s.info.readOnly) || {}).handle || 0);
    const vaults = computed(() => S.sessions.filter((s) => !s.info.readOnly));
    let stream = null, raf = 0, last = 0;

    const start = async () => {
      try {
        stream = await navigator.mediaDevices.getUserMedia({ video: { width: { ideal: 1920 }, height: { ideal: 1080 } }, audio: false });
        video.value.srcObject = stream;
        await video.value.play();
        ready.value = true;
        if (props.scan) scanLoop();
      } catch (e) {
        err.value = e && e.name === 'NotAllowedError' ? 'رُفض الوصول إلى الكاميرا. اسمح لـ QsCrypt من إعدادات ويندوز ← الخصوصية ← الكاميرا.' : e && e.name === 'NotFoundError' ? 'لا توجد كاميرا متصلة بهذا الحاسوب.' : 'تعذّر تشغيل الكاميرا: ' + (e && e.message ? e.message : e);
      }
    };
    const stop = () => { cancelAnimationFrame(raf); if (stream) stream.getTracks().forEach((t) => t.stop()); stream = null; };
    onMounted(start);
    onBeforeUnmount(stop);

    const canvas = document.createElement('canvas');
    let pass = 0;
    const seen = new Set();
    const status = ref('');
    const progress = ref(null);
    function scanLoop() {
      raf = requestAnimationFrame(scanLoop);
      const now = performance.now();
      if (now - last < 110 || !video.value || video.value.readyState < 2) return;
      last = now;
      const v = video.value;
      const vw = v.videoWidth, vh = v.videoHeight;
      if (!vw || !vh) return;
      // Every other look: the middle of the picture at full resolution. A
      // dense code (a linking code from the phone) held up to the camera
      // needs every pixel; the whole picture, made smaller, finds the rest.
      let sx = 0, sy = 0, sw = vw, sh = vh, scale = Math.min(1, 1280 / vw);
      if (pass++ % 2) { sw = Math.round(vw * 0.62); sh = Math.round(vh * 0.62); sx = (vw - sw) >> 1; sy = (vh - sh) >> 1; scale = 1; }
      canvas.width = Math.round(sw * scale); canvas.height = Math.round(sh * scale);
      const g = canvas.getContext('2d', { willReadFrequently: true });
      g.drawImage(v, sx, sy, sw, sh, 0, 0, canvas.width, canvas.height);
      const d = g.getImageData(0, 0, canvas.width, canvas.height);
      // Every third look also tries light-on-dark codes (a code shown in dark mode).
      const r = window.jsQR(d.data, d.width, d.height, { inversionAttempts: pass % 3 === 0 ? 'attemptBoth' : 'dontInvert' });
      if (!r || !r.data || seen.has(r.data)) return;
      seen.add(r.data);
      // onCode may ask for more codes (a message over several codes): it
      // returns what to show meanwhile, and the camera keeps looking.
      const more = props.onCode ? props.onCode(r.data) : '';
      if (more && typeof more === 'object') { status.value = more.text || ''; progress.value = more.n ? { n: more.n, have: new Set(more.have || []) } : null; return; }
      if (typeof more === 'string' && more) { status.value = more; if (navigator.vibrate) navigator.vibrate(30); return; }
      stop();
    }

    async function shoot() {
      const s = C.sessionOf(target.value);
      if (!s) { C.fail('افتح خزنة أولاً'); return; }
      const v = video.value;
      canvas.width = v.videoWidth; canvas.height = v.videoHeight;
      canvas.getContext('2d').drawImage(v, 0, 0);
      flash.value = true; setTimeout(() => (flash.value = false), 160);
      const blob = await new Promise((r) => canvas.toBlob(r, 'image/jpeg', 0.92));
      const d = new Date();
      const name = `IMG_${d.getFullYear()}${C.pad2(d.getMonth() + 1)}${C.pad2(d.getDate())}_${C.pad2(d.getHours())}${C.pad2(d.getMinutes())}${C.pad2(d.getSeconds())}.jpg`;
      const dir = target.value === props.handle && props.path ? props.path : '/';
      const r = await C.callWithBody('fs.put', { handle: s.handle, path: C.joinPath(dir, name), data: 0 }, new Uint8Array(await blob.arrayBuffer()));
      if (!r.ok) { C.fail(r.error); return; }
      shots.value++;
      S.vaultChangedHandle = null; S.vaultChanged = (S.vaultChanged || 0) + 1;
      C.refreshInfo(s);
    }
    return { props, video, err, ready, shots, flash, target, vaults, shoot, C, status, progress };
  },
  template: `<div class="vbar"><button class="back" @click="C.back()"><i class="ic i-back"></i></button>
    <div class="crumbs"><span class="c cur">{{ props.scan ? 'وجّه رمز QR إلى الكاميرا' : 'الكاميرا الآمنة' }}</span></div>
    <template v-if="!props.scan && vaults.length"><span class="t-small">الحفظ في</span><qs-select v-model="target" :options="vaults.map(s => ({value: s.handle, label: s.title}))" style="width:190px;height:34px"></qs-select></template>
  </div>
  <div class="camera" :class="{flash}">
    <video ref="video" muted playsinline></video>
    <div v-if="props.scan && ready" class="scanframe"></div>
    <div v-if="props.scan && (status || progress)" class="scanstatus" :class="{wide: progress}">
      <div>{{ status }}</div>
      <div v-if="progress" class="scancells"><i v-for="k in progress.n" :key="k" :class="{on: progress.have.has(k)}"></i></div>
    </div>
    <div v-if="err" class="empty"><div class="tile"><i class="ic i-camera" style="width:26px;height:26px"></i></div><div class="t-title">الكاميرا</div><div class="t-body muted">{{ err }}</div></div>
  </div>
  <div v-if="!props.scan" class="foot" style="align-items:center;justify-content:center">
    <span class="t-small" style="flex:1">{{ shots ? 'حُفظت ' + C.count(shots, ['صورة واحدة', 'صورتان', 'صور', 'صورة']) + ' داخل الخزنة' : 'الصور تُحفظ مشفّرة داخل الخزنة مباشرة' }}</span>
    <button class="shutter" :disabled="!ready || !vaults.length" title="التقاط (مسافة)" @click="shoot"><i></i></button>
    <span style="flex:1"></span>
  </div>`,
};
