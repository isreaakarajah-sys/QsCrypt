// الأدوات: QsCrypt files (.qsc), hiding in pictures, QR messages, the
// benchmark, encrypted backups, and the tools of an open container.

import { ref, reactive, computed, watch, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { newProtection, policyOf, recipientCards, showRecoveryKey, ProtectionEditor, myPublic, myCard, signerName, addPaired, addSharedKeys, hasPairKeys, sharedKeyOf, saveSharedKey } from './protect.js';
import { withSource } from './unlock.js';
import { showSecure } from './secureview.js';
import { PRFS } from './unlock.js';

export const Tools = {
  setup() {
    const T = [
      ['QscEncrypt', 'shield', 'تشفير ملفات', 'ملفات .qsc بكلمة مرور أو لجهات اتصالك، مع خيارات الحماية'],
      ['QscOpen', 'unlock', 'فك ملف QsCrypt', 'افتح ملف .qsc وصلك واحفظ محتواه'],
      ['Stego', 'image', 'إخفاء داخل صورة', 'ملف مشفّر يبدو صورة عادية، أو مخفي في بكسلاتها'],
      ['Messages', 'qr', 'رسائل QR', 'نص سري ينتقل بصورة QR أو نص'],
      ['Disguise', 'mask', 'تمويه حاوية', 'امتداد آخر، أو داخل فيديو أو صورة يعمل عادياً'],
      ['Camera', 'camera', 'الكاميرا الآمنة', 'صوّر بكاميرا الحاسوب مباشرة إلى داخل خزنة'],
      ['Bench', 'bolt', 'قياس السرعة', 'سرعة خوارزميات التشفير على هذا الحاسوب'],
      ['BackupView', 'archive', 'نسخة احتياطية', 'احفظ إعداداتك وهويتك مشفّرة واسترجعها'],
    ];
    const open = async (t) => {
      if (t[0] === 'QscOpen') {
        const got = await C.pickFiles({ multiple: false, title: 'اختر ملف QsCrypt', filters: [{ name: 'QsCrypt', extensions: ['qsc'] }, { name: 'كل الملفات', extensions: ['*'] }] });
        if (got.length) C.go('QscOpen', { path: got[0], title: C.baseName(got[0]) });
        return;
      }
      if (t[0] === 'Camera') {
        const s = S.sessions.filter((x) => !x.info.readOnly);
        if (!s.length) { C.inform('الكاميرا الآمنة', 'افتح خزنة أولاً: الصور تُحفظ داخلها مباشرة، ولا تُكتب على القرص دون تشفير.'); return; }
        C.go('Camera', { handle: s[0].handle, path: '/', title: 'الكاميرا الآمنة' });
        return;
      }
      C.go(t[0], { title: t[2] });
    };
    const goTools = (s) => C.go('VaultTools', { handle: s.handle, title: s.title });
    return { T, open, S, goTools };
  },
  template: `<div class="scroll">
    <div class="head"><div class="grow"><h1>الأدوات</h1></div></div>
    <div class="tgrid">
      <button v-for="t in T" :key="t[0]" class="card click tool" @click="open(t)"><div class="tile"><i class="ic" :class="'i-' + t[1]"></i></div><div class="t-item-l">{{ t[2] }}</div><div class="t-small">{{ t[3] }}</div></button>
    </div>
    <div class="section"><span class="t">أدوات الحاويات المفتوحة</span></div>
    <div v-if="!S.sessions.length" class="t-small">افتح خزنة لتغيير كلمة مرورها، أو نسخ ترويستها احتياطياً، أو فحصها وإصلاحها.</div>
    <div v-else class="rows"><set-row v-for="s in S.sessions" :key="s.handle" icon="tools" :title="s.title" sub="كلمة المرور · الترويسة · الفحص والإصلاح · ملء الفراغ" click @click="goTools(s)"></set-row></div>
  </div>`,
};

// ------------------------------------------------------------------ .qsc encrypt

export const QscEncrypt = {
  components: { ProtectionEditor },
  props: { paths: Array },
  setup(props) {
    const files = ref([]);
    const pw = ref('');
    const confirm = ref('');
    const outDir = ref('');
    const prot = newProtection();
    const removeOriginals = ref(false);
    const busy = ref(false);
    const add = async (list) => {
      for (const p of list) {
        const st = await invoke('fs_stat', { path: p });
        if (st.exists && !st.dir && !files.value.some((f) => f.path === p)) files.value.push({ path: p, name: st.name, size: st.size, mtime: st.mtime });
      }
    };
    onMounted(() => { if (props.paths) add(props.paths); S.dropTarget = add; S.dropLabel = 'أفلت الملفات لتشفيرها'; });
    onBeforeUnmount(() => { S.dropTarget = null; S.dropLabel = ''; });
    const pick = async () => add(await C.pickFiles({ title: 'اختر ملفات لتشفيرها' }));
    const pickOut = async () => { const d = await C.pickFolder('مكان الملفات المشفّرة'); if (d) outDir.value = d; };
    const needPw = computed(() => !prot.recipients.length);
    const problem = computed(() => {
      if (!files.value.length) return 'أضف ملفات';
      if (needPw.value && !pw.value) return 'اكتب كلمة المرور';
      if (pw.value && pw.value !== confirm.value) return 'كلمتا المرور غير متطابقتين';
      if (prot.duress && (!prot.duressPassword || prot.duressPassword === pw.value)) return 'كلمة الطوارئ مطلوبة ومختلفة';
      return '';
    });
    async function go() {
      if (problem.value) return;
      if (removeOriginals.value && !(await C.ask('حذف الأصول؟', 'بعد تشفير كل ملف بنجاح يُحذف الملف الأصلي (غير المشفّر). احتفظ بكلمة المرور جيداً.', 'متابعة', { danger: true }))) return;
      let key = '';
      if (prot.recovery) { const r = await new C.Call('qsc.recoveryKey').run(); key = r.json.key || ''; }
      const cards = await recipientCards(prot);
      const policy = policyOf(prot);
      const identity = prot.sign ? await C.secretRead('identity') : null;
      if (prot.sign && !identity) { C.fail('أنشئ هويتك أولاً لتوقّع باسمك'); return; }
      const list = [...files.value];
      const password = pw.value, duress = prot.duress ? prot.duressPassword : '';
      busy.value = true;
      const job = C.startJob(list.length === 1 ? `تشفير «${list[0].name}»` : `تشفير ${C.count(list.length, ['ملف', 'ملفين', 'ملفات', 'ملفاً'])}`, async (job) => {
        job.total = list.reduce((a, f) => a + f.size, 0); job.fixedTotal = true;
        let done = 0; const outs = [];
        for (const f of list) {
          if (job.state === 'cancelled') break;
          const dir = outDir.value || C.dirName(f.path);
          const out = await invoke('fs_free_name', { dir, name: f.name + '.qsc' });
          job.base = done; job.detail = f.name;
          const c = new C.Call('qsc.encrypt').put('size', f.size).put('name', f.name).put('mtime', f.mtime || Math.floor(Date.now() / 1000)).put('now', Math.floor(Date.now() / 1000))
            .put('policy', policy).put('pad', !!prot.pad).put('recipients', cards).blob('password', password ? C.utf8(password) : null).blob('recoveryKey', key ? C.utf8(key) : null)
            .file('in', f.path, 'r').file('out', out, 'new');
          if (duress) c.blob('duress', C.utf8(duress));
          if (identity) c.put('sign', true).blob('identity', identity.slice());
          await addPaired(c, prot.recipients, prot.includeMe && prot.recipients.length > 0);
          const r = await c.run({ job: job.id });
          if (!r.ok) { invoke('fs_remove', { path: out }).catch(() => {}); if (r.code === 'cancelled') { job.state = 'cancelled'; break; } C.check(r); }
          outs.push(out);
          if (removeOriginals.value) await invoke('fs_remove', { path: f.path }).catch(() => C.toast(`تعذّر حذف «${f.name}»`));
          done += f.size; job.done = done;
        }
        return { dest: outs[0] || '' };
      }, { kind: 'encrypt' });
      await job.promise;
      busy.value = false;
      if (job.state === 'done') {
        pw.value = ''; confirm.value = '';
        if (key) await showRecoveryKey(key, 'الملفات');
        files.value = [];
      }
    }
    return { files, pw, confirm, outDir, prot, removeOriginals, busy, pick, pickOut, problem, go, needPw, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">تشفير ملفات</h1><div class="sub">ملفات .qsc تُفتح بـ QsCrypt على الهاتف والحاسوب</div></div></div>
    <div class="grid2" style="gap:18px;align-items:start;margin-top:10px">
      <div>
        <div class="section" style="margin-top:4px"><span class="t">الملفات</span><button class="pill" @click="pick"><i class="ic i-plus"></i>إضافة</button></div>
        <div v-if="!files.length" class="note"><i class="ic i-download"></i><span>اسحب الملفات وأفلتها هنا، أو اضغط «إضافة».</span></div>
        <div v-else class="rows"><div v-for="(f, i) in files" :key="f.path" class="row"><i class="ic i-file"></i><div class="tx"><div class="a">{{ f.name }}</div><div class="b">{{ C.size(f.size) }}</div></div><button class="iconbtn" @click="files.splice(i, 1)"><i class="ic s16 i-close"></i></button></div></div>
        <label class="lbl">{{ needPw ? 'كلمة المرور' : 'كلمة المرور (اختيارية مع جهات الاتصال)' }}</label>
        <qs-password v-model="pw" meter generate @generated="confirm = $event"></qs-password>
        <qs-password v-model="confirm" :match="pw" placeholder="أعد كتابتها" style="margin-top:8px"></qs-password>
        <label class="lbl">مكان الحفظ</label>
        <button class="field select" style="width:100%" @click="pickOut"><span class="v" :class="{muted: !outDir}">{{ outDir || 'بجانب كل ملف' }}</span><span class="t-label brass">تغيير…</span></button>
        <div class="rows" style="margin-top:12px"><set-row icon="trash" title="حذف الأصل بعد التشفير" sub="يبقى المشفّر فقط" v-model="removeOriginals"></set-row></div>
      </div>
      <div><div class="t-label" style="margin:4px 0 8px">الحماية</div><protection-editor :p="prot" file></protection-editor></div>
    </div>
  </div>
  <div class="foot" style="align-items:center"><span class="t-small" style="flex:1">{{ problem || 'كل ملف يُشفَّر بـ AES وTwofish وSerpent معاً' }}</span><button class="btn primary" style="width:200px" :disabled="!!problem || busy" @click="go"><i class="ic i-lock"></i>شفّر</button></div>`,
};

// ------------------------------------------------------------------ .qsc open

export const QscOpen = {
  props: { path: String, title: String },
  setup(props) {
    const info = ref(null);
    const mode = ref('password');
    const pw = ref('');
    const err = ref('');
    const busy = ref(false);
    const hasId = ref(false);
    onMounted(async () => {
      const r = await new C.Call('qsc.inspect').file('in', props.path, 'r').run();
      info.value = r.ok ? r.json : { error: r.error };
      hasId.value = !!(await C.secretRead('identity'));
      if (r.ok && r.json.policy && (r.json.policy.recipients || r.json.policy.shared) && (hasId.value || hasPairKeys()) && !r.json.policy.passwordSlots) mode.value = 'identity';
    });
    const isContainer = computed(() => info.value && info.value.container);
    async function unlockCall(method) {
      const c = new C.Call(method).put('unlock', mode.value);
      if (mode.value === 'identity') { c.blob('identity', await C.secretRead('identity')); await addSharedKeys(c); }
      else c.blob('password', C.utf8(mode.value === 'recovery' ? pw.value.trim() : pw.value));
      return c.context();
    }
    // The signature, said plainly: who signed it, and that nothing changed since.
    function sigLine(signer, valid) {
      if (!signer) return '';
      if (!valid) return '!التوقيع غير صالح: عُدّل الملف بعد توقيعه';
      const n = signerName(signer);
      return n ? `موقّع من «${n}» ولم يُعدَّل` : 'موقّع من شخص ليس في جهات اتصالك، ولم يُعدَّل';
    }
    // View only: checked, then shown from memory; no folder, no copy.
    async function view() {
      busy.value = true; err.value = '';
      try {
        const r = await (await unlockCall('qsc.decrypt')).file('in', props.path, 'r').run();
        if (!r.ok) {
          if (r.code === 'wrong_password' || r.code === 'duress') { C.logAttempt('file', C.baseName(props.path)); if (await C.countFailure(props.path, r.json.policy)) { C.back(); return; } }
          await C.policyDestroy(props.path, r);
          err.value = r.code === 'policy' ? C.policyText(r.json.reason) : r.error;
          return;
        }
        const bytes = await (await unlockCall('qsc.view')).file('in', props.path, 'r').bytes();
        if (!bytes) { err.value = 'تعذّر عرض الملف (أكبر من 256MB؟).'; return; }
        pw.value = '';
        showSecure({ name: r.json.name || C.baseName(props.path).replace(/\.qsc$/i, ''), bytes, watermark: (r.json.policy && r.json.policy.watermark) || '', signature: sigLine(r.json.signer, r.json.signatureValid) });
        // Shown from memory: the file can go now if this was its last opening.
        if (C.countOpening(r.json.policy)) await C.destroyFile(props.path, 'كانت هذه آخر مرة يُفتح فيها الملف، فأُتلف.');
      } finally { busy.value = false; }
    }
    async function open() {
      if (busy.value) return;
      err.value = '';
      if (pol.value.viewOnly) { view(); return; }
      const dir = await C.pickFolder('اختر مكان حفظ الملف بعد فكّه');
      if (!dir) return;
      busy.value = true;
      const tmp = await invoke('fs_free_name', { dir, name: C.baseName(props.path).replace(/\.qsc$/i, '') + '.decrypting' });
      const job = C.startJob(`فك «${C.baseName(props.path)}»`, async (job) => {
        const st = await invoke('fs_stat', { path: props.path });
        job.total = st.size; job.fixedTotal = true;
        const c = (await unlockCall('qsc.decrypt')).file('in', props.path, 'rw?').file('out', tmp, 'new');
        const r = await c.run({ job: job.id });
        if (!r.ok) {
          invoke('fs_remove', { path: tmp }).catch(() => {});
          if (r.code === 'wrong_password' || r.code === 'duress') { C.logAttempt('file', C.baseName(props.path)); if (await C.countFailure(props.path, r.json.policy)) return { gone: true }; }
          await C.policyDestroy(props.path, r);
          if (r.code === 'view_only') return { viewOnly: true };
          const e = new Error(r.code === 'policy' ? C.policyText(r.json.reason) : r.error); e.text = e.message; e.code = r.code; throw e;
        }
        const final = await invoke('fs_free_name', { dir, name: r.json.name || 'ملف' });
        await invoke('fs_rename', { from: tmp, to: final });
        job.done = job.total;
        if (C.countOpening(r.json.policy)) await C.destroyFile(props.path, 'كانت هذه آخر مرة يُفتح فيها الملف، فأُتلف الأصل المشفّر.');
        return { dest: final, signed: r.json.signer, valid: r.json.signatureValid };
      }, { kind: 'export' });
      const res = await job.promise;
      busy.value = false;
      if (job.state === 'failed') { err.value = job.error; S.jobs.splice(S.jobs.indexOf(job), 1); return; }
      if (res && res.viewOnly) { S.jobs.splice(S.jobs.indexOf(job), 1); view(); return; }
      if (res && res.gone) { S.jobs.splice(S.jobs.indexOf(job), 1); C.back(); return; }
      if (res) {
        pw.value = '';
        const who = sigLine(res.signed, res.valid);
        const bad = who.startsWith('!');
        const v = await C.dialog({ title: who ? who.replace(/^!/, '') : 'تم فك الملف', icon: bad ? 'alert' : who ? 'shield' : 'check', tone: bad ? 'coral' : who ? 'mint' : '', text: `حُفظ «${C.baseName(res.dest)}».`, buttons: [{ label: 'إغلاق', value: null, kind: 'secondary' }, { label: 'إظهار في المستكشف', value: 'show', kind: 'primary' }] });
        if (v === 'show') invoke('reveal', { path: res.dest });
        C.back();
      }
    }
    const pol = computed(() => (info.value && info.value.policy) || {});
    const facts = computed(() => {
      const p = pol.value, out = [];
      if (p.passwordSlots) out.push('يُفتح بكلمة مرور');
      if (p.recipients) out.push(`مشفّر لـ ${C.count(p.recipients, ['شخص واحد', 'شخصين', 'أشخاص', 'شخصاً'])}`);
      if (p.recovery) out.push('له مفتاح استرداد');
      if (p.signed) out.push('موقّع');
      if (p.openOnce) out.push('يُفتح مرة واحدة ثم يُتلف');
      if (p.expires) out.push('ينتهي ' + C.date(p.expires));
      if (p.maxAttempts) out.push(`يُتلف بعد ${p.maxAttempts} محاولات خاطئة`);
      if (p.offlineOnly) out.push('لا يُفتح مع إنترنت');
      if (p.deviceBound) out.push('مربوط بجهاز واحد');
      if (p.viewOnly) out.push('عرض فقط');
      if (p.watermark) out.push('علامة مائية');
      if (p.maxOpens) out.push(`يُتلف بعد ${p.maxOpens} مرات فتح`);
      return out;
    });
    return { props, info, mode, pw, err, busy, hasId, isContainer, open, facts, pol, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">فك ملف QsCrypt</h1></div></div>
    <div class="card" style="display:flex;gap:12px;align-items:center;margin-top:10px"><div class="tile"><i class="ic i-shield"></i></div><div style="flex:1;min-width:0"><div class="t-item-l">{{ props.title }}</div><div class="t-small ltr" style="text-align:right">{{ props.path }}</div></div></div>
    <div v-if="info && info.error" class="note coral" style="margin-top:12px"><i class="ic i-alert"></i><span>{{ info.error }}</span></div>
    <div v-else-if="isContainer" class="note" style="margin-top:12px"><i class="ic i-info"></i><span>هذه حاوية QsCrypt وليست ملفاً. افتحها من «خزناتي» ← «افتح حاوية».</span><button class="btn secondary sm" @click="C.replace('Unlock', {path: props.path, title: props.title})">افتحها</button></div>
    <template v-else-if="info">
      <div v-if="facts.length" class="chips" style="margin-top:12px"><span v-for="f in facts" :key="f" class="tag outline" style="height:24px">{{ f }}</span></div>
      <div style="max-width:460px">
        <label class="lbl">طريقة الفتح</label>
        <qs-chips v-model="mode" :options="[{value:'password',label:'كلمة المرور'},{value:'recovery',label:'مفتاح الاسترداد'},{value:'identity',label:'هويتي',disabled:!hasId}]"></qs-chips>
        <template v-if="mode !== 'identity'"><label class="lbl">{{ mode === 'recovery' ? 'مفتاح الاسترداد' : 'كلمة المرور' }}</label><qs-password v-model="pw" lg autofocus :error="!!err" :icon="mode === 'recovery' ? 'shield' : 'key'" @enter="open"></qs-password></template>
        <div v-if="err" class="note coral" style="margin-top:12px"><i class="ic i-alert"></i><span>{{ err }}</span></div>
      </div>
    </template>
  </div>
  <div class="foot" style="align-items:center"><span class="t-small" style="flex:1">{{ pol.viewOnly ? 'عرض فقط: يُعرض داخل QsCrypt ولا يُحفظ' : 'يُحفظ الملف الأصلي في المكان الذي تختاره' }}</span><button class="btn primary" style="width:220px" :disabled="busy || !info || info.error || isContainer || (mode !== 'identity' && !pw)" @click="open"><i class="ic" :class="pol.viewOnly ? 'i-eye' : 'i-unlock'"></i>{{ pol.viewOnly ? 'اعرض' : 'فك واحفظ…' }}</button></div>`,
};

// ------------------------------------------------------------------ hide in a picture

async function decodePixels(path) {
  const bytes = new Uint8Array(await invoke('fs_read', { path, max: 256 << 20 }));
  const bmp = await createImageBitmap(new Blob([bytes]), { colorSpaceConversion: 'none', premultiplyAlpha: 'none' });
  const c = document.createElement('canvas');
  c.width = bmp.width; c.height = bmp.height;
  const g = c.getContext('2d', { willReadFrequently: true, colorSpace: 'srgb' });
  g.drawImage(bmp, 0, 0);
  return { canvas: c, g, data: g.getImageData(0, 0, c.width, c.height) };
}

export const Stego = {
  setup() {
    const mode = ref('hide'); // hide | reveal
    const secret = ref(null);
    const cover = ref(null);
    const capacity = ref(0);
    const pw = ref('');
    const confirm = ref('');
    const busy = ref('');
    const err = ref('');
    const pickSecret = async () => { const g = await C.pickFiles({ multiple: false, title: 'الملف المراد إخفاؤه' }); if (g.length) { const st = await invoke('fs_stat', { path: g[0] }); secret.value = { path: g[0], name: st.name, size: st.size }; } };
    const pickCover = async () => {
      const g = await C.pickFiles({ multiple: false, title: mode.value === 'hide' ? 'صورة الغلاف' : 'الصورة التي فيها الملف', filters: [{ name: 'صور', extensions: ['png', 'jpg', 'jpeg', 'bmp', 'webp'] }] });
      if (!g.length) return;
      const st = await invoke('fs_stat', { path: g[0] });
      cover.value = { path: g[0], name: st.name, size: st.size, url: '' };
      try {
        const { canvas } = await decodePixels(g[0]);
        cover.value.w = canvas.width; cover.value.h = canvas.height;
        cover.value.url = canvas.toDataURL('image/jpeg', 0.6);
        const r = await new C.Call('stego.capacity').put('w', canvas.width).put('h', canvas.height).run();
        capacity.value = r.ok ? r.json.bytes : 0;
      } catch { C.fail('تعذّرت قراءة الصورة'); }
    };
    const fitsPixels = computed(() => secret.value && capacity.value && secret.value.size + 1024 < capacity.value);
    const tmpPath = () => C.winJoin(S.info.dataDir, 'spool\\stego-' + Date.now() + '.qsc');

    async function hide(way) {
      err.value = '';
      if (!secret.value || !cover.value || !pw.value || pw.value !== confirm.value) return;
      const ext = way === 'pixels' ? 'png' : C.ext(cover.value.name) || 'jpg';
      const out = await C.saveAs({ defaultPath: cover.value.name.replace(/\.[^.]+$/, '') + '-1.' + ext, title: 'حفظ الصورة', filters: [{ name: 'صورة', extensions: [ext] }] });
      if (!out) return;
      busy.value = 'تشفير الملف';
      await invoke('fs_mkdirs', { path: C.winJoin(S.info.dataDir, 'spool') });
      const tmp = tmpPath();
      try {
        const now = Math.floor(Date.now() / 1000);
        const enc = await new C.Call('qsc.encrypt').put('size', secret.value.size).put('name', secret.value.name).put('mtime', now).put('now', now).blob('password', C.utf8(pw.value)).file('in', secret.value.path, 'r').file('out', tmp, 'new').run();
        if (!enc.ok) { err.value = enc.error; return; }
        if (way === 'wrap') {
          busy.value = 'إلحاقه بالصورة';
          const st = await invoke('fs_stat', { path: tmp });
          const r = await new C.Call('disguise.wrap').file('cover', cover.value.path, 'r').file('in', tmp, 'r').file('out', out, 'trunc').put('size', st.size).blob('password', C.utf8(pw.value)).run();
          if (!r.ok) { err.value = r.error; return; }
          C.inform('تم', `أُخفي «${secret.value.name}» في الصورة. تُفتح كصورة عادية في أي عارض. أرسلها «كملف» لا كصورة، فتطبيقات المراسلة تضغط الصور ويضيع ما بعدها.`);
        } else {
          busy.value = 'توزيعه على البكسلات';
          const payload = new Uint8Array(await invoke('fs_read', { path: tmp, max: 64 << 20 }));
          const { canvas, g, data } = await decodePixels(cover.value.path);
          for (let i = 3; i < data.data.length; i += 4) data.data[i] = 255;
          const body = new Uint8Array(4 + data.data.length + payload.length);
          new DataView(body.buffer).setUint32(0, data.data.length, true);
          body.set(data.data, 4); body.set(payload, 4 + data.data.length);
          C.wipe(payload);
          const resp = await fetch(C.qsUrl('stego-hide'), { method: 'POST', headers: { 'x-password': encodeURIComponent(pw.value) }, body });
          if (!resp.ok) { const j = C.parseJson(await resp.text()); err.value = j.code === 'no_space' ? 'الملف أكبر من سعة الصورة.' : C.errorText(j.code, j.message); return; }
          const px = new Uint8ClampedArray(await resp.arrayBuffer());
          g.putImageData(new ImageData(px, canvas.width, canvas.height), 0, 0);
          const png = await new Promise((r) => canvas.toBlob(r, 'image/png'));
          const w = await fetch(C.qsUrl('write'), { method: 'POST', headers: { 'x-path': encodeURIComponent(out), 'x-mode': 'trunc' }, body: png });
          if (!w.ok) { err.value = 'تعذّر حفظ الصورة'; return; }
          C.inform('تم', `أُخفي «${secret.value.name}» في بكسلات الصورة (PNG). لا تعدّلها ولا تضغطها، وأرسلها كملف.`);
        }
        pw.value = ''; confirm.value = '';
      } finally {
        invoke('fs_remove', { path: tmp }).catch(() => {});
        busy.value = '';
      }
    }

    async function reveal() {
      err.value = '';
      if (!cover.value || !pw.value) return;
      const dir = await C.pickFolder('مكان حفظ الملف المخفي');
      if (!dir) return;
      busy.value = 'البحث عن الملف';
      await invoke('fs_mkdirs', { path: C.winJoin(S.info.dataDir, 'spool') });
      const tmp = tmpPath();
      try {
        const probe = await new C.Call('disguise.probe').file('in', cover.value.path, 'r').run();
        let qscPath = '';
        if (probe.ok && probe.json.kind && probe.json.kind !== 'none') {
          const r = await new C.Call('disguise.unwrap').file('in', cover.value.path, 'r').file('out', tmp, 'new').blob('password', C.utf8(pw.value)).run();
          if (r.ok) qscPath = tmp;
        }
        if (!qscPath) {
          const { data } = await decodePixels(cover.value.path);
          const resp = await fetch(C.qsUrl('stego-reveal'), { method: 'POST', headers: { 'x-password': encodeURIComponent(pw.value) }, body: data.data });
          if (resp.ok) {
            const bytes = new Uint8Array(await resp.arrayBuffer());
            const w = await fetch(C.qsUrl('write'), { method: 'POST', headers: { 'x-path': encodeURIComponent(tmp), 'x-mode': 'trunc' }, body: bytes });
            C.wipe(bytes);
            if (w.ok) qscPath = tmp;
          }
        }
        if (!qscPath) { err.value = 'لا يوجد ملف مخفي في هذه الصورة بكلمة المرور هذه.'; C.logAttempt('file', cover.value.name); return; }
        busy.value = 'فك الملف';
        const part = await invoke('fs_free_name', { dir, name: 'مخفي.decrypting' });
        const d = await new C.Call('qsc.decrypt').blob('password', C.utf8(pw.value)).file('in', qscPath, 'r').file('out', part, 'new').context().run();
        if (!d.ok) { invoke('fs_remove', { path: part }).catch(() => {}); err.value = d.error; return; }
        const final = await invoke('fs_free_name', { dir, name: d.json.name || 'ملف' });
        await invoke('fs_rename', { from: part, to: final });
        pw.value = '';
        const v = await C.dialog({ title: 'وُجد الملف', icon: 'check', text: `حُفظ «${C.baseName(final)}».`, buttons: [{ label: 'إغلاق', value: null }, { label: 'إظهار في المستكشف', value: 1, kind: 'primary' }] });
        if (v) invoke('reveal', { path: final });
      } finally {
        invoke('fs_remove', { path: tmp }).catch(() => {});
        busy.value = '';
      }
    }
    return { HIDE_HELP, mode, secret, cover, capacity, pw, confirm, busy, err, pickSecret, pickCover, fitsPixels, hide, reveal, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">إخفاء داخل صورة</h1></div>
      <qs-chips v-model="mode" :options="[{value:'hide',label:'إخفاء'},{value:'reveal',label:'استخراج'}]" @update:model-value="cover = null; err = ''"></qs-chips></div>
    <div class="grid2" style="gap:18px;align-items:start;margin-top:12px">
      <div>
        <template v-if="mode === 'hide'">
          <label class="lbl" style="margin-top:0">الملف المراد إخفاؤه</label>
          <button class="field select" style="width:100%" @click="pickSecret"><span class="v" :class="{muted: !secret}">{{ secret ? secret.name + ' · ' + C.size(secret.size) : 'اختر ملفاً…' }}</span><i class="ic s16 i-file"></i></button>
        </template>
        <label class="lbl" :style="mode === 'reveal' ? 'margin-top:0' : ''">{{ mode === 'hide' ? 'صورة الغلاف' : 'الصورة' }}</label>
        <button class="field select" style="width:100%" @click="pickCover"><span class="v" :class="{muted: !cover}">{{ cover ? cover.name : 'اختر صورة…' }}</span><i class="ic s16 i-image"></i></button>
        <label class="lbl">كلمة المرور</label>
        <qs-password v-model="pw"></qs-password>
        <qs-password v-if="mode === 'hide'" v-model="confirm" :match="pw" placeholder="أعد كتابتها" style="margin-top:8px"></qs-password>
        <div v-if="err" class="note coral" style="margin-top:12px"><i class="ic i-alert"></i><span>{{ err }}</span></div>
        <div v-if="busy" class="t-small" style="margin-top:12px">{{ busy }}…</div>
      </div>
      <div>
        <div v-if="cover && cover.url" class="card" style="padding:8px;text-align:center"><img :src="cover.url" style="max-width:100%;max-height:210px;border-radius:10px"><div class="t-small" style="margin-top:6px">{{ cover.w }}×{{ cover.h }}<template v-if="mode === 'hide' && capacity"> · سعة البكسلات {{ C.size(capacity) }}</template></div></div>
        <button class="btn ghost sm" style="color:var(--brass);padding:0 4px;margin-top:8px" @click="C.inform('الخياران', HIDE_HELP)">ما الفرق بين الإخفاء الشديد والحاوية؟</button>
        <div class="note" style="margin-top:10px"><i class="ic i-info"></i><span>{{ mode === 'hide' ? 'طريقتان: إلحاق الملف بنهاية الصورة (لأي حجم)، أو توزيعه على بكسلات صورة PNG (للملفات الصغيرة، وأصعب في الكشف).' : 'يبحث في نهاية الصورة وفي بكسلاتها عن ملف مخفي بكلمة المرور هذه.' }}</span></div>
      </div>
    </div>
  </div>
  <div class="foot" style="align-items:center">
    <span style="flex:1"></span>
    <template v-if="mode === 'hide'">
      <button class="btn secondary" :disabled="!!busy || !secret || !cover || !pw || pw !== confirm || !fitsPixels" @click="hide('pixels')" :title="fitsPixels ? '' : 'الملف أكبر من سعة الصورة'"><i class="ic i-grid"></i>في البكسلات (PNG)</button>
      <button class="btn primary" :disabled="!!busy || !secret || !cover || !pw || pw !== confirm" @click="hide('wrap')"><i class="ic i-image"></i>ألحقه بالصورة</button>
    </template>
    <button v-else class="btn primary" style="width:220px" :disabled="!!busy || !cover || !pw" @click="reveal"><i class="ic i-unlock"></i>استخرج واحفظ…</button>
  </div>`,
};

// ------------------------------------------------------------------ QR messages

/** A message that carries a new shared key ("QSKEY1:" + base64), signed by its sender. */
const KEY_PREFIX = 'QSKEY1:';
/** Pixel key for messages in pictures: the message is sealed already, this only spreads it. */
const MSG_PIXELS = 'QsCrypt message in a picture v1';
const IMAGE_EXT = ['png', 'jpg', 'jpeg', 'bmp', 'webp'];
export const HIDE_HELP = 'إخفاء شديد (في البكسلات): لا يتغير حجم الصورة تقريباً ولا يظهر عليها شيء، لكنه يتسع لرسالة أو ملف صغير فقط، وتُحفظ الصورة PNG.\n\nحاوية (إلحاق بالصورة): تتسع لأي ملف أو حاوية، والصورة تُفتح عادية، لكن حجمها يكبر بقدر ما فيها فيكون الإخفاء أقل.\n\nوفي PDF تُلحق الرسالة بنهايته فيزيد حجمه بضعة كيلوبايت فقط.\n\nلا يفكها إلا QsCrypt، وبكلمة المرور أو المفتاح الصحيح.';

/** The two ways to hide, explained before choosing (a message, or a whole file / container). */
export async function explainHiding() {
  return C.dialog({
    title: 'إخفاء في صورة أو PDF', icon: 'image', vertical: true,
    text: HIDE_HELP,
    buttons: [{ label: 'إخفاء شديد لهذه الرسالة', value: 'message', kind: 'primary', icon: 'message' }, { label: 'إخفاء ملف أو حاوية في صورة…', value: 'file', kind: 'secondary', icon: 'image' }, { label: 'إلغاء', value: null, kind: 'ghost' }],
  });
}

// Bytes a sealed message adds to its text (measured on the engine): the
// header, then per password, signature, contact without a shared key (a
// post-quantum key exchange) and shared key. For the estimate while typing.
const SEAL_BASE = 189, SEAL_PW = 152, SEAL_SIGN = 96, SEAL_CARD = 1196, SEAL_SHARED = 76;
const PART_BYTES = { low: 500, normal: 900, high: 1500 };
const MAX_PARTS = 99;

async function deflatedSize(bytes) {
  try {
    const z = new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate-raw'));
    return (await new Response(z).arrayBuffer()).byteLength;
  } catch { return bytes.length; }
}

export const Messages = {
  setup() {
    const mode = ref('write');
    const text = ref('');
    const pw = ref('');
    const to = ref([]);
    const sign = ref(false);
    const keepCopy = ref(false);
    const density = ref(S.global.msgDensity || 'normal');
    const out = ref(null);
    const page = ref(0);
    const view = ref('play');
    const playing = ref(true);
    const speed = ref(700);
    const full = ref(false);
    const input = ref('');
    const opened = ref(null);
    const err = ref('');
    const busy = ref(false);
    const missing = ref(null);
    const est = ref(null);
    const reading = ref('');
    const DENSITIES = [
      { value: 'low', label: 'صغيرة، سهلة القراءة', title: '500 بايت لكل رمز: لكاميرا الحاسوب والجوالات القديمة والطباعة' },
      { value: 'normal', label: 'متوازنة', title: '900 بايت لكل رمز' },
      { value: 'high', label: 'كبيرة، رموز أقل', title: '1500 بايت لكل رمز: لكاميرا جيدة وشاشة واضحة' },
    ];
    const VIEWS = [{ value: 'play', label: 'متتابعة' }, { value: 'grid', label: 'كلها' }];
    const SPEEDS = [{ value: 1200, label: 'بطيئة' }, { value: 700, label: 'عادية' }, { value: 400, label: 'سريعة' }];
    watch(density, (v) => { S.global.msgDensity = v; C.saveGlobal(); });

    // Contacts without a shared key make a message far larger (a post-quantum
    // key exchange each); with one, it costs a few bytes.
    const withKey = ref(new Set());
    const refreshKeys = async () => {
      const set = new Set();
      for (const c of S.contacts) if (c.pair && (await sharedKeyOf(c))) set.add(c.fingerprint);
      withKey.value = set;
    };
    onMounted(refreshKeys);
    const noKey = computed(() => to.value.filter((c) => !withKey.value.has(c.fingerprint)));

    // While typing: how big the message will be, and in how many codes.
    let estT = null, estSeq = 0;
    watch([text, to, pw, sign, keepCopy, density, withKey], () => {
      clearTimeout(estT);
      estT = setTimeout(async () => {
        const seq = ++estSeq;
        if (!text.value) { est.value = null; return; }
        const raw = C.utf8(text.value);
        const z = await deflatedSize(raw);
        if (seq !== estSeq) return;
        const packed = Math.min(raw.length, z + 3);
        const cards = noKey.value.length + (keepCopy.value && to.value.length ? 1 : 0);
        const sealed = SEAL_BASE + packed + 16 * Math.floor(packed / 4096) + (pw.value ? SEAL_PW : 0) + SEAL_CARD * cards + SEAL_SHARED * (to.value.length - noKey.value.length) + (sign.value ? SEAL_SIGN : 0);
        const part = PART_BYTES[density.value] || 900;
        est.value = { chars: [...text.value].length, raw: raw.length, packed, sealed, part, codes: sealed <= part ? 1 : Math.ceil(sealed / part), max: part * MAX_PARTS };
        raw.fill(0);
      }, 200);
    }, { deep: true });
    const capClass = computed(() => !est.value ? '' : est.value.codes > MAX_PARTS ? 'over' : est.value.codes > 60 ? 'warn' : '');

    async function sealCall(plain, list, { signIt = false, mine = false, password = '' } = {}) {
      const keyed = list.filter((c) => withKey.value.has(c.fingerprint));
      const cards = list.filter((c) => !keyed.includes(c) && c.card).map((c) => c.card);
      if (mine) { const m = await myCard(); if (m) cards.push(m); }
      const c = new C.Call('msg.seal').blob('text', C.utf8(plain)).put('recipients', cards).put('density', density.value);
      const idx = [];
      for (const k of keyed) { const key = await sharedKeyOf(k); if (key) { idx.push(c.blobIndex(key)); C.wipe(key); } }
      if (idx.length) c.put('shared', idx);
      if (password) c.blob('password', C.utf8(password));
      if (signIt) { const id = await C.secretRead('identity'); if (id) c.put('sign', true).blob('identity', id); }
      return c.run();
    }
    // The pictures of the codes, made once each (at the size asked).
    const pics = new Map();
    const qr = (i, css) => {
      const k = i + ':' + css;
      if (!pics.has(k)) pics.set(k, C.qrFit(out.value.parts[i], css, 4));
      return pics.get(k);
    };
    const show = (r, extra = {}) => {
      pics.clear();
      const parts = r.json.parts || [r.json.text];
      out.value = { parts, bytes: r.json.bytes, plain: r.json.plain, ...extra };
      page.value = 0; view.value = 'play'; playing.value = parts.length > 1;
    };
    const seal = async () => {
      err.value = ''; out.value = null; busy.value = true;
      try {
        const r = await sealCall(text.value, to.value, { signIt: sign.value, mine: keepCopy.value && to.value.length > 0, password: pw.value });
        if (!r.ok) { err.value = r.code === 'too_long' ? `الرسالة أطول من ${MAX_PARTS} رمزاً حتى بعد الضغط (${C.size(r.json.over || 0)} زيادة). اختر «كبيرة، رموز أقل»، أو اختصرها، أو أرسلها كملف مشفّر.` : r.error; return; }
        show(r);
      } finally { busy.value = false; }
    };

    // A new shared key with the chosen contacts that have none: sent once,
    // signed, in a message only they can open; from then on, small messages.
    const makeKeys = async () => {
      const list = noKey.value.filter((c) => c.card);
      if (!list.length) return;
      if (!(await C.secretRead('identity'))) { C.fail('تحتاج هويتك أولاً (من «جهات الاتصال»).'); return; }
      err.value = ''; out.value = null; busy.value = true;
      try {
        const key = await C.randomBytes(32);
        const r = await sealCall(KEY_PREFIX + C.b64(key), list, { signIt: true });
        if (!r.ok) { err.value = r.error; C.wipe(key); return; }
        for (const c of list) await saveSharedKey(c, key);
        C.wipe(key);
        await refreshKeys();
        show(r, { keyFor: list.map((c) => c.name).join('، ') });
      } finally { busy.value = false; }
    };

    // Several codes: shown in turn for the other device's camera (it collects
    // them in any order), one by one, or all at once.
    const go = (i) => { if (!out.value) return; const n = out.value.parts.length; page.value = ((i % n) + n) % n; };
    let timer = null;
    watch([playing, speed, out, view, full], () => {
      clearInterval(timer);
      if (playing.value && out.value && out.value.parts.length > 1 && (view.value === 'play' || full.value)) timer = setInterval(() => go(page.value + 1), speed.value);
    });
    const step = (d) => { playing.value = false; go(page.value + d); };
    const bigSide = ref(600);
    const fit = () => { bigSide.value = Math.max(240, Math.min(window.innerWidth - 80, window.innerHeight - 150)); };
    const onKey = (e) => {
      if (!full.value) return;
      if (e.key === 'Escape') { e.stopPropagation(); full.value = false; }
      else if (e.key === ' ') { e.preventDefault(); playing.value = !playing.value; }
      else if (e.key === 'ArrowLeft') step(1);
      else if (e.key === 'ArrowRight') step(-1);
    };
    onMounted(() => { fit(); window.addEventListener('resize', fit); window.addEventListener('keydown', onKey, true); });
    onBeforeUnmount(() => { clearInterval(timer); clearTimeout(estT); window.removeEventListener('resize', fit); window.removeEventListener('keydown', onKey, true); });

    const loadText = async () => {
      const g = await C.pickFiles({ multiple: false, title: 'ملف نصي', filters: [{ name: 'نص', extensions: ['txt', 'md', 'csv', 'json', 'log', 'xml', 'html'] }] });
      if (!g.length) return;
      const st = await invoke('fs_stat', { path: g[0] });
      if (st.size > 4 << 20) { C.fail('الملف أكبر من أن يُرسل في رسالة. شفّره كملف بدلاً من ذلك.'); return; }
      const bytes = new Uint8Array(await invoke('fs_read', { path: g[0], max: 4 << 20 }));
      text.value = new TextDecoder('utf-8').decode(bytes);
      bytes.fill(0);
    };

    // Several codes: what is still missing, from the parts read so far.
    const partsOf = (t) => {
      const m = [...String(t).matchAll(/QSMP1:([0-9A-F]{8}):(\d+):(\d+):/g)];
      if (!m.length) return null;
      const id = m[m.length - 1][1], n = Number(m[m.length - 1][3]);
      const have = new Set(m.filter((x) => x[1] === id).map((x) => Number(x[2])));
      return { n, have, missing: Array.from({ length: n }, (_, i) => i + 1).filter((i) => !have.has(i)) };
    };
    const got = computed(() => partsOf(input.value));

    const readImage = async () => {
      const g = await C.pickFiles({ multiple: true, title: 'صور رموز الرسالة', filters: [{ name: 'صور', extensions: ['png', 'jpg', 'jpeg', 'bmp', 'webp'] }] });
      if (!g.length) return;
      const found = [];
      busy.value = true;
      try {
        for (let i = 0; i < g.length; i++) {
          reading.value = `يقرأ ${C.baseName(g[i])}${g.length > 1 ? ` (${i + 1} من ${g.length})` : ''}…`;
          for (const t of await C.readQrsFromFile(g[i], (k) => { reading.value = `وُجد ${k} في ${C.baseName(g[i])}…`; })) if (!found.includes(t)) found.push(t);
        }
      } finally { busy.value = false; reading.value = ''; }
      if (!found.length) { C.fail('لم يُعثر على رمز QR في الصور.'); return; }
      input.value = [input.value, ...found].filter(Boolean).join('\n');
      const p = partsOf(input.value);
      if (!p || !p.missing.length) openMsg();
    };

    async function storeKey(r, keyText) {
      if (!r.json.signer || !r.json.signatureValid) { err.value = 'رسالة مفتاح غير موقّعة أو توقيعها غير صالح؛ لم يُحفظ شيء.'; return; }
      const k = r.json.signer.toLowerCase();
      const c = S.contacts.find((x) => !x.mine && ((x.signKey || '').toLowerCase() === k || (x.signKeys || []).includes(k)));
      if (!c) { err.value = 'المرسل ليس في جهات اتصالك. أضفه أولاً ثم اقرأ الرسالة مرة أخرى.'; return; }
      const key = C.unb64(keyText.slice(KEY_PREFIX.length).trim());
      if (key.length !== 32) { err.value = 'رسالة مفتاح تالفة.'; return; }
      if (!(await C.ask('مفتاح مشترك', `«${c.name}» أرسل مفتاحاً مشتركاً موقّعاً منه. بعد حفظه تصير الرسائل بينكما أصغر بكثير (رمز واحد غالباً). احفظه؟`, 'احفظ', { icon: 'key' }))) { C.wipe(key); return; }
      await saveSharedKey(c, key);
      C.wipe(key);
      await refreshKeys();
      opened.value = { text: `حُفظ المفتاح المشترك مع «${c.name}».`, sig: c.name, info: true };
    }

    const openMsg = async () => {
      err.value = ''; opened.value = null; missing.value = null; busy.value = true;
      try {
        let r = null;
        if (!pw.value) {
          const id = await C.secretRead('identity');
          if (id || hasPairKeys()) {
            const call = new C.Call('msg.open').put('text', input.value).put('unlock', 'identity');
            if (id) call.blob('identity', id);
            await addSharedKeys(call);
            r = await call.context().run();
          }
        }
        if (r && !r.ok && r.code === 'parts_missing') { missing.value = { count: r.json.count, list: r.json.missing }; return; }
        if (!r || !r.ok) {
          if (!pw.value) { err.value = r ? r.error : 'اكتب كلمة المرور'; return; }
          r = await new C.Call('msg.open').put('text', input.value).blob('password', C.utf8(pw.value)).context().run();
        }
        if (!r.ok && r.code === 'parts_missing') { missing.value = { count: r.json.count, list: r.json.missing }; return; }
        if (!r.ok) { err.value = r.error; C.logAttempt('file', 'رسالة'); return; }
        if (r.json.text.startsWith(KEY_PREFIX)) { await storeKey(r, r.json.text); return; }
        const sig = r.json.signer ? (r.json.signatureValid ? (signerName(r.json.signer) || 'شخص ليس في جهات اتصالك') : 'توقيع غير صالح!') : '';
        opened.value = { text: r.json.text, sig, bad: !!r.json.signer && !r.json.signatureValid };
      } finally { busy.value = false; }
    };

    async function writeFile(p, blob) {
      const r = await fetch(C.qsUrl('write'), { method: 'POST', headers: { 'x-path': encodeURIComponent(p), 'x-mode': 'trunc' }, body: blob });
      return r.ok;
    }
    const pngOf = (canvas) => new Promise((ok) => canvas.toBlob(ok, 'image/png'));
    // All the codes on one page, numbered: to print, or to send as one picture
    // (QsCrypt reads every code in it).
    async function sheet() {
      const parts = out.value.parts, n = parts.length;
      const codes = parts.map((t) => C.qrCanvas(t, n > 30 ? 4 : 5, 4));
      const side = Math.max(...codes.map((c) => c.width));
      const cols = n <= 3 ? n : n <= 6 ? 3 : n <= 16 ? 4 : 5;
      const rows = Math.ceil(n / cols), gap = 36, label = 46, head = 110;
      const c = document.createElement('canvas');
      c.width = cols * side + (cols + 1) * gap;
      c.height = head + rows * (side + label) + (rows + 1) * gap;
      const g = c.getContext('2d');
      g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
      g.fillStyle = '#0A2A20';
      g.direction = 'rtl'; g.textAlign = 'right'; g.textBaseline = 'middle';
      g.font = '600 34px "HacenXL", "Segoe UI", Tahoma, sans-serif';
      g.fillText(`رسالة QsCrypt · ${n === 1 ? 'رمز واحد' : n + ' رموز'}`, c.width - gap, 48);
      g.font = '22px "HacenPrint", "Segoe UI", Tahoma, sans-serif';
      g.fillStyle = '#4A6458';
      g.fillText('اقرأها في QsCrypt: رسائل QR ← قراءة رسالة. الرموز بأي ترتيب.', c.width - gap, 88);
      g.textAlign = 'center';
      codes.forEach((q, i) => {
        const col = i % cols, row = Math.floor(i / cols);
        const x = c.width - gap - (col + 1) * side - col * gap, y = head + gap + row * (side + label + gap);
        g.drawImage(q, x + (side - q.width) / 2, y);
        g.fillStyle = '#0A2A20';
        g.font = '600 26px "QsMono", Consolas, monospace';
        g.fillText(`${i + 1} / ${n}`, x + side / 2, y + side + 24);
      });
      return pngOf(c);
    }
    const saveQr = async () => {
      const n = out.value.parts.length;
      const p = await C.saveAs({ defaultPath: n === 1 ? 'رسالة.png' : `رسالة - ${n} رموز.png`, filters: [{ name: 'PNG', extensions: ['png'] }] });
      if (!p) return;
      const blob = n === 1 ? await pngOf(C.qrCanvas(out.value.parts[0], 8, 4)) : await sheet();
      if (await writeFile(p, blob)) C.toast(n === 1 ? 'حُفظت الصورة' : `حُفظت الرموز الـ ${n} في صورة واحدة`, 'ok');
      else C.fail('تعذّر حفظ الصورة');
    };
    const saveEach = async () => {
      const n = out.value.parts.length;
      const dir = await C.pickFolder('اختر مجلداً لحفظ صور الرموز');
      if (!dir) return;
      for (let i = 0; i < n; i++) await writeFile(C.winJoin(dir, `رسالة ${i + 1} من ${n}.png`), await pngOf(C.qrCanvas(out.value.parts[i], 8, 4)));
      C.toast(`حُفظت ${n} صور`, 'ok');
    };
    // Hiding the sealed codes: in a picture's pixels (PNG), or at the end of a PDF.
    const hideIn = async () => {
      const how = await explainHiding();
      if (how === 'file') { C.go('Stego', { title: 'إخفاء في صورة' }); return; }
      if (how !== 'message') return;
      const g = await C.pickFiles({ multiple: false, title: 'اختر صورة أو ملف PDF', filters: [{ name: 'صور وPDF', extensions: [...IMAGE_EXT, 'pdf'] }] });
      if (!g.length) return;
      const src = g[0], codes = out.value.parts.join('\n'), name = C.baseName(src).replace(/\.[^.]+$/, '');
      busy.value = true; err.value = '';
      try {
        if (C.ext(src) === 'pdf') {
          const dest = await C.saveAs({ defaultPath: name + ' - مع رسالة.pdf', title: 'حفظ PDF وفيه الرسالة', filters: [{ name: 'PDF', extensions: ['pdf'] }] });
          if (!dest) return;
          if (dest.toLowerCase() === src.toLowerCase()) { err.value = 'اختر اسماً غير اسم الملف الأصلي.'; return; }
          const r = await new C.Call('msg.hidePdf').file('cover', src, 'r').file('out', dest, 'trunc').put('text', codes).run();
          if (!r.ok) { err.value = r.code === 'invalid_argument' ? 'الملف ليس PDF سليماً.' : r.error; return; }
          C.inform('تم', `أُخفيت الرسالة في «${C.baseName(dest)}» (زاد حجمه ${C.size(r.json.added)}). يُفتح كأي PDF، ولا يقرأ الرسالة إلا QsCrypt من «قراءة رسالة ← مخفية في صورة أو PDF».`);
          return;
        }
        const dest = await C.saveAs({ defaultPath: name + '.png', title: 'حفظ الصورة وفيها الرسالة', filters: [{ name: 'PNG', extensions: ['png'] }] });
        if (!dest) return;
        const payload = C.utf8(codes);
        const { canvas, g: ctx, data } = await decodePixels(src);
        for (let i = 3; i < data.data.length; i += 4) data.data[i] = 255;
        const body = new Uint8Array(4 + data.data.length + payload.length);
        new DataView(body.buffer).setUint32(0, data.data.length, true);
        body.set(data.data, 4); body.set(payload, 4 + data.data.length);
        const resp = await fetch(C.qsUrl('stego-hide'), { method: 'POST', headers: { 'x-password': MSG_PIXELS }, body });
        if (!resp.ok) { const j = C.parseJson(await resp.text()); err.value = j.code === 'no_space' ? 'الصورة صغيرة على هذه الرسالة. اختر صورة أكبر.' : C.errorText(j.code, j.message); return; }
        ctx.putImageData(new ImageData(new Uint8ClampedArray(await resp.arrayBuffer()), canvas.width, canvas.height), 0, 0);
        if (!(await writeFile(dest, await pngOf(canvas)))) { err.value = 'تعذّر حفظ الصورة'; return; }
        C.inform('تم', 'أُخفيت الرسالة في بكسلات الصورة (PNG). أرسلها كملف لا كصورة، لأن تطبيقات المراسلة تعيد ضغط الصور فتمحو ما فيها.');
      } catch (e) { err.value = C.hostError(e); } finally { busy.value = false; }
    };
    const readHidden = async () => {
      const g = await C.pickFiles({ multiple: false, title: 'صورة أو PDF فيه رسالة', filters: [{ name: 'صور وPDF', extensions: [...IMAGE_EXT, 'pdf'] }] });
      if (!g.length) return;
      busy.value = true; err.value = '';
      let found = '';
      try {
        if (C.ext(g[0]) === 'pdf') {
          const r = await new C.Call('msg.findPdf').file('in', g[0], 'r').run();
          if (r.ok) found = r.json.text;
        } else {
          const { data } = await decodePixels(g[0]);
          const resp = await fetch(C.qsUrl('stego-reveal'), { method: 'POST', headers: { 'x-password': MSG_PIXELS }, body: data.data });
          if (resp.ok) found = new TextDecoder().decode(await resp.arrayBuffer());
        }
      } catch (e) { err.value = C.hostError(e); return; } finally { busy.value = false; }
      if (!found || !/QSM/.test(found)) { err.value = 'لا توجد رسالة QsCrypt مخفية في هذا الملف.'; return; }
      input.value = found;
      openMsg();
    };
    const pickTo = (c) => { const i = to.value.indexOf(c); if (i >= 0) to.value.splice(i, 1); else to.value.push(c); };
    const scan = () => C.go('Camera', {
      scan: true, title: 'تصوير رسالة',
      onCode: (t) => {
        if (!/QSM(SG1|P1):/.test(t)) return 'هذا ليس رمز رسالة QsCrypt';
        input.value = input.value && t.includes('QSMP1:') ? input.value + '\n' + t : t;
        const p = partsOf(input.value);
        if (p && p.missing.length) return { text: `قُرئ ${p.have.size} من ${p.n} · أبقِ الكاميرا على الرموز`, n: p.n, have: [...p.have] };
        C.back(); mode.value = 'read'; openMsg();
        return '';
      },
    });
    const reset = () => { err.value = ''; out.value = null; opened.value = null; missing.value = null; pw.value = ''; full.value = false; };
    const num = (v) => Number(v || 0).toLocaleString('en');
    return { S, mode, text, pw, to, sign, keepCopy, density, DENSITIES, VIEWS, SPEEDS, out, page, view, playing, speed, full, bigSide, qr, go, step, input, opened, err, busy, missing, got, est, capClass, reading, withKey, noKey, seal, makeKeys, readImage, openMsg, saveQr, saveEach, pickTo, scan, hideIn, readHidden, loadText, reset, num, MAX_PARTS, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button>
      <div class="grow"><h1 style="font-size:19px">رسائل QR</h1><div class="sub">نص مشفّر يُنقل بالتصوير. الطويل يُضغط ويُقسم على رموز متتابعة تُقرأ بأي ترتيب.</div></div>
      <qs-chips v-model="mode" :options="[{value:'write',label:'رسالة جديدة'},{value:'read',label:'قراءة رسالة'}]" @update:model-value="reset"></qs-chips></div>
    <div class="msg-grid">
      <div v-if="mode === 'write'" class="msg-col">
        <div class="msg-editor" :class="{over: est && est.codes > MAX_PARTS}">
          <textarea v-model="text" class="msg-area" dir="auto" placeholder="اكتب رسالتك السرية… أو الصق نصاً طويلاً، أو افتح ملفاً نصياً"></textarea>
          <div class="msg-bar">
            <span class="msg-count">{{ num(est ? est.chars : 0) }} حرف</span>
            <span v-if="est && est.packed < est.raw" class="t-small">· يُضغط إلى {{ Math.max(1, Math.round(est.packed / est.raw * 100)) }}٪</span>
            <span class="grow"></span>
            <button class="btn ghost sm" @click="loadText"><i class="ic s16 i-file"></i>من ملف نصي…</button>
            <button v-if="text" class="btn ghost sm" @click="text = ''; out = null"><i class="ic s16 i-close"></i>مسح</button>
          </div>
          <div class="msg-cap" :title="est ? 'السعة: ' + C.size(est.max) : ''"><i :class="capClass" :style="{width: est ? Math.min(100, Math.max(2, est.sealed / est.max * 100)) + '%' : '0'}"></i></div>
        </div>
        <label class="lbl">إلى</label>
        <div class="chips"><button v-for="c in S.contacts.filter((x) => !x.mine)" :key="c.fingerprint" class="chip" :class="{on: to.includes(c)}" @click="pickTo(c)"><i v-if="withKey.has(c.fingerprint)" class="ic s14 i-key" style="margin-inline-end:4px" title="مفتاح مشترك"></i>{{ c.name }}</button><span v-if="!S.contacts.some((x) => !x.mine)" class="t-small">لا جهات اتصال؛ استخدم كلمة مرور.</span></div>
        <div v-if="noKey.length" class="note" style="margin-top:10px"><i class="ic i-key"></i><span>بلا مفتاح مشترك مع {{ noKey.map(c => '«' + c.name + '»').join('، ') }}: يكبر كل رمز بنحو 1.2 كيلوبايت لكل واحد. أنشئ مفتاحاً مرة واحدة، فتصير الرسائل التالية أصغر بكثير.
          <button class="btn ghost sm" style="color:var(--brass);padding:0 4px" :disabled="busy" @click="makeKeys">أنشئ مفتاحاً مشتركاً</button></span></div>
        <label class="lbl">كلمة مرور {{ to.length ? '(اختيارية)' : '' }}</label>
        <qs-password v-model="pw" meter generate></qs-password>
        <label class="lbl">حجم كل رمز</label>
        <qs-chips v-model="density" :options="DENSITIES"></qs-chips>
        <div class="rows" style="margin-top:12px"><set-row icon="edit" title="توقيع باسمي" sub="يعرف القارئ أنها منك ولم تُغيَّر" v-model="sign"></set-row>
          <set-row v-if="to.length" icon="lock" title="أستطيع قراءتها أنا أيضاً" sub="يكبر الرمز قليلاً" v-model="keepCopy"></set-row></div>
      </div>
      <div v-else class="msg-col">
        <label class="lbl" style="margin-top:0">الرسالة</label>
        <textarea v-model="input" class="area ltr msg-input" rows="6" placeholder="الصق نص الرسالة أو كل رموزها (تبدأ بـ QSM)، أو اقرأها بالكاميرا أو من صور"></textarea>
        <div class="msg-read-acts">
          <button class="btn secondary sm" @click="scan"><i class="ic i-camera"></i>بالكاميرا</button>
          <button class="btn secondary sm" :disabled="busy" @click="readImage"><i class="ic i-image"></i>من صور…</button>
          <button class="btn secondary sm" :disabled="busy" @click="readHidden"><i class="ic i-hide"></i>مخفية في صورة أو PDF…</button>
          <button v-if="input" class="btn ghost sm" @click="input = ''; opened = null; missing = null"><i class="ic s16 i-close"></i>مسح</button>
        </div>
        <div v-if="reading" class="t-small" style="margin-top:6px">{{ reading }}</div>
        <label class="lbl">كلمة المرور (اتركها فارغة إن كانت لهويتك أو بمفتاح مشترك)</label>
        <qs-password v-model="pw" @enter="openMsg"></qs-password>
      </div>

      <div class="msg-col">
        <div v-if="err" class="note coral" style="margin-bottom:10px"><i class="ic i-alert"></i><span>{{ err }}</span></div>
        <div class="card msg-stage">
          <template v-if="mode === 'write' && out">
            <div class="qrp-head">
              <div class="grow"><div class="t-title">{{ out.parts.length === 1 ? 'رمز واحد جاهز' : out.parts.length + ' رموز جاهزة' }}</div>
                <div class="t-small"><span v-html="C.size(out.bytes)"></span> بعد التشفير<template v-if="out.plain"> · النص <span v-html="C.size(out.plain)"></span></template></div></div>
              <qs-chips v-if="out.parts.length > 1" v-model="view" :options="VIEWS"></qs-chips>
            </div>
            <div v-if="out.keyFor" class="note mint" style="margin-top:10px"><i class="ic i-key"></i><span>يقرأ {{ out.keyFor }} هذا الرمز في «قراءة رسالة» مرة واحدة فيُحفظ المفتاح المشترك عنده. الرسائل التالية تستخدمه.</span></div>
            <template v-if="view === 'play' || out.parts.length === 1">
              <div class="qrp-code" title="اضغط للعرض الكبير" @click="full = true">
                <img :src="qr(page, 280).url" :style="{width: qr(page, 280).css + 'px', height: qr(page, 280).css + 'px'}" alt="رمز الرسالة">
              </div>
              <template v-if="out.parts.length > 1">
                <div class="qrp-track"><i v-for="(p, i) in out.parts" :key="i" :class="{on: i === page}" :title="'الرمز ' + (i + 1)" @click="step(i - page)"></i></div>
                <div class="qrp-ctl">
                  <button class="iconbtn" title="السابق" @click="step(-1)"><i class="ic i-chev flip"></i></button>
                  <button class="qrp-play" :title="playing ? 'إيقاف' : 'تشغيل'" @click="playing = !playing"><i class="ic" :class="playing ? 'i-pause' : 'i-play'"></i></button>
                  <button class="iconbtn" title="التالي" @click="step(1)"><i class="ic i-chev"></i></button>
                  <span class="qrp-num">{{ page + 1 }}<small> / {{ out.parts.length }}</small></span>
                  <span class="grow"></span>
                  <qs-chips v-model="speed" :options="SPEEDS"></qs-chips>
                </div>
              </template>
            </template>
            <div v-else class="qrp-grid">
              <button v-for="(p, i) in out.parts" :key="i" class="qrp-cell" :title="'اعرض الرمز ' + (i + 1)" @click="view = 'play'; playing = false; page = i">
                <img :src="qr(i, 120).url" :style="{width: qr(i, 120).css + 'px', height: qr(i, 120).css + 'px'}" alt=""><span>{{ i + 1 }}</span></button>
            </div>
            <div class="qrp-hint">{{ out.parts.length === 1 ? 'صوّره بكاميرا QsCrypt على الجهاز الآخر: «رسائل QR ← قراءة رسالة ← بالكاميرا».' : view === 'grid' ? 'لطباعتها أو لإرسالها كصورة واحدة: QsCrypt يقرأ كل الرموز في الصورة.' : 'وجّه كاميرا الجهاز الآخر إلى الرمز وأبقِها ثابتة: تُجمع الرموز بأي ترتيب حتى تكتمل.' }}</div>
            <div class="qrp-acts">
              <button class="btn secondary sm" @click="full = true"><i class="ic i-zoom"></i>عرض كبير</button>
              <button class="btn secondary sm" @click="saveQr"><i class="ic i-download"></i>{{ out.parts.length > 1 ? 'حفظ كصورة واحدة' : 'حفظ الصورة' }}</button>
              <button v-if="out.parts.length > 1" class="btn ghost sm" @click="saveEach">صور منفصلة…</button>
              <button class="btn secondary sm" @click="C.copyText(out.parts.join('\\n'))"><i class="ic i-copy"></i>نسخ النص</button>
              <button class="btn secondary sm" :disabled="busy" @click="hideIn"><i class="ic i-hide"></i>إخفاء في صورة أو PDF…</button>
            </div>
          </template>
          <div v-else-if="mode === 'write'" class="msg-empty">
            <div class="msg-ghost"><i class="ic i-qr"></i></div>
            <div class="t-title">{{ !est ? 'الرموز تظهر هنا' : est.codes === 1 ? 'يكفيها رمز واحد' : est.codes > MAX_PARTS ? 'أطول من ' + MAX_PARTS + ' رمزاً' : 'نحو ' + est.codes + ' رموز' }}</div>
            <div class="t-small" style="margin-top:4px" v-if="est">نحو <span v-html="C.size(est.sealed)"></span> بعد التشفير · {{ est.part }} بايت في الرمز</div>
            <div class="t-small" style="margin-top:4px" v-else>اكتب الرسالة واختر من يقرؤها، ثم «أنشئ الرموز».</div>
            <div v-if="est && est.codes > MAX_PARTS" class="note coral" style="margin-top:12px;text-align:start"><i class="ic i-alert"></i><span>اختر «كبيرة، رموز أقل»، أو اختصر النص، أو أرسله كملف مشفّر.</span></div>
            <div class="msg-facts"><span><i class="ic s14 i-lock"></i>تُشفَّر على جهازك</span><span><i class="ic s14 i-archive"></i>تُضغط قبل التشفير</span><span><i class="ic s14 i-qr"></i>حتى {{ MAX_PARTS }} رمزاً</span></div>
          </div>
          <template v-else-if="opened">
            <div class="qrp-head"><div class="grow"><div class="t-title">{{ opened.info ? 'تم' : 'الرسالة' }}</div>
              <div v-if="opened.sig && !opened.info" class="t-small" :class="{coral: opened.bad}"><i class="ic s14" :class="opened.bad ? 'i-alert' : 'i-check'" style="vertical-align:-2px"></i> التوقيع: {{ opened.sig }}</div></div>
              <button v-if="!opened.info" class="btn secondary sm" @click="C.copyText(opened.text, 30000)"><i class="ic i-copy"></i>نسخ</button></div>
            <div class="msg-text" dir="auto">{{ opened.text }}</div>
            <div v-if="!opened.info" class="t-small" style="margin-top:8px">النسخ يُمسح من الحافظة بعد 30 ثانية.</div>
          </template>
          <div v-else-if="got && got.n > 1" class="msg-got">
            <div class="t-title">قُرئ {{ got.have.size }} من {{ got.n }}</div>
            <div class="t-small" style="margin-top:2px">{{ got.missing.length ? 'ينقص ' + (got.missing.length > 12 ? got.missing.length + ' رمزاً' : got.missing.join('، ')) + '. أكمل بالكاميرا أو من الصور.' : 'اكتملت الرموز. افتح الرسالة.' }}</div>
            <div class="msg-cells"><i v-for="k in got.n" :key="k" :class="{on: got.have.has(k)}">{{ k }}</i></div>
          </div>
          <div v-else class="msg-empty">
            <div class="msg-ghost"><i class="ic i-scan"></i></div>
            <div class="t-title">اقرأ رسالة</div>
            <div class="t-small" style="margin-top:4px">بالكاميرا (الرموز المتتابعة تُجمع وحدها)، أو من صور رموزها، حتى لو كانت كلها في صورة واحدة، أو الصقها.</div>
          </div>
        </div>
      </div>
    </div>
  </div>
  <div class="foot" style="align-items:center"><span class="t-small" style="flex:1">{{ mode === 'write' ? (out ? 'جاهزة: ' + (out.parts.length === 1 ? 'رمز واحد' : out.parts.length + ' رموز') : est ? (est.codes > MAX_PARTS ? 'الرسالة أطول من المسموح' : est.codes === 1 ? 'يكفيها رمز واحد' : 'نحو ' + est.codes + ' رموز') : '') : (got && got.missing.length ? 'ينقص ' + got.missing.length + ' من ' + got.n : '') }}</span>
    <button v-if="mode === 'write'" class="btn primary" style="width:220px" :disabled="busy || !text || (!pw && !to.length)" @click="seal"><i class="ic i-qr"></i>{{ busy ? 'جارٍ التشفير…' : 'أنشئ الرموز' }}</button>
    <button v-else class="btn primary" style="width:220px" :disabled="busy || !input" @click="openMsg"><i class="ic i-unlock"></i>افتح الرسالة</button>
  </div>
  <teleport to="body"><div v-if="full && out" class="qrp-full" @click.self="full = false">
    <div class="qrp-full-code" @click="full = false"><img :src="qr(page, bigSide).url" :style="{width: qr(page, bigSide).css + 'px', height: qr(page, bigSide).css + 'px'}" alt="رمز الرسالة"></div>
    <div v-if="out.parts.length > 1" class="qrp-full-bar">
      <button class="qrp-play" @click="playing = !playing"><i class="ic" :class="playing ? 'i-pause' : 'i-play'"></i></button>
      <span class="qrp-num big">{{ page + 1 }}<small> / {{ out.parts.length }}</small></span>
      <div class="qrp-track wide"><i v-for="(p, i) in out.parts" :key="i" :class="{on: i === page}"></i></div>
    </div>
    <div class="qrp-full-hint">Esc أو اضغط للرجوع{{ out.parts.length > 1 ? ' · المسافة للإيقاف · الأسهم للتنقل' : '' }}</div>
  </div></teleport>`,
};

// ------------------------------------------------------------------ benchmark

export const Bench = {
  setup() {
    const res = ref(null);
    const done = ref(0), total = ref(0);
    const busy = ref(false);
    const run = async () => {
      busy.value = true; res.value = null;
      const r = await new C.Call('bench.run').run({ progress: (d, t) => { done.value = d; total.value = t; } });
      busy.value = false;
      res.value = r.ok ? r.json : { error: r.error };
    };
    onMounted(run);
    const max = computed(() => Math.max(1, ...((res.value && res.value.ciphers) || []).map((c) => Math.max(c.encrypt, c.decrypt))));
    return { res, done, total, busy, run, max, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">قياس السرعة</h1><div class="sub">ميغابايت في الثانية على هذا الحاسوب</div></div><button class="btn secondary sm" :disabled="busy" @click="run"><i class="ic i-refresh"></i>أعد القياس</button></div>
    <qs-progress v-if="busy" :done="done" :total="total" style="margin-top:14px"></qs-progress>
    <div v-if="res && res.error" class="note coral" style="margin-top:12px"><i class="ic i-alert"></i><span>{{ res.error }}</span></div>
    <div v-if="res && res.ciphers" class="rows" style="margin-top:14px">
      <div v-for="c in res.ciphers" :key="c.name" class="row"><div class="tx"><div class="a ltr" style="text-align:right">{{ c.name }}</div>
        <div class="bench"><i :style="{width: (c.encrypt / max * 100) + '%'}"></i></div></div>
        <span class="t-mono-l ltr" style="min-width:150px;text-align:left">{{ c.encrypt }} / {{ c.decrypt }} MB/s</span></div>
    </div>
  </div>`,
};

// ------------------------------------------------------------------ encrypted backup

export const BackupView = {
  setup() {
    const pw = ref(''), confirm = ref('');
    const busy = ref(false);
    const make = async () => {
      if (!pw.value || pw.value !== confirm.value) return;
      const dest = await C.saveAs({ defaultPath: 'QsCrypt-نسخة-احتياطية.qsb', filters: [{ name: 'نسخة QsCrypt', extensions: ['qsb'] }] });
      if (!dest) return;
      busy.value = true;
      try {
        const id = await C.secretRead('identity');
        // Keys shared through a short code go in raw (the backup is encrypted): DPAPI ties them to this Windows account.
        const contacts = [];
        for (const c of S.contacts) {
          const x = { ...c };
          if (c.pair) { const k = await C.secretRead('pair-' + c.pair); if (k) { x.pairKey = C.b64(k); C.wipe(k); } }
          contacts.push(x);
        }
        const data = C.utf8(JSON.stringify({ v: 1, app: 'QsCrypt desktop', containers: S.containers, contacts, prefs: S.prefs, identity: id ? C.b64(id) : '' }));
        const out = await new C.Call('backup.seal').put('now', Math.floor(Date.now() / 1000)).blob('password', C.utf8(pw.value)).blob('data', data).bytes();
        if (!out) { C.fail('تعذّر إنشاء النسخة'); return; }
        const r = await fetch(C.qsUrl('write'), { method: 'POST', headers: { 'x-path': encodeURIComponent(dest), 'x-mode': 'trunc' }, body: out });
        if (r.ok) { C.toast('حُفظت النسخة الاحتياطية', 'ok'); pw.value = ''; confirm.value = ''; } else C.fail('تعذّر الحفظ');
      } finally { busy.value = false; }
    };
    const restore = async () => {
      const g = await C.pickFiles({ multiple: false, title: 'ملف النسخة الاحتياطية', filters: [{ name: 'نسخة QsCrypt', extensions: ['qsb'] }, { name: 'كل الملفات', extensions: ['*'] }] });
      if (!g.length) return;
      const p = await C.promptText('استرجاع', { label: 'كلمة مرور النسخة', password: true, ok: 'استرجع' });
      if (!p) return;
      const file = new Uint8Array(await invoke('fs_read', { path: g[0], max: 64 << 20 }));
      const plain = await new C.Call('backup.open').blob('password', C.utf8(p)).blob('data', file).bytes();
      if (!plain) { C.fail('كلمة المرور غير صحيحة أو الملف تالف'); return; }
      let j;
      try { j = JSON.parse(C.fromUtf8(plain)); } catch { C.fail('ملف غير صالح'); return; }
      const merge = (dst, src, key) => { for (const x of src || []) if (!dst.some((y) => y[key] === x[key])) dst.push(x); };
      merge(S.containers, j.containers, 'key');
      for (const x of j.contacts || []) {
        if (x.pairKey) {
          if (x.pair && !S.contacts.some((y) => y.fingerprint === x.fingerprint)) await C.secretWrite('pair-' + x.pair, C.unb64(x.pairKey));
          delete x.pairKey;
        }
      }
      merge(S.contacts, (j.contacts || []).filter((x) => x.card || x.pair), 'fingerprint');
      if (j.identity && !(await C.secretRead('identity'))) await C.secretWrite('identity', C.unb64(j.identity));
      C.saveProfile();
      C.inform('تم الاسترجاع', `أُضيفت ${(j.containers || []).length} خزنة و${(j.contacts || []).length} جهة اتصال${j.identity ? ' وهويتك' : ''} (ما كان موجوداً بقي كما هو).`);
    };
    return { pw, confirm, busy, make, restore, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">نسخة احتياطية</h1></div></div>
    <div class="grid2" style="gap:18px;align-items:start;margin-top:12px">
      <div class="card"><div class="t-title">إنشاء نسخة</div><div class="t-small" style="margin-top:4px">قائمة الخزنات، جهات الاتصال، وهويتك، في ملف واحد مشفّر بكلمة مرور. الحاويات نفسها لا تُنسخ.</div>
        <label class="lbl">كلمة المرور</label><qs-password v-model="pw" meter generate @generated="confirm = $event"></qs-password>
        <qs-password v-model="confirm" :match="pw" placeholder="أعد كتابتها" style="margin-top:8px"></qs-password>
        <button class="btn primary" style="margin-top:12px;width:100%" :disabled="busy || !pw || pw !== confirm" @click="make"><i class="ic i-archive"></i>احفظ النسخة…</button></div>
      <div class="card"><div class="t-title">استرجاع</div><div class="t-small" style="margin-top:4px">من نسخة أنشأتها هنا أو على الهاتف. يُضاف ما فيها دون حذف ما لديك.</div>
        <button class="btn secondary" style="margin-top:14px;width:100%" @click="restore"><i class="ic i-restore"></i>اختر ملف النسخة…</button></div>
    </div>
  </div>`,
};

// ------------------------------------------------------------------ container tools

export const VaultTools = {
  props: { handle: Number, title: String },
  setup(props) {
    const s = computed(() => C.sessionOf(props.handle));
    const report = ref(null);
    const busy = ref('');
    const vc = computed(() => s.value && ['VeraCrypt', 'TrueCrypt'].includes(s.value.info.format));
    const where = computed(() => (s.value ? { path: s.value.path, usb: s.value.usb, inside: s.value.inside } : {}));

    async function check(repair) {
      busy.value = repair ? 'إصلاح' : 'فحص';
      const r = await new C.Call('vault.check').put('handle', props.handle).put('repair', repair).run();
      busy.value = '';
      if (!r.ok) { C.fail(r.error); return; }
      report.value = r.json;
      if (repair) C.toast(`أُصلح ${r.json.repaired || 0}`, 'ok');
    }
    async function deep() {
      C.startJob(`فحص قراءة كل الملفات · ${props.title}`, async (job) => {
        const r = await new C.Call('vault.check').put('handle', props.handle).put('deep', true).run({ job: job.id });
        C.check(r);
        report.value = r.json;
      }, { kind: 'copy' });
    }
    async function creds(title, extra = '') {
      return C.dialog({ title, icon: 'key', text: extra, input: { label: 'كلمة المرور الحالية', password: true, value: '' }, buttons: [{ label: 'إلغاء', value: null }, { label: 'متابعة', value: 'ok', kind: 'primary' }] });
    }
    async function changePassword() {
      const cur = await creds('تغيير كلمة المرور');
      if (!cur) return;
      const np = await C.promptText('كلمة المرور الجديدة', { label: 'الجديدة', password: true, ok: 'التالي' });
      if (!np) return;
      const np2 = await C.promptText('تأكيد', { label: 'أعد كتابة الجديدة', password: true, ok: 'غيّر' });
      if (np !== np2) { C.fail('غير متطابقتين'); return; }
      busy.value = 'تغيير كلمة المرور';
      const c = withSource(new C.Call('volume.changePassword'), where.value, 'rw').put('pim', 0).put('prf', 0).put('newPim', 0).put('newPrf', 1).blob('password', C.utf8(cur)).blob('newPassword', C.utf8(np));
      const r = await c.run();
      busy.value = '';
      if (r.ok) { S.favorites[s.value.key] && delete S.favorites[s.value.key]; C.saveProfile(); C.inform('تم', 'تغيّرت كلمة المرور. النسخة الاحتياطية للترويسة المحفوظة سابقاً ما زالت تفتح بالكلمة القديمة؛ احذفها أو أنشئ واحدة جديدة.'); }
      else C.fail(r.error);
    }
    async function backupHeader() {
      const cur = await creds('نسخ الترويسة احتياطياً', 'يحفظ مفاتيح الحاوية المشفّرة بكلمة المرور، لإصلاحها إن تلفت بدايتها.');
      if (!cur) return;
      const dest = await C.saveAs({ defaultPath: s.value.title + '.header', title: 'حفظ الترويسة' });
      if (!dest) return;
      const r = await withSource(new C.Call('volume.backupHeader'), where.value, 'r').put('pim', 0).blob('password', C.utf8(cur)).file('out', dest, 'trunc').run();
      if (r.ok) C.toast('حُفظت الترويسة', 'ok'); else C.fail(r.error);
    }
    async function restoreHeader(embedded) {
      if (!(await C.ask(embedded ? 'إصلاح من الترويسة المضمّنة' : 'استرجاع ترويسة', 'تُكتب الترويسة على الحاوية. ستُقفل الخزنة أولاً.', 'متابعة', { danger: true }))) return;
      let file = null;
      if (!embedded) { const g = await C.pickFiles({ multiple: false, title: 'ملف الترويسة' }); if (!g.length) return; file = g[0]; }
      const cur = await creds('كلمة مرور الترويسة');
      if (!cur) return;
      const w = where.value;
      await C.closeSession(s.value, { quiet: true });
      const c = withSource(new C.Call('volume.restoreHeader'), w, 'rw').put('pim', 0).put('embedded', embedded).blob('password', C.utf8(cur));
      if (file) c.file('in', file, 'r');
      const r = await c.run();
      if (r.ok) { C.inform('تم', 'استُرجعت الترويسة. افتح الحاوية من جديد.'); C.back(); } else C.fail(r.error);
    }
    const fill = async () => { const { startFill } = await import('./newvol.js'); startFill(s.value); C.toast('بدأ ملء المساحة الفارغة'); };
    return { s, report, busy, vc, check, deep, changePassword, backupHeader, restoreHeader, fill, C };
  },
  template: `<div v-if="s" class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">أدوات الحاوية</h1><div class="sub">{{ s.title }}</div></div></div>
    <div class="section"><span class="t">الفحص</span></div>
    <div class="rows">
      <set-row icon="check" title="فحص نظام الملفات" sub="يبحث عن أخطاء دون تعديل شيء" click @click="check(false)"></set-row>
      <set-row v-if="!s.info.readOnly" icon="tools" title="فحص وإصلاح" sub="يصلح ما يمكن إصلاحه بأمان (المساحات الضائعة، العدادات)" click @click="check(true)"></set-row>
      <set-row icon="eye" title="فحص قراءة كل الملفات" sub="يقرأ كل ملف ليتأكد أنه سليم (أبطأ)" click @click="deep"></set-row>
    </div>
    <div v-if="busy" class="t-small" style="margin-top:8px">{{ busy }}…</div>
    <div v-if="report" class="card" style="margin-top:10px"><div class="t-item" :class="report.clean ? 'mint' : 'coral'">{{ report.clean ? 'سليمة' : 'وُجدت مشاكل' }}</div>
      <div class="t-small">{{ report.files }} ملف · {{ report.dirs }} مجلد · {{ C.size(report.usedBytes || 0) }}</div>
      <div v-for="i in (report.issues || []).slice(0, 8)" :key="i" class="t-mono" style="margin-top:4px">{{ i }}</div></div>
    <template v-if="vc">
      <div class="section"><span class="t">VeraCrypt / TrueCrypt</span></div>
      <div class="rows">
        <set-row v-if="!s.info.readOnly" icon="key" title="تغيير كلمة المرور" click @click="changePassword"></set-row>
        <set-row icon="download" title="نسخ الترويسة احتياطياً" click @click="backupHeader"></set-row>
        <set-row icon="restore" title="استرجاع الترويسة من ملف" click @click="restoreHeader(false)"></set-row>
        <set-row icon="tools" title="إصلاح من الترويسة المضمّنة" sub="إن تلفت الترويسة الرئيسية" click @click="restoreHeader(true)"></set-row>
      </div>
    </template>
    <template v-if="!s.info.readOnly && !s.info.protected && s.info.fs !== 'NTFS'">
      <div class="section"><span class="t">المساحة الفارغة</span></div>
      <div class="rows"><set-row icon="flash" title="ملء المساحة الفارغة ببيانات مشفّرة" sub="يمحو آثار الملفات المحذوفة ويخفي كمية البيانات" click @click="fill"></set-row></div>
    </template>
  </div>`,
};
