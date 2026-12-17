// فتح حاوية: VeraCrypt, TrueCrypt, BitLocker and QsCrypt containers, from a
// file of this PC, a partition of a USB drive, or a file inside an open vault.

import { ref, computed, onMounted, watch } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { addSharedKeys, hasPairKeys } from './protect.js';

export const PRFS = [{ value: 0, label: 'تلقائي' }, { value: 1, label: 'SHA-512' }, { value: 2, label: 'SHA-256' }, { value: 3, label: 'Whirlpool' }, { value: 4, label: 'RIPEMD-160' }];

/** The source of a container as engine arguments. */
export function withSource(call, props, mode = 'rw?') {
  if (props.usb) return call.srcUsb(props.usb);
  if (props.inside) return call.srcInside(props.inside.handle, props.inside.path);
  return call.src(props.path, mode, props.carrier || null);
}

export function containerKey(props) {
  if (props.usb) return props.usb.key;
  if (props.inside) return 'inside:' + props.inside.key + '|' + props.inside.path.toLowerCase();
  return C.fileKey(props.path);
}

/** Registers an opened vault and remembers its container. */
export async function addSession(handle, props, extra = {}) {
  const info = C.parseJson(await invoke('vault_info', { handle }));
  const key = containerKey(props);
  const s = { handle, key, title: props.title || C.baseName(props.path || ''), path: props.path || '', usb: props.usb || null, inside: props.inside || null, info: info.ok ? info : { format: '' }, opened: Date.now(), mount: null, ...extra };
  S.sessions.push(s);
  if (!props.inside) {
    C.rememberContainer({ key, kind: props.usb ? 'usb' : 'file', path: props.path || '', name: s.title, size: props.size || 0, format: s.info.format, ea: s.info.ea, fs: s.info.fs, where: props.usb ? props.usb.where : '', carrier: !!props.carrier });
  }
  const pol = C.sessionPolicy(s);
  s.carrier = props.carrier || null;
  if (pol.viewOnly) C.updateScreenProtection();
  if (pol.owner && !props.inside) {
    // What it is now, to know at locking time whether it changed; and the check against the owner's seal.
    const g = await new C.Call('vault.generation').put('handle', s.handle).run();
    s.generation0 = g.ok ? g.json.generation : 0;
    C.verifySeal(s, props.usb ? { usb: props.usb } : { path: props.path, carrier: props.carrier });
  }
  // Its last allowed opening: usable now, destroyed when it is locked (the
  // opening right after making it does not count).
  if (props.path && !props.usb && !props.inside && !extra.fresh && C.countOpening({ ...pol, fileId: pol.fileId })) {
    s.destroyOnClose = props.path;
    C.toast('هذه آخر مرة تُفتح فيها الحاوية؛ تُتلف عند إقفالها.', 'error');
  }
  if (pol.logOpens && !s.info.readOnly) logOpening(s).catch(() => {});
  return s;
}

/** The open log inside the container (its owner asked for one). */
const LOG_PATH = '/.QsCrypt/سجل الفتح.txt';
async function logOpening(s) {
  const r = C.parseJson(await invoke('vault_mkdir', { handle: s.handle, path: '/.QsCrypt' }));
  void r;
  let old = '';
  try { const b = await new C.Call('volume.readRange').put('handle', s.handle).put('path', LOG_PATH).put('offset', 0).put('len', 1 << 20).bytes(); if (b) old = new TextDecoder().decode(b); } catch { /* first time */ }
  const line = `${new Date().toISOString().replace('T', ' ').slice(0, 19)} · ${S.info.computer || 'هذا الحاسوب'}${S.deviceId ? ' · ' + S.deviceId.slice(0, 8) : ''}\n`;
  const lines = (old + line).split('\n').filter(Boolean).slice(-500).join('\n') + '\n';
  await new C.Call('fs.put').put('handle', s.handle).put('path', LOG_PATH).put('overwrite', true).blob('data', C.utf8(lines)).run();
}

/** The log's lines, newest first (empty when there is none). */
export async function openLog(handle) {
  try {
    const b = await new C.Call('volume.readRange').put('handle', handle).put('path', LOG_PATH).put('offset', 0).put('len', 1 << 20).bytes();
    return b ? new TextDecoder().decode(b).split('\n').filter(Boolean).reverse() : [];
  } catch { return []; }
}

export const Unlock = {
  props: { path: String, title: String, usb: Object, inside: Object, size: Number, carrier: Object },
  setup(props) {
    const kind = ref(''); // encrypted | bitlocker | qscrypt | fat | exfat | ntfs | empty | unknown
    const size = ref(props.size || 0);
    const pw = ref('');
    const pim = ref('');
    const keyfiles = ref([]);
    const readOnly = ref(false);
    const protect = ref(false);
    const hpw = ref('');
    const hpim = ref('');
    const hkeyfiles = ref([]);
    const useBackup = ref(false);
    const format = ref('auto');
    const prf = ref(0);
    const advanced = ref(false);
    const remember = ref(false);
    const qsMode = ref('password'); // password | recovery | identity
    const busy = ref(false);
    const err = ref('');
    // Typing again clears the last error (and the field's red).
    watch(pw, () => { if (err.value) err.value = ''; });
    const exists = ref(true);
    const key = containerKey(props);
    const fav = computed(() => S.favorites[key] && S.favorites[key].hello);
    const hello = computed(() => S.info && S.info.hello);
    const hasIdentity = ref(false);

    onMounted(async () => {
      if (props.path) {
        const st = await invoke('fs_stat', { path: props.path });
        exists.value = st.exists;
        if (!st.exists) return;
        size.value = st.size;
        if (st.readOnly) readOnly.value = true;
      }
      const r = await withSource(new C.Call('volume.probe'), props, 'r').run();
      kind.value = r.ok ? r.json.kind : 'unknown';
      if (r.ok && r.json.size) size.value = r.json.size;
      // Our identity, or a key shared with a contact paired by a short code.
      hasIdentity.value = !!(await C.secretRead('identity')) || hasPairKeys();
      if (fav.value && hello.value) setTimeout(openWithHello, 300);
    });

    const where = computed(() => {
      if (props.usb) return props.usb.where;
      if (props.inside) return 'داخل «' + props.inside.title + '»';
      return props.path;
    });
    const isVc = computed(() => kind.value === 'encrypted' || kind.value === 'unknown');
    const isPlain = computed(() => ['fat', 'exfat', 'ntfs'].includes(kind.value));
    const label = computed(() => ({ encrypted: 'VeraCrypt / TrueCrypt', bitlocker: 'BitLocker', qscrypt: 'QsCrypt', fat: 'FAT غير مشفّر', exfat: 'exFAT غير مشفّر', ntfs: 'NTFS غير مشفّر', empty: 'فارغ' }[kind.value] || ''));

    async function open(creds) {
      if (busy.value) return;
      err.value = '';
      busy.value = true;
      try {
        const c = withSource(new C.Call('volume.open'), props, readOnly.value ? 'r' : 'rw?');
        c.put('readOnly', readOnly.value).put('tz', C.tz());
        if (isPlain.value) {
          const r = await withSource(new C.Call('volume.openPlain'), props, readOnly.value ? 'r' : 'rw?').put('readOnly', readOnly.value).put('tz', C.tz()).run();
          if (!r.ok) { err.value = r.error; return; }
          const s = await addSession(r.json.handle, props, { plain: true });
          C.replace('Vault', { handle: s.handle, path: '/' });
          return;
        }
        const p = creds || { pw: pw.value, pim: pim.value, format: format.value, prf: prf.value, mode: qsMode.value };
        const fmt = kind.value === 'bitlocker' ? 'bitlocker' : kind.value === 'qscrypt' ? 'qscrypt' : p.format;
        c.put('format', fmt).put('pim', Number(p.pim) || 0).put('prf', Number(p.prf) || 0).put('useBackup', useBackup.value);
        if (kind.value === 'qscrypt') {
          c.put('unlock', p.mode || 'password');
          if (p.mode === 'identity') { c.blob('identity', await C.secretRead('identity')); await addSharedKeys(c); }
          else c.blob('password', C.utf8(p.mode === 'recovery' ? p.pw.trim() : p.pw));
        } else {
          c.put('unlock', 'password').blob('password', C.utf8(p.pw));
          if (!creds) c.blob('keyfiles', await C.packKeyfiles(keyfiles.value));
        }
        if (protect.value && isVc.value && !readOnly.value) {
          c.put('protectHidden', true).put('hiddenPim', Number(hpim.value) || 0).blob('hiddenPassword', C.utf8(hpw.value)).blob('hiddenKeyfiles', await C.packKeyfiles(hkeyfiles.value));
        }
        c.context();
        const r = await c.run();
        if (!r.ok) {
          err.value = r.code === 'host' ? r.message : r.error;
          if (r.code === 'policy') err.value = C.policyText(r.json.reason);
          if (r.code === 'wrong_password' && kind.value === 'qscrypt') err.value = 'كلمة المرور غير صحيحة. جُرّبت أيضاً كما تكتبها لوحة المفاتيح الأخرى (عربية أو إنجليزية) وبالأرقام من النوع الآخر. انتبه للحروف الكبيرة ولمسافة زائدة.';
          if (r.code === 'wrong_password' || r.code === 'duress') {
            C.logAttempt('vault', props.title || '');
            if (props.path && !props.usb && !props.inside && (await C.countFailure(props.path, r.json.policy))) { C.back(); return; }
          }
          return;
        }
        const roNow = r.ro && r.ro.length > 0;
        const s = await addSession(r.json.handle, props);
        // Opened only as the other keyboard types the password (the engine tried it).
        if (r.json.extra && r.json.extra.retyped) C.inform('فُتحت', 'كلمة المرور لم تُكتب هنا كما كُتبت عند الإنشاء: لوحة المفاتيح كانت بلغة أخرى (عربية أو إنجليزية)، أو الأرقام من نوع آخر (123 أو ١٢٣). عرفها QsCrypt ففتحها. لتكون واحدة على كل أجهزتك، غيّرها من قائمة الخزنة.');
        if (remember.value && !creds && hello.value && keyfiles.value.length) C.toast('لا يُحفظ الفتح بـ Windows Hello مع ملفات المفاتيح');
        else if (remember.value && !creds && hello.value && !(kind.value === 'qscrypt' && qsMode.value === 'identity')) {
          try {
            const secret = C.utf8(JSON.stringify({ pw: pw.value, pim: pim.value, format: format.value, prf: prf.value, mode: qsMode.value }));
            const blob = new Uint8Array(await invoke('hello_protect', { secret: Array.from(secret) }));
            S.favorites[key] = { hello: C.b64(blob) };
            C.saveProfile();
            C.toast('ستُفتح هذه الخزنة بـ Windows Hello', 'ok');
          } catch (e) { C.fail(C.hostError(e)); }
        }
        pw.value = ''; hpw.value = '';
        if (roNow && !readOnly.value) C.toast('فُتحت للقراءة فقط: الملف محمي من الكتابة أو مستخدم من برنامج آخر');
        const why = C.readOnlyText(s.info);
        if (why) C.inform('للقراءة فقط', why);
        if (s.info.protected) C.toast('حماية المجلد المخفي تعمل', 'ok');
        C.replace('Vault', { handle: s.handle, path: '/' });
      } finally {
        busy.value = false;
      }
    }

    async function openWithHello() {
      try {
        const blob = C.unb64(S.favorites[key].hello);
        const secret = new Uint8Array(await invoke('hello_unprotect', { blob: Array.from(blob) }));
        const creds = JSON.parse(C.fromUtf8(secret));
        C.wipe(secret);
        await open(creds);
      } catch (e) {
        const t = C.hostError(e);
        if (!t.includes('الإلغاء')) err.value = t;
      }
    }

    const destroyHint = computed(() => kind.value === 'qscrypt');
    return { props, kind, size, pw, pim, keyfiles, readOnly, protect, hpw, hpim, hkeyfiles, useBackup, format, prf, advanced, remember, qsMode, busy, err, exists,
      where, isVc, isPlain, label, open, openWithHello, fav, hello, hasIdentity, PRFS, destroyHint, C, S };
  },
  template: `<div class="scroll" style="padding-top:12px">
    <div class="head">
      <button class="back" @click="C.back()" title="رجوع"><i class="ic i-back"></i></button>
      <div class="grow"><h1 style="font-size:19px">فتح حاوية</h1></div>
    </div>
    <div class="card" style="display:flex;align-items:center;gap:12px;margin-top:10px;padding:12px 14px">
      <div class="tile"><i class="ic" :class="props.usb ? 'i-usb' : kind === 'qscrypt' ? 'i-shield' : 'i-archive'"></i></div>
      <div style="flex:1;min-width:0">
        <div class="t-item-l" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">{{ props.title }}</div>
        <div class="t-small" style="margin-top:2px"><span class="ltr">{{ where }}</span><template v-if="size"> · {{ C.size(size) }}</template></div>
      </div>
      <span v-if="label" class="tag outline">{{ label }}</span>
    </div>

    <div v-if="!exists" class="note coral" style="margin-top:14px"><i class="ic i-alert"></i><span>الملف غير موجود في مكانه. ربما نُقل أو أن القرص غير متصل.</span></div>
    <template v-else-if="!kind"><div class="t-small" style="margin-top:20px">جارٍ قراءة الحاوية…</div></template>

    <template v-else-if="isPlain">
      <div class="note" style="margin-top:14px"><i class="ic i-info"></i><span>هذا القسم غير مشفّر ({{ label }}). يُفتح مباشرة لتصفّحه، ويمكن فتح الحاويات المحفوظة داخله.</span></div>
      <div class="rows" style="margin-top:12px"><set-row icon="eye" title="فتح للقراءة فقط" sub="لا يُعدَّل أي ملف" v-model="readOnly"></set-row></div>
    </template>

    <div v-else class="grid2" style="gap:18px;margin-top:4px;align-items:start">
      <div>
        <template v-if="kind === 'qscrypt'">
          <label class="lbl">طريقة الفتح</label>
          <qs-chips v-model="qsMode" :options="[{value:'password',label:'كلمة المرور'},{value:'recovery',label:'مفتاح الاسترداد'},{value:'identity',label:'هويتي',disabled:!hasIdentity}]"></qs-chips>
        </template>
        <template v-if="qsMode !== 'identity' || kind !== 'qscrypt'">
          <label class="lbl">{{ kind === 'bitlocker' ? 'كلمة المرور أو مفتاح الاسترداد (48 رقماً)' : kind === 'qscrypt' && qsMode === 'recovery' ? 'مفتاح الاسترداد' : 'كلمة المرور' }}</label>
          <qs-password v-model="pw" lg autofocus :error="!!err" :icon="qsMode === 'recovery' && kind === 'qscrypt' ? 'shield' : 'key'" @enter="open()"></qs-password>
        </template>
        <div v-else class="note" style="margin-top:12px"><i class="ic i-users"></i><span>تُفتح بمفتاح هويتك المحفوظ على هذا الحاسوب، إن كانت الحاوية مشفّرة لك.</span></div>
        <div v-if="isVc" class="grid2" style="margin-top:0">
          <div><label class="lbl">PIM (اختياري)</label><qs-field v-model="pim" placeholder="القيمة الافتراضية" mono inputmode="numeric" @enter="open()"></qs-field></div>
          <div><label class="lbl">ملفات المفاتيح</label><keyfiles v-model="keyfiles"></keyfiles></div>
        </div>
        <div v-if="err" class="note coral" style="margin-top:12px"><i class="ic i-alert"></i><span>{{ err }}</span></div>
        <div v-else class="note" style="margin-top:14px"><i class="ic i-info"></i><span>{{ kind === 'bitlocker' ? 'يفتح أقراص BitLocker المشفّرة بكلمة مرور أو بمفتاح الاسترداد.' : kind === 'qscrypt' ? 'حاوية QsCrypt: خوارزميتها محفوظة فيها وتُعرف تلقائياً، والمفتاح مشتق بـ Argon2id. إن كُتبت كلمة المرور بلوحة مفاتيح أخرى (عربية أو إنجليزية) أو بأرقام ١٢٣ بدل 123 يجرّب QsCrypt ذلك وحده.' : 'الحاوية تبدو بيانات عشوائية، وهذا طبيعي. يتعرّف التطبيق على صيغتها وخوارزمياتها تلقائياً بعد إدخال كلمة المرور.' }}</span></div>
      </div>
      <div>
        <label class="lbl">&nbsp;</label>
        <div class="rows">
          <set-row v-if="hello" icon="finger" title="تذكّرها للفتح بـ Windows Hello" sub="تُحفظ مشفّرة بمفتاح Windows Hello ولا تُفتح إلا بوجهك أو بصمتك أو رمز ويندوز" v-model="remember"></set-row>
          <set-row icon="eye" title="فتح للقراءة فقط" sub="لا يمكن تعديل أي ملف داخل الحاوية" v-model="readOnly"></set-row>
          <set-row v-if="isVc" icon="shield" title="حماية المجلد المخفي" sub="تمنع الكتابة فوق المجلد المخفي" v-model="protect" :disabled="readOnly"></set-row>
        </div>
        <div v-if="protect && isVc && !readOnly" class="card" style="margin-top:10px;padding:10px 12px">
          <label class="lbl" style="margin-top:0">كلمة مرور المجلد المخفي</label>
          <qs-password v-model="hpw"></qs-password>
          <div class="grid2"><div><label class="lbl">PIM المخفي</label><qs-field v-model="hpim" mono></qs-field></div><div><label class="lbl">مفاتيحه</label><keyfiles v-model="hkeyfiles"></keyfiles></div></div>
        </div>
        <button v-if="isVc" class="btn ghost" style="margin-top:6px;color:var(--brass);padding:0 6px" @click="advanced = !advanced"><i class="ic i-sliders s16"></i>خيارات متقدمة</button>
        <div v-if="advanced && isVc" class="card" style="margin-top:6px;padding:10px 12px">
          <label class="lbl" style="margin-top:0">الصيغة</label>
          <qs-chips v-model="format" :options="[{value:'auto',label:'تلقائي'},{value:'veracrypt',label:'VeraCrypt'},{value:'truecrypt',label:'TrueCrypt'}]"></qs-chips>
          <label class="lbl">خوارزمية اشتقاق المفتاح (PRF)</label>
          <qs-chips v-model="prf" :options="PRFS"></qs-chips>
          <div class="rows" style="margin-top:10px;background:var(--surface2)"><set-row icon="restore" title="استخدام الترويسة الاحتياطية" sub="إذا تلفت الترويسة الرئيسية" v-model="useBackup"></set-row></div>
        </div>
      </div>
    </div>
  </div>
  <div class="foot" style="align-items:center">
    <span class="t-small" style="flex:1"><i class="ic s14 i-lock" style="vertical-align:-2px;color:var(--brass)"></i> كلمة المرور لا تُحفظ ولا تغادر جهازك</span>
    <button v-if="fav && hello" class="btn secondary" :disabled="busy" @click="openWithHello"><i class="ic i-finger"></i>Windows Hello</button>
    <button class="btn primary" style="width:240px" :disabled="busy || !exists || !kind || (!isPlain && !(qsMode === 'identity' && kind === 'qscrypt') && !pw)" @click="open()"><i class="ic i-unlock"></i>{{ busy ? 'جارٍ الفتح…' : isPlain ? 'فتح القسم' : 'فتح الحاوية' }}</button>
  </div>`,
};
