// The splash (as on Android), activation, the first lock code, and the lock.

import { ref, computed, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { afterSplash, afterActivation, enterApp } from '../app.js';
import { playUnlock } from './unlockanim.js';

// ------------------------------------------------------------------ fonts

/** Puts the unlocked Hacen fonts into the page (served from memory by the qs scheme). */
export async function loadFonts() {
  const faces = [['HacenXXL', 'hacen_xxl.ttf'], ['HacenXL', 'hacen_xl.ttf'], ['HacenPrint', 'hacen_print.ttf']];
  await Promise.all(faces.map(async ([family, file]) => {
    try {
      const f = new FontFace(family, `url(${C.qsUrl('font/' + file)})`);
      await f.load();
      document.fonts.add(f);
    } catch (e) { console.warn('font', file, e); }
  }));
  document.documentElement.classList.add('fonts');
}

// ------------------------------------------------------------------ splash

const DUA = [
  ['اكْسِرْ بِنَا شَوْكَتَهُمْ', 'نَكِّسْ بِنَا رَايَتَهُمْ'],
  ['أَذِلَّ بِنَا قَادَتَهُمْ', 'حَطِّمْ بِنَا هَيْبَتَهُمْ'],
];

export const Splash = {
  setup() {
    const phase = ref(0); // 1 logo, 2 verse, 3 dua, 4 footer, 5 hint
    const leaving = ref(false);
    const skippable = ref(false);
    const start = performance.now();
    const pct = ref(0);
    const timers = [];
    let raf = 0;
    const tick = () => { pct.value = Math.min(100, ((performance.now() - start) / 13000) * 100); if (pct.value < 100) raf = requestAnimationFrame(tick); };
    const leave = () => {
      if (leaving.value) return;
      leaving.value = true;
      setTimeout(() => afterSplash(), 560 + 1150);
    };
    onMounted(() => {
      timers.push(setTimeout(() => (phase.value = 1), 60));
      timers.push(setTimeout(() => (phase.value = 2), 900));
      timers.push(setTimeout(() => (phase.value = 3), 2200));
      timers.push(setTimeout(() => (phase.value = 4), 4400));
      timers.push(setTimeout(() => { skippable.value = true; phase.value = 5; }, 7000));
      timers.push(setTimeout(leave, 13000));
      raf = requestAnimationFrame(tick);
    });
    onBeforeUnmount(() => { timers.forEach(clearTimeout); cancelAnimationFrame(raf); });
    const click = () => { if (skippable.value) leave(); };
    const key = (e) => { if (skippable.value && (e.key === 'Enter' || e.key === ' ' || e.key === 'Escape')) leave(); };
    onMounted(() => window.addEventListener('keydown', key));
    onBeforeUnmount(() => window.removeEventListener('keydown', key));
    return { phase, leaving, pct, click, DUA, skippable };
  },
  template: `<div class="splash-wrap" @click="click">
  <div class="splash" :class="['ph' + phase, {leaving}]">
    <i class="sp" style="flex:.8"></i>
    <img class="emblem a-logo" src="img/vd/qs_emblem.svg" alt="">
    <img class="wordmark a-logo" src="img/vd/qs_wordmark.svg" alt="QsCrypt">
    <div class="tagline a-logo">صَوْنُ الأماناتِ وتحصينُ الأسرار</div>
    <i class="sp s6"></i>
    <div class="orn a-verse"><i class="rule l"></i><i class="dot"></i><img class="star" src="img/star.svg"><i class="dot"></i><i class="rule r"></i></div>
    <div class="verse a-verse">
      <img class="open" src="img/vd/qs_bracket.svg" alt="">
      <span class="txt">فَاللَّهُ خَيْرٌ حَافِظًا وَهُوَ أَرْحَمُ الرَّاحِمِينَ</span>
      <img src="img/vd/qs_bracket.svg" alt="">
    </div>
    <div class="dua a-dua">
      <div class="medal t"><img class="star" src="img/star.svg" style="width:15px;height:15px"></div>
      <div v-for="(l, i) in DUA" :key="i" class="ln"><span class="cl"><b>اللَّهُمَّ</b> {{ l[0] }}</span><span class="gap"><img class="star" src="img/star.svg" style="width:13px;height:13px"></span><span class="cl"><b>اللَّهُمَّ</b> {{ l[1] }}</span></div>
      <div class="ln"><i class="dot"></i><i class="wing r"></i><img class="star" src="img/star.svg" style="width:11px;height:11px"><span class="cl" style="margin:0 8px"><b>اللَّهُمَّ</b> أَنْفِذْ بِنَا قَدَرَكَ فِيهِمْ</span><img class="star" src="img/star.svg" style="width:11px;height:11px"><i class="wing l"></i><i class="dot"></i></div>
      <div class="medal b"><img class="star" src="img/star.svg" style="width:15px;height:15px"></div>
    </div>
    <i class="sp" style="flex:.8"></i>
    <div class="edition a-foot"><i class="rule"></i><span>النسخة الأولى</span><i class="rule"></i></div>
    <div class="sig a-foot"><img src="img/vd/qs_signature.svg" alt="SaJedApps"><span>© 2026</span></div>
    <div class="prog a-foot"><i :style="{width: pct + '%'}"></i></div>
    <div class="hint a-hint">اضغط في أي مكان للمتابعة</div><i style="height:16px;flex:none"></i>
  </div>
  <div class="portal" :class="{go: leaving}"><i></i></div>
  </div>`,
};

// ------------------------------------------------------------------ activation

export const Activation = {
  setup() {
    const code = ref('');
    const state = ref(''); // '' | checking | wrong | wait
    const wait = ref(0);
    let timer = 0;
    const g = S.global;
    const refresh = () => {
      const left = Math.ceil(((g.activationLockUntil || 0) - Date.now()) / 1000);
      wait.value = Math.max(0, left);
      if (wait.value > 0) state.value = 'wait';
      else if (state.value === 'wait') state.value = '';
    };
    onMounted(() => { refresh(); timer = setInterval(refresh, 500); });
    onBeforeUnmount(() => clearInterval(timer));
    const submit = async () => {
      if (state.value === 'checking' || wait.value > 0 || !code.value.trim()) return;
      state.value = 'checking';
      let ok = false;
      try { ok = await invoke('activate', { code: code.value }); } catch { ok = false; }
      if (ok) {
        g.activationFails = 0; g.activationLockUntil = 0; C.saveGlobal();
        S.info.fonts = true;
        await loadFonts();
        afterActivation();
        return;
      }
      g.activationFails = (g.activationFails || 0) + 1;
      if (g.activationFails >= 5) g.activationLockUntil = Date.now() + Math.min(3600, 30 * 2 ** Math.min(g.activationFails - 5, 7)) * 1000;
      C.saveGlobal();
      C.logAttempt('activation');
      code.value = '';
      state.value = 'wrong';
      refresh();
    };
    const digits = computed(() => String(wait.value));
    return { code, state, wait, submit, digits, sealed: computed(() => S.info && S.info.sealed) };
  },
  template: `<div style="position:relative;flex:1;display:flex">
  <div class="center">
    <div class="col">
      <img src="img/vd/qs_emblem.svg" style="width:78px;height:78px;filter:drop-shadow(0 0 16px rgba(201,162,74,.3))" alt="">
      <img src="img/vd/qs_wordmark.svg" style="height:30px;margin-top:14px" alt="QsCrypt">
      <i class="art i-art-act-title" style="height:27px;margin-top:20px;color:var(--ivory)"></i>
      <i class="art i-art-act-intro" style="height:44px;margin-top:10px;color:var(--muted)"></i>
      <qs-field v-model="code" icon="key" password center autofocus style="width:100%;height:46px;margin-top:22px" :disabled="state === 'checking' || wait > 0" @enter="submit"></qs-field>
      <div style="height:19px;margin-top:10px;display:flex;align-items:center;gap:6px;direction:ltr">
        <i v-if="state === 'wrong'" class="art i-art-act-wrong" style="height:19px;color:var(--coral)"></i>
        <i v-else-if="state === 'checking'" class="art i-art-act-checking" style="height:19px;color:var(--brass)"></i>
        <template v-else-if="state === 'wait'"><i class="art i-art-act-seconds" style="height:19px;color:var(--coral)"></i><span class="t-mono-l coral">{{ digits }}</span><i class="art i-art-act-wait" style="height:19px;color:var(--coral)"></i></template>
      </div>
      <button class="btn primary" style="width:100%;height:46px;margin-top:14px" :disabled="state === 'checking' || wait > 0 || !code.trim()" @click="submit">
        <i class="ic i-key"></i><i class="art i-art-act-button" style="height:24px;color:var(--base)"></i>
      </button>
      <div class="note" style="width:100%;margin-top:18px"><i class="ic i-shield"></i><i class="art i-art-act-note" style="height:57px;flex:1;color:var(--muted)"></i></div>
      <div v-if="!sealed" class="t-mono coral" style="margin-top:10px;direction:ltr">fonts.qsa missing from this build</div>
    </div>
  </div>
  </div>`,
};

// ------------------------------------------------------------------ the first lock code

const PIN_LENGTH = 6;
/** Shortest app password. */
const PW_MIN = 6;
const PATTERN_MIN = 4;
export const DURESS_INFO = 'إذا أُجبرت على فتح التطبيق، أدخل رمز الطوارئ بدل رمزك: يفتح QsCrypt فارغاً كأنه مثبّت للتو، بلا خزنات ولا جهات اتصال ولا سجلات. بياناتك الحقيقية تبقى كما هي ولا يظهر منها شيء، وتعود إليها عند الفتح برمزك الحقيقي.';

/** Choosing (or changing) the app's code. props.duress: the duress code instead. */
export const LockSetup = {
  props: { duress: Boolean, done: Function, cancel: Function },
  setup(props) {
    // Windows: a password of letters, digits and symbols (no number pad), or a pattern.
    const kind = ref(props.duress ? (S.global.secretKind === 'pattern' ? 'pattern' : 'password') : 'password');
    const pw = ref('');
    const first = ref(null);
    const pin = ref('');
    const err = ref('');
    const busy = ref(false);
    const reset = () => { first.value = null; pin.value = ''; pw.value = ''; };
    const finish = async (code) => {
      if (first.value === null) { first.value = code; pin.value = ''; pw.value = ''; err.value = ''; return; }
      if (code !== first.value) { err.value = kind.value === 'pattern' ? 'النمطان غير متطابقين. أعد المحاولة.' : 'كلمتا المرور غير متطابقتين. أعد المحاولة.'; reset(); return; }
      busy.value = true;
      try {
        if (props.duress) {
          if (await C.checkHash(code, S.global.pinSalt, S.global.pinHash)) { err.value = 'رمز الطوارئ يجب أن يختلف عن رمزك.'; reset(); return; }
          const h = await C.hashSecret(code);
          S.global.duressSalt = h.salt; S.global.duressHash = h.hash; C.saveGlobal();
          C.toast('حُفظ رمز الطوارئ', 'ok');
        } else {
          await C.setSecret(kind.value, code);
        }
      } finally { busy.value = false; }
      if (props.done) props.done(); else enterApp('main');
    };
    const digit = (d) => {
      if (busy.value || pin.value.length >= PIN_LENGTH) return;
      err.value = '';
      pin.value += d;
      if (pin.value.length === PIN_LENGTH) setTimeout(() => finish(pin.value), 120);
    };
    const typed = () => {
      if (busy.value) return;
      const v = pw.value;
      if (first.value === null && v.length < PW_MIN) { err.value = `${PW_MIN} أحرف على الأقل`; return; }
      if (first.value === null && /^\s|\s$/.test(v)) { err.value = 'بلا مسافة في البداية أو النهاية'; return; }
      err.value = '';
      finish(v);
    };
    const drawn = (s) => {
      if (s.length < PATTERN_MIN) { err.value = `صِل ${PATTERN_MIN} نقاط على الأقل`; return; }
      finish(s);
    };
    const none = async () => {
      if (!(await C.ask('بدون قفل؟', 'أي شخص يستخدم هذا الحاسوب سيرى قائمة خزناتك ويفتح ما هو مفتوح منها. كلمة مرور كل حاوية تبقى مطلوبة لفتحها.', 'بدون قفل', { danger: true }))) return;
      Object.assign(S.global, { secretKind: 'none', pinSalt: '', pinHash: '', duressSalt: '', duressHash: '' });
      C.saveGlobal();
      enterApp('main');
    };
    const isPw = computed(() => kind.value !== 'pattern');
    const title = computed(() => {
      if (first.value === null) return props.duress ? (isPw.value ? 'كلمة مرور الطوارئ' : 'نمط الطوارئ') : isPw.value ? 'كلمة مرور QsCrypt' : 'نمط QsCrypt';
      return isPw.value ? 'تأكيد كلمة المرور' : 'تأكيد النمط';
    });
    const sub = computed(() => {
      if (first.value !== null) return isPw.value ? 'اكتب كلمة المرور نفسها مرة أخرى' : 'ارسم النمط نفسه مرة أخرى';
      if (props.duress) return isPw.value ? 'كلمة مرور ثانية تفتح التطبيق فارغاً، مختلفة عن كلمتك' : 'نمط ثانٍ يفتح التطبيق فارغاً، مختلف عن نمطك';
      return isPw.value ? `حروف وأرقام ورموز، ${PW_MIN} أحرف على الأقل` : `صِل ${PATTERN_MIN} نقاط على الأقل دون رفع الفأرة`;
    });
    const info = () => C.inform(props.duress ? 'رمز الطوارئ' : 'قفل التطبيق', props.duress ? DURESS_INFO : 'الرمز يمنع أي شخص يجلس على حاسوبك من رؤية قائمة خزناتك أو فتح ما هو مفتوح منها. هو لا يغني عن كلمة مرور كل حاوية، ولا يُخزَّن إلا كبصمة مشتقّة منه.');
    return { kind, first, pin, pw, err, busy, digit, typed, drawn, none, title, sub, info, PIN_LENGTH, reset, props, isPw };
  },
  template: `<div class="lock2" style="flex:1">
    <div class="side">
      <img src="img/vd/qs_emblem.svg" style="width:64px;height:64px;filter:drop-shadow(0 0 14px rgba(201,162,74,.3))" alt="">
      <div class="t-display" style="margin-top:18px">{{ title }}</div>
      <div class="t-body muted" style="margin-top:6px">{{ sub }}</div>
      <div v-if="first === null && !props.duress" style="margin-top:18px">
        <label class="lbl">طريقة القفل</label>
        <qs-chips v-model="kind" :options="[{value:'password',label:'كلمة مرور'},{value:'pattern',label:'نمط'}]" @update:model-value="reset()"></qs-chips>
      </div>
      <div class="note" style="margin-top:18px"><i class="ic i-info"></i><span>{{ props.duress ? 'يفتح التطبيق فارغاً. استخدمه إذا أُجبرت على الفتح.' : 'تقفل التطبيق فقط؛ لكل حاوية كلمة مرورها.' }}</span></div>
      <div style="display:flex;gap:6px;margin-top:12px">
        <button class="btn ghost" style="padding:0 4px;color:var(--brass)" @click="info">{{ props.duress ? 'ما هو رمز الطوارئ؟' : 'لماذا الرمز السري؟' }}</button>
        <span style="flex:1"></span>
        <button v-if="props.cancel" class="btn ghost" @click="props.cancel()">إلغاء</button>
        <button v-else-if="!props.duress && first === null" class="btn ghost" @click="none">بدون قفل</button>
      </div>
    </div>
    <div class="pane">
      <template v-if="isPw">
        <div class="t-label">{{ first === null ? 'كلمة المرور الجديدة' : 'التأكيد' }}</div>
        <password-entry :key="first === null ? 'a' : 'b'" v-model="pw" :meter="first === null" :error="!!err" :disabled="busy" autofocus style="margin-top:12px" @enter="typed"></password-entry>
        <div class="t-small coral" style="margin-top:8px;min-height:18px">{{ err }}</div>
        <button class="btn primary" style="width:100%;margin-top:6px" :disabled="busy || !pw" @click="typed">{{ first === null ? 'متابعة' : 'حفظ' }}</button>
      </template>
      <template v-else>
        <div class="t-label">{{ first === null ? 'ارسم النمط' : 'ارسمه مرة أخرى' }}</div>
        <div class="t-small coral" style="margin-top:8px;min-height:18px">{{ err }}</div>
        <pattern-pad :error="!!err" :disabled="busy" @done="drawn"></pattern-pad>
      </template>
    </div>
  </div>`,
};

// ------------------------------------------------------------------ the lock screen

export const LockScreen = {
  setup() {
    const g = S.global;
    const pin = ref('');
    const err = ref('');
    const busy = ref(false);
    const wait = ref(0);
    let timer = 0;
    const refresh = () => { wait.value = Math.max(0, Math.ceil(((g.lockUntil || 0) - Date.now()) / 1000)); };
    onMounted(() => { refresh(); timer = setInterval(refresh, 500); });
    onBeforeUnmount(() => clearInterval(timer));
    const pattern = computed(() => g.secretKind === 'pattern');
    const word = computed(() => (pattern.value ? 'النمط' : 'كلمة المرور'));
    const pw = ref('');
    const hello = computed(() => g.helloLock && !!g.helloLockBlob && S.info && S.info.hello);

    const tryCode = async (code) => {
      if (busy.value || wait.value > 0) return;
      busy.value = true;
      try {
        const which = await C.whichCode(code);
        if (which) {
          g.failCount = 0; g.lockUntil = 0; C.saveGlobal();
          pin.value = '';
          pw.value = '';
          playUnlock();
          await enterApp(which === 'duress' ? 'decoy' : 'main');
          return;
        }
        g.failCount = (g.failCount || 0) + 1;
        const d = C.lockDelay(g.failCount);
        if (d) g.lockUntil = Date.now() + d * 1000;
        C.saveGlobal();
        C.logAttempt('app');
        err.value = pattern.value ? 'النمط غير صحيح' : 'كلمة المرور غير صحيحة';
        pin.value = '';
        pw.value = '';
        refresh();
      } finally { busy.value = false; }
    };
    const digit = (d) => {
      if (pin.value.length >= PIN_LENGTH || busy.value || wait.value) return;
      err.value = '';
      pin.value += d;
      if (pin.value.length === PIN_LENGTH) setTimeout(() => tryCode(pin.value), 90);
    };
    const useHello = async () => {
      try {
        const code = await invoke('hello_unprotect', { blob: Array.from(C.unb64(g.helloLockBlob)) });
        await tryCode(C.fromUtf8(new Uint8Array(code)));
      } catch (e) { const t = C.hostError(e); if (!t.includes('الإلغاء')) err.value = t; }
    };
    onMounted(() => { if (hello.value) setTimeout(useHello, 400); });
    const forgot = () => C.inform(`نسيت ${word.value}؟`, `امسح بيانات QsCrypt على هذا الحاسوب من الإعدادات بعد الدخول، أو احذف مجلد بياناته:\n${S.info.dataDir}\nتُحذف قائمة الخزنات و${word.value} وجهات الاتصال فقط، وتبقى حاوياتك وملفاتك المشفّرة سليمة وتفتحها بكلمات مرورها أو بمفاتيح الاسترداد.`);
    const waitText = computed(() => C.duration(wait.value));
    const submit = () => { if (pw.value) { err.value = ''; tryCode(pw.value); } };
    return { pin, pw, submit, err, busy, wait, waitText, digit, tryCode, pattern, word, hello, useHello, forgot, PIN_LENGTH, S };
  },
  template: `<div class="lock2" style="flex:1">
    <div class="side">
      <img src="img/vd/qs_emblem.svg" style="width:64px;height:64px;filter:drop-shadow(0 0 14px rgba(201,162,74,.3))" alt="">
      <div class="t-display" style="margin-top:18px">أهلاً من جديد</div>
      <div class="t-body muted" style="margin-top:6px">افتح QsCrypt {{ pattern ? 'بالنمط' : 'بكلمة المرور' }}</div>
      <div class="note" style="margin-top:22px"><i class="ic i-lock"></i><span>{{ S.global.closeVaultsOnLock ? 'الخزنات المفتوحة أُغلقت مع القفل. ' : '' }}خزناتك وملفاتك المشفّرة لا تتأثر بهذا {{ word }}، فلكل حاوية كلمة مرورها.</span></div>
      <button class="btn ghost" style="align-self:flex-start;margin-top:14px;padding:0 4px;color:var(--brass)" @click="forgot">نسيت {{ word }}؟</button>
    </div>
    <div class="pane">
      <template v-if="!pattern">
        <div class="t-label">كلمة مرور QsCrypt</div>
        <password-entry v-model="pw" :error="!!err" :disabled="busy || wait > 0" autofocus style="margin-top:12px" @enter="submit"></password-entry>
        <div class="t-small coral" style="margin-top:8px;min-height:18px">{{ wait ? 'محاولات كثيرة. انتظر ' + waitText : err }}</div>
        <button class="btn primary" style="width:100%;margin-top:6px" :disabled="busy || wait > 0 || !pw" @click="submit"><i class="ic i-unlock"></i>{{ busy ? 'جارٍ التحقق…' : 'افتح' }}</button>
        <button v-if="hello" class="btn secondary sm" style="margin-top:12px" @click="useHello"><i class="ic i-finger"></i>Windows Hello</button>
      </template>
      <template v-else>
        <div class="t-label">ارسم نمط QsCrypt</div>
        <div class="t-small coral" style="margin-top:8px;min-height:18px">{{ wait ? 'محاولات كثيرة. انتظر ' + waitText : err }}</div>
        <pattern-pad :error="!!err" :disabled="busy || wait > 0" @done="tryCode"></pattern-pad>
        <button v-if="hello" class="btn secondary sm" style="margin-top:12px" @click="useHello"><i class="ic i-finger"></i>Windows Hello</button>
      </template>
    </div>
  </div>`,
};
