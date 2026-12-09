// الإعدادات: the app lock, privacy, the calculator disguise, Windows
// integration, attempts log, data, and «حول».

import { ref, reactive, computed, onMounted, h } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { LockSetup, DURESS_INFO } from './boot.js';

const AUTOLOCK = [[60_000, 'دقيقة'], [5 * 60_000, '5 دقائق'], [15 * 60_000, '15 دقيقة'], [60 * 60_000, 'ساعة'], [0, 'أبداً']].map(([value, label]) => ({ value, label }));
const IDLE = [[0, 'لا'], [10, '10 دقائق'], [30, '30 دقيقة'], [60, 'ساعة']].map(([value, label]) => ({ value, label }));

export const Settings = {
  setup() {
    const g = S.global;
    const fileTypes = ref(false);
    onMounted(async () => { try { fileTypes.value = await invoke('file_types_state'); } catch { /* none */ } });
    const save = () => C.saveGlobal();
    const setProtect = async (v) => { g.protectScreen = v; save(); await invoke('set_protected', { on: v }); };
    const setFileTypes = async (v) => { const ok = await invoke('file_types', { enable: v }); if (ok) { fileTypes.value = v; C.toast(v ? 'تفتح ملفات .qsv و.qsc بالنقر المزدوج' : 'أُلغي ربط الملفات'); } else C.fail('تعذّر تعديل ربط الملفات'); };
    const setDisguise = async (v) => {
      if (v && !(g.secretKind === 'pin' || (g.secretKind === 'password' && g.secretDigits))) {
        C.inform('وضع الآلة الحاسبة', 'يحتاج كلمة مرور من أرقام فقط (6 أرقام أو أكثر): تكتبها في الآلة الحاسبة ثم تضغط «=». غيّرها من «قفل التطبيق» أولاً.');
        return;
      }
      if (v && !(await C.ask('وضع الآلة الحاسبة', 'يظهر QsCrypt كآلة حاسبة تعمل فعلاً، باسم «الآلة الحاسبة» وأيقونتها، في النافذة وشريط المهام.\nلفتحه: اكتب رمز QsCrypt ثم اضغط «=». رمز الطوارئ يعمل أيضاً.', 'تفعيل', { icon: 'calc' }))) return;
      g.disguised = v; save();
      await invoke('set_disguise', { on: v });
      C.toast(v ? 'سيبدأ QsCrypt كآلة حاسبة' : 'أُلغي وضع الآلة الحاسبة');
    };
    const wipeAll = async () => {
      if (!(await C.ask('مسح بيانات QsCrypt؟', 'تُحذف من هذا الحاسوب: قائمة الخزنات، جهات الاتصال، هويتك، رمز التطبيق، والسجلات. حاوياتك وملفاتك المشفّرة لا تُمس.\nاحفظ نسخة احتياطية من الإعدادات أولاً إن أردت.', 'امسح كل شيء', { danger: true, icon: 'trash' }))) return;
      await C.closeAllSessions();
      for (const p of ['main-prefs.json', 'main-containers.json', 'main-contacts.json', 'main-favorites.json', 'main-attempts.json', 'decoy-prefs.json', 'decoy-containers.json', 'decoy-contacts.json', 'decoy-favorites.json', 'decoy-attempts.json', 'global.json']) await invoke('state_remove', { name: p }).catch(() => {});
      for (const p of ['main-identity', 'decoy-identity']) await invoke('secret_remove', { name: p }).catch(() => {});
      await C.loadGlobal(); await C.loadProfile('main');
      S.screen = 'locksetup';
    };
    const ZOOMS = [{ value: 0.85, label: '85%' }, { value: 1, label: '100%' }, { value: 1.15, label: '115%' }, { value: 1.3, label: '130%' }];
    return { ZOOMS, S, g, save, setProtect, fileTypes, setFileTypes, setDisguise, wipeAll, AUTOLOCK, IDLE, C };
  },
  template: `<div class="scroll">
    <div class="head"><div class="grow"><h1>الإعدادات</h1></div></div>

    <div class="section"><span class="t">المظهر</span></div>
    <div class="rows">
      <div class="row"><i class="ic i-monitor"></i><div class="tx"><div class="a">حجم الواجهة</div><div class="b">الخط وكل ما في النافذة. ومن لوحة المفاتيح: <span class="kbd">Ctrl +</span> <span class="kbd">Ctrl −</span> <span class="kbd">Ctrl 0</span></div></div>
        <qs-chips :model-value="g.uiZoom || 1" :options="ZOOMS" @update:model-value="C.setUiZoom($event)"></qs-chips></div>
    </div>

    <div class="section"><span class="t">قفل التطبيق</span></div>
    <div class="rows">
      <set-row icon="lock" :title="g.secretKind === 'none' ? 'بدون قفل' : g.secretKind === 'pattern' ? 'النمط' : g.secretKind === 'password' ? 'كلمة مرور' : 'رمز من 6 أرقام'" sub="غيّر كلمة المرور أو النمط أو طريقة القفل" click @click="C.go('LockSettings', {title: 'قفل التطبيق'})"></set-row>
      <div class="row"><i class="ic i-clock"></i><div class="tx"><div class="a">القفل التلقائي</div><div class="b">بعد مدة دون استخدام QsCrypt</div></div><qs-select v-model="g.autoLockMs" :options="AUTOLOCK" style="width:130px" @update:model-value="save"></qs-select></div>
      <set-row icon="monitor" title="القفل عند قفل ويندوز" sub="Win+L، أو السكون، أو شاشة القفل" v-model="g.lockOnWindowsLock" @update:model-value="save"></set-row>
      <set-row icon="vault" title="إقفال الخزنات مع قفل التطبيق" sub="تُغلق كل الخزنات وتُفصل الأقراص عند القفل" v-model="g.closeVaultsOnLock" @update:model-value="save"></set-row>
      <set-row icon="unlock" title="حركة فتح الخزنة" sub="يدور الشعار كقفل خزنة مع تكّات خافتة عند فتح التطبيق" :model-value="g.unlockAnimation !== false" @update:model-value="g.unlockAnimation = $event; save()"></set-row>
      <div class="row"><i class="ic i-history"></i><div class="tx"><div class="a">إقفال الخزنات عند ترك الحاسوب</div><div class="b">لا لمس للفأرة ولوحة المفاتيح في كل ويندوز</div></div><qs-select v-model="g.idleCloseMinutes" :options="IDLE" style="width:130px" @update:model-value="save"></qs-select></div>
    </div>

    <div class="section"><span class="t">الخصوصية</span></div>
    <div class="rows">
      <set-row icon="eyeoff" title="حماية من تصوير الشاشة" sub="تظهر نافذة QsCrypt سوداء في لقطات الشاشة وتسجيلها والمشاركة" :model-value="g.protectScreen" @update:model-value="setProtect"></set-row>
      <set-row icon="calc" title="وضع الآلة الحاسبة" sub="يبدأ QsCrypt كآلة حاسبة عادية؛ رمز سري يفتحه" :model-value="g.disguised" @update:model-value="setDisguise"></set-row>
      <set-row icon="alert" title="سجل المحاولات" sub="محاولات الفتح الخاطئة للتطبيق والخزنات" v-model="g.logAttempts" @update:model-value="save"></set-row>
      <set-row icon="log" :title="'عرض السجل' + (S.attempts.length ? ' (' + S.attempts.length + ')' : '')" click @click="C.go('AttemptsLog', {title: 'سجل المحاولات'})"></set-row>
    </div>

    <div class="section"><span class="t">ويندوز</span></div>
    <div class="rows">
      <set-row icon="file" title="فتح الملفات بالنقر المزدوج" sub=".qsv و.qsc بـ QsCrypt، وQsCrypt في «فتح باستخدام» لملفات VeraCrypt" :model-value="fileTypes" @update:model-value="setFileTypes"></set-row>
      <set-row icon="window" title="الإبقاء في شريط المهام عند الإغلاق" sub="بدل السؤال في كل مرة" v-model="g.closeToTray" @update:model-value="save"></set-row>
    </div>

    <div class="section"><span class="t">البيانات</span></div>
    <div class="rows">
      <set-row icon="archive" title="نسخة احتياطية مشفّرة" sub="قائمة الخزنات وجهات الاتصال وهويتك في ملف واحد بكلمة مرور" click @click="C.go('BackupView', {title: 'نسخة احتياطية'})"></set-row>
      <set-row icon="trash" title="مسح بيانات QsCrypt من هذا الحاسوب" sub="الحاويات والملفات المشفّرة لا تُمس" danger click @click="wipeAll"></set-row>
    </div>

    <div class="section"><span class="t">حول</span></div>
    <div class="rows">
      <set-row icon="info" title="حول QsCrypt" sub="النسخة الأولى · بصمة البرنامج ونسخة منه" click @click="C.go('About', {title: 'حول'})"></set-row>
    </div>
    <div style="height:10px"></div>
  </div>`,
};

export const LockSettings = {
  components: { LockSetup },
  setup() {
    const g = S.global;
    const mode = ref(''); // '' | change | duress
    const hello = computed(() => S.info && S.info.hello);
    const setHello = async (v) => {
      if (!v) { g.helloLock = false; g.helloLockBlob = ''; C.saveGlobal(); return; }
      const code = await C.promptText('Windows Hello', { text: 'اكتب رمز QsCrypt الحالي: يُحفظ مشفّراً بمفتاح Windows Hello، ويُفتح التطبيق بوجهك أو بصمتك أو رمز ويندوز.', password: true, ok: 'متابعة' });
      if (!code) return;
      if ((await C.whichCode(code)) !== 'main') { C.fail('الرمز غير صحيح'); return; }
      try {
        const blob = new Uint8Array(await invoke('hello_protect', { secret: Array.from(C.utf8(code)) }));
        g.helloLock = true; g.helloLockBlob = C.b64(blob); C.saveGlobal();
        C.toast('يُفتح QsCrypt الآن بـ Windows Hello', 'ok');
      } catch (e) { C.fail(C.hostError(e)); }
    };
    const removeDuress = () => { g.duressSalt = ''; g.duressHash = ''; C.saveGlobal(); C.toast('أُزيل رمز الطوارئ'); };
    const noLock = async () => {
      if (!(await C.ask('إلغاء القفل؟', 'أي شخص يستخدم هذا الحاسوب سيرى قائمة خزناتك.', 'بدون قفل', { danger: true }))) return;
      Object.assign(g, { secretKind: 'none', pinSalt: '', pinHash: '', duressSalt: '', duressHash: '', helloLock: false, helloLockBlob: '' });
      C.saveGlobal();
    };
    const done = () => { mode.value = ''; g.helloLock = false; g.helloLockBlob = ''; C.saveGlobal(); C.toast('حُفظ', 'ok'); };
    return { S, g, mode, hello, setHello, removeDuress, noLock, done, DURESS_INFO, C };
  },
  template: `<template v-if="mode === 'change'"><lock-setup :done="done" :cancel="() => mode = ''"></lock-setup></template>
  <template v-else-if="mode === 'duress'"><lock-setup duress :done="() => { mode = ''; }" :cancel="() => mode = ''"></lock-setup></template>
  <div v-else class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">قفل التطبيق</h1></div></div>
    <div class="rows" style="margin-top:12px">
      <set-row icon="key" :title="g.secretKind === 'none' ? 'اختر كلمة مرور أو نمطاً' : 'تغيير كلمة المرور أو النمط'" click @click="mode = 'change'"></set-row>
      <set-row v-if="hello && g.secretKind && g.secretKind !== 'none'" icon="finger" title="الفتح بـ Windows Hello" sub="الوجه أو البصمة أو رمز ويندوز بدل كتابة رمز QsCrypt" :model-value="!!g.helloLock" @update:model-value="setHello"></set-row>
      <set-row v-if="g.secretKind && g.secretKind !== 'none'" icon="mask" :title="g.duressHash ? 'تغيير رمز الطوارئ' : 'رمز الطوارئ'" sub="رمز ثانٍ يفتح التطبيق فارغاً إن أُجبرت على فتحه" click @click="mode = 'duress'"></set-row>
      <set-row v-if="g.duressHash" icon="close" title="إزالة رمز الطوارئ" click @click="removeDuress"></set-row>
      <set-row v-if="g.secretKind && g.secretKind !== 'none'" icon="unlock" title="بدون قفل" danger click @click="noLock"></set-row>
    </div>
    <div class="note" style="margin-top:14px"><i class="ic i-info"></i><span>{{ DURESS_INFO }}</span></div>
  </div>`,
};

export const AttemptsLog = {
  setup() {
    const kinds = { app: 'رمز التطبيق', calc: 'الآلة الحاسبة', vault: 'خزنة', activation: 'رمز التفعيل', file: 'ملف QsCrypt' };
    const fmt = (t) => { const d = new Date(t); return C.iso(`${d.getFullYear()}-${C.pad2(d.getMonth() + 1)}-${C.pad2(d.getDate())} ${C.pad2(d.getHours())}:${C.pad2(d.getMinutes())}:${C.pad2(d.getSeconds())}`); };
    const clear = async () => { if (await C.ask('مسح السجل؟', 'تُحذف كل المحاولات المسجلة.', 'مسح')) { S.attempts.splice(0); C.saveProfile(); } };
    return { S, kinds, fmt, clear, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">سجل المحاولات</h1><div class="sub">محاولات فتح خاطئة على هذا الحاسوب</div></div>
      <button v-if="S.attempts.length" class="btn ghost sm" @click="clear"><i class="ic i-trash"></i>مسح</button></div>
    <div v-if="!S.attempts.length" class="empty"><div class="tile"><i class="ic i-check" style="width:26px;height:26px"></i></div><div class="t-title">لا محاولات خاطئة</div></div>
    <div v-else class="rows" style="margin-top:12px">
      <div v-for="(a, i) in S.attempts" :key="i" class="row"><i class="ic i-alert coral"></i><div class="tx"><div class="a">{{ kinds[a.k] || a.k }}<template v-if="a.n"> · {{ a.n }}</template></div><div class="b">{{ fmt(a.t) }}</div></div></div>
    </div>
  </div>`,
};

export const About = {
  setup() {
    const exe = ref(null);
    const test = ref(null);
    onMounted(async () => { try { exe.value = await invoke('exe_info'); } catch { /* none */ } });
    const saveCopy = async () => {
      const dir = await C.pickFolder('اختر مكان نسخة البرنامج (فلاشة مثلاً)');
      if (!dir) return;
      try { const files = await invoke('save_app_copy', { dir }); C.toast(`نُسخ ${files.length === 1 ? 'البرنامج' : 'البرنامج ومثبّت Dokany'} إلى ${dir}`, 'ok'); }
      catch (e) { C.fail(C.hostError(e)); }
    };
    const runTest = async () => {
      test.value = { running: true };
      const r = C.parseJson(await invoke('engine_self_test'));
      test.value = r;
    };
    return { S, exe, test, saveCopy, runTest, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">حول QsCrypt</h1></div></div>
    <div class="card" style="display:flex;gap:16px;align-items:center;margin-top:12px">
      <img src="img/vd/qs_emblem.svg" style="width:58px;height:58px">
      <div style="flex:1"><img src="img/vd/qs_wordmark.svg" style="height:22px"><div class="t-small" style="margin-top:6px">صَوْنُ الأماناتِ وتحصينُ الأسرار · النسخة الأولى<div class="t-small">البناء {{ S.info.version }} · المحرك {{ S.info.engine }}</div></div>
        <div class="t-small">SaJedApps © 2026</div></div>
    </div>
    <div class="section"><span class="t">بصمة البرنامج (SHA-256)</span></div>
    <div class="card"><div class="t-mono-l ltr" style="word-break:break-all;user-select:text">{{ exe ? exe.sha256 : '…' }}</div>
      <div class="t-small" style="margin-top:6px">قارنها مع البصمة التي أرسلها لك المطوّر: إن تطابقت فالبرنامج لم يُعدَّل.</div>
      <div style="display:flex;gap:8px;margin-top:10px"><button class="btn secondary sm" @click="exe && C.copyText(exe.sha256)"><i class="ic i-copy"></i>نسخ البصمة</button>
        <button class="btn secondary sm" @click="saveCopy"><i class="ic i-download"></i>احفظ نسخة من البرنامج…</button></div>
    </div>
    <div class="section"><span class="t">التفاصيل</span></div>
    <div class="rows">
      <div class="row"><i class="ic i-folder"></i><div class="tx"><div class="a">مجلد البيانات{{ S.info.portable ? ' (محمول)' : '' }}</div><div class="b ltr" style="user-select:text">{{ S.info.dataDir }}</div></div></div>
      <div class="row"><i class="ic i-hdd"></i><div class="tx"><div class="a">التركيب كأقراص (Dokany)</div><div class="b">{{ S.info.dokany ? 'مثبّت' : 'غير مثبّت: ثبّت DokanSetup.exe الموجود بجانب البرنامج' }}</div></div>
        <button v-if="!S.info.dokany" class="btn secondary sm" @click="C.invoke('dokany_setup').then(ok => ok ? C.toast('أكمل التثبيت ثم أعد تشغيل QsCrypt') : C.fail('لم يُعثر على DokanSetup.exe بجانب البرنامج'))">تثبيت</button></div>
      <div class="row"><i class="ic i-finger"></i><div class="tx"><div class="a">Windows Hello</div><div class="b">{{ S.info.hello ? 'متاح' : 'غير مفعّل على هذا الجهاز' }}</div></div></div>
      <div class="row"><i class="ic i-wifioff"></i><div class="tx"><div class="a">بلا شبكة</div><div class="b">لا يتصل QsCrypt بالإنترنت أبداً، ولا يحوي أي كود شبكة.</div></div></div>
    </div>
    <div class="section"><span class="t">الفحص الذاتي للمحرك</span><button class="pill" @click="runTest"><i class="ic i-check"></i>افحص الآن</button></div>
    <div v-if="test" class="card">
      <div v-if="test.running" class="t-small">جارٍ الفحص…</div>
      <template v-else><div class="t-item" :class="test.ok ? 'mint' : 'coral'">{{ test.ok ? 'كل الاختبارات نجحت' : 'فشل بعض الاختبارات' }}</div>
        <div class="t-mono" style="margin-top:6px;line-height:1.8">{{ (test.results || []).map(r => (r.ok ? '✓ ' : '✗ ') + r.name).join('\\n') }}</div></template>
    </div>
    <div style="height:10px"></div>
  </div>`,
};
