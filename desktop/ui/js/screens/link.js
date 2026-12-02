// ربط الهاتف: one identity on the phone and this PC. Face to face, by QR
// and a 6-digit code, with no network. Each device keeps its own keys; the
// group card lists both, signed by both. Contacts move between the two as a
// QsCrypt file only the linked devices open.

import { reactive, computed, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { myPublic } from './protect.js';

const CONTACTS_FILE = 'qscrypt-contacts.json';

// The linking in progress lives here, not in the screen: reading the phone's
// code with the camera opens another screen, and this one comes back new.
const L = reactive({ step: 'start', offer: '', offerQr: null, answer: '', code: '', other: null, finalQr: null, err: '', busy: false, at: 0, big: null });
function resetLink() {
  Object.assign(L, { step: 'start', offer: '', offerQr: null, answer: '', code: '', other: null, finalQr: null, err: '', busy: false, at: 0, big: null });
}
// A code is shown as large as the space allows: the phone photographs it off the screen.
const QR_CARD = 340;

async function ensureIdentity() {
  if (await C.secretRead('identity')) return true;
  const name = await C.promptText('هوية هذا الحاسوب', { text: 'لكل جهاز مفاتيحه. اكتب اسمك كما يراه أصدقاؤك (يُستخدم اسم الهاتف للبطاقة المشتركة إن كان له اسم).', label: 'الاسم', ok: 'إنشاء', validate: (v) => (v.trim() ? '' : 'اكتب اسماً') });
  if (!name) return false;
  const secret = await new C.Call('id.generate').put('name', name.trim()).bytes();
  if (!secret) { C.fail('تعذّر إنشاء الهوية'); return false; }
  await C.secretWrite('identity', secret);
  C.wipe(secret);
  return true;
}

export const Link = {
  setup() {
    // A linking left half-way long ago starts over (its code is stale).
    if (L.at && Date.now() - L.at > 20 * 60 * 1000) resetLink();
    const linked = computed(() => S.prefs.linked || null);

    const start = async () => {
      L.err = '';
      if (!(await ensureIdentity())) return;
      const r = await new C.Call('link.offer').blob('identity', await C.secretRead('identity')).run();
      if (!r.ok) { L.err = r.error; return; }
      L.offer = r.json.qr;
      L.offerQr = C.qrFit(r.json.qr, QR_CARD);
      L.step = 'offer';
      L.at = Date.now();
    };

    const gotAnswer = async (text) => {
      L.err = '';
      const t = String(text || '').trim();
      if (!t.startsWith('QSLB1:')) { L.err = 'هذا ليس رمز الربط من الهاتف. على الهاتف: جهات الاتصال ← ربط الحاسوب، ثم صوّر رمز الحاسوب.'; return; }
      if (!L.offer) { resetLink(); L.err = 'انتهت محاولة الربط هذه. اضغط «اعرض رمز الربط» وابدأ من جديد.'; return; }
      L.busy = true;
      const r = await new C.Call('link.accept').put('offer', L.offer).put('answer', t).blob('identity', await C.secretRead('identity')).run();
      L.busy = false;
      if (!r.ok) { L.err = r.error; return; }
      L.answer = t;
      L.code = r.json.code;
      L.other = r.json.device;
      L.step = 'code';
      L.at = Date.now();
    };
    const fromCamera = () => C.go('Camera', { scan: true, title: 'تصوير رمز الهاتف', onCode: (t) => { C.back(); gotAnswer(t); } });
    const fromImage = async () => {
      const g = await C.pickFiles({ multiple: false, title: 'صورة رمز الهاتف', filters: [{ name: 'صور', extensions: ['png', 'jpg', 'jpeg', 'bmp', 'webp'] }] });
      if (!g.length) return;
      const t = await C.readQrFromFile(g[0]);
      if (!t) { L.err = 'لم يُعثر على رمز QR في الصورة. صوّر شاشة الهاتف كاملة وقريبة، أو خذ لقطة شاشة على الهاتف وانقلها.'; return; }
      gotAnswer(t);
    };
    const fromText = async () => { const t = await C.promptText('لصق رمز الهاتف', { label: 'النص (يبدأ بـ QSLB1)', ok: 'متابعة' }); if (t) gotAnswer(t); };

    const confirm = async () => {
      L.busy = true;
      const r = await new C.Call('link.confirm').put('offer', L.offer).put('answer', L.answer).blob('identity', await C.secretRead('identity')).run();
      L.busy = false;
      if (!r.ok) { L.err = r.error; return; }
      S.prefs.linked = { group: r.json.group, name: r.json.name, safety: r.json.safety, fingerprint: r.json.fingerprint, devices: r.json.devices, signKeys: (r.json.signKeys || []).map((k) => k.toLowerCase()), other: L.other, at: Date.now() };
      C.saveProfile();
      L.finalQr = C.qrFit(r.json.qr, 220);
      L.step = 'final';
      L.at = Date.now();
    };
    const mismatch = () => {
      resetLink();
      C.inform('ألغي الربط', 'الرقمان مختلفان: قد يكون أحد الرمزين استُبدل. أعد المحاولة وجهاً لوجه، ولا تستخدم صوراً وصلتك من غيرك.');
    };
    // The code over the whole window, on white: the easiest for a phone to photograph.
    const enlarge = () => {
      const text = L.step === 'final' ? null : L.offer;
      if (!text) return;
      L.big = C.qrFit(text, Math.min(window.innerWidth, window.innerHeight) - 64, 3);
    };
    const onKey = (e) => { if (e.key === 'Escape' && L.big) { e.stopPropagation(); L.big = null; } };
    onMounted(() => window.addEventListener('keydown', onKey, true));
    onBeforeUnmount(() => { window.removeEventListener('keydown', onKey, true); L.big = null; });

    async function unlink() {
      if (!(await C.ask('فك الربط؟', 'يعود هذا الحاسوب إلى بطاقته الخاصة. فُكّ الربط على الهاتف أيضاً، وأرسل بطاقتك الجديدة لجهات اتصالك: من يملك البطاقة المشتركة القديمة ما زال يشفّر للجهازين. إن سُرق الهاتف فهذا ما يحميك.', 'فك الربط', { danger: true, icon: 'unlink' }))) return;
      delete S.prefs.linked;
      C.saveProfile();
      resetLink();
      C.toast('فُك الربط');
    }

    async function sendContacts() {
      const l = linked.value;
      const dest = await C.saveAs({ defaultPath: 'جهات-الاتصال.qsc', title: 'ملف جهات الاتصال للهاتف', filters: [{ name: 'QsCrypt', extensions: ['qsc'] }] });
      if (!dest) return;
      await invoke('fs_mkdirs', { path: C.winJoin(S.info.dataDir, 'spool') });
      const tmp = C.winJoin(S.info.dataDir, 'spool\\contacts-' + Date.now() + '.json');
      const body = C.utf8(JSON.stringify({ type: 'qscrypt-contacts', v: 1, contacts: S.contacts.filter((c) => c.card).map((c) => ({ name: c.name, card: c.card, safety: c.safety, fingerprint: c.fingerprint, signKey: c.signKey, signKeys: c.signKeys || [], verified: !!c.verified, added: c.added || Date.now() })) }));
      try {
        const w = await fetch(C.qsUrl('write'), { method: 'POST', headers: { 'x-path': encodeURIComponent(tmp), 'x-mode': 'trunc' }, body });
        if (!w.ok) { C.fail('تعذّر التجهيز'); return; }
        const now = Math.floor(Date.now() / 1000);
        const r = await new C.Call('qsc.encrypt').put('size', body.length).put('name', CONTACTS_FILE).put('mtime', now).put('now', now).put('recipients', [l.group])
          .put('sign', true).blob('identity', await C.secretRead('identity')).file('in', tmp, 'r').file('out', dest, 'trunc').run();
        if (!r.ok) { C.fail(r.error); return; }
        C.inform('جاهز', `حُفظ «${C.baseName(dest)}». انقله إلى الهاتف بأي طريقة (كابل، بلوتوث، أو أي تطبيق)؛ لا يفتحه إلا جهازاك المربوطان. على الهاتف: جهات الاتصال ← ربط الحاسوب ← «استيراد جهات الاتصال».`);
      } finally { invoke('fs_remove', { path: tmp }).catch(() => {}); }
    }

    async function importContacts() {
      const l = linked.value;
      const g = await C.pickFiles({ multiple: false, title: 'ملف جهات الاتصال من الهاتف', filters: [{ name: 'QsCrypt', extensions: ['qsc'] }] });
      if (!g.length) return;
      await invoke('fs_mkdirs', { path: C.winJoin(S.info.dataDir, 'spool') });
      const tmp = C.winJoin(S.info.dataDir, 'spool\\contacts-in-' + Date.now() + '.json');
      try {
        const r = await new C.Call('qsc.decrypt').put('unlock', 'identity').blob('identity', await C.secretRead('identity')).file('in', g[0], 'r').file('out', tmp, 'new').context().run();
        if (!r.ok) { C.fail(r.error); return; }
        const signer = (r.json.signer || '').toLowerCase();
        if (r.json.name !== CONTACTS_FILE || !r.json.signatureValid || !(l.signKeys || []).includes(signer)) { C.fail('هذا ليس ملف جهات اتصال من جهازك المربوط.'); return; }
        const bytes = new Uint8Array(await invoke('fs_read', { path: tmp, max: 16 << 20 }));
        const j = JSON.parse(C.fromUtf8(bytes));
        let added = 0, updated = 0;
        for (const c of j.contacts || []) {
          if (!c.card || !c.fingerprint) continue;
          const old = S.contacts.find((x) => x.fingerprint === c.fingerprint);
          if (old) { Object.assign(old, { card: c.card, signKey: c.signKey, signKeys: c.signKeys || [], verified: old.verified || !!c.verified }); updated++; }
          else { S.contacts.push({ name: c.name, card: c.card, safety: c.safety, fingerprint: c.fingerprint, signKey: c.signKey, signKeys: c.signKeys || [], verified: !!c.verified, added: c.added || Date.now() }); added++; }
        }
        S.contacts.sort((a, b) => a.name.localeCompare(b.name, 'ar'));
        C.saveProfile();
        C.inform('تم الاستيراد', `أُضيفت ${added} جهة اتصال${updated ? ` وحُدّثت ${updated}` : ''}.`);
      } catch (e) { C.fail('ملف غير صالح'); }
      finally { invoke('fs_remove', { path: tmp }).catch(() => {}); }
    }

    return { L, linked, start, fromCamera, fromImage, fromText, confirm, mismatch, enlarge, resetLink, unlink, sendContacts, importContacts, C,
      digits: computed(() => L.code.slice(0, 3) + ' ' + L.code.slice(3)) };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">ربط الهاتف</h1><div class="sub">هوية واحدة على الهاتف والحاسوب</div></div></div>

    <template v-if="linked && L.step !== 'final'">
      <div class="card glow" style="display:flex;gap:14px;align-items:center;margin-top:12px">
        <div class="tile mint"><i class="ic i-link"></i></div>
        <div style="flex:1"><div class="t-item-l">مربوط مع «{{ linked.other ? linked.other.name : 'الهاتف' }}»</div><div class="t-small">{{ linked.devices }} أجهزة · رقم أمان البطاقة المشتركة {{ linked.safety.slice(0, 17) }}…</div></div>
      </div>
      <div class="rows" style="margin-top:12px">
        <set-row icon="export" title="إرسال جهات الاتصال إلى الهاتف" sub="ملف QsCrypt لا يفتحه إلا جهازاك المربوطان" click @click="sendContacts"></set-row>
        <set-row icon="download" title="استيراد جهات الاتصال من الهاتف" sub="من الملف الذي صدّرته من الهاتف" click @click="importContacts"></set-row>
        <set-row icon="key" title="البطاقة المشتركة" sub="أرسلها لجهات اتصالك ليشفّروا للجهازين معاً" click @click="C.go('Identity', {title: 'هويتي'})"></set-row>
        <set-row icon="unlink" title="فك الربط" sub="إن سُرق الهاتف أو بعته" danger click @click="unlink"></set-row>
      </div>
    </template>

    <div v-else class="grid2" style="gap:18px;align-items:start;margin-top:14px">
      <div>
        <div class="rows">
          <div class="row" :class="{dim: L.step !== 'start' && L.step !== 'offer'}"><span class="step-n">1</span><div class="tx"><div class="a">يعرض الحاسوب رمز QR</div><div class="b">فيه مفاتيح الحاسوب العامة ورقم عشوائي لهذه المرة</div></div></div>
          <div class="row" :class="{dim: L.step !== 'offer'}"><span class="step-n">2</span><div class="tx"><div class="a">يصوّره الهاتف ويعرض رمزه</div><div class="b">على الهاتف: جهات الاتصال ← ربط الحاسوب</div></div></div>
          <div class="row" :class="{dim: L.step !== 'offer'}"><span class="step-n">3</span><div class="tx"><div class="a">يقرأ الحاسوب رمز الهاتف</div><div class="b">بكاميرا الحاسوب، أو من صورة، أو لصقاً</div></div></div>
          <div class="row" :class="{dim: L.step !== 'code'}"><span class="step-n">4</span><div class="tx"><div class="a">طابق الرقم المكوّن من 6 أرقام</div><div class="b">إن اختلف فهناك من يتدخل: ألغِ</div></div></div>
          <div class="row" :class="{dim: L.step !== 'final'}"><span class="step-n">5</span><div class="tx"><div class="a">يصوّر الهاتف الرمز الأخير</div><div class="b">فيصبح للجهازين البطاقة المشتركة نفسها</div></div></div>
        </div>
        <div class="note" style="margin-top:10px"><i class="ic i-shield"></i><span>لكل جهاز مفاتيحه ولا يغادر مفتاح سري جهازه. لا شبكة: كل شيء بالتصوير وجهاً لوجه.</span></div>
      </div>
      <div>
        <div v-if="L.err" class="note coral" style="margin-bottom:10px"><i class="ic i-alert"></i><span>{{ L.err }}</span></div>
        <template v-if="L.step === 'start'">
          <div class="empty" style="padding-top:20px"><div class="tile mint"><i class="ic i-phone" style="width:26px;height:26px"></i></div>
            <div class="t-title">جاهز للربط؟</div><div class="t-body muted">افتح QsCrypt على الهاتف بجانبك.</div>
            <button class="btn primary" style="margin-top:14px" @click="start"><i class="ic i-qr"></i>اعرض رمز الربط</button></div>
        </template>
        <template v-else-if="L.step === 'offer'">
          <div class="card" style="text-align:center;padding:14px">
            <div class="qr" style="display:inline-block;cursor:zoom-in" title="ملء الشاشة" @click="enlarge"><img v-if="L.offerQr" :src="L.offerQr.url" alt="رمز الربط" :style="{width: L.offerQr.css + 'px', height: L.offerQr.css + 'px', display: 'block'}"></div>
            <div class="t-small" style="margin-top:8px">صوّره بالهاتف، ثم اعرض رمز الهاتف للحاسوب</div>
            <button class="btn secondary sm" style="margin-top:8px" @click="enlarge"><i class="ic i-qr"></i>ملء الشاشة (أسهل للتصوير)</button></div>
          <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
            <button class="btn primary sm" :disabled="L.busy" @click="fromCamera"><i class="ic i-camera"></i>بكاميرا الحاسوب</button>
            <button class="btn secondary sm" :disabled="L.busy" @click="fromImage"><i class="ic i-image"></i>من صورة…</button>
            <button class="btn secondary sm" :disabled="L.busy" @click="fromText"><i class="ic i-paste"></i>لصق…</button>
            <button class="btn text sm" :disabled="L.busy" @click="resetLink">إلغاء</button>
          </div>
        </template>
        <template v-else-if="L.step === 'code'">
          <div class="card" style="text-align:center;padding:22px">
            <div class="t-label">هل يظهر الرقم نفسه على الهاتف؟</div>
            <div class="link-code ltr">{{ digits }}</div>
            <div class="t-small">الهاتف: {{ L.other ? L.other.name : '' }}</div>
            <div style="display:flex;gap:8px;justify-content:center;margin-top:16px">
              <button class="btn secondary" @click="mismatch">مختلف: ألغِ</button>
              <button class="btn primary" :disabled="L.busy" @click="confirm"><i class="ic i-check"></i>متطابق: اربط</button>
            </div>
          </div>
        </template>
        <template v-else-if="L.step === 'final'">
          <div class="card" style="text-align:center"><div class="qr" style="display:inline-block"><img v-if="L.finalQr" :src="L.finalQr.url" alt="الرمز الأخير" :style="{width: L.finalQr.css + 'px', height: L.finalQr.css + 'px', display: 'block'}"></div>
            <div class="t-item" style="margin-top:8px">صوّر هذا الرمز بالهاتف لإكمال الربط</div>
            <div class="t-small">بعدها أرسل البطاقة المشتركة لجهات اتصالك</div>
            <button class="btn secondary sm" style="margin-top:10px" @click="resetLink">تم</button></div>
        </template>
      </div>
    </div>

    <teleport to="body"><div v-if="L.big" @click="L.big = null" style="position:fixed;inset:0;z-index:9999;background:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;cursor:zoom-out">
      <img :src="L.big.url" alt="رمز الربط" :style="{width: L.big.css + 'px', height: L.big.css + 'px', display: 'block'}">
      <div style="color:#0a2a20;font-size:13px">صوّره بكاميرا الهاتف · اضغط في أي مكان أو Esc للرجوع</div>
    </div></teleport>
  </div>`,
};
