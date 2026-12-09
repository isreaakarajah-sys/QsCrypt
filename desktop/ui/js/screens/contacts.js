// جهات الاتصال وهويتي: my identity (X25519 + ML-KEM-768 + Ed25519, kept
// with DPAPI), contacts' cards (QR picture, text, file), safety numbers, my
// card for adding friends face to face (card.js: a small QR code and twelve
// digits, answered with twelve more), and linking my devices.

import { ref, computed, onMounted } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { openMenu } from '../ui.js';
import { myPublic, myCard } from './protect.js';
import { readCard, answerCard, typeCard, friends } from './card.js';

const sortContacts = () => S.contacts.sort((a, b) => a.name.localeCompare(b.name, 'ar'));
const newPairId = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');

/** Another device's "add without a camera" QR code, read here: add it, and show the code to type there. */
export async function acceptPairing(text) {
  const offer = String(text || '').trim();
  const r = await new C.Call('pair.accept').put('offer', offer).run();
  if (!r.ok) { C.fail('رمز الإضافة تالف أو ناقص.'); return null; }
  const fp = r.json.fingerprint;
  const me = await myPublic();
  if ((me && me.fingerprint === fp) || (S.prefs.linked && S.prefs.linked.fingerprint === fp)) { C.fail('هذا رمزك أنت.'); return null; }
  const code = r.json.code;
  const key = await new C.Call('pair.key').put('offer', offer).blob('code', C.utf8(code)).bytes();
  if (!key || key.length !== 32) { C.fail('تعذّر إكمال الإضافة. أعد المحاولة.'); return null; }
  const old = S.contacts.find((c) => c.fingerprint === fp);
  const pid = (old && old.pair) || newPairId();
  await C.secretWrite('pair-' + pid, key);
  C.wipe(key);
  const c = { name: (old && old.name) || r.json.name || 'جهة اتصال', card: r.json.card, safety: r.json.safety, fingerprint: fp, signKey: r.json.signKey, signKeys: (r.json.signKeys || []).map((k) => k.toLowerCase()), devices: r.json.devices || 1, verified: true, added: old ? old.added : Date.now(), pair: pid };
  if (old) Object.assign(old, c); else S.contacts.push(c);
  sortContacts();
  C.saveProfile();
  await C.dialog({ title: `اكتب هذا الرمز على جهاز ${c.name}`, icon: 'key', text: `أُضيف «${c.name}». يكتب هذا الرمز في «إضافة بلا كاميرا» على جهازه، فيستطيع كل منكما تشفير الملفات والرسائل للآخر.`, html: `<div class="safety ltr" style="font-size:30px;text-align:center;letter-spacing:3px;margin-top:10px">${code.replace(/[<>&]/g, '')}</div>`, buttons: [{ label: 'كتبه، تم', value: true, kind: 'primary' }] });
  return c;
}

export async function addContactFromCard(card, name0 = '') {
  card = String(card || '').trim();
  if (card.includes('QSC1:')) {
    const got = await readCard(card.slice(card.indexOf('QSC1:')));
    if (got.card) answerCard(got.card); else C.fail(got.error);
    return null;
  }
  if (card.includes('QSPAIR1:')) return acceptPairing(card.slice(card.indexOf('QSPAIR1:')));
  const r = await new C.Call('id.parseCard').put('card', card).run();
  if (!r.ok) { C.fail('هذه ليست بطاقة جهة اتصال صالحة من QsCrypt.'); return null; }
  const me = await myPublic();
  if ((me && me.fingerprint === r.json.fingerprint) || (S.prefs.linked && S.prefs.linked.fingerprint === r.json.fingerprint)) { C.fail('هذه بطاقتك أنت.'); return null; }
  const old = S.contacts.find((c) => c.fingerprint === r.json.fingerprint);
  const name = await C.promptText(old ? 'تحديث جهة اتصال' : 'جهة اتصال جديدة', { label: 'الاسم', value: name0 || (old && old.name) || r.json.name || '', ok: 'حفظ', text: `رقم الأمان:\n${r.json.safety}\nقارنه مع ما يظهر على جهازه لتتأكد أنها بطاقته فعلاً.`, validate: (v) => (v.trim() ? '' : 'اكتب اسماً') });
  if (!name) return null;
  const c = { name: name.trim(), card: r.json.card, safety: r.json.safety, fingerprint: r.json.fingerprint, signKey: r.json.signKey, signKeys: (r.json.signKeys || []).map((k) => k.toLowerCase()), devices: r.json.devices || 1, verified: old ? old.verified : false, added: old ? old.added : Date.now() };
  if (old && old.pair) c.pair = old.pair;
  if (old) Object.assign(old, c); else S.contacts.push(c);
  sortContacts();
  C.saveProfile();
  C.toast(old ? 'حُدّثت جهة الاتصال' : 'أُضيفت جهة الاتصال', 'ok');
  return c;
}

export const Contacts = {
  setup() {
    const me = ref(null);
    const loading = ref(true);
    onMounted(async () => { me.value = await myPublic(); loading.value = false; });
    const fromImage = async () => {
      const got = await C.pickFiles({ multiple: false, title: 'صورة QR لبطاقة جهة الاتصال', filters: [{ name: 'صور', extensions: ['png', 'jpg', 'jpeg', 'bmp', 'webp', 'gif'] }] });
      if (!got.length) return;
      const t = await C.readQrFromFile(got[0]);
      if (!t) { C.fail('لم يُعثر على رمز QR في الصورة.'); return; }
      addContactFromCard(t);
    };
    const fromText = async () => {
      const t = await C.promptText('لصق بطاقة', { label: 'نص البطاقة (يبدأ بـ QSID أو QSC1)', ok: 'متابعة' });
      if (t) addContactFromCard(t);
    };
    const fromFile = async () => {
      const got = await C.pickFiles({ multiple: false, title: 'ملف البطاقة', filters: [{ name: 'بطاقة QsCrypt', extensions: ['qsid', 'txt'] }] });
      if (!got.length) return;
      const b = new Uint8Array(await invoke('fs_read', { path: got[0], max: 64 << 10 }));
      addContactFromCard(C.fromUtf8(b));
    };
    const fromCamera = () => C.go('Camera', { scan: true, title: 'تصوير بطاقة صديق', onCode: (t) => { C.back(); addContactFromCard(t); } });
    const list = computed(() => friends());
    const menu = (ev, c) => openMenu(ev, [
      { label: 'رقم الأمان', icon: 'shield', action: () => verify(c) },
      { label: 'إعادة تسمية', icon: 'edit', action: async () => { const n = await C.promptText('إعادة تسمية', { value: c.name, label: 'الاسم' }); if (n && n.trim()) { c.name = n.trim(); C.saveProfile(); } } },
      ...(c.card ? [{ label: 'نسخ البطاقة', icon: 'copy', action: () => C.copyText(c.card) }] : []),
      { sep: true },
      { label: 'حذف', icon: 'trash', danger: true, action: async () => { if (await C.ask('حذف جهة الاتصال؟', `«${c.name}»: لن تستطيع تشفير ملفات له حتى تضيفه من جديد. ما شفّرته له سابقاً يبقى.`, 'حذف', { danger: true })) { if (c.pair) await C.secretRemove('pair-' + c.pair); S.contacts.splice(S.contacts.indexOf(c), 1); C.saveProfile(); } } },
    ]);
    const verify = async (c) => {
      if (!c.card) { await C.inform(c.name, 'أُضيف بالبطاقة وجهاً لوجه. تُشفَّر له الملفات والرسائل بمفتاح لا يعرفه إلا جهازاكما.'); return; }
      const v = await C.dialog({ title: `رقم الأمان · ${c.name}`, icon: 'shield', text: 'قارن هذا الرقم مع ما يظهر عند «' + c.name + '» لبطاقتك (أو بالهاتف وجهاً لوجه). إن تطابق، فلا أحد بدّل البطاقة في الطريق.', html: `<div class="safety ltr">${c.safety.replace(/[<>&]/g, '')}</div>`, buttons: [{ label: 'إغلاق', value: null, kind: 'secondary' }, { label: c.verified ? 'إلغاء التحقق' : 'تطابق: موثوق', value: 'v', kind: 'primary' }] });
      if (v === 'v') { c.verified = !c.verified; C.saveProfile(); }
    };
    const myDevicesText = computed(() => {
      const d = S.contacts.filter((c) => c.mine);
      if (d.length) return 'مربوط مع ' + d.map((c) => '«' + c.name + '»').join('، ');
      if (S.prefs.linked) return 'مربوط مع «' + (S.prefs.linked.other ? S.prefs.linked.other.name : 'الهاتف') + '» (ربط قديم)';
      return 'الجوال والحاسوب كجهاز واحد: يصوّر الجوال بطاقة الربط وتكتب هنا رقمه';
    });
    return { S, me, loading, list, myDevicesText, fromImage, fromText, fromFile, fromCamera, menu, verify, C,
      addMenu: (ev) => openMenu(ev, [
        { label: 'اعرض بطاقتي (يصوّرها صديقك)', icon: 'qr', action: () => C.go('Card', { kind: 'friend' }) },
        { label: 'اكتب رقم بطاقة صديق…', icon: 'key', action: () => typeCard('friend') },
        { sep: true },
        { label: 'من ملف بطاقة (\u2066.qsid\u2069)…', icon: 'file', action: fromFile },
        { label: 'من صورة QR…', icon: 'image', action: fromImage },
        { label: 'بكاميرا الحاسوب', icon: 'camera', action: fromCamera },
        { label: 'لصق نص البطاقة…', icon: 'paste', action: fromText },
      ]) };
  },
  template: `<div class="scroll">
    <div class="head"><div class="grow"><h1>جهات الاتصال</h1><div class="sub">شفّر لهم ملفات وحاويات يفتحونها بهويتهم، دون تبادل كلمات مرور</div></div>
      <button class="btn primary sm" @click="addMenu"><i class="ic i-plus"></i>أضف صديقاً</button></div>
    <div class="grid2" style="gap:10px;margin-top:12px">
      <div class="card click glow" style="display:flex;gap:12px;align-items:center" @click="C.go('Card', {kind: 'friend'})">
        <div class="tile"><i class="ic i-qr"></i></div>
        <div style="flex:1;min-width:0"><div class="t-item-l">بطاقتي</div><div class="t-small">يصوّرها صديقك بجواله، ثم تكتب هنا رقمه</div></div>
        <i class="ic s16 i-chev chev"></i>
      </div>
      <div class="card click" style="display:flex;gap:12px;align-items:center" @click="C.go('Link', {title: 'ربط أجهزتي'})">
        <div class="tile mint"><i class="ic i-phone"></i></div>
        <div style="flex:1;min-width:0"><div class="t-item-l">ربط أجهزتي</div><div class="t-small">{{ myDevicesText }}</div></div>
        <i class="ic s16 i-chev chev"></i>
      </div>
    </div>
    <div class="card click" style="display:flex;gap:12px;align-items:center;margin-top:10px" @click="C.go('Identity', {title: 'هويتي'})">
      <div class="tile"><i class="ic i-key"></i></div>
      <div style="flex:1;min-width:0"><div class="t-item-l">{{ me ? (me.name || 'هويتي') + ' · هويتي وملف بطاقتي' : 'هويتي وملف بطاقتي' }}</div>
        <div class="t-small">{{ loading ? '…' : me ? 'ملف بطاقتك (\u2066.qsid\u2069) لفلاشة أو بلوتوث · رقم الأمان ' + (S.prefs.linked ? S.prefs.linked.safety : me.safety).slice(0, 11) + '…' : 'أنشئ هويتك ليشفّر لك الآخرون بملف بطاقتك' }}</div></div>
      <i class="ic s16 i-chev chev"></i>
    </div>
    <div class="section"><span class="t">أصدقائي</span><span class="n">{{ list.length }}</span></div>
    <div v-if="!list.length" class="empty"><div class="tile"><i class="ic i-users" style="width:26px;height:26px"></i></div><div class="t-title">لا أصدقاء بعد</div><div class="t-body muted">اعرض «بطاقتي» ليصوّرها صديقك بجواله، أو اكتب رقم بطاقته، أو افتح ملف بطاقته.</div></div>
    <div v-else class="rows">
      <div v-for="c in list" :key="c.fingerprint" class="row click" @click="verify(c)" @contextmenu.prevent="menu($event, c)">
        <div class="tile" style="width:36px;height:36px;border-radius:50%"><span class="t-item">{{ c.name.slice(0, 1) }}</span></div>
        <div class="tx"><div class="a">{{ c.name }}</div><div class="b" :class="c.card ? 'ltr' : ''" style="text-align:right">{{ c.card ? (c.safety || '').slice(0, 23) + '…' : 'أُضيف بالبطاقة وجهاً لوجه' }}</div></div>
        <span v-if="c.verified" class="tag mint">موثوق</span>
        <button class="iconbtn" @click.stop="menu($event, c)"><i class="ic i-more"></i></button>
      </div>
    </div>
  </div>`,
};

export const Identity = {
  setup() {
    const me = ref(null);
    const qr = ref('');
    const linked = computed(() => S.prefs.linked || null);
    const card = computed(() => (linked.value ? linked.value.group : me.value ? me.value.card : ''));
    const load = async () => { me.value = await myPublic(); qr.value = card.value ? C.qrDataUrl(card.value, card.value.length > 3000 ? 2 : 4, 3) : ''; };
    onMounted(load);
    const create = async () => {
      const name = await C.promptText('هويتي', { label: 'اسمك كما يراه الآخرون', ok: 'إنشاء', validate: (v) => (v.trim() ? '' : 'اكتب اسماً') });
      if (!name) return;
      const secret = await new C.Call('id.generate').put('name', name.trim()).bytes();
      if (!secret) { C.fail('تعذّر إنشاء الهوية'); return; }
      await C.secretWrite('identity', secret);
      C.wipe(secret);
      await load();
      C.toast('أُنشئت هويتك', 'ok');
    };
    const rename = async () => {
      const name = await C.promptText('تغيير الاسم', { label: 'الاسم', value: me.value.name, ok: 'حفظ' });
      if (!name) return;
      const s = await C.secretRead('identity');
      const out = await new C.Call('id.rename').put('name', name.trim()).blob('identity', s).bytes();
      if (!out) { C.fail('تعذّر'); return; }
      await C.secretWrite('identity', out);
      await load();
    };
    const saveQr = async () => {
      const p = await C.saveAs({ defaultPath: `بطاقة ${me.value.name}.png`, filters: [{ name: 'PNG', extensions: ['png'] }] });
      if (!p) return;
      const png = C.unb64(C.qrDataUrl(card.value, 6, 4).split(',')[1]);
      const r = await fetch(C.qsUrl('write'), { method: 'POST', headers: { 'x-path': encodeURIComponent(p), 'x-mode': 'trunc' }, body: png });
      if (r.ok) C.toast('حُفظت صورة البطاقة', 'ok'); else C.fail('تعذّر الحفظ');
    };
    const saveCard = async () => {
      const p = await C.saveAs({ defaultPath: `${me.value.name}.qsid`, filters: [{ name: 'بطاقة QsCrypt', extensions: ['qsid'] }] });
      if (!p) return;
      const r = await fetch(C.qsUrl('write'), { method: 'POST', headers: { 'x-path': encodeURIComponent(p), 'x-mode': 'trunc' }, body: C.utf8(card.value) });
      if (r.ok) C.toast('حُفظ ملف البطاقة', 'ok'); else C.fail('تعذّر الحفظ');
    };
    const remove = async () => {
      if (!(await C.ask('حذف هويتي؟', 'لن تستطيع فتح ما شفّره الآخرون لهويتك على هذا الحاسوب، إلا بنسخة احتياطية منها.', 'حذف', { danger: true, icon: 'alert' }))) return;
      await C.secretRemove('identity');
      me.value = null; qr.value = '';
    };
    return { me, qr, create, rename, saveQr, saveCard, remove, C, linked, card };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">هويتي</h1></div></div>
    <div v-if="!me" class="empty" style="padding-top:30px">
      <div class="tile"><i class="ic i-key" style="width:26px;height:26px"></i></div><div class="t-title">لا هوية بعد</div>
      <div class="t-body muted" style="max-width:440px;margin:6px auto 0">الهوية مفتاحان: عام تشاركه كبطاقة، وسري يبقى على هذا الحاسوب مشفّراً بحساب ويندوز. من يملك بطاقتك يشفّر لك ملفات لا يفتحها غيرك.</div>
      <button class="btn primary" style="margin-top:16px" @click="create"><i class="ic i-plus"></i>أنشئ هويتي</button>
      <div class="t-small" style="margin-top:12px">لديك هوية على هاتفك؟ استخدم «ربط الهاتف» لتصبح هوية واحدة.</div>
    </div>
    <div v-else class="grid2" style="gap:18px;align-items:start;margin-top:12px">
      <div class="card" style="text-align:center"><qr-img :text="card" :size="220" alt="بطاقة هويتي"></qr-img>
        <div class="t-item-l" style="margin-top:10px">{{ linked ? linked.name : me.name }}</div><div class="t-small">{{ linked ? 'بطاقة مشتركة للهاتف والحاسوب: من يشفّر لك بها يفتح ملفه أي جهاز منهما' : 'رمز كبير: اضغطه لملء الشاشة. الأسهل: احفظ ملف البطاقة (\u2066.qsid\u2069) على فلاشة أو أرسله بالبلوتوث' }}</div></div>
      <div>
        <label class="lbl">رقم الأمان</label>
        <div class="card"><div class="safety ltr">{{ linked ? linked.safety : me.safety }}</div></div>
        <div v-if="linked" class="note mint" style="margin-top:10px"><i class="ic i-link"></i><span>مربوط مع «{{ linked.other ? linked.other.name : 'الهاتف' }}». أرسل هذه البطاقة الجديدة لجهات اتصالك ليشفّروا للجهازين معاً.</span></div>
        <div class="rows" style="margin-top:12px">
          <set-row icon="image" title="حفظ صورة البطاقة (PNG)" click @click="saveQr"></set-row>
          <set-row icon="file" title="حفظ ملف البطاقة (\u2066.qsid\u2069)" sub="على فلاشة، أو لإرساله بالبلوتوث أو أي تطبيق" click @click="saveCard"></set-row>
          <set-row icon="copy" title="نسخ نص البطاقة" click @click="C.copyText(card)"></set-row>
          <set-row icon="edit" title="تغيير الاسم" click @click="rename"></set-row>
          <set-row icon="trash" title="حذف هويتي من هذا الحاسوب" danger click @click="remove"></set-row>
        </div>
      </div>
    </div>
  </div>`,
};

export { Link } from './link.js';
