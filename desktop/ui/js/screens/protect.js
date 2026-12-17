// QsCrypt protection options (containers and .qsc files), as on Android:
// contacts who can open it, a duress password, a recovery key, a signature,
// and policies. Every option starts off; a destructive one asks first.

import { reactive, computed } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S } from '../core.js';

export function newProtection() {
  return reactive({
    // Refuse rather than destroy unless chosen: a computer is online most of the time.
    offlineOnly: false, offlineDestroy: false,
    expiry: false, expiryDays: '7', expiryDestroy: false,
    openOnce: false, attempts: false, attemptsN: '5', autoOpen: false,
    duress: false, duressPassword: '', recovery: false, sign: false,
    recipients: [], includeMe: true, friendsReadOnly: false,
    device: false, viewOnly: false, watermark: false, watermarkText: '', logOpens: false,
    pad: false, opens: false, opensN: '3', ownerSeal: false, ownerKey: '',
  });
}

export function policyOf(p) {
  const o = {};
  if (p.offlineOnly) o.offlineOnly = p.offlineDestroy ? 'destroy' : 'refuse';
  if (p.expiry) {
    const days = Math.min(3650, Math.max(1, parseInt(p.expiryDays, 10) || 7));
    o.expires = Math.floor(Date.now() / 1000) + days * 86400;
    o.expiresAction = p.expiryDestroy ? 'destroy' : 'refuse';
  }
  if (p.openOnce) o.openOnce = true;
  if (p.attempts) { o.maxAttempts = Math.min(50, Math.max(1, parseInt(p.attemptsN, 10) || 5)); o.attemptsAction = 'destroy'; }
  if (p.autoOpen) o.autoOpen = true;
  if (p.friendsReadOnly && p.recipients.length) o.friendsReadOnly = true;
  if (p.device && S.deviceId) o.device = S.deviceId;
  if (p.viewOnly) o.viewOnly = true;
  if (p.watermark) {
    const names = p.recipients.filter((c) => !c.mine).map((c) => c.name).join('، ');
    o.watermark = (p.watermarkText || '').trim() || names || 'نسخة خاصة';
  }
  if (p.logOpens) o.logOpens = true;
  if (p.ownerSeal && p.ownerKey) o.owner = p.ownerKey;
  if (p.opens && !p.openOnce) o.maxOpens = Math.min(1000, Math.max(1, parseInt(p.opensN, 10) || 3));
  return o;
}

/** Cards of the chosen contacts (and mine, so I can open it too). A contact
 *  added here with a short code has no card: its shared key goes in instead
 *  (see addPaired). */
export async function recipientCards(p) {
  const cards = p.recipients.filter((c) => c.card).map((c) => c.card);
  if (p.recipients.length && p.includeMe) {
    const mine = await myCard();
    if (mine) cards.push(mine);
  }
  return cards;
}

/** Contacts added with a short code (core pair.rs): the key this PC shares
 *  with each lives with DPAPI as the secret "pair-<id>". */
async function pairKey(c) {
  if (!c || !c.pair) return null;
  const k = await C.secretRead('pair-' + c.pair);
  return k && k.length === 32 ? k : null;
}

/** The key shared with a contact (32 bytes), or null. */
export const sharedKeyOf = (c) => pairKey(c);

/** Keeps a key shared with a contact (DPAPI), and marks the contact. */
export async function saveSharedKey(c, key) {
  const pid = c.pair || Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
  await C.secretWrite('pair-' + pid, key);
  c.pair = pid;
  C.saveProfile();
}

/** Adds the shared keys of the chosen contacts that were added here by card
 *  (or short code), and with `andMine` those of my linked devices: what I
 *  encrypt for myself opens on them too. */
export async function addPaired(call, contacts, andMine = false) {
  const idx = [];
  const all = (contacts || []).slice();
  if (andMine) for (const d of S.contacts) if (d.mine && !all.includes(d)) all.push(d);
  for (const c of all) {
    if (c.card) continue;
    const k = await pairKey(c);
    if (k) { idx.push(call.blobIndex(k)); C.wipe(k); }
  }
  if (idx.length) call.put('shared', idx);
  return call;
}

/** Adds every key shared through a short code, to open what those contacts sent. */
export async function addSharedKeys(call) {
  const idx = [];
  for (const c of S.contacts) {
    const k = await pairKey(c);
    if (k) { idx.push(call.blobIndex(k)); C.wipe(k); }
  }
  if (idx.length) call.put('shared', idx);
  return call;
}

/** Whether a contact was paired by a short code (so this PC can open what it sends). */
export const hasPairKeys = () => S.contacts.some((c) => c.pair);

/** The card I share: the linked group's (phone and PC) when linked, else this PC's own. */
export async function myCard() {
  if (S.prefs.linked && S.prefs.linked.group) return S.prefs.linked.group;
  const me = await myPublic();
  return me ? me.card : null;
}

/** A signer key (hex) as a name: me, one of my linked devices, or a contact. */
export function signerName(key) {
  if (!key) return '';
  const k = key.toLowerCase();
  if (S.prefs.linked && (S.prefs.linked.signKeys || []).includes(k)) return 'أنت';
  const c = S.contacts.find((x) => (x.signKey || '').toLowerCase() === k || (x.signKeys || []).includes(k));
  return c ? c.name : '';
}

export async function myPublic() {
  const secret = await C.secretRead('identity');
  if (!secret) return null;
  const r = await new C.Call('id.public').blob('identity', secret).run();
  return r.ok ? r.json : null;
}

export function summary(p) {
  const out = [];
  if (p.recipients.length) out.push('مربوط بـ ' + p.recipients.map((c) => c.name).join('، '));
  if (p.offlineOnly) out.push(p.offlineDestroy ? 'يُتلف إن فُتح مع إنترنت' : 'لا يُفتح مع إنترنت');
  if (p.expiry) out.push(`صالح ${p.expiryDays} يوم`);
  if (p.openOnce) out.push('يُفتح مرة واحدة');
  if (p.attempts) out.push(`يُتلف بعد ${p.attemptsN} محاولات خاطئة`);
  if (p.duress) out.push('كلمة مرور طوارئ');
  if (p.recovery) out.push('مفتاح استرداد');
  if (p.sign) out.push('موقّع باسمك');
  if (p.autoOpen) out.push('فتح تلقائي');
  if (p.friendsReadOnly && p.recipients.length) out.push('الأصدقاء: قراءة فقط');
  if (p.device) out.push('مربوط بهذا الجهاز');
  if (p.viewOnly) out.push('عرض فقط');
  if (p.watermark) out.push('علامة مائية');
  if (p.logOpens) out.push('سجل فتح');
  if (p.pad) out.push('الحجم مخفي');
  if (p.ownerSeal) out.push('توقيع المالك');
  if (p.opens && !p.openOnce) out.push(`يُتلف بعد ${p.opensN} مرات فتح`);
  return out;
}

const RISKS = {
  opens: ['عدد مرات فتح محدد', 'بعد آخر مرة يُتلف الملف نهائياً على الجهاز الذي فُتح عليه.'],
  device: ['مربوط بهذا الجهاز', 'لن يُفتح على أي جهاز آخر أبداً، ولا على هذا الحاسوب نفسه بعد إعادة تثبيت ويندوز. فعّله فقط لما يبقى هنا.'],
  offlineOnly: ['لا يُفتح مع اتصال بالإنترنت', 'لا يُفتح الملف ما دام النظام يرى اتصالاً يعمل بالإنترنت (شبكة بلا إنترنت لا تُحسب). ومع الإتلاف يُتلف نهائياً إن حاول أحد فتحه وهو متصل.'],
  expiry: ['صلاحية محددة', 'بعد المدة لا يُفتح الملف أبداً، حتى بكلمة المرور الصحيحة.'],
  openOnce: ['يُفتح مرة واحدة', 'بعد أول فتح ناجح يُتلف الملف نهائياً.'],
  attempts: ['إتلاف بعد محاولات خاطئة', 'من يجرّب كلمات خاطئة عدداً من المرات يُتلف الملف نهائياً، وقد يكون ذلك أنت إن نسيت كلمة المرور.'],
};

export const ProtectionEditor = {
  props: { p: Object, file: Boolean },
  setup(props) {
    // Friends first, then my linked devices: choosing «جوالي» encrypts for it.
    const contacts = computed(() => [...S.contacts.filter((c) => !c.mine), ...S.contacts.filter((c) => c.mine)]);
    const mineCount = computed(() => S.contacts.filter((c) => c.mine).length);
    const toggle = async (key) => {
      const p = props.p;
      if (!p[key] && RISKS[key]) {
        const [t, x] = RISKS[key];
        if (!(await C.ask(t, x, 'تفعيل', { danger: true, icon: 'alert' }))) return;
      }
      p[key] = !p[key];
    };
    const pick = (c) => {
      const p = props.p;
      const i = p.recipients.findIndex((x) => x.fingerprint === c.fingerprint);
      if (i >= 0) p.recipients.splice(i, 1); else p.recipients.push(c);
    };
    const chosen = (c) => props.p.recipients.some((x) => x.fingerprint === c.fingerprint);
    const setOwner = async (v) => {
      if (!v) { props.p.ownerSeal = false; return; }
      const me = await myPublic();
      if (!me || !me.signKey) { C.fail('تحتاج هويتك أولاً (من «جهات الاتصال»).'); return; }
      props.p.ownerKey = me.signKey.toLowerCase();
      props.p.ownerSeal = true;
    };
    return { props, contacts, mineCount, toggle, pick, chosen, setOwner };
  },
  template: `<div class="rows">
    <div class="row" style="align-items:flex-start">
      <i class="ic i-users" style="margin-top:3px"></i>
      <div class="tx"><div class="a">من يستطيع فتحه</div><div class="b">اختر جهات اتصال يفتحونه بهويتهم دون كلمة مرور</div>
        <div v-if="contacts.length" class="chips" style="margin-top:8px"><button v-for="c in contacts" :key="c.fingerprint" class="chip" :class="{on: chosen(c)}" @click="pick(c)">{{ c.name }}</button></div>
        <div v-else class="t-small" style="margin-top:6px">لا جهات اتصال بعد. أضفها من «جهات الاتصال».</div>
        <div v-if="props.p.recipients.length && !props.file" style="margin-top:10px"><div class="t-small" style="margin-bottom:6px">صلاحية الأصدقاء في الحاوية</div>
          <qs-chips :model-value="props.p.friendsReadOnly" @update:model-value="props.p.friendsReadOnly = $event" :options="[{value:false,label:'تحكم كامل'},{value:true,label:'قراءة فقط'}]"></qs-chips>
          <div class="t-small muted" style="margin-top:4px">{{ props.p.friendsReadOnly ? 'يفتحها الأصدقاء بهويتهم للقراءة والنسخ فقط؛ أنت تفتحها بكلمة المرور للتعديل.' : 'يضيف الأصدقاء ويحذفون كما تفعل أنت.' }}</div></div>
        <label v-if="props.p.recipients.length" class="t-small" style="display:flex;gap:8px;align-items:center;margin-top:8px"><qs-switch v-model="props.p.includeMe"></qs-switch>{{ mineCount ? 'أنا أيضاً (بهويتي وأجهزتي المربوطة)' : 'أنا أيضاً (بهويتي)' }}</label>
      </div>
    </div>
    <set-row icon="key" title="مفتاح استرداد" sub="مفتاح طويل يفتحه إن نسيت كلمة المرور؛ يُعرض لك مرة واحدة" :model-value="props.p.recovery" @update:model-value="props.p.recovery = $event"></set-row>
    <set-row icon="mask" title="كلمة مرور طوارئ" sub="إن أُجبرت على الفتح: تبدو كأنها خاطئة وتُتلف المحتوى بصمت" :model-value="props.p.duress" @update:model-value="props.p.duress = $event">
      <template #below><qs-password v-if="props.p.duress" v-model="props.p.duressPassword" placeholder="كلمة الطوارئ (مختلفة عن الأصلية)" style="margin-top:8px" @click.stop></qs-password></template>
    </set-row>
    <set-row v-if="props.file" icon="edit" title="توقيع باسمي" sub="يعرف المستلم أن الملف منك ولم يُعدَّل" :model-value="props.p.sign" @update:model-value="props.p.sign = $event"></set-row>
    <div class="row hdr"><div class="tx"><div class="b">سياسات (معطّلة افتراضياً)</div></div></div>
    <set-row icon="monitor" title="مربوط بهذا الجهاز" sub="لا يُفتح على أي حاسوب أو جوال آخر، حتى بكلمة المرور الصحيحة" :model-value="props.p.device" @update:model-value="toggle('device')"></set-row>
    <set-row icon="eye" title="عرض فقط" sub="يُعرض داخل QsCrypt دون حفظ نسخة غير مشفّرة، ومع منع لقطة الشاشة" :model-value="props.p.viewOnly" @update:model-value="props.p.viewOnly = $event"></set-row>
    <set-row icon="edit" title="علامة مائية باسم المستلم" :sub="props.p.watermark ? 'يظهر الاسم فوق المحتوى أثناء العرض' : 'يردع تصوير الشاشة بالجوال'" :model-value="props.p.watermark" @update:model-value="props.p.watermark = $event">
      <template #below><qs-field v-if="props.p.watermark" v-model="props.p.watermarkText" :placeholder="props.p.recipients.filter(c => !c.mine).map(c => c.name).join('، ') || 'الاسم الظاهر'" style="margin-top:8px" @click.stop></qs-field></template>
    </set-row>
    <set-row v-if="props.file" icon="hide" title="إخفاء الحجم الحقيقي" sub="يُحشى الملف المشفّر فلا يدل حجمه على حجم المحتوى" :model-value="props.p.pad" @update:model-value="props.p.pad = $event"></set-row>
    <set-row v-if="!props.p.openOnce" icon="eye" title="عدد مرات فتح محدد" :sub="props.p.opens ? 'يُتلف بعد ' + props.p.opensN + ' مرات فتح على الجهاز الواحد' : 'يُتلف بعد عدد تختاره من مرات الفتح'" :model-value="props.p.opens" @update:model-value="toggle('opens')">
      <template #below><div v-if="props.p.opens" style="display:flex;gap:8px;align-items:center;margin-top:8px" @click.stop><qs-field v-model="props.p.opensN" mono style="width:90px;height:34px" inputmode="numeric"></qs-field><span class="t-small">مرات</span></div></template>
    </set-row>
    <set-row v-if="!props.file" icon="shield" title="توقيع صاحب الحاوية" sub="تُوقَّع تغييراتك عند الإقفال؛ وأي تعديل لم توقّعه أنت يظهر تنبيهاً عند الفتح" :model-value="props.p.ownerSeal" @update:model-value="setOwner"></set-row>
    <set-row v-if="!props.file" icon="log" title="سجل فتح داخل الحاوية" sub="يُسجَّل وقت كل فتح والجهاز داخل الحاوية نفسها" :model-value="props.p.logOpens" @update:model-value="props.p.logOpens = $event"></set-row>
    <set-row icon="wifioff" title="لا يُفتح مع إنترنت" sub="للحالات الحساسة جداً" :model-value="props.p.offlineOnly" @update:model-value="toggle('offlineOnly')"></set-row>
    <set-row icon="clock" title="صلاحية محددة" :sub="props.p.expiry ? 'ينتهي بعد ' + props.p.expiryDays + ' يوم' : 'لا يُفتح بعد مدة تختارها'" :model-value="props.p.expiry" @update:model-value="toggle('expiry')">
      <template #below><div v-if="props.p.expiry" style="display:flex;gap:8px;align-items:center;margin-top:8px" @click.stop><qs-field v-model="props.p.expiryDays" mono style="width:90px;height:34px" inputmode="numeric"></qs-field><span class="t-small">يوم</span></div></template>
    </set-row>
    <set-row icon="eye" title="يُفتح مرة واحدة" sub="يُتلف بعد أول فتح" :model-value="props.p.openOnce" @update:model-value="toggle('openOnce')"></set-row>
    <set-row icon="alert" title="إتلاف بعد محاولات خاطئة" :sub="props.p.attempts ? 'بعد ' + props.p.attemptsN + ' محاولات' : 'يحمي من التخمين'" :model-value="props.p.attempts" @update:model-value="toggle('attempts')">
      <template #below><div v-if="props.p.attempts" style="display:flex;gap:8px;align-items:center;margin-top:8px" @click.stop><qs-field v-model="props.p.attemptsN" mono style="width:90px;height:34px" inputmode="numeric"></qs-field><span class="t-small">محاولات</span></div></template>
    </set-row>
  </div>`,
};

/** Shows a recovery key once, and waits until the user says it is saved. */
export async function showRecoveryKey(key, what = 'الحاوية') {
  await C.dialog({
    title: 'مفتاح الاسترداد', icon: 'key', dismissable: false,
    text: `احفظه في مكان آمن بعيداً عن ${what}. يفتحها إن نسيت كلمة المرور، ولن يُعرض مرة أخرى.`,
    html: `<div class="recovery ltr">${key.replace(/[<>&]/g, '')}</div>`,
    buttons: [{ label: 'نسخ', value: 'copy', kind: 'secondary', icon: 'copy' }, { label: 'حفظته', value: true, kind: 'primary' }],
  }).then(async (v) => {
    if (v === 'copy') { await C.copyText(key, 60_000); return showRecoveryKey(key, what); }
    return null;
  });
}
