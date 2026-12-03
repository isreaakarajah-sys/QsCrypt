// Cards (core card.rs): a friend, or one of my own devices, added face to
// face with no network. One device shows its card: a small QR code and the
// same twelve digits. The other scans it (a phone's camera) or types the
// digits, and shows twelve digits that are typed back here. Both then hold
// one key, kept here with DPAPI as the secret "pair-<id>".

import { ref, reactive, computed, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S } from '../core.js';

/** Digits only: Arabic-Indic and Persian digits read as 0-9. */
export const digitsOnly = (s) => String(s || '')
  .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
  .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06F0))
  .replace(/\D/g, '');
/** Up to twelve digits as people read them: groups of four. */
export const groupDigits = (s) => (digitsOnly(s).slice(0, 12).match(/.{1,4}/g) || []).join(' ');

const newPairId = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
const sortContacts = () => S.contacts.sort((a, b) => a.name.localeCompare(b.name, 'ar'));

/** My own linked devices, and my friends (everyone else). */
export const myDevices = () => S.contacts.filter((c) => c.mine);
export const friends = () => S.contacts.filter((c) => !c.mine);

/** Saves a friend, or one of my devices, reached through `key` (wiped here). */
export async function savePaired(name, key, mine) {
  const pid = newPairId();
  await C.secretWrite('pair-' + pid, key);
  C.wipe(key);
  const c = { name: String(name || '').trim().slice(0, 40) || (mine ? 'جهازي' : 'صديق'), card: '', safety: '', fingerprint: 'pair:' + pid, signKey: '', signKeys: [], devices: 0, verified: true, added: Date.now(), pair: pid };
  if (mine) c.mine = true;
  S.contacts.push(c);
  sortContacts();
  C.saveProfile();
  return c;
}

/** Why a card could not be read, in words. */
export function cardError(code, kind = '') {
  if (code === 'wrong_kind') return kind === 'link' ? 'هذه بطاقة صديق، لا بطاقة ربط. أضفه من «جهات الاتصال» ← «إضافة».' : 'هذه بطاقة ربط أجهزة، لا بطاقة صديق. استخدمها من «ربط أجهزتي».';
  if (code === 'bad_length') return 'الرقم 12 خانة بالضبط، كما يظهر تحت البطاقة.';
  if (code === 'bad_digit') return 'في الرقم خانة خاطئة. راجعه كما يظهر تحت البطاقة.';
  if (code === 'damaged') return 'البطاقة لم تُقرأ كاملة. صوّرها من جديد، أو اكتب أرقامها.';
  return 'هذه ليست بطاقة QsCrypt.';
}

/** Reads a card's QR text or typed digits: { card } or { error }. With no
 *  kind, a card of either kind is taken (the reply says which it was). */
export async function readCard(text, kind = '') {
  const r = await new C.Call('card.read').put('text', String(text || '')).put('kind', kind || null).run();
  return r.ok ? { card: r.json } : { error: cardError(r.code, kind) };
}

/** Another device's card was read here: show the twelve digits to type there. */
export function answerCard(card) { C.go('Reply', { card }); }

/** A card's twelve digits typed here (no camera needed), then answered. */
export async function typeCard(kind = '') {
  for (;;) {
    const v = await C.dialog({
      title: kind === 'link' ? 'أرقام بطاقة الربط' : 'رقم بطاقة صديقك', icon: 'key',
      text: kind === 'link' ? 'الأرقام الاثنا عشر تحت بطاقة الربط على جهازك الآخر.' : 'الأرقام الاثنا عشر تحت بطاقته («بطاقتي» على جهازه).',
      input: { label: 'الرقم', placeholder: '0000 0000 0000', validate: (x) => (digitsOnly(x).length === 12 ? '' : 'الرقم 12 خانة، كما يظهر تحت البطاقة') },
      buttons: [{ label: 'إلغاء', value: null, kind: 'secondary' }, { label: 'متابعة', value: 'ok', kind: 'primary' }],
    });
    if (v == null) return;
    const got = await readCard(digitsOnly(v));
    if (got.card) { answerCard(got.card); return; }
    await C.inform('تعذّر', got.error);
  }
}

/** A QR code drawn sharp; a click shows it over the whole window on white,
 *  the easiest for a phone to read. Esc or a click goes back. */
export const QrImg = {
  props: { text: String, size: { type: Number, default: 240 }, margin: { type: Number, default: 3 }, alt: { type: String, default: 'رمز QR' } },
  setup(props) {
    const big = ref(null);
    const small = computed(() => (props.text ? C.qrFit(props.text, props.size, props.margin) : null));
    const open = () => { if (props.text) big.value = C.qrFit(props.text, Math.min(window.innerWidth, window.innerHeight) - 72, 4); };
    const onKey = (e) => { if (e.key === 'Escape' && big.value) { e.stopPropagation(); big.value = null; } };
    onMounted(() => window.addEventListener('keydown', onKey, true));
    onBeforeUnmount(() => window.removeEventListener('keydown', onKey, true));
    return { big, small, open };
  },
  template: `<span class="qr-wrap"><span class="qr zoomable" title="اضغط لملء الشاشة" @click="open">
      <img v-if="small" :src="small.url" :alt="alt" :style="{width: small.css + 'px', height: small.css + 'px', display: 'block'}">
    </span>
    <teleport to="body"><div v-if="big" class="qr-big" @click="big = null">
      <img :src="big.url" :alt="alt" :style="{width: big.css + 'px', height: big.css + 'px', display: 'block'}">
      <div class="qr-big-hint">صوّره بكاميرا الجوال · اضغط في أي مكان أو Esc للرجوع</div>
    </div></teleport></span>`,
};

/** Where twelve digits are typed: grouped by four as they come. */
const DigitsInput = {
  props: { modelValue: String, autofocus: Boolean },
  emits: ['update:modelValue', 'enter'],
  setup(props, { emit }) {
    const el = ref(null);
    onMounted(() => { if (props.autofocus) setTimeout(() => el.value && el.value.focus(), 50); });
    const onInput = (e) => {
      const v = groupDigits(e.target.value);
      e.target.value = v;
      emit('update:modelValue', v);
    };
    return { el, onInput };
  },
  template: `<div class="field digits-field"><input ref="el" class="ltr" :value="modelValue" placeholder="0000 0000 0000" inputmode="numeric" spellcheck="false" autocomplete="off" @input="onInput" @keydown.enter="$emit('enter')"></div>`,
};

/** My card: shown here, read by the other device, answered with twelve
 *  digits typed here. `kind` is friend or link. The card holds a fresh
 *  secret: it lives only while this screen is open. */
export const CardView = {
  components: { QrImg, DigitsInput },
  props: { kind: { type: String, default: 'friend' } },
  setup(props) {
    const link = props.kind === 'link';
    const st = reactive({ card: null, err: '', reply: '', name: link ? 'جوالي' : '', busy: false, me: '' });
    onMounted(async () => {
      let me = '';
      try {
        const id = await C.secretRead('identity');
        if (id) { const r = await new C.Call('id.public').blob('identity', id).run(); if (r.ok) me = r.json.name || ''; }
      } catch { /* no identity: the card has no name */ }
      st.me = me;
      const r = await new C.Call('card.new').put('kind', props.kind).put('name', me).run();
      if (r.ok) st.card = r.json; else st.err = 'تعذّر تجهيز البطاقة: ' + r.error;
    });
    const ready = computed(() => !!st.card && !st.busy && digitsOnly(st.reply).length === 12 && st.name.trim().length > 0);
    const add = async () => {
      if (!ready.value) return;
      const typed = digitsOnly(st.reply);
      const call = (m) => new C.Call(m).put('kind', props.kind).put('number', st.card.number).put('reply', typed);
      st.busy = true;
      st.err = '';
      const chk = await call('card.check').run();
      if (!chk.ok) { st.busy = false; st.err = 'في الرقم خانة خاطئة: اكتبه كما يظهر على الجهاز الآخر. البطاقة هنا لم تتغيّر، فلا حاجة لتصويرها من جديد.'; return; }
      const key = await call('card.key').bytes();
      st.busy = false;
      if (!key || key.length !== 32) { st.err = 'تعذّر إكمال الحفظ على هذا الحاسوب.'; return; }
      const c = await savePaired(st.name, key, link);
      C.toast(link ? `رُبط «${c.name}»: ما تشفّره لنفسك على أحدهما يفتحه الآخر` : `أُضيف «${c.name}»`, 'ok');
      C.back();
    };
    return { st, link, ready, add, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">{{ link ? 'بطاقة الربط' : 'بطاقتي' }}</h1><div class="sub">{{ link ? 'اربط جوالك بهذا الحاسوب: يصوّرها، ثم تكتب هنا رقمه' : 'ليضيفك صديق وجهاً لوجه: يصوّرها، ثم تكتب هنا رقمه' }}</div></div></div>
    <div class="grid2" style="gap:22px;align-items:start;margin-top:12px">
      <div class="card-face">
        <div class="card-face-top"><div class="tile"><i class="ic i-key"></i></div>
          <div style="flex:1;min-width:0"><div class="t-item-l ellipsis">{{ st.me || (link ? 'هذا الحاسوب' : 'بطاقتي') }}</div><div class="t-small">{{ link ? 'لربط جهاز من أجهزتك' : 'ليضيفك صديق' }}</div></div>
          <span class="card-brand">QsCrypt</span></div>
        <div v-if="st.card" style="text-align:center">
          <qr-img :text="st.card.text" :size="210" alt="البطاقة"></qr-img>
          <div class="card-digits ltr">{{ st.card.display }}</div>
          <div class="t-small">اضغط الرمز لتكبيره · أو تُكتب الأرقام بدل التصوير</div>
        </div>
        <div v-else-if="!st.err" class="t-small" style="padding:60px 0;text-align:center">…</div>
      </div>
      <div>
        <div class="rows">
          <div class="row"><span class="step-n">1</span><div class="tx"><div class="a">{{ link ? 'على الجوال: «ربط أجهزتي» ← «صوّر بطاقة الربط»' : 'يصوّر صديقك البطاقة من «أضف صديقاً»' }}</div><div class="b">أو يكتب أرقامها إن لم تكن له كاميرا</div></div></div>
          <div class="row"><span class="step-n">2</span><div class="tx"><div class="a">اكتب هنا الرقم الذي يظهر {{ link ? 'على الجوال' : 'عنده' }}</div><div class="b">12 خانة · الخانة الخاطئة تُكتشف فوراً</div></div></div>
        </div>
        <label class="lbl" style="margin-top:12px">الرقم من {{ link ? 'الجوال' : 'جهاز صديقك' }}</label>
        <digits-input v-model="st.reply" autofocus @enter="add"></digits-input>
        <label class="lbl" style="margin-top:10px">{{ link ? 'اسم الجوال' : 'اسم صديقك' }}</label>
        <qs-field v-model="st.name" :placeholder="link ? 'مثل: جوالي' : 'اسمه كما تريد أن تراه'" @enter="add"></qs-field>
        <div v-if="st.err" class="note coral" style="margin-top:10px"><i class="ic i-alert"></i><span>{{ st.err }}</span></div>
        <button class="btn primary" style="margin-top:12px;width:100%" :disabled="!ready" @click="add"><i class="ic" :class="link ? 'i-link' : 'i-plus'"></i>{{ st.busy ? 'جارٍ الحفظ…' : link ? 'اربط' : 'أضف' }}</button>
        <div class="note" style="margin-top:10px"><i class="ic i-shield"></i><span>لا يمر شيء عبر الإنترنت. المفتاح يُشتق من الرقمين معاً، فلا يعرفه إلا جهازاكما. وإن أغلقت هذه الشاشة تتغيّر البطاقة.</span></div>
      </div>
    </div>
  </div>`,
};

/** After reading another device's card here: the twelve digits to type
 *  there. The key is derived meanwhile; the other device is saved once the
 *  user says the digits were typed. */
export const ReplyView = {
  props: { card: Object },
  setup(props) {
    const card = props.card || {};
    const link = card.kind === 'link';
    const st = reactive({ reply: null, ready: false, err: '', name: card.name || (link ? 'جهازي الآخر' : '') });
    let key = null;
    let gone = false;
    onMounted(async () => {
      const r = await new C.Call('card.reply').put('kind', card.kind).put('number', card.number).run();
      if (!r.ok) { st.err = r.error; return; }
      st.reply = r.json;
      const k = await new C.Call('card.key').put('kind', card.kind).put('number', card.number).put('reply', r.json.reply).bytes();
      if (gone) { if (k) C.wipe(k); return; }
      key = k && k.length === 32 ? k : null;
      st.ready = !!key;
      if (!key) st.err = 'تعذّر تجهيز المفتاح.';
    });
    onBeforeUnmount(() => { gone = true; if (key) C.wipe(key); key = null; });
    const done = async () => {
      if (!key || !st.name.trim()) return;
      const k = key;
      key = null;
      const c = await savePaired(st.name, k, link);
      C.toast(link ? `رُبط «${c.name}»` : `أُضيف «${c.name}»`, 'ok');
      C.back();
    };
    return { st, link, done, C };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">{{ link ? 'ربط جهاز' : 'إضافة صديق' }}</h1></div></div>
    <div style="max-width:560px;margin:18px auto 0;text-align:center">
      <div class="t-title">{{ link ? 'اكتب هذا الرقم على جهازك الآخر' : 'اكتب هذا الرقم على جهاز صديقك' }}</div>
      <div class="t-small">في خانة الرقم تحت البطاقة التي قرأتها</div>
      <div v-if="st.reply" class="link-code ltr">{{ st.reply.display }}</div>
      <div v-else-if="!st.err" class="t-small" style="padding:30px 0">…</div>
      <div v-if="st.err" class="note coral" style="text-align:right"><i class="ic i-alert"></i><span>{{ st.err }}</span></div>
      <label class="lbl" style="text-align:right;margin-top:10px">{{ link ? 'اسم ذلك الجهاز عندك' : 'اسم صديقك' }}</label>
      <qs-field v-model="st.name" :placeholder="link ? 'مثل: جوالي' : 'اسم صديقك'" @enter="done"></qs-field>
      <div style="display:flex;gap:8px;justify-content:center;margin-top:14px">
        <button class="btn secondary" @click="C.back()">إلغاء</button>
        <button class="btn primary" :disabled="!st.ready || !st.name.trim()" @click="done"><i class="ic i-check"></i>{{ st.ready ? 'كتبته، تم' : 'جارٍ التجهيز…' }}</button>
      </div>
      <div class="note" style="margin-top:14px;text-align:right"><i class="ic i-info"></i><span>{{ link ? 'بعد أن يُكتب هناك ويُضغط «اربط»، يصبح الجهازان واحداً: ما تشفّره لنفسك على أحدهما يفتحه الآخر.' : 'بعد أن يكتبه ويضغط «أضف»، يستطيع كل منكما تشفير الملفات والرسائل للآخر.' }}</span></div>
    </div>
  </div>`,
};
