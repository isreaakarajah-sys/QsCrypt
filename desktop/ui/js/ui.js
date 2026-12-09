// Small shared components: switches, fields, menus, the PIN pad, the pattern
// pad, progress bars. Registered globally by app.js.

import { ref, computed, onMounted, onBeforeUnmount, nextTick, watch } from './vendor/vue.esm-browser.prod.js';
import { S } from './core.js';

export const QsSwitch = {
  props: { modelValue: Boolean, disabled: Boolean },
  emits: ['update:modelValue'],
  template: `<button type="button" class="switch" :class="{on: modelValue, off: disabled}" role="switch" :aria-checked="modelValue" :disabled="disabled"
    @click.stop="!disabled && $emit('update:modelValue', !modelValue)"><i></i></button>`,
};

/** A setting row: icon, title, description, and a switch (or a slot). */
export const SetRow = {
  props: { icon: String, title: String, sub: String, modelValue: { type: Boolean, default: undefined }, disabled: Boolean, click: Boolean, danger: Boolean },
  emits: ['update:modelValue', 'click'],
  template: `<div class="row" :class="{click: click || modelValue !== undefined, dim: disabled}" @click="onClick">
    <i v-if="icon" class="ic" :class="['i-' + icon, danger ? 'coral' : '']"></i>
    <div class="tx"><div class="a" :class="{coral: danger}">{{ title }}</div><div v-if="sub" class="b">{{ sub }}</div><slot name="below"></slot></div>
    <slot><qs-switch v-if="modelValue !== undefined" :model-value="modelValue" :disabled="disabled" @update:model-value="$emit('update:modelValue', $event)"></qs-switch>
    <i v-else-if="click" class="ic s16 i-chev chev"></i></slot>
  </div>`,
  methods: {
    onClick() {
      if (this.disabled) return;
      if (this.modelValue !== undefined) this.$emit('update:modelValue', !this.modelValue);
      else this.$emit('click');
    },
  },
};

export const QsField = {
  props: { modelValue: [String, Number], icon: String, placeholder: String, password: Boolean, mono: Boolean, autofocus: Boolean, center: Boolean, maxlength: Number, inputmode: String, disabled: Boolean, ltr: Boolean },
  emits: ['update:modelValue', 'enter'],
  setup(props) {
    const show = ref(false);
    const focus = ref(false);
    const caps = ref(false);
    const el = ref(null);
    const keys = (e) => { if (props.password && e.getModifierState) caps.value = e.getModifierState('CapsLock'); };
    onMounted(() => { if (props.autofocus) nextTick(() => el.value && el.value.focus()); });
    return { show, focus, caps, keys, el };
  },
  template: `<div class="field" :class="{focus}">
    <i v-if="icon" class="ic" :class="'i-' + icon" :style="focus ? 'color:var(--brass)' : ''"></i>
    <input ref="el" :type="password && !show ? 'password' : 'text'" :value="modelValue" :placeholder="placeholder" :maxlength="maxlength" :inputmode="inputmode"
      :class="{pw: password || mono, ltr: ltr}" :style="center ? 'text-align:center' : ''" :disabled="disabled" spellcheck="false" autocomplete="off"
      @input="$emit('update:modelValue', $event.target.value)" @focus="focus = true" @blur="focus = false; caps = false" @keydown="keys" @keyup="keys" @keydown.enter="$emit('enter')">
    <span v-if="caps && focus" class="capsbadge" title="Caps Lock مفعّل">⇪ Caps</span>
    <button v-if="password" type="button" class="end" tabindex="-1" :title="show ? 'إخفاء' : 'إظهار'" @click="show = !show"><i class="ic" :class="show ? 'i-eyeoff' : 'i-eye'"></i></button>
    <slot></slot>
  </div>`,
};

/** A choice among a few options, as chips. */
export const QsChips = {
  props: { modelValue: [String, Number, Boolean], options: Array },
  emits: ['update:modelValue'],
  template: `<div class="chips"><button v-for="o in options" :key="String(o.value)" type="button" class="chip" :class="{on: o.value === modelValue}" :disabled="o.disabled" :title="o.title"
    @click="$emit('update:modelValue', o.value)">{{ o.label }}</button></div>`,
};

export const QsSelect = {
  props: { modelValue: [String, Number], options: Array },
  emits: ['update:modelValue'],
  template: `<div class="field select-wrap"><select :value="modelValue" @change="$emit('update:modelValue', typeof options[0].value === 'number' ? Number($event.target.value) : $event.target.value)">
    <option v-for="o in options" :key="o.value" :value="o.value">{{ o.label }}</option></select><i class="ic s16 i-chevdown"></i></div>`,
};

export const QsProgress = {
  props: { done: Number, total: Number, indeterminate: Boolean },
  computed: { pct() { return this.total > 0 ? Math.min(100, (this.done / this.total) * 100) : 0; } },
  template: `<div class="stepbar" :class="{indet: indeterminate || !total}"><i :style="{width: (indeterminate || !total) ? '30%' : pct + '%'}"></i></div>`,
};

/** The context menu (right click / "more" buttons), drawn once by App. */
export function openMenu(ev, items) {
  const r = ev.currentTarget && ev.currentTarget.getBoundingClientRect ? ev.currentTarget.getBoundingClientRect() : null;
  const x = ev.type === 'contextmenu' || !r ? ev.clientX : r.left;
  const y = ev.type === 'contextmenu' || !r ? ev.clientY : r.bottom + 4;
  S.menu = { x, y, items: items.filter(Boolean) };
}

export const QsMenu = {
  setup() {
    const el = ref(null);
    const pos = ref({ left: '0px', top: '0px' });
    watch(() => S.menu, async (m) => {
      if (!m) return;
      await nextTick();
      const w = el.value ? el.value.offsetWidth : 200, h = el.value ? el.value.offsetHeight : 200;
      const left = Math.max(6, Math.min(m.x - w + 0, window.innerWidth - w - 6));
      const top = Math.max(40, Math.min(m.y, window.innerHeight - h - 6));
      pos.value = { left: left + 'px', top: top + 'px' };
    });
    const run = (it) => { S.menu = null; if (it.action) it.action(); };
    return { S, el, pos, run };
  },
  template: `<div v-if="S.menu" class="menu-scrim" @mousedown.self="S.menu = null" @contextmenu.prevent="S.menu = null">
    <div ref="el" class="menu" :style="pos">
      <template v-for="(it, i) in S.menu.items" :key="i">
        <div v-if="it.sep" class="msep"></div>
        <button v-else class="mi" :class="{danger: it.danger}" :disabled="it.disabled" @click="run(it)"><i class="ic s16" :class="'i-' + (it.icon || 'dot')"></i><span>{{ it.label }}</span><span v-if="it.hint" class="kbd">{{ it.hint }}</span></button>
      </template>
    </div>
  </div>`,
};

/** Number pad of the app lock: emits digits, back, and Windows Hello. */
export const PinPad = {
  props: { hello: Boolean, disabled: Boolean },
  emits: ['digit', 'back', 'hello', 'enter'],
  setup(props, { emit }) {
    const key = (e) => {
      if (props.disabled || S.dialogs.length) return;
      if (e.target && e.target.tagName === 'INPUT') return;
      if (/^[0-9]$/.test(e.key)) { emit('digit', e.key); e.preventDefault(); }
      else if (e.key === 'Backspace') { emit('back'); e.preventDefault(); }
      else if (e.key === 'Enter') { emit('enter'); e.preventDefault(); }
    };
    onMounted(() => window.addEventListener('keydown', key));
    onBeforeUnmount(() => window.removeEventListener('keydown', key));
    return {};
  },
  template: `<div class="pad" :class="{off: disabled}">
    <button v-for="d in ['1','2','3','4','5','6','7','8','9']" :key="d" :disabled="disabled" @click="$emit('digit', d)">{{ d }}</button>
    <button class="fn" :style="hello ? '' : 'visibility:hidden'" title="Windows Hello" :disabled="disabled" @click="$emit('hello')"><i class="ic s26 i-finger"></i></button>
    <button :disabled="disabled" @click="$emit('digit', '0')">0</button>
    <button class="fn" title="حذف" :disabled="disabled" @click="$emit('back')"><i class="ic s22 i-backspace"></i></button>
  </div>`,
};

/** 3x3 pattern drawn with the mouse; emits the sequence of dots ("0".."8"). */
export const PatternPad = {
  props: { disabled: Boolean, error: Boolean },
  emits: ['done'],
  setup(props, { emit }) {
    const seq = ref([]);
    const drawing = ref(false);
    const box = ref(null);
    const cur = ref(null);
    const at = (e) => {
      const r = box.value.getBoundingClientRect();
      const x = e.clientX - r.left, y = e.clientY - r.top;
      cur.value = { x, y };
      const cell = r.width / 3;
      const cx = Math.floor(x / cell), cy = Math.floor(y / cell);
      if (cx < 0 || cy < 0 || cx > 2 || cy > 2) return;
      const dx = x - (cx + 0.5) * cell, dy = y - (cy + 0.5) * cell;
      if (dx * dx + dy * dy > (cell * 0.3) ** 2) return;
      const n = cy * 3 + cx;
      if (!seq.value.includes(n)) seq.value.push(n);
    };
    const down = (e) => { if (props.disabled) return; seq.value = []; drawing.value = true; at(e); };
    const move = (e) => { if (drawing.value) at(e); };
    const up = () => {
      if (!drawing.value) return;
      drawing.value = false;
      cur.value = null;
      const s = seq.value.join('');
      if (s.length) emit('done', s);
      setTimeout(() => (seq.value = []), 350);
    };
    onMounted(() => window.addEventListener('mouseup', up));
    onBeforeUnmount(() => window.removeEventListener('mouseup', up));
    const pt = (n) => ({ x: ((n % 3) + 0.5) * 72, y: (Math.floor(n / 3) + 0.5) * 72 });
    const lines = computed(() => {
      const out = [];
      for (let i = 1; i < seq.value.length; i++) out.push([pt(seq.value[i - 1]), pt(seq.value[i])]);
      return out;
    });
    return { seq, box, down, move, lines, pt, cur, drawing };
  },
  template: `<div ref="box" class="pattern" :class="{err: error}" @mousedown.prevent="down" @mousemove="move">
    <svg viewBox="0 0 216 216">
      <line v-for="(l, i) in lines" :key="i" :x1="l[0].x" :y1="l[0].y" :x2="l[1].x" :y2="l[1].y" />
      <line v-if="drawing && cur && seq.length" class="live" :x1="pt(seq[seq.length-1]).x" :y1="pt(seq[seq.length-1]).y" :x2="cur.x * 216 / box.offsetWidth" :y2="cur.y * 216 / box.offsetWidth" />
      <g v-for="n in 9" :key="n"><circle :cx="pt(n-1).x" :cy="pt(n-1).y" r="22" class="halo" :class="{on: seq.includes(n-1)}"/><circle :cx="pt(n-1).x" :cy="pt(n-1).y" r="6" class="dot" :class="{on: seq.includes(n-1)}"/></g>
    </svg>
  </div>`,
};

/** A password strength meter (rough, offline). */
export function strength(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  if (/[؀-ۿ]/.test(pw)) pool += 40;
  const bits = pw.length * Math.log2(Math.max(pool, 2));
  return bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
}
export const STRENGTH = ['', 'ضعيفة', 'مقبولة', 'جيدة', 'قوية جداً'];

export const QsStrength = {
  props: { pw: String },
  computed: { s() { return strength(this.pw || ''); }, label() { return STRENGTH[this.s]; } },
  template: `<div class="strength" v-if="pw"><i v-for="n in 4" :key="n" :class="{on: n <= s, ['s' + s]: n <= s}"></i><span>{{ label }}</span></div>`,
};

/** The keyfiles list with add / remove (paths of this PC). */
export const Keyfiles = {
  props: { modelValue: Array },
  emits: ['update:modelValue'],
  setup(props, { emit }) {
    const add = async () => {
      const { pickFiles } = await import('./core.js');
      const got = await pickFiles({ title: 'اختر ملفات المفاتيح' });
      if (got.length) emit('update:modelValue', [...(props.modelValue || []), ...got.filter((p) => !(props.modelValue || []).includes(p))]);
    };
    const remove = (p) => emit('update:modelValue', (props.modelValue || []).filter((x) => x !== p));
    const name = (p) => p.split(/[\\/]/).pop();
    return { add, remove, name };
  },
  template: `<div>
    <button type="button" class="field select" style="width:100%" @click="add"><span class="v" :class="{muted: !(modelValue && modelValue.length)}">{{ modelValue && modelValue.length ? modelValue.length + ' ملف مفاتيح' : 'إضافة…' }}</span><i class="ic i-plus s16"></i></button>
    <div v-if="modelValue && modelValue.length" class="kflist"><span v-for="p in modelValue" :key="p" class="kf" :title="p">{{ name(p) }}<button @click="remove(p)"><i class="ic s14 i-close"></i></button></span></div>
  </div>`,
};

/** One field for a password of letters, digits and symbols: show / hide,
 *  a Caps Lock warning and (optionally) a strength meter. No number pad. */
export const PasswordEntry = {
  props: { modelValue: String, placeholder: String, autofocus: Boolean, disabled: Boolean, error: Boolean, meter: Boolean },
  emits: ['update:modelValue', 'enter'],
  setup(props) {
    const show = ref(false);
    const caps = ref(false);
    const focus = ref(false);
    const el = ref(null);
    const keys = (e) => { if (e.getModifierState) caps.value = e.getModifierState('CapsLock'); };
    onMounted(() => { if (props.autofocus) nextTick(() => el.value && el.value.focus()); });
    const refocus = () => nextTick(() => el.value && el.value.focus());
    return { show, caps, focus, el, keys, refocus };
  },
  template: `<div class="pwentry" :class="{focus, error, disabled}">
    <div class="pwbox">
      <i class="ic i-key"></i>
      <input ref="el" :type="show ? 'text' : 'password'" :value="modelValue" :placeholder="placeholder" :disabled="disabled" dir="ltr"
        spellcheck="false" autocomplete="off" autocapitalize="off" aria-label="كلمة المرور"
        @input="$emit('update:modelValue', $event.target.value)" @keydown="keys" @keyup="keys" @focus="focus = true" @blur="focus = false; caps = false" @keydown.enter="$emit('enter')">
      <button type="button" class="eye" tabindex="-1" :title="show ? 'إخفاء' : 'إظهار'" @mousedown.prevent @click="show = !show; refocus()"><i class="ic" :class="show ? 'i-eyeoff' : 'i-eye'"></i></button>
    </div>
    <div class="pwfoot">
      <qs-strength v-if="meter" :pw="modelValue"></qs-strength>
      <span v-if="caps" class="caps"><i class="ic s14 i-alert"></i>Caps Lock مفعّل</span>
    </div>
  </div>`,
};
