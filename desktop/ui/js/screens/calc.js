// The calculator disguise: a working calculator. Typing the app code and
// "=" opens QsCrypt (the duress code opens the empty profile).

import { ref, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S } from '../core.js';
import { enterApp } from '../app.js';

const OPS = { '+': (a, b) => a + b, '−': (a, b) => a - b, '×': (a, b) => a * b, '÷': (a, b) => a / b };

function calculate(expr) {
  // Numbers and operators, left to right with × ÷ first.
  const toks = expr.match(/(\d+\.?\d*|\.\d+|[+−×÷%])/g);
  if (!toks) return null;
  const nums = [], ops = [];
  let neg = false;
  for (const t of toks) {
    if (t === '%') { if (nums.length) nums[nums.length - 1] /= 100; continue; }
    if (OPS[t]) { if (nums.length === ops.length) { if (t === '−') neg = true; continue; } ops.push(t); continue; }
    nums.push(Number(t) * (neg ? -1 : 1)); neg = false;
  }
  if (!nums.length || nums.length === ops.length) return null;
  for (let i = 0; i < ops.length; i++) if (ops[i] === '×' || ops[i] === '÷') { nums.splice(i, 2, OPS[ops[i]](nums[i], nums[i + 1])); ops.splice(i, 1); i--; }
  let v = nums[0];
  for (let i = 0; i < ops.length; i++) v = OPS[ops[i]](v, nums[i + 1]);
  if (!isFinite(v)) return 'خطأ';
  return String(Math.round(v * 1e10) / 1e10);
}

export const Calculator = {
  setup() {
    const expr = ref('');
    const shown = ref(null);
    const checking = ref(false);
    const press = async (k) => {
      if (checking.value) return;
      if (k === 'C') { expr.value = ''; shown.value = null; return; }
      if (k === '⌫') { expr.value = (shown.value && shown.value !== 'خطأ' ? shown.value : expr.value).slice(0, -1); shown.value = null; return; }
      if (k === '=') {
        const code = expr.value;
        if (/^\d{6,}$/.test(code) && (S.global.lockUntil || 0) <= Date.now() && (S.global.secretKind === 'pin' || (S.global.secretKind === 'password' && S.global.secretDigits))) {
          checking.value = true;
          const which = await C.whichCode(code);
          checking.value = false;
          if (which) {
            S.global.failCount = 0; S.global.lockUntil = 0; C.saveGlobal();
            expr.value = ''; shown.value = null;
            await enterApp(which === 'duress' ? 'decoy' : 'main');
            return;
          }
          S.global.failCount = (S.global.failCount || 0) + 1;
          const d = C.lockDelay(S.global.failCount);
          if (d) S.global.lockUntil = Date.now() + d * 1000;
          C.saveGlobal();
          C.logAttempt('calc');
          shown.value = code;
          return;
        }
        shown.value = calculate(expr.value) ?? (expr.value ? 'خطأ' : null);
        return;
      }
      if (OPS[k]) { const base = shown.value && shown.value !== 'خطأ' ? shown.value : expr.value; expr.value = base + k; shown.value = null; return; }
      if (shown.value !== null) { expr.value = ''; shown.value = null; }
      expr.value += k;
    };
    const key = (e) => {
      const map = { '*': '×', x: '×', '/': '÷', '-': '−', '+': '+', Enter: '=', '=': '=', Backspace: '⌫', Escape: 'C', Delete: 'C', '%': '%', '.': '.' };
      if (/^[0-9]$/.test(e.key)) press(e.key);
      else if (map[e.key]) { e.preventDefault(); press(map[e.key]); }
    };
    onMounted(() => window.addEventListener('keydown', key));
    onBeforeUnmount(() => window.removeEventListener('keydown', key));
    const keys = [['C', '⌫', '%', '÷'], ['7', '8', '9', '×'], ['4', '5', '6', '−'], ['1', '2', '3', '+'], ['00', '0', '.', '=']];
    return { expr, shown, press, keys, checking };
  },
  template: `<div class="calc">
    <div class="screen"><div class="expr ltr">{{ shown !== null ? expr : '' }}</div><div class="val ltr">{{ shown !== null ? shown : (expr || '0') }}</div></div>
    <div class="keys"><template v-for="row in keys"><button v-for="k in row" :key="k" :class="{op: '÷×−+='.includes(k) && k.length === 1, fn: 'C⌫%'.includes(k) && k.length === 1, eq: k === '='}" @click="press(k)">{{ k }}</button></template></div>
  </div>`,
};
