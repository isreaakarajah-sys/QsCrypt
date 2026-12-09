// Opening the app after the right password: the emblem turns like the dial
// of a safe (right, left, right) with gears turning around it, a faint click
// and a small jolt at each stop (stronger at the last), then it opens onto
// the app. Under 1.5 s; can be turned off in Settings.

import { onMounted, ref } from '../vendor/vue.esm-browser.prod.js';
import { S } from '../core.js';

let finish = null;

/** Plays the animation (if enabled); resolves when it is over. */
export function playUnlock() {
  if (S.global.unlockAnimation === false) return Promise.resolve();
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return Promise.resolve();
  return new Promise((resolve) => {
    finish = () => { S.unlockAnim = false; finish = null; resolve(); };
    S.unlockAnim = true;
  });
}

/** A gear outline: `teeth` teeth between radii r (root) and R (tip). */
function gearPath(teeth, r, R, hole) {
  const pts = [], step = (Math.PI * 2) / teeth;
  for (let i = 0; i < teeth; i++) {
    const a = i * step;
    for (const [f, rad] of [[0, r], [0.18, R], [0.5, R], [0.68, r]]) {
      const t = a + f * step;
      pts.push(`${(Math.cos(t) * rad).toFixed(2)},${(Math.sin(t) * rad).toFixed(2)}`);
    }
  }
  return `M${pts.join('L')}Z M${hole},0 A${hole},${hole} 0 1 0 ${-hole},0 A${hole},${hole} 0 1 0 ${hole},0Z`;
}

/** A faint mechanical click, made on the spot (no sound files). */
function clicker() {
  let ctx = null;
  try { ctx = new (window.AudioContext || window.webkitAudioContext)(); } catch { return () => {}; }
  return (strong) => {
    try {
      const t = ctx.currentTime, len = 0.035;
      const buf = ctx.createBuffer(1, Math.ceil(ctx.sampleRate * len), ctx.sampleRate);
      const d = buf.getChannelData(0);
      for (let i = 0; i < d.length; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / d.length, 6);
      const src = ctx.createBufferSource();
      src.buffer = buf;
      const bp = ctx.createBiquadFilter();
      bp.type = 'bandpass'; bp.frequency.value = strong ? 1800 : 2600; bp.Q.value = 4;
      const g = ctx.createGain();
      g.gain.setValueAtTime(strong ? 0.22 : 0.12, t);
      src.connect(bp).connect(g).connect(ctx.destination);
      src.start(t);
      if (strong) {
        // A low "thunk" under the last click: the bolt.
        const o = ctx.createOscillator(), og = ctx.createGain();
        o.frequency.setValueAtTime(140, t); o.frequency.exponentialRampToValueAtTime(60, t + 0.12);
        og.gain.setValueAtTime(0.18, t); og.gain.exponentialRampToValueAtTime(0.001, t + 0.14);
        o.connect(og).connect(ctx.destination); o.start(t); o.stop(t + 0.15);
      }
    } catch { /* no sound: fine */ }
  };
}

export const UnlockAnim = {
  setup() {
    const root = ref(null), dial = ref(null), g1 = ref(null), g2 = ref(null), g3 = ref(null), shell = ref(null), left = ref(null), right = ref(null);
    const big = gearPath(14, 40, 48, 14), mid = gearPath(10, 24, 31, 9), small = gearPath(8, 16, 22, 6);
    onMounted(() => {
      const click = clicker();
      const ease = 'cubic-bezier(.55,0,.25,1)';
      // The dial: right, left, right. Stops at 300, 650 and 950 ms.
      const turn = dial.value.animate([
        { transform: 'rotate(0deg)', offset: 0 },
        { transform: 'rotate(80deg)', offset: 300 / 950 },
        { transform: 'rotate(-40deg)', offset: 650 / 950 },
        { transform: 'rotate(30deg)', offset: 1 },
      ], { duration: 950, easing: ease, fill: 'forwards' });
      // Gears follow the dial (meshing: opposite ways, faster when smaller).
      const gear = (el, k) => el.animate([
        { transform: 'rotate(0deg)' }, { transform: `rotate(${80 * k}deg)`, offset: 300 / 950 },
        { transform: `rotate(${-40 * k}deg)`, offset: 650 / 950 }, { transform: `rotate(${30 * k}deg)` },
      ], { duration: 950, easing: ease, fill: 'forwards' });
      gear(g1.value, -0.75); gear(g2.value, 1.6); gear(g3.value, -2.2);
      const jolt = (px) => shell.value.animate([
        { transform: 'translate(0,0)' }, { transform: `translate(${px}px, ${-px / 2}px)` },
        { transform: `translate(${-px * 0.6}px, ${px / 3}px)` }, { transform: 'translate(0,0)' },
      ], { duration: 140, easing: 'ease-out' });
      const at = (ms, f) => setTimeout(f, ms);
      at(300, () => { click(false); jolt(2); });
      at(650, () => { click(false); jolt(2); });
      at(950, () => { click(true); jolt(5); });
      // Then it opens: the two halves part, the light comes through, the veil goes.
      at(1000, () => {
        left.value.animate([{ transform: 'translateX(0)' }, { transform: 'translateX(-46px) rotate(-8deg)', opacity: 0 }], { duration: 380, easing: 'cubic-bezier(.4,0,.2,1)', fill: 'forwards' });
        right.value.animate([{ transform: 'translateX(0)' }, { transform: 'translateX(46px) rotate(8deg)', opacity: 0 }], { duration: 380, easing: 'cubic-bezier(.4,0,.2,1)', fill: 'forwards' });
        for (const g of [g1, g2, g3]) g.value.parentNode.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 300, fill: 'forwards' });
        root.value.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 360, delay: 60, easing: 'ease-in', fill: 'forwards' });
      });
      at(1440, () => finish && finish());
      void turn;
    });
    return { root, dial, g1, g2, g3, shell, left, right, big, mid, small };
  },
  template: `<div class="unlockanim" ref="root">
    <div class="ua-shell" ref="shell">
      <svg class="ua-gears" viewBox="-130 -130 260 260" aria-hidden="true">
        <g transform="translate(-74,-52)"><path ref="g1" class="ua-g" :d="big" fill-rule="evenodd"></path></g>
        <g transform="translate(82,-30)"><path ref="g2" class="ua-g" :d="mid" fill-rule="evenodd"></path></g>
        <g transform="translate(40,78)"><path ref="g3" class="ua-g" :d="small" fill-rule="evenodd"></path></g>
      </svg>
      <div class="ua-ring"></div>
      <div class="ua-dial" ref="dial">
        <div class="ua-half l" ref="left"><img src="img/vd/qs_emblem.svg" alt=""></div>
        <div class="ua-half r" ref="right"><img src="img/vd/qs_emblem.svg" alt=""></div>
        <i class="ua-mark"></i>
      </div>
    </div>
  </div>`,
};
