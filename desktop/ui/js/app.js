// The window: title bar, navigation rail, the current screen, dialogs,
// toasts and menus; the app lock, auto-lock and Windows events.

import { createApp, computed, onMounted, ref, watch } from './vendor/vue.esm-browser.prod.js';
import * as C from './core.js';
import { S, invoke, on, appWindow, webview } from './core.js';
import { QsSwitch, SetRow, QsField, QsChips, QsSelect, QsProgress, QsMenu, PinPad, PatternPad, QsStrength, Keyfiles, PasswordEntry, QsPassword } from './ui.js';
import { Splash, Activation, LockSetup, LockScreen, loadFonts } from './screens/boot.js';
import { Home, openPaths } from './screens/home.js';
import { Unlock } from './screens/unlock.js';
import { Vault, vaultChanged } from './screens/vault.js';
import { Viewer } from './screens/viewer.js';
import { DocViewer } from './screens/docviewer.js';
import { JobsPanel } from './screens/jobs.js';
import { NewVolume } from './screens/newvol.js';
import { Drives } from './screens/drives.js';
import { Settings, AttemptsLog, LockSettings, About } from './screens/settings.js';
import { Contacts, Identity, Link } from './screens/contacts.js';
import { Tools, QscEncrypt, QscOpen, Stego, Messages, Bench, BackupView, VaultTools } from './screens/tools.js';
import { Calculator } from './screens/calc.js';
import { Camera } from './screens/camera.js';
import { CardView, ReplyView, QrImg } from './screens/card.js';
import { UnlockAnim } from './screens/unlockanim.js';
import { SecureView } from './screens/secureview.js';
import { InPlace } from './screens/inplace.js';
import { DisguiseView } from './screens/disguise.js';

const VIEWS = { Unlock, Vault, Viewer, DocViewer, NewVolume, AttemptsLog, LockSettings, About, Identity, Link, QscEncrypt, QscOpen, Stego, Messages, Bench, BackupView, VaultTools, Camera, Card: CardView, Reply: ReplyView, InPlace, Disguise: DisguiseView };
const TABS = { home: Home, drives: Drives, contacts: Contacts, tools: Tools, settings: Settings };
const RAIL = [
  ['home', 'vault', 'خزناتي'],
  ['drives', 'drive', 'الأقراص'],
  ['contacts', 'users', 'جهات الاتصال'],
  ['tools', 'tools', 'الأدوات'],
  ['settings', 'sliders', 'الإعدادات'],
];

const TitleBar = {
  setup() {
    const focused = ref(true);
    const maxed = ref(false);
    const w = appWindow();
    onMounted(async () => {
      w.onFocusChanged(({ payload }) => (focused.value = payload));
      // A resizable window: the maximize button follows its state.
      const sync = async () => { try { maxed.value = await w.isMaximized(); } catch { /* older API */ } };
      sync();
      try { w.onResized(sync); } catch { /* older API */ }
    });
    const toggleMax = async () => { try { await w.toggleMaximize(); maxed.value = await w.isMaximized(); } catch { /* not allowed */ } };
    const where = computed(() => {
      const t = C.top();
      if (!t) return '';
      if (t.props && t.props.handle) { const s = C.sessionOf(t.props.handle); return s ? s.title : ''; }
      return t.props && t.props.title ? t.props.title : '';
    });
    const open = computed(() => S.sessions.length);
    const jobs = computed(() => C.runningJobs().length);
    const lockAll = async () => { await C.closeAllSessions(); C.toast('أُقفلت كل الخزنات'); };
    const disguised = computed(() => S.screen === 'calc');
    // Drag to move, double click to maximize or restore.
    return { S, focused, where, open, jobs, lockAll, disguised, maxed, toggleMax,
      min: () => w.minimize(), close: () => w.close(),
      showJobs: () => (S.jobsOpen = !S.jobsOpen),
      drag: (e) => { if (e.buttons !== 1) return; if (e.detail === 2) toggleMax(); else if (e.detail === 1) w.startDragging(); } };
  },
  template: `<div class="titlebar" :class="{blur: !focused}">
    <div class="drag" @mousedown="drag">
      <template v-if="disguised"><i class="ic s18 i-calc" style="color:#F39C33"></i><span class="where" style="color:var(--ivory)">الآلة الحاسبة</span></template>
      <template v-else>
        <img class="mark" src="img/vd/qs_emblem.svg" alt="">
        <img class="word" src="img/vd/qs_wordmark.svg" alt="QsCrypt">
        <span class="ver">النسخة الأولى</span>
        <span v-if="S.profile === 'decoy' && false"></span>
        <template v-if="where"><span class="sep"></span><span class="where">{{ where }}</span></template>
        <span v-if="S.info && S.info.elevated" class="tag outline" style="margin-inline-start:6px" title="يعمل كمدير">مدير</span>
      </template>
    </div>
    <div class="acts" v-if="S.screen === 'main'">
      <button v-if="jobs" class="act" @click="showJobs"><i class="ic s14 i-archive"></i>{{ jobs === 1 ? 'عملية واحدة' : jobs === 2 ? 'عمليتان' : jobs + ' عمليات' }}</button>
      <button v-else-if="S.jobs.length" class="act" @click="showJobs" title="العمليات"><i class="ic s14 i-history"></i></button>
      <button v-if="open" class="act lockall" @click="lockAll" title="أقفل كل الخزنات المفتوحة"><i class="ic s14 i-lock"></i>أقفل الكل<span class="count">{{ open }}</span></button>
    </div>
    <div class="ctl">
      <button title="تصغير" @click="min"><svg viewBox="0 0 10 10"><path d="M1 5h8"/></svg></button>
      <button :title="maxed ? 'استعادة' : 'تكبير'" @click="toggleMax"><svg viewBox="0 0 10 10"><path v-if="!maxed" d="M1.5 1.5h7v7h-7z"/><path v-else d="M3 1.5h5.5V7M1.5 3h5.5v5.5H1.5z"/></svg></button>
      <button class="x" title="إغلاق" @click="close"><svg viewBox="0 0 10 10"><path d="M2 2l6 6M8 2l-6 6"/></svg></button>
    </div>
  </div>`,
};

const Dialogs = {
  setup() {
    const values = ref({});
    const err = ref('');
    const press = (d, b) => {
      if (d.input && b.value === 'ok') {
        const v = values.value[d.id] ?? d.input.value ?? '';
        if (d.input.validate) { const m = d.input.validate(v); if (m) { err.value = m; return; } }
        err.value = '';
        C.closeDialog(d, v);
        return;
      }
      err.value = '';
      C.closeDialog(d, b.value);
    };
    const esc = (d) => { const c = d.buttons.find((b) => b.value === false || b.value === null); if (d.dismissable !== false) C.closeDialog(d, c ? c.value : null); };
    return { S, values, press, esc, err };
  },
  template: `<div v-for="d in S.dialogs" :key="d.id" class="scrim" @mousedown.self="esc(d)" @keydown.esc="esc(d)">
    <div class="dialog" :class="d.wide ? 'wide' : ''" role="dialog">
      <div style="display:flex;gap:12px;align-items:flex-start">
        <div v-if="d.icon" class="tile" :class="d.tone || ''"><i class="ic" :class="'i-' + d.icon"></i></div>
        <div style="flex:1;min-width:0"><h2>{{ d.title }}</h2><div v-if="d.text" class="t-body muted" style="white-space:pre-line">{{ d.text }}</div></div>
      </div>
      <div v-if="d.input" style="margin-top:12px">
        <label v-if="d.input.label" class="lbl">{{ d.input.label }}</label>
        <qs-field :model-value="values[d.id] ?? d.input.value" @update:model-value="values[d.id] = $event" :password="d.input.password" :placeholder="d.input.placeholder" autofocus @enter="press(d, {value: 'ok'})"></qs-field>
        <div v-if="err" class="t-small coral" style="margin-top:6px">{{ err }}</div>
      </div>
      <div v-if="d.html" class="dlg-body" v-html="d.html"></div>
      <div class="acts" :style="d.vertical ? 'flex-direction:column;align-items:stretch' : ''">
        <button v-for="(b, i) in d.buttons" :key="i" class="btn" :class="[b.kind || 'secondary', d.vertical ? '' : 'sm']" :style="d.vertical ? '' : 'min-width:92px'" @click="press(d, b)"><i v-if="b.icon" class="ic" :class="'i-' + b.icon"></i>{{ b.label }}</button>
      </div>
    </div>
  </div>`,
};

const Toasts = {
  setup: () => ({ S }),
  template: `<div class="toasts"><div v-for="t in S.toasts" :key="t.id" class="toast" :class="t.kind"><i class="ic s16" :class="t.kind === 'error' ? 'i-alert' : t.kind === 'ok' ? 'i-check' : 'i-info'"></i><span>{{ t.text }}</span></div></div>`,
};

const Root = {
  components: { TitleBar, Dialogs, Toasts, QsMenu, JobsPanel, Splash, Activation, LockSetup, LockScreen, Calculator, UnlockAnim, SecureView },
  setup() {
    const current = computed(() => {
      const t = C.top();
      if (t && VIEWS[t.name]) return { comp: VIEWS[t.name], props: t.props, key: t.key };
      return { comp: TABS[S.tab] || Home, props: {}, key: 'tab-' + S.tab };
    });
    const goTab = (k) => C.tab(k);
    return { S, current, RAIL, goTab, lockNow };
  },
  template: `<div class="win" :class="{dropping: S.dragging, decoy: S.profile === 'decoy'}" @contextmenu.prevent>
    <title-bar></title-bar>
    <div v-if="S.screen === 'main'" class="body">
      <nav class="rail">
        <button v-for="r in RAIL" :key="r[0]" class="tab" :class="{on: S.tab === r[0] && !S.stack.length || S.tab === r[0] && S.stack.length && S.stack[S.stack.length-1].name !== 'x'}" @click="goTab(r[0])"><i class="ic" :class="'i-' + r[1]"></i>{{ r[2] }}</button>
        <div class="grow"></div>
        <button v-if="S.global.secretKind && S.global.secretKind !== 'none'" class="tab lock" title="أقفل التطبيق (Ctrl+L)" @click="lockNow()"><i class="ic i-lock"></i>أقفل</button>
      </nav>
      <main class="main"><component :is="current.comp" v-bind="current.props" :key="current.key"></component></main>
      <jobs-panel v-if="S.jobsOpen"></jobs-panel>
    </div>
    <splash v-else-if="S.screen === 'splash'"></splash>
    <activation v-else-if="S.screen === 'activation'"></activation>
    <lock-setup v-else-if="S.screen === 'locksetup'"></lock-setup>
    <lock-screen v-else-if="S.screen === 'lock'"></lock-screen>
    <calculator v-else-if="S.screen === 'calc'"></calculator>
    <div v-else class="boot"></div>
    <div v-if="S.dragging && S.screen === 'main'" class="dropzone"><div><i class="ic i-download"></i><span>{{ S.dropLabel || 'أفلت الملفات هنا' }}</span></div></div>
    <secure-view v-if="S.secureView"></secure-view>
    <unlock-anim v-if="S.unlockAnim"></unlock-anim>
    <toasts></toasts>
    <dialogs></dialogs>
    <qs-menu></qs-menu>
  </div>`,
};

// ------------------------------------------------------------------ the app lock

let lastActivity = Date.now();
const touch = () => (lastActivity = Date.now());
['mousedown', 'keydown', 'wheel', 'mousemove'].forEach((e) => window.addEventListener(e, touch, { passive: true }));

export async function lockNow(reason = '') {
  if (!S.global.secretKind || S.global.secretKind === 'none') {
    if (reason === 'windows' && S.global.closeVaultsOnLock) await C.closeAllSessions();
    return;
  }
  if (S.screen === 'lock' || S.screen === 'locksetup') return;
  if (S.global.closeVaultsOnLock) {
    for (const j of C.runningJobs()) await C.cancelJob(j);
    await C.closeAllSessions();
  }
  S.stack = [];
  S.dialogs.splice(0);
  S.menu = null;
  S.jobsOpen = false;
  S.screen = S.global.disguised ? 'calc' : 'lock';
}

/** After the code (or the calculator's code) is accepted. */
export async function enterApp(profile = 'main') {
  if (profile !== S.profile) {
    await C.closeAllSessions();
    await C.loadProfile(profile);
  }
  S.screen = 'main';
  touch();
  if (S.pendingPaths && S.pendingPaths.length) { const p = S.pendingPaths; S.pendingPaths = []; openPaths(p); }
}

setInterval(async () => {
  if (S.screen !== 'main') return;
  const g = S.global;
  if (g.secretKind && g.secretKind !== 'none' && g.autoLockMs > 0 && Date.now() - lastActivity > g.autoLockMs && !C.runningJobs().length) lockNow('idle');
  if (g.idleCloseMinutes > 0 && S.sessions.length) {
    const idle = await invoke('idle_ms');
    if (idle > g.idleCloseMinutes * 60_000 && !C.runningJobs().length) { await C.closeAllSessions(); C.toast('أُقفلت الخزنات لعدم الاستخدام'); }
  }
}, 10_000);

// ------------------------------------------------------------------ start

async function boot() {
  try {
    S.info = await invoke('app_info');
    // For files bound to this device (a hash of Windows' id, never the id).
    invoke('device_id').then((v) => { S.deviceId = v || ''; }).catch(() => { S.deviceId = ''; });
  } catch (e) {
    document.body.textContent = 'QsCrypt: ' + e;
    return;
  }
  await C.loadGlobal();
  await C.loadProfile('main');
  S.pendingPaths = S.info.launch || [];
  try { await invoke('set_protected', { on: !!S.global.protectScreen }); } catch { /* old Windows */ }
  if (S.global.uiZoom && S.global.uiZoom !== 1) { try { await invoke('set_ui_zoom', { zoom: S.global.uiZoom }); } catch { /* older build */ } }
  if (S.global.disguised) await invoke('set_disguise', { on: true });
  if (S.info.fonts) await loadFonts();

  const app = createApp(Root);
  for (const [k, v] of Object.entries({ QsSwitch, SetRow, QsField, QsChips, QsSelect, QsProgress, PinPad, PatternPad, QsStrength, Keyfiles, QrImg, PasswordEntry, QsPassword })) app.component(k, v);
  app.config.errorHandler = (err) => { console.error(err); C.fail('خطأ في الواجهة: ' + (err && err.message ? err.message : err)); };
  app.mount('#app');
  if (window.__PREVIEW_FONTS !== undefined) window.__qs = { S, C };

  // First screen: the splash once per run (skippable), then activation,
  // the first lock code, or the lock.
  if (S.global.disguised) S.screen = 'calc';
  else S.screen = 'splash';
  requestAnimationFrame(() => invoke('app_ready'));
}

/** Where the splash goes when it ends. */
export function afterSplash() {
  if (!S.info.fonts) { S.screen = 'activation'; return; }
  afterActivation();
}
export function afterActivation() {
  const k = S.global.secretKind;
  if (!k) S.screen = 'locksetup';
  else if (k === 'none') enterApp('main');
  else S.screen = 'lock';
}

// ------------------------------------------------------------------ Windows events

on('qs-session', (p) => { if (p.locked && S.global.lockOnWindowsLock) lockNow('windows'); });
on('qs-locked-all', async () => { S.sessions.splice(0); S.stack = S.stack.filter((v) => !(v.props && v.props.handle)); C.toast('أُقفلت كل الخزنات'); });
on('qs-open-paths', (paths) => { if (S.screen === 'main') openPaths(paths); else S.pendingPaths = (S.pendingPaths || []).concat(paths); });
const busyTimers = new Map();
on('qs-mount', (p) => {
  if (p.kind === 'write_failed') {
    const [handle, path, code] = p.detail.split('|');
    C.fail(`تعذّر حفظ «${C.baseName(path)}» داخل الخزنة: ${C.errorText(code)}`);
    void handle;
  } else if (p.kind === 'busy') {
    // The drive waited for the vault while the app works on it. Repeated
    // every second while it lasts; the mark goes 2.5 s after the last one.
    const s = C.sessionOf(Number(p.detail));
    if (s) {
      s.mountBusy = true;
      clearTimeout(busyTimers.get(s.handle));
      busyTimers.set(s.handle, setTimeout(() => { s.mountBusy = false; busyTimers.delete(s.handle); }, 2500));
    }
  } else if (p.kind === 'changed') {
    // Changed through the drive (Explorer, any program): the vault's lists follow, ~3 times a second at most.
    const h = Number(p.detail);
    if (!changeTimers.has(h)) changeTimers.set(h, setTimeout(() => { changeTimers.delete(h); vaultChanged(h); const s = C.sessionOf(h); if (s) C.refreshInfo(s); }, 300));
  } else if (p.kind === 'saving') {
    // Files closed on the drive, still going into the vault in the background.
    const [h, n] = p.detail.split('|').map(Number);
    const s = C.sessionOf(h);
    if (s) s.mountSaving = n;
  } else if (p.kind === 'slow_mount') {
    const [, ms, ver] = p.detail.split('|').map(Number);
    const old = ver && ver < 231;
    C.toast(`استغرق التركيب ${Math.round(ms / 1000)} ثانية` + (old ? `. نسخة Dokany عندك قديمة (${Math.floor(ver / 100)}.${Math.floor(ver / 10) % 10}.${ver % 10}): ثبّت DokanSetup.exe الموجود بجانب QsCrypt لتسريعه.` : '. السبب غالباً برنامج آخر يتأخر في الرد على إشعار القرص الجديد.'), old ? 'error' : '');
  } else if (p.kind === 'unmounted') {
    const s = C.sessionOf(Number(p.detail));
    if (s) { s.mount = null; s.mountSaving = 0; C.toast(`فُصل قرص «${s.title}»`); }
  }
});
const changeTimers = new Map();
on('qs-close-requested', async () => {
  const busy = S.sessions.length || C.runningJobs().length;
  if (!busy) { invoke('app_quit'); return; }
  const n = S.sessions.length;
  const v = await C.dialog({
    title: 'إغلاق QsCrypt؟', icon: 'lock',
    text: (n ? `${C.count(n, ['خزنة واحدة مفتوحة', 'خزنتان مفتوحتان', 'خزنات مفتوحة', 'خزنة مفتوحة'])}` : '') + (C.runningJobs().length ? (n ? ' وعمليات جارية.' : 'عمليات جارية.') : '.') + '\nالخروج يُقفل كل شيء. ويمكن إبقاء البرنامج في شريط المهام بجانب الساعة.',
    vertical: true,
    buttons: [{ label: 'أقفل الكل واخرج', value: 'quit', kind: 'primary', icon: 'lock' }, { label: 'أبقِه في شريط المهام', value: 'hide', kind: 'secondary', icon: 'window' }, { label: 'إلغاء', value: null, kind: 'ghost' }],
  });
  if (v === 'quit') invoke('app_quit');
  else if (v === 'hide') invoke('app_hide');
});

// Files dragged onto the window.
webview().onDragDropEvent((e) => {
  const p = e.payload;
  if (S.screen !== 'main') { S.dragging = false; return; }
  if (p.type === 'enter' || p.type === 'over') S.dragging = true;
  else if (p.type === 'leave') S.dragging = false;
  else if (p.type === 'drop') {
    S.dragging = false;
    if (!p.paths || !p.paths.length) return;
    if (S.dropTarget) S.dropTarget(p.paths);
    else openPaths(p.paths);
  }
});

window.addEventListener('keydown', (e) => {
  if (e.ctrlKey && (e.key === 'l' || e.key === 'L')) { e.preventDefault(); lockNow('key'); }
  // The size of the interface: Ctrl + / Ctrl - / Ctrl 0.
  else if (e.ctrlKey && (e.key === '=' || e.key === '+')) { e.preventDefault(); C.setUiZoom((S.global.uiZoom || 1) + 0.1).then((v) => C.toast(`حجم الواجهة ${Math.round(v * 100)}%`)); }
  else if (e.ctrlKey && e.key === '-') { e.preventDefault(); C.setUiZoom((S.global.uiZoom || 1) - 0.1).then((v) => C.toast(`حجم الواجهة ${Math.round(v * 100)}%`)); }
  else if (e.ctrlKey && e.key === '0') { e.preventDefault(); C.setUiZoom(1).then(() => C.toast('حجم الواجهة 100%')); }
  else if (e.key === 'Escape') {
    if (S.menu) S.menu = null;
    else if (S.dialogs.length) { const d = S.dialogs[S.dialogs.length - 1]; if (d.dismissable !== false) C.closeDialog(d, null); }
    else if (S.jobsOpen) S.jobsOpen = false;
  } else if (e.key === 'F5' || (e.ctrlKey && e.key === 'r')) e.preventDefault();
});

boot();
