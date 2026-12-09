// خزناتي: open vaults, known containers, opening files given to QsCrypt.

import { ref, computed } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { openMenu } from '../ui.js';
import { changeExtension, carryIn, takeOut, carrierOf } from './disguise.js';

const FORMAT_TAG = { VeraCrypt: 'VeraCrypt', TrueCrypt: 'TrueCrypt', BitLocker: 'BitLocker', QsCrypt: 'QsCrypt', Plain: 'بدون تشفير' };

/** Files given to QsCrypt (command line, second instance, dropped on the window). */
export async function openPaths(paths) {
  const files = [];
  for (const p of paths) {
    const st = await invoke('fs_stat', { path: p });
    if (!st.exists) continue;
    if (st.dir) { files.push({ p, dir: true }); continue; }
    files.push({ p, dir: false, size: st.size });
  }
  if (!files.length) return;
  const single = files.length === 1 && !files[0].dir ? files[0] : null;
  if (single) {
    const e = C.ext(single.p);
    if (e === 'qsc') { C.go('QscOpen', { path: single.p, title: C.baseName(single.p) }); return; }
    let kind = '';
    try { kind = C.parseJson(await invoke('engine_sniff', { path: single.p })).kind; } catch { /* unreadable */ }
    if (kind === 'qscrypt') { C.go('QscOpen', { path: single.p, title: C.baseName(single.p) }); return; }
    if (kind === 'carrier') { const carrier = await carrierOf(single.p); C.go('Unlock', { path: single.p, title: C.baseName(single.p), carrier }); return; }
    if (C.CONTAINERS.includes(e) || kind === 'container' || kind === 'bitlocker' || (kind === 'volume' && !['jpg', 'jpeg', 'png', 'mp4', 'pdf', 'docx', 'zip', 'mp3', 'txt'].includes(e))) {
      C.go('Unlock', { path: single.p, title: C.baseName(single.p) });
      return;
    }
  }
  // Ordinary files: into an open vault, or encrypted as .qsc files.
  const open = S.sessions.filter((s) => !s.info.readOnly);
  const buttons = open.slice(0, 4).map((s) => ({ label: `أضفها إلى «${s.title}»`, value: 'v' + s.handle, kind: 'secondary', icon: 'vault' }));
  buttons.push({ label: 'شفّرها كملفات QsCrypt (.qsc)', value: 'qsc', kind: 'primary', icon: 'shield' });
  buttons.push({ label: 'إلغاء', value: null, kind: 'ghost' });
  const v = await C.dialog({ title: files.length === 1 ? `«${C.baseName(files[0].p)}»` : C.count(files.length, ['عنصر واحد', 'عنصران', 'عناصر', 'عنصراً']), text: 'ماذا تريد أن تفعل بها؟', icon: 'file', vertical: true, buttons });
  if (!v) return;
  if (v === 'qsc') { C.go('QscEncrypt', { paths: files.map((f) => f.p), title: 'ملف مشفّر جديد' }); return; }
  const s = C.sessionOf(Number(v.slice(1)));
  if (s) { const { importInto } = await import('./vault.js'); importInto(s, '/', files.map((f) => f.p)); C.go('Vault', { handle: s.handle, path: '/' }); }
}

export async function pickAndOpen() {
  const got = await C.pickFiles({ multiple: false, title: 'اختر حاوية', filters: [{ name: 'الحاويات المشفّرة', extensions: ['hc', 'tc', 'vc', 'qsv', 'vhd', 'vhdx', 'bek', 'img', 'bin', 'dat'] }, { name: 'كل الملفات', extensions: ['*'] }] });
  if (got.length) C.go('Unlock', { path: got[0], title: C.baseName(got[0]) });
}

export function usagePct(info) {
  if (!info || !info.total) return 0;
  return Math.round(((info.total - info.free) / info.total) * 100);
}

export const Home = {
  setup() {
    const q = ref('');
    const open = computed(() => S.sessions);
    const openKeys = computed(() => new Set(S.sessions.map((s) => s.key)));
    const list = computed(() => {
      const t = q.value.trim().toLowerCase();
      return S.containers.filter((c) => !t || c.name.toLowerCase().includes(t) || (c.path || '').toLowerCase().includes(t));
    });
    const openOne = (c) => {
      const s = S.sessions.find((x) => x.key === c.key);
      if (s) { C.go('Vault', { handle: s.handle, path: '/' }); return; }
      if (c.kind === 'usb') { C.tab('drives'); C.toast('افتح الفلاشة من «الأقراص» ثم القسم المشفّر'); return; }
      // A container carried inside another file opens in place.
      carrierOf(c.path).then((carrier) => C.go('Unlock', { path: c.path, title: c.name, carrier }));
    };
    const where = (c) => {
      if (c.kind === 'usb') return c.where || 'قرص USB';
      return C.dirName(c.path);
    };
    const rowMenu = (ev, c) => openMenu(ev, [
      { label: openKeys.value.has(c.key) ? 'تصفّح' : 'فتح', icon: 'unlock', action: () => openOne(c) },
      c.path && { label: 'إظهار في المستكشف', icon: 'folder', action: () => invoke('reveal', { path: c.path }).catch(() => C.fail('الملف غير موجود في مكانه')) },
      c.path && { label: 'نسخ المسار', icon: 'copy', action: () => C.copyText(c.path) },
      c.path && { label: 'تغيير الامتداد…', icon: 'mask', action: () => changeExtension(c) },
      c.path && !c.carrier && { label: 'تمويه داخل فيديو أو صورة أو PDF…', icon: 'mask', action: () => carryIn(c) },
      c.path && c.carrier && { label: 'إخراج الحاوية من الملف…', icon: 'export', action: () => takeOut(c) },
      S.favorites[c.key] && S.favorites[c.key].hello && { label: 'إلغاء الفتح بـ Windows Hello', icon: 'finger', action: () => { delete S.favorites[c.key]; C.saveProfile(); C.toast('لن تُفتح بـ Windows Hello بعد الآن'); } },
      { sep: true },
      { label: 'إزالة من القائمة', icon: 'close', action: async () => { if (await C.ask('إزالة من القائمة؟', `تُزال «${c.name}» من القائمة فقط. الحاوية نفسها لا تُحذف.`, 'إزالة')) C.forgetContainer(c.key); } },
    ]);
    const cardMenu = (ev, s) => openMenu(ev, [
      { label: 'تصفّح', icon: 'folder', action: () => C.go('Vault', { handle: s.handle, path: '/' }) },
      { label: s.mount ? `فتح القرص ${s.mount}` : 'ركّب كقرص', icon: 'hdd', action: async () => { const { mountSession } = await import('./vault.js'); mountSession(s); } },
      { label: 'أدوات الحاوية', icon: 'tools', action: () => C.go('VaultTools', { handle: s.handle, title: s.title }) },
      { sep: true },
      { label: 'أقفل الخزنة', icon: 'lock', action: () => C.closeSession(s) },
    ]);
    const meta = (s) => {
      const i = s.info || {};
      const used = (i.total || 0) - (i.free || 0);
      return `${C.size(used)} من ${C.size(i.total || 0)} · مفتوحة ${C.ago(s.opened)}`;
    };
    return { S, q, open, list, openOne, where, rowMenu, cardMenu, meta, usagePct, pickAndOpen, openKeys, FORMAT_TAG, C,
      newVol: () => C.go('NewVolume', { title: 'تشفير جديد' }) };
  },
  template: `<div class="scroll">
    <div class="head">
      <div class="grow"><h1>خزناتي</h1><div v-if="S.profile === 'decoy'" class="sub"></div></div>
      <qs-field v-if="S.containers.length > 3" v-model="q" icon="search" placeholder="ابحث في الخزنات" style="width:230px;height:36px"></qs-field>
    </div>

    <template v-if="open.length">
      <div class="section"><span class="t">مفتوحة الآن</span><button class="pill" @click="C.closeAllSessions().then(() => C.toast('أُقفلت كل الخزنات'))"><i class="ic i-lock"></i>أقفل الكل</button></div>
      <div class="vgrid">
        <div v-for="s in open" :key="s.handle" class="card glow vcard click" @click="C.go('Vault', {handle: s.handle, path: '/'})" @contextmenu.prevent="cardMenu($event, s)">
          <div class="top">
            <div class="tile"><i class="ic" :class="s.usb ? 'i-usb' : s.info.format === 'QsCrypt' ? 'i-shield' : 'i-vault'"></i></div>
            <div style="flex:1;min-width:0">
              <div class="nm">{{ s.title }}</div>
              <div class="tags">
                <span class="tag neutral">{{ FORMAT_TAG[s.info.format] || s.info.format }}</span>
                <span v-if="s.info.ea" class="tag neutral">{{ s.info.ea }}</span>
                <span v-if="s.info.hidden" class="tag mint">مخفية</span>
                <span v-if="s.info.readOnly" class="tag outline">للقراءة فقط</span>
                <span v-if="s.mount" class="tag brass">{{ s.mount }}</span>
              </div>
            </div>
            <button class="iconbtn" title="خيارات" @click.stop="cardMenu($event, s)"><i class="ic i-more"></i></button>
          </div>
          <div class="usage"><i :style="{width: usagePct(s.info) + '%'}"></i></div>
          <div class="meta"><span class="t-small">{{ meta(s) }}</span><button class="btn secondary sm" @click.stop="C.closeSession(s)"><i class="ic i-lock"></i>أقفل الخزنة</button></div>
        </div>
      </div>
    </template>

    <template v-if="S.containers.length">
      <div class="section"><span class="t">كل الخزنات</span><span class="n">{{ S.containers.length }}</span></div>
      <div class="rows">
        <div v-for="c in list" :key="c.key" class="vrow row click" @click="openOne(c)" @contextmenu.prevent="rowMenu($event, c)">
          <div class="tile" :class="openKeys.has(c.key) ? '' : 'muted'"><i class="ic" :class="c.kind === 'usb' ? 'i-usb' : c.format === 'QsCrypt' ? 'i-shield' : 'i-archive'"></i></div>
          <div class="tx"><div class="nm">{{ c.name }}</div><div class="t-small"><span class="ltr">{{ where(c) }}</span><template v-if="c.format"> · {{ FORMAT_TAG[c.format] || c.format }}</template><template v-if="c.size"> · <span v-html="C.size(c.size)"></span></template> · {{ C.ago(c.opened || c.added) }}</div></div>
          <span v-if="openKeys.has(c.key)" class="tag mint">مفتوحة</span>
          <i v-if="S.favorites[c.key] && S.favorites[c.key].hello" class="ic s18 i-finger brass" title="تُفتح بـ Windows Hello"></i>
          <button class="iconbtn" @click.stop="rowMenu($event, c)"><i class="ic i-more"></i></button>
        </div>
        <div v-if="!list.length" class="row"><div class="tx t-small">لا نتائج لـ «{{ q }}»</div></div>
      </div>
    </template>

    <div v-if="!S.containers.length && !open.length" class="empty" style="padding-top:46px">
      <div class="tile"><i class="ic i-vault" style="width:28px;height:28px"></i></div>
      <div class="t-title">لا توجد خزنات بعد</div>
      <div class="t-body muted" style="max-width:420px;margin:6px auto 0">افتح حاوية VeraCrypt أو TrueCrypt أو BitLocker أو QsCrypt موجودة، أو أنشئ واحدة جديدة. يمكنك أيضاً سحب الحاوية وإفلاتها هنا.</div>
    </div>
  </div>
  <div class="foot">
    <button class="btn secondary wide" @click="pickAndOpen"><i class="ic i-unlock"></i>افتح حاوية</button>
    <button class="btn primary wide" @click="newVol"><i class="ic i-plus"></i>تشفير جديد</button>
  </div>`,
};
