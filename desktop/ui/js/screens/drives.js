// الأقراص: whole USB drives and memory cards, opened directly (as
// administrator): encrypted partitions (VeraCrypt, BitLocker, QsCrypt),
// plain ones (and containers stored in them), and encrypting a whole drive.

import { ref, computed, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { openMenu } from '../ui.js';
import { resumeInPlace } from './inplace.js';

const KIND = { bitlocker: 'BitLocker', qscrypt: 'QsCrypt', encrypted: 'مشفّر (VeraCrypt؟)', fat: 'FAT', exfat: 'exFAT', ntfs: 'NTFS', empty: 'فارغ', unknown: 'غير معروف', partitioned: 'مقسّم' };

export const Drives = {
  setup() {
    const list = ref([]);
    const loading = ref(false);
    const err = ref('');
    const elevated = computed(() => S.info && S.info.elevated);
    S.drives = S.drives || {}; // number -> engine drive JSON (open drives)

    async function refresh() {
      loading.value = true;
      try { list.value = await invoke('drives_list'); err.value = ''; }
      catch (e) { err.value = C.hostError(e); }
      finally { loading.value = false; }
    }
    let t = 0;
    onMounted(() => { refresh(); t = setInterval(refresh, 4000); });
    onBeforeUnmount(() => clearInterval(t));

    async function relaunch() {
      const n = S.sessions.length;
      if (!(await C.ask('تشغيل كمدير', (n ? 'ستُقفل الخزنات المفتوحة. ' : '') + 'فتح الفلاشة كاملة يحتاج صلاحيات المدير في ويندوز. سيُعاد تشغيل QsCrypt ويطلب ويندوز موافقتك.\nملاحظة: سحب الملفات وإفلاتها لا يعمل والبرنامج يعمل كمدير؛ استخدم زر «إضافة».', 'أعد التشغيل كمدير', { icon: 'admin' }))) return;
      await C.closeAllSessions();
      const ok = await invoke('relaunch_admin');
      if (!ok) C.fail('لم يُوافَق على التشغيل كمدير.');
    }

    async function open(d) {
      if (!elevated.value) { relaunch(); return; }
      const write = true;
      let r;
      try { r = C.parseJson(await invoke('drive_open', { number: d.number, write })); }
      catch (e) {
        const s = String(e);
        if (s.startsWith('busy|')) {
          C.inform('القرص مستخدم', `ويندوز يستخدم القرص (${s.split('|')[1] || ''}). أغلق نوافذ المستكشف والبرامج التي تستخدمه ثم حاول مرة أخرى.`);
          return;
        }
        C.fail(C.hostError(e));
        return;
      }
      if (!r.ok) {
        if (r.code === 'needs_admin') { relaunch(); return; }
        if (r.code === 'busy') {
          const letters = String(r.message || '').split('|')[1] || '';
          C.inform('القرص مستخدم', `ويندوز يستخدم القرص${letters ? ' (' + letters + ')' : ''}. أغلق نوافذ المستكشف والبرامج التي تستخدمه ثم حاول مرة أخرى.`);
          return;
        }
        C.fail(C.errorText(r.code, r.message));
        return;
      }
      S.drives[d.number] = { ...r, desc: d };
    }

    async function close(d) {
      const dr = S.drives[d.number];
      if (!dr) return;
      for (const s of [...S.sessions]) if (s.usb && s.usb.handle === dr.handle) await C.closeSession(s, { quiet: true });
      await new C.Call('usb.close').put('handle', dr.handle).run();
      delete S.drives[d.number];
    }

    async function eject(d) {
      await close(d);
      try { const ok = await invoke('drive_eject', { number: d.number }); C.toast(ok ? 'يمكنك نزع القرص الآن' : 'تعذّر الإخراج؛ أخرجه من ويندوز'); }
      catch (e) { C.fail(C.hostError(e)); }
      refresh();
    }

    const title = (d) => [d.vendor, d.product].filter(Boolean).join(' ').trim() || 'قرص USB';
    const target = (d, p) => {
      const dr = S.drives[d.number];
      const t = p ? `${title(d)} · القسم ${p.index + 1}` : title(d);
      return { handle: dr.handle, start: p ? p.start : 0, size: p ? p.size : dr.size, title: t, where: `${title(d)} · ${d.bus || 'USB'}`, key: `usb:${(d.vendor + d.product).trim()}:${d.size}:${p ? p.start : 0}`, inplace: !!(p && p.inplace === 'done') };
    };
    const openPart = (d, p) => {
      const t = target(d, p);
      const s = S.sessions.find((x) => x.usb && x.usb.handle === t.handle && x.usb.start === t.start);
      if (s) { C.go('Vault', { handle: s.handle, path: '/' }); return; }
      if (p && p.inplace === 'running') { resumeInPlace(t).then(() => refresh()); return; }
      C.go('Unlock', { usb: t, title: t.title, size: t.size });
    };
    const encrypt = (d, p) => {
      const t = target(d, p);
      C.go('NewVolume', { usb: t, title: 'تشفير قرص' });
    };
    const partMenu = (ev, d, p) => openMenu(ev, [
      { label: 'فتح', icon: 'unlock', action: () => openPart(d, p) },
      p.inplace === 'running' && { label: 'تابع التشفير من حيث توقف', icon: 'lock', action: () => resumeInPlace(target(d, p)).then(() => refresh()) },
      !p.inplace && !['qscrypt', 'bitlocker', 'encrypted'].includes(p.kind) && { label: 'تشفير دون مسح البيانات…', icon: 'lock', action: () => C.go('InPlace', { usb: target(d, p), title: 'تشفير دون مسح' }) },
      !p.inplace && { label: 'تشفير هذا القسم (يمسح ما عليه)', icon: 'lock', danger: true, action: () => encrypt(d, p) },
    ]);
    const isOpen = (d) => !!S.drives[d.number];
    return { S, list, loading, err, elevated, refresh, relaunch, open, close, eject, title, openPart, encrypt, partMenu, isOpen, KIND, C };
  },
  template: `<div class="scroll">
    <div class="head">
      <div class="grow"><h1>الأقراص</h1><div class="sub">فلاشات وبطاقات ذاكرة وأقراص USB، تُفتح كاملة حتى لو لم يتعرف عليها ويندوز</div></div>
      <button class="iconbtn" title="تحديث" @click="refresh"><i class="ic i-refresh"></i></button>
    </div>
    <div v-if="!elevated" class="note" style="margin-top:12px"><i class="ic i-admin"></i><span>فتح القرص كاملاً (أقسام BitLocker وVeraCrypt على الفلاشة، وتشفير الفلاشة كاملة) يحتاج تشغيل QsCrypt كمدير. الحاويات المحفوظة كملفات تُفتح من «خزناتي» دون صلاحيات.</span></div>
    <div v-if="!elevated" style="margin-top:10px"><button class="btn primary" @click="relaunch"><i class="ic i-admin"></i>أعد التشغيل كمدير</button></div>
    <div v-if="err" class="note coral" style="margin-top:12px"><i class="ic i-alert"></i><span>{{ err }}</span></div>
    <div class="section"><span class="t">الأقراص المتصلة</span><span class="n">{{ list.length }}</span></div>
    <div v-if="!list.length" class="empty"><div class="tile"><i class="ic i-usb" style="width:26px;height:26px"></i></div><div class="t-title">لا توجد أقراص USB متصلة</div><div class="t-body muted">صِل فلاشة أو بطاقة ذاكرة وستظهر هنا.</div></div>
    <div v-for="d in list" :key="d.number" class="card" style="margin-bottom:10px">
      <div style="display:flex;align-items:center;gap:12px">
        <div class="tile"><i class="ic i-usb"></i></div>
        <div style="flex:1;min-width:0">
          <div class="t-item-l">{{ title(d) }}</div>
          <div class="t-small">{{ C.size(d.size) }} · {{ d.bus || 'USB' }}<template v-if="d.letters && d.letters.length"> · <span class="ltr">{{ d.letters.join(' ') }}</span></template></div>
        </div>
        <template v-if="isOpen(d)">
          <button class="btn secondary sm" @click="close(d)"><i class="ic i-close"></i>إغلاق</button>
          <button class="btn ghost sm" @click="eject(d)"><i class="ic i-eject"></i>إخراج</button>
        </template>
        <template v-else>
          <button class="btn primary sm" @click="open(d)"><i class="ic i-unlock"></i>{{ elevated ? 'افتح القرص' : 'افتح (كمدير)' }}</button>
          <button class="iconbtn" title="إخراج" @click="eject(d)"><i class="ic i-eject"></i></button>
        </template>
      </div>
      <template v-if="isOpen(d)">
        <div class="rows" style="margin-top:12px;background:var(--surface2)">
          <div v-for="p in S.drives[d.number].partitions" :key="p.index" class="row click" @click="openPart(d, p)" @contextmenu.prevent="partMenu($event, d, p)">
            <i class="ic" :class="['bitlocker','qscrypt','encrypted'].includes(p.kind) ? 'i-lock' : 'i-hdd'"></i>
            <div class="tx"><div class="a">القسم {{ p.index + 1 }}<template v-if="p.name"> · {{ p.name }}</template></div><div class="b">{{ KIND[p.kind] || p.kind }}<template v-if="p.inplace === 'running'"> · تشفير غير مكتمل</template> · {{ C.size(p.size) }}</div></div>
            <button class="iconbtn" @click.stop="partMenu($event, d, p)"><i class="ic i-more"></i></button>
          </div>
          <div v-if="!S.drives[d.number].partitions.length" class="row click" @click="openPart(d, null)">
            <i class="ic i-hdd"></i><div class="tx"><div class="a">القرص كاملاً</div><div class="b">{{ KIND[S.drives[d.number].kind] || S.drives[d.number].kind }} · {{ C.size(S.drives[d.number].size) }}</div></div>
          </div>
        </div>
        <div style="display:flex;gap:8px;margin-top:10px">
          <button class="btn danger sm" @click="encrypt(d, null)"><i class="ic i-lock"></i>شفّر القرص كاملاً…</button>
          <span v-if="S.drives[d.number].writeProtected" class="tag outline" style="align-self:center">محمي من الكتابة</span>
        </div>
      </template>
    </div>
  </div>`,
};
