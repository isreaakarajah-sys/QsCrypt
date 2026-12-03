// ربط أجهزتي: the phone and this PC as one, face to face with no network
// (card.js): this PC shows its linking card, the phone scans it and shows
// twelve digits typed here. Both then share a key: what one encrypts for me,
// the other opens. Contacts move between them as a QsCrypt file that only my
// linked devices open (it carries the keys shared with friends too).

import { computed } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { openMenu } from '../ui.js';
import { readCard, answerCard, typeCard, myDevices } from './card.js';

export const CONTACTS_FILE = 'qscrypt-contacts.json';

/** The keys shared with my linked devices, as blob indices of `call`. */
async function mineKeys(call) {
  const idx = [];
  for (const d of myDevices()) {
    const k = await C.secretRead('pair-' + d.pair);
    if (k && k.length === 32) { idx.push(call.blobIndex(k)); C.wipe(k); }
  }
  return idx;
}

const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s) => (/^[0-9a-f]{64}$/i.test(s || '') ? Uint8Array.from(s.match(/../g), (h) => parseInt(h, 16)) : null);
const newPairId = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');

export const Link = {
  setup() {
    const devices = computed(() => myDevices().slice().sort((a, b) => (a.added || 0) - (b.added || 0)));
    const legacy = computed(() => S.prefs.linked || null);

    const scan = () => C.go('Camera', { scan: true, title: 'تصوير بطاقة جهاز', onCode: async (t) => {
      C.back();
      const i = String(t || '').indexOf('QSC1:');
      if (i < 0) { C.fail('هذه ليست بطاقة QsCrypt.'); return; }
      const got = await readCard(String(t).slice(i));
      if (got.card) answerCard(got.card); else C.fail(got.error);
    } });

    const deviceMenu = (ev, d) => openMenu(ev, [
      { label: 'إعادة التسمية', icon: 'edit', action: async () => { const n = await C.promptText('اسم الجهاز', { value: d.name, label: 'الاسم' }); if (n && n.trim()) { d.name = n.trim().slice(0, 40); C.saveProfile(); } } },
      { sep: true },
      { label: 'فك الربط', icon: 'unlink', danger: true, action: async () => {
        if (!(await C.ask(`فك ربط «${d.name}»؟`, 'لن يفتح بعد الآن ما تشفّره لنفسك من جديد. ما شُفّر سابقاً يبقى قابلاً للفتح عليه. فُكّ الربط على ذلك الجهاز أيضاً.', 'فك الربط', { danger: true, icon: 'unlink' }))) return;
        await C.secretRemove('pair-' + d.pair);
        S.contacts.splice(S.contacts.indexOf(d), 1);
        C.saveProfile();
        C.toast('فُك الربط');
      } },
    ]);

    async function unlinkLegacy() {
      if (!(await C.ask('فك الربط القديم؟', 'يعود هذا الحاسوب إلى بطاقته الخاصة. أرسل بطاقتك الجديدة لجهات اتصالك: من يملك البطاقة المشتركة القديمة ما زال يشفّر للجهازين.', 'فك الربط', { danger: true, icon: 'unlink' }))) return;
      delete S.prefs.linked;
      C.saveProfile();
      C.toast('فُك الربط');
    }

    async function sendContacts() {
      const dest = await C.saveAs({ defaultPath: 'جهات-الاتصال.qsc', title: 'ملف جهات الاتصال لأجهزتي', filters: [{ name: 'QsCrypt', extensions: ['qsc'] }] });
      if (!dest) return;
      await invoke('fs_mkdirs', { path: C.winJoin(S.info.dataDir, 'spool') });
      const tmp = C.winJoin(S.info.dataDir, 'spool\\contacts-' + Date.now() + '.json');
      try {
        const list = [];
        for (const c of S.contacts) {
          if (c.mine) continue;
          const o = { name: c.name, card: c.card || '', safety: c.safety || '', fingerprint: c.fingerprint, signKey: c.signKey || '', signKeys: c.signKeys || [], verified: !!c.verified, added: c.added || Date.now() };
          // The key shared with a friend goes too: the file opens only on my devices.
          if (c.pair) { const k = await C.secretRead('pair-' + c.pair); if (k && k.length === 32) { o.key = hex(k); C.wipe(k); } }
          if (o.card || o.key) list.push(o);
        }
        const body = C.utf8(JSON.stringify({ type: 'qscrypt-contacts', v: 2, contacts: list }));
        const w = await fetch(C.qsUrl('write'), { method: 'POST', headers: { 'x-path': encodeURIComponent(tmp), 'x-mode': 'trunc' }, body });
        body.fill(0);
        if (!w.ok) { C.fail('تعذّر التجهيز'); return; }
        const now = Math.floor(Date.now() / 1000);
        const call = new C.Call('qsc.encrypt').put('size', body.length).put('name', CONTACTS_FILE).put('mtime', now).put('now', now);
        const keys = await mineKeys(call);
        if (!keys.length) { C.fail('اربط جهازاً أولاً.'); return; }
        const r = await call.put('shared', keys).file('in', tmp, 'r').file('out', dest, 'trunc').run();
        if (!r.ok) { C.fail(r.error); return; }
        C.inform('جاهز', `حُفظ «${C.baseName(dest)}» (${list.length} جهة اتصال). انقله إلى جوالك بفلاشة أو بلوتوث أو أي تطبيق؛ لا يفتحه إلا جهازك المربوط. على الجوال: «ربط أجهزتي» ← «استقبل جهات الاتصال».`);
      } finally { invoke('fs_remove', { path: tmp }).catch(() => {}); }
    }

    async function importContacts() {
      const g = await C.pickFiles({ multiple: false, title: 'ملف جهات الاتصال من جهازك', filters: [{ name: 'QsCrypt', extensions: ['qsc'] }] });
      if (!g.length) return;
      await invoke('fs_mkdirs', { path: C.winJoin(S.info.dataDir, 'spool') });
      const tmp = C.winJoin(S.info.dataDir, 'spool\\contacts-in-' + Date.now() + '.json');
      try {
        const call = new C.Call('qsc.decrypt').put('unlock', 'identity');
        const keys = await mineKeys(call);
        if (!keys.length) { C.fail('اربط جهازاً أولاً.'); return; }
        const r = await call.put('shared', keys).file('in', g[0], 'r').file('out', tmp, 'new').context().run();
        if (!r.ok || r.json.name !== CONTACTS_FILE) { C.fail('هذا ليس ملف جهات اتصال من أحد أجهزتك المربوطة.'); return; }
        const bytes = new Uint8Array(await invoke('fs_read', { path: tmp, max: 16 << 20 }));
        const j = JSON.parse(C.fromUtf8(bytes));
        let added = 0, updated = 0;
        for (const c of j.contacts || []) {
          if (!c || c.mine || !c.fingerprint) continue;
          const raw = unhex(c.key);
          if (!c.card && !raw) continue;
          const old = S.contacts.find((x) => x.fingerprint === c.fingerprint);
          let pid = old && old.pair;
          if (raw && !pid) { pid = newPairId(); await C.secretWrite('pair-' + pid, raw); }
          if (raw) C.wipe(raw);
          if (old) {
            Object.assign(old, { card: c.card || old.card || '', safety: c.safety || old.safety || '', signKey: c.signKey || old.signKey || '', signKeys: (c.signKeys && c.signKeys.length ? c.signKeys : old.signKeys || []).map((k) => String(k).toLowerCase()), verified: old.verified || !!c.verified });
            if (pid) old.pair = pid;
            updated++;
          } else {
            const n = { name: c.name || 'صديق', card: c.card || '', safety: c.safety || '', fingerprint: c.fingerprint, signKey: c.signKey || '', signKeys: (c.signKeys || []).map((k) => String(k).toLowerCase()), devices: c.card ? 1 : 0, verified: !!c.verified, added: c.added || Date.now() };
            if (pid) n.pair = pid;
            S.contacts.push(n);
            added++;
          }
        }
        S.contacts.sort((a, b) => a.name.localeCompare(b.name, 'ar'));
        C.saveProfile();
        C.inform('تم الاستقبال', added || updated ? `أُضيفت ${added} جهة اتصال${updated ? ` وحُدّثت ${updated}` : ''}.` : 'لا جديد في الملف.');
      } catch (e) { C.fail('ملف غير صالح'); }
      finally { invoke('fs_remove', { path: tmp }).catch(() => {}); }
    }

    return { S, C, devices, legacy, scan, typeCard, deviceMenu, unlinkLegacy, sendContacts, importContacts,
      when: (t) => new Date(t || Date.now()).toLocaleDateString('ar-EG-u-nu-latn', { year: 'numeric', month: 'long', day: 'numeric' }) };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">ربط أجهزتي</h1><div class="sub">ما تشفّره لنفسك على أحدها يفتحه الآخر · وجهاً لوجه وبلا شبكة</div></div></div>
    <div class="grid2" style="gap:20px;align-items:start;margin-top:12px">
      <div>
        <div class="card glow" style="padding:18px">
          <div class="t-item-l">{{ devices.length ? 'اربط جهازاً آخر' : 'اربط جوالك بهذا الحاسوب' }}</div>
          <div class="rows" style="margin-top:8px">
            <div class="row"><span class="step-n">1</span><div class="tx"><div class="a">اعرض بطاقة الربط هنا</div><div class="b">رمز QR صغير و12 رقماً</div></div></div>
            <div class="row"><span class="step-n">2</span><div class="tx"><div class="a">صوّرها بالجوال</div><div class="b">على الجوال: «جهات الاتصال» ← «ربط أجهزتي» ← «صوّر بطاقة الربط»</div></div></div>
            <div class="row"><span class="step-n">3</span><div class="tx"><div class="a">اكتب هنا الرقم الذي يظهر على الجوال</div><div class="b">فيصبح الجهازان واحداً</div></div></div>
          </div>
          <button class="btn primary" style="margin-top:12px;width:100%" @click="C.go('Card', {kind: 'link'})"><i class="ic i-qr"></i>اعرض بطاقة الربط</button>
          <div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap">
            <button class="btn secondary sm" @click="typeCard('link')"><i class="ic i-key"></i>اكتب أرقام بطاقة جهاز آخر…</button>
            <button class="btn secondary sm" @click="scan"><i class="ic i-camera"></i>بكاميرا الحاسوب</button>
          </div>
        </div>
        <div class="note" style="margin-top:10px"><i class="ic i-shield"></i><span>البطاقة والرقم معاً يصنعان مفتاحاً لا يعرفه إلا جهازاك، ولا يمر شيء عبر الإنترنت. اربطهما وأنت أمامهما.</span></div>
      </div>
      <div>
        <div class="section" style="margin-top:0"><span class="t">أجهزتي المربوطة</span><span class="n">{{ devices.length + (legacy ? 1 : 0) }}</span></div>
        <div v-if="!devices.length && !legacy" class="empty" style="padding:18px 0"><div class="tile mint"><i class="ic i-phone" style="width:24px;height:24px"></i></div><div class="t-body muted">لا أجهزة مربوطة بعد.</div></div>
        <div class="rows">
          <div v-for="d in devices" :key="d.fingerprint" class="row click" @click="deviceMenu($event, d)" @contextmenu.prevent="deviceMenu($event, d)">
            <div class="tile mint" style="width:36px;height:36px;border-radius:50%"><i class="ic i-phone"></i></div>
            <div class="tx"><div class="a">{{ d.name }}</div><div class="b">رُبط في {{ when(d.added) }}</div></div>
            <span class="tag mint">مربوط</span>
            <button class="iconbtn" @click.stop="deviceMenu($event, d)"><i class="ic i-more"></i></button>
          </div>
          <div v-if="legacy" class="row click" @click="unlinkLegacy">
            <div class="tile" style="width:36px;height:36px;border-radius:50%"><i class="ic i-link"></i></div>
            <div class="tx"><div class="a">«{{ legacy.other ? legacy.other.name : 'الهاتف' }}» · ربط قديم ببطاقة مشتركة</div><div class="b">اضغط لفك هذا الربط</div></div>
          </div>
        </div>
        <template v-if="devices.length">
          <div class="section"><span class="t">جهات الاتصال على أجهزتي</span></div>
          <div class="rows">
            <set-row icon="export" title="أرسل جهات اتصالي إلى أجهزتي" sub="ملف QsCrypt لفلاشة أو بلوتوث، لا تفتحه إلا أجهزتك المربوطة" click @click="sendContacts"></set-row>
            <set-row icon="download" title="استقبل جهات الاتصال من جهاز مربوط" sub="الملف الذي أرسلته من جوالك" click @click="importContacts"></set-row>
          </div>
        </template>
      </div>
    </div>
  </div>`,
};
