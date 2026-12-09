// تشفير جديد: VeraCrypt, QsCrypt, BitLocker (VHD) and TrueCrypt containers,
// as files of this PC or on a whole USB drive.

import { ref, reactive, computed, watch } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { strength } from '../ui.js';
import { newProtection, policyOf, recipientCards, showRecoveryKey, ProtectionEditor, summary, myPublic, addPaired, addSharedKeys } from './protect.js';
import { addSession } from './unlock.js';
import { ALGO, AlgoCard, marked } from './algoinfo.js';

const MIB = 1024 * 1024;
const MIN_HIDDEN = MIB + 131072;
export const EAS = [[1, 'AES'], [2, 'Serpent'], [3, 'Twofish'], [4, 'AES-Twofish'], [5, 'AES-Twofish-Serpent'], [6, 'Serpent-AES'], [7, 'Serpent-Twofish-AES'], [8, 'Twofish-Serpent']].map(([value, label]) => ({ value, label }));
const VC_PRFS = [[1, 'SHA-512'], [2, 'SHA-256'], [3, 'Whirlpool']].map(([value, label]) => ({ value, label }));
const TC_PRFS = [[1, 'SHA-512'], [4, 'RIPEMD-160'], [3, 'Whirlpool']].map(([value, label]) => ({ value, label }));
const SIZES = [[100, '100 MB'], [500, '500 MB'], [1024, '1 GB'], [4096, '4 GB'], [16384, '16 GB'], [0, 'حجم آخر…']].map(([value, label]) => ({ value, label }));
const EXT = { VeraCrypt: 'hc', TrueCrypt: 'tc', QsCrypt: 'qsv', BitLocker: 'vhd' };
const METHODS = [{ value: 'xts128', label: 'XTS-AES 128' }, { value: 'xts256', label: 'XTS-AES 256' }, { value: 'cbc128', label: 'AES-CBC 128' }, { value: 'cbc256', label: 'AES-CBC 256' }];

export const NewVolume = {
  components: { ProtectionEditor, AlgoCard },
  props: { usb: Object, format0: String },
  setup(props) {
    const step = ref(props.usb ? 2 : 1);
    const target = ref('container');
    const format = ref(props.format0 || 'VeraCrypt');
    const vc = computed(() => format.value === 'VeraCrypt' || format.value === 'TrueCrypt');
    const qs = computed(() => format.value === 'QsCrypt');
    const bl = computed(() => format.value === 'BitLocker');
    const f = reactive({ disguise: false, qea: 5, kdf: 'normal',
      path: '', sizeMb: 1024, custom: '', fs: '', pw: '', confirm: '', pim: '', ea: 1, prf: 1, method: 'xts128', keyfiles: [],
      fill: 1, hidden: false, hiddenMb: '', hpw: '', hconfirm: '', hpim: '', hkeyfiles: [], label: '',
    });
    const prot = newProtection();
    const maxHidden = ref(0);
    const busy = ref(null); // { title, done, total }
    const err = ref('');
    let jobId = 0;

    const bytes = computed(() => (props.usb ? props.usb.size : (f.sizeMb ? f.sizeMb : (parseInt(f.custom, 10) || 0)) * MIB));
    const fsChoice = computed(() => f.fs || (bytes.value >= 4096 * MIB ? 'exfat' : 'fat'));
    const minSize = computed(() => (bl.value ? 65 * MIB : qs.value ? 4 * MIB : 2 * MIB));
    const hiddenBytes = computed(() => (parseInt(f.hiddenMb, 10) || 0) * MIB);
    const meOnly = computed(() => qs.value && !f.pw && prot.recipients.length);

    watch([() => f.hidden, bytes, fsChoice], async () => {
      if (!f.hidden || !vc.value) return;
      const r = await new C.Call('volume.maxHidden').put('size', bytes.value).put('fs', fsChoice.value).run();
      maxHidden.value = r.ok ? r.json.max : -1;
    });

    const choose = async () => {
      const ext = EXT[format.value];
      const p = await C.saveAs({ defaultPath: (f.label || (bl.value ? 'قرصي' : 'خزنتي')) + '.' + ext, title: 'مكان الحاوية الجديدة', filters: [{ name: format.value, extensions: [ext] }] });
      if (p) f.path = p;
    };

    const problems = computed(() => {
      const out = [];
      if (!props.usb && !f.path) out.push('اختر مكان الحفظ');
      if (bytes.value < minSize.value) out.push(`أصغر حجم ممكن ${Math.ceil(minSize.value / MIB)} MB`);
      if (!meOnly.value) {
        if (!f.pw) out.push('اكتب كلمة المرور');
        else if (f.pw !== f.confirm) out.push('كلمتا المرور غير متطابقتين');
        if (bl.value && f.pw && f.pw.length < 8) out.push('كلمة مرور BitLocker 8 أحرف على الأقل');
      }
      if (vc.value && f.hidden) {
        if (maxHidden.value < 0) out.push('الحجم صغير جداً لمجلد مخفي');
        else if (hiddenBytes.value < MIN_HIDDEN) out.push('اكتب حجم المجلد المخفي');
        else if (maxHidden.value && hiddenBytes.value > maxHidden.value) out.push(`أكبر حجم مخفي ${Math.floor(maxHidden.value / MIB)} MB`);
        if (!f.hpw) out.push('اكتب كلمة مرور المجلد المخفي');
        else if (f.hpw !== f.hconfirm) out.push('كلمتا مرور المخفي غير متطابقتين');
        else if (f.hpw === f.pw) out.push('كلمة المخفي يجب أن تختلف عن الأصلية');
      }
      if (qs.value && prot.duress && (!prot.duressPassword || prot.duressPassword === f.pw)) out.push('كلمة الطوارئ مطلوبة ومختلفة عن الأصلية');
      return out;
    });

    async function create() {
      if (problems.value.length || busy.value) return;
      if (props.usb && !(await C.ask('مسح القرص كاملاً؟', `سيُمسح كل ما على «${props.usb.title}» نهائياً ويصبح قرصاً مشفّراً بـ ${format.value}.`, 'امسح وشفّر', { danger: true, icon: 'alert' }))) return;
      err.value = '';
      jobId = C.newJobId();
      busy.value = { title: props.usb ? 'تشفير القرص' : 'إنشاء الحاوية', done: 0, total: bytes.value };
      const off = C.onProgress(jobId, (d, t) => { busy.value.done = d; busy.value.total = t || busy.value.total; });
      const pw = C.utf8(f.pw);
      let created;
      try {
        const c = new C.Call('volume.create').put('format', format.value.toLowerCase()).put('size', bytes.value).put('fs', fsChoice.value)
          .put('label', props.usb ? 'QsCrypt' : (f.label || C.baseName(f.path).replace(/\.[^.]+$/, '')).slice(0, 11)).put('quick', f.fill !== 0 && !f.hidden);
        if (vc.value) {
          c.put('ea', f.ea).put('prf', f.prf).put('pim', parseInt(f.pim, 10) || 0).blob('password', pw).blob('keyfiles', await C.packKeyfiles(f.keyfiles));
          if (f.hidden) {
            const h = { size: hiddenBytes.value, password: c.blobIndex(C.utf8(f.hpw)), pim: parseInt(f.hpim, 10) || 0, ea: f.ea, fs: hiddenBytes.value >= 4096 * MIB ? 'exfat' : 'fat', label: '' };
            const hk = await C.packKeyfiles(f.hkeyfiles);
            if (hk) h.keyfiles = c.blobIndex(hk);
            c.put('hidden', h);
          }
        } else if (bl.value) {
          c.put('method', f.method).put('vhd', !props.usb).put('description', 'QsCrypt').blob('password', pw);
        } else {
          c.blob('password', f.pw ? pw : null).put('recovery', prot.recovery).put('recipients', await recipientCards(prot)).put('policy', policyOf(prot))
            .put('ea', f.qea).put('kdf', f.kdf);
          await addPaired(c, prot.recipients, prot.includeMe && prot.recipients.length > 0);
          if (prot.duress && prot.duressPassword) c.blob('duress', C.utf8(prot.duressPassword));
        }
        if (props.usb) c.srcUsb(props.usb); else c.src(f.path, 'new');
        created = await c.run({ job: jobId });
      } finally { off(); }
      if (!created.ok) {
        busy.value = null;
        if (!props.usb && f.path) invoke('fs_remove', { path: f.path }).catch(() => {});
        if (created.code !== 'cancelled') err.value = 'تعذّر الإنشاء: ' + (created.code === 'host' ? created.message : created.error);
        return;
      }
      const key = created.json.recovery;
      if (key) { busy.value = null; await showRecoveryKey(key, bl.value ? 'القرص' : 'الحاوية'); }
      // The owner's first seal, before anything else changes it.
      if (qs.value && prot.ownerSeal && prot.ownerKey) await C.sealContainer(props.usb ? { usb: props.usb } : { path: f.path }, true);
      // Disguised right away: the disguise screen, the container closed.
      if (qs.value && !props.usb && f.disguise) {
        busy.value = null;
        C.rememberContainer({ key: C.fileKey(f.path), kind: 'file', path: f.path, name: C.baseName(f.path), size: bytes.value, format: format.value });
        C.back();
        C.go('Disguise', { path: f.path, title: 'تمويه حاوية' });
        return;
      }
      if (meOnly.value && !prot.includeMe) {
        busy.value = null;
        C.rememberContainer({ key: C.fileKey(f.path), kind: 'file', path: f.path, name: C.baseName(f.path), size: bytes.value, format: format.value });
        C.inform('تم الإنشاء', 'لا يفتح هذه الحاوية إلا من اخترتهم من جهات الاتصال.');
        C.back();
        return;
      }
      busy.value = { title: 'فتح الحاوية', done: 0, total: 0 };
      const o = new C.Call('volume.open').put('readOnly', false).put('tz', C.tz()).put('format', format.value.toLowerCase()).put('pim', parseInt(f.pim, 10) || 0).put('prf', vc.value ? f.prf : 0);
      if (qs.value && !f.pw) { o.put('unlock', 'identity').blob('identity', await C.secretRead('identity')); await addSharedKeys(o); }
      else o.put('unlock', 'password').blob('password', C.utf8(f.pw)).blob('keyfiles', vc.value ? await C.packKeyfiles(f.keyfiles) : null);
      if (f.hidden && vc.value) o.put('protectHidden', true).blob('hiddenPassword', C.utf8(f.hpw)).put('hiddenPim', parseInt(f.hpim, 10) || 0).blob('hiddenKeyfiles', await C.packKeyfiles(f.hkeyfiles));
      o.context();
      if (props.usb) o.srcUsb(props.usb); else o.src(f.path, 'rw');
      const opened = await o.run();
      f.pw = ''; f.confirm = ''; f.hpw = ''; f.hconfirm = '';
      busy.value = null;
      const where = props.usb ? { usb: props.usb, title: props.usb.title } : { path: f.path, title: C.baseName(f.path), size: bytes.value };
      if (!opened.ok) {
        C.rememberContainer({ key: props.usb ? props.usb.key : C.fileKey(f.path), kind: props.usb ? 'usb' : 'file', path: f.path, name: where.title, size: bytes.value, format: format.value });
        C.inform('تم الإنشاء', 'تم الإنشاء، لكن تعذّر فتحه الآن: ' + opened.error);
        C.back();
        return;
      }
      const s = await addSession(opened.json.handle, where);
      C.toast(props.usb ? 'شُفّر القرص وفُتح' : 'أُنشئت الحاوية وفُتحت', 'ok');
      if (f.fill === 1 && !f.hidden) startFill(s);
      C.replace('Vault', { handle: s.handle, path: '/' });
    }

    const cancel = () => { if (jobId) invoke('job_cancel', { job: jobId }); };
    const next = () => {
      if (target.value === 'files') { C.replace('QscEncrypt', { title: 'تشفير ملفات' }); return; }
      if (target.value === 'usb') { C.tab('drives'); return; }
      if (target.value === 'image') { C.replace('Stego', { title: 'إخفاء داخل صورة' }); return; }
      if (target.value === 'qr') { C.replace('Messages', { title: 'رسالة QR' }); return; }
      step.value = 2;
    };
    const s1 = computed(() => strength(f.pw));
    const sizeText = computed(() => C.size(bytes.value));
    const fillText = computed(() => (f.hidden || f.fill === 0 ? 'يُكتب القرص كاملاً مشفّراً، وقد يستغرق ذلك دقائق للأحجام الكبيرة.' : f.fill === 1 ? 'تهيئة سريعة الآن، ثم تُملأ المساحة الفارغة ببيانات مشفّرة في الخلفية.' : 'تهيئة سريعة فقط: المساحة الفارغة لا تُملأ (أسرع، وأقل إخفاءً لكمية البيانات).'));
    // QsCrypt: the eight VeraCrypt ciphers, the original cascade first and recommended.
    const QS_EAS = [5, 1, 2, 3, 4, 6, 7, 8].map((v) => ({ value: v, label: (EAS.find((e) => e.value === v) || {}).label + (v === 5 ? ' · الافتراضي، موصى به' : '') }));
    const KDFS = [{ value: 'normal', label: 'عادي · 64MB · موصى به' }, { value: 'strong', label: 'قوي · 256MB' }, { value: 'max', label: 'أقصى · 1GB' }];
    return { QS_EAS, KDFS, ALGO, marked, props, step, target, format, vc, qs, bl, f, prot, maxHidden, busy, err, bytes, fsChoice, problems, create, cancel, next, choose, s1, sizeText, fillText, EAS, VC_PRFS, TC_PRFS, SIZES, METHODS, MIB, summary, C, S };
  },
  template: `<div class="scroll" style="padding-top:12px">
    <div class="head">
      <button class="back" @click="step > 1 && !props.usb ? step-- : C.back()"><i class="ic i-back"></i></button>
      <div class="grow"><h1 style="font-size:19px">{{ step === 1 ? 'تشفير جديد' : props.usb ? 'تشفير «' + props.usb.title + '»' : 'حاوية ' + format + ' جديدة' }}</h1></div>
      <span class="t-label">الخطوة {{ step }} من 2</span>
    </div>
    <div class="stepbar" style="margin-top:8px"><i :style="{width: (step * 50) + '%'}"></i></div>

    <template v-if="step === 1">
      <div class="t-h1" style="margin-top:14px">ماذا تريد أن تشفّر؟</div>
      <div class="targets">
        <button v-for="t in [['container','archive','حاوية جديدة','ملف مشفّر يعمل كقرص كامل'],['files','file','ملفات','تشفير ملفات بعينها بصيغة QsCrypt'],['usb','usb','فلاشة أو هارد','تشفير قرص USB كامل'],['image','image','داخل صورة','ملف مشفّر يبدو صورة عادية'],['qr','qr','رسالة QR','نص سري ينتقل بالتصوير']]" :key="t[0]" class="target" :class="{on: target === t[0]}" @click="target = t[0]" @dblclick="target = t[0]; next()">
          <i class="ic" :class="'i-' + t[1]"></i><div class="t-item">{{ t[2] }}</div><div class="t-small">{{ t[3] }}</div>
        </button>
      </div>
      <template v-if="target === 'container'">
        <div class="t-label" style="margin:16px 0 8px">الصيغة</div>
        <div style="display:flex;flex-direction:column;gap:8px">
          <button class="fmt" :class="{on: format === 'VeraCrypt'}" @click="format = 'VeraCrypt'"><span class="radio"></span><div style="flex:1"><div style="display:flex;gap:8px;align-items:center"><span class="t-item">VeraCrypt</span><span class="tag brass">موصى به</span></div><div class="t-small">يُفتح على أي حاسوب ببرنامج VeraCrypt، وعلى هذا التطبيق. يدعم المجلد المخفي وملفات المفاتيح.</div></div></button>
          <button class="fmt" :class="{on: format === 'QsCrypt'}" @click="format = 'QsCrypt'"><span class="radio"></span><div style="flex:1"><div style="display:flex;gap:8px;align-items:center"><span class="t-item">QsCrypt</span><span class="tag mint">الأقوى</span></div><div class="t-small">AES وTwofish وSerpent معاً مع Argon2id، ومزايا الحماية كربط جهات الاتصال وكلمة الطوارئ. يُفتح بـ QsCrypt فقط.</div></div></button>
          <button class="fmt" :class="{on: format === 'BitLocker'}" @click="format = 'BitLocker'"><span class="radio"></span><div style="flex:1"><div style="display:flex;gap:8px;align-items:center"><span class="t-item">BitLocker</span><span class="tag outline">ويندوز</span></div><div class="t-small">ملف VHD يفتحه ويندوز مباشرة دون أي برنامج: انقر عليه مرتين ثم أدخل كلمة المرور.</div></div></button>
          <button class="fmt" :class="{on: format === 'TrueCrypt'}" @click="format = 'TrueCrypt'"><span class="radio"></span><div style="flex:1"><span class="t-item">TrueCrypt</span><div class="t-small">للتوافق مع البرامج القديمة فقط. حمايته أضعف من VeraCrypt.</div></div></button>
        </div>
      </template>
    </template>

    <div v-else class="grid2" style="gap:18px;align-items:start;margin-top:4px">
      <div>
        <template v-if="!props.usb">
          <label class="lbl">مكان الحفظ</label>
          <button class="field select" style="width:100%" @click="choose"><span class="v" :class="{muted: !f.path}"><span class="ltr">{{ f.path || 'اختر مكاناً واسماً…' }}</span></span><span class="t-label brass">{{ f.path ? 'تغيير…' : 'اختيار…' }}</span></button>
          <label class="lbl">الحجم</label>
          <qs-chips v-model="f.sizeMb" :options="SIZES"></qs-chips>
          <div v-if="!f.sizeMb" style="display:flex;gap:8px;align-items:center;margin-top:8px"><qs-field v-model="f.custom" mono inputmode="numeric" placeholder="الحجم" style="width:140px"></qs-field><span class="t-small">MB</span></div>
        </template>
        <div v-else class="note" style="margin-top:12px"><i class="ic i-usb"></i><span>القرص كاملاً: {{ sizeText }}</span></div>
        <label class="lbl">نظام الملفات</label>
        <qs-chips v-model="f.fs" :options="[{value:'',label:'تلقائي (' + (fsChoice === 'exfat' ? 'exFAT' : 'FAT') + ')'},{value:'exfat',label:'exFAT'},{value:'fat',label:'FAT'}]"></qs-chips>
        <label class="lbl">{{ qs && prot.recipients.length ? 'كلمة المرور (اختيارية مع جهات الاتصال)' : 'كلمة المرور' }}</label>
        <qs-field v-model="f.pw" icon="key" password></qs-field>
        <qs-strength :pw="f.pw"></qs-strength>
        <qs-field v-model="f.confirm" password placeholder="أعد كتابتها" style="margin-top:8px"><i v-if="f.confirm && f.confirm === f.pw" class="ic s16 i-check mint"></i></qs-field>
      </div>
      <div>
        <template v-if="vc">
          <div class="grid2">
            <div><label class="lbl">الخوارزمية</label><qs-select v-model="f.ea" :options="marked(EAS, ALGO.ea)"></qs-select></div>
            <div><label class="lbl">PRF</label><qs-select v-model="f.prf" :options="marked(format === 'TrueCrypt' ? TC_PRFS : VC_PRFS, ALGO.prf)"></qs-select></div>
          </div>
          <div class="grid2">
            <algo-card :info="ALGO.ea[f.ea]" kind="خوارزمية التشفير"></algo-card>
            <algo-card :info="ALGO.prf[f.prf]" kind="اشتقاق المفتاح (PRF)"></algo-card>
          </div>
          <div class="grid2">
            <div><label class="lbl">PIM (اختياري)</label><qs-field v-model="f.pim" mono placeholder="القيمة الافتراضية"></qs-field></div>
            <div><label class="lbl">ملفات المفاتيح</label><keyfiles v-model="f.keyfiles"></keyfiles></div>
          </div>
        </template>
        <template v-if="bl"><label class="lbl">طريقة التشفير</label><qs-select v-model="f.method" :options="marked(METHODS, ALGO.method)"></qs-select>
          <algo-card :info="ALGO.method[f.method]" kind="طريقة BitLocker" style="margin-top:10px"></algo-card>
          <div class="note" style="margin-top:12px"><i class="ic i-info"></i><span>يُعرض مفتاح استرداد من 48 رقماً بعد الإنشاء. ملف VHD يُفتح في ويندوز بالنقر المزدوج.</span></div></template>
        <div class="rows" style="margin-top:14px">
          <set-row v-if="vc" icon="hide" title="مجلد مخفي" sub="حاوية ثانية داخلها بكلمة مرور مختلفة" v-model="f.hidden"></set-row>
          <div class="row" style="align-items:flex-start"><i class="ic i-flash" style="margin-top:3px"></i><div class="tx"><div class="a">التهيئة</div>
            <qs-chips v-model="f.fill" style="margin-top:6px" :options="[{value:1,label:'سريعة + ملء بالخلفية',disabled:f.hidden},{value:0,label:'كاملة الآن'},{value:2,label:'سريعة فقط',disabled:f.hidden}]"></qs-chips>
            <div class="b" style="margin-top:6px">{{ fillText }}</div></div></div>
        </div>
        <div v-if="f.hidden && vc" class="card" style="margin-top:10px;padding:10px 12px">
          <div class="t-label">المجلد المخفي {{ maxHidden > 0 ? '(حتى ' + Math.floor(maxHidden / MIB) + ' MB)' : '' }}</div>
          <div style="display:flex;gap:8px;align-items:center;margin-top:6px"><qs-field v-model="f.hiddenMb" mono placeholder="حجمه" style="width:130px"></qs-field><span class="t-small">MB</span></div>
          <qs-field v-model="f.hpw" icon="key" password placeholder="كلمة مرور المخفي" style="margin-top:8px"></qs-field>
          <qs-field v-model="f.hconfirm" password placeholder="أعد كتابتها" style="margin-top:8px"></qs-field>
          <div class="grid2"><div><label class="lbl">PIM المخفي</label><qs-field v-model="f.hpim" mono></qs-field></div><div><label class="lbl">مفاتيحه</label><keyfiles v-model="f.hkeyfiles"></keyfiles></div></div>
        </div>
        <template v-if="qs"><set-row v-if="!props.usb" icon="mask" title="موّهها بعد الإنشاء" sub="امتداد آخر، أو داخل فيديو أو صورة أو PDF يعمل عادياً" v-model="f.disguise"></set-row><div class="grid2" style="margin-top:10px">
            <div><label class="lbl">الخوارزمية</label><qs-select v-model="f.qea" :options="QS_EAS"></qs-select></div>
            <div><label class="lbl">قوة اشتقاق المفتاح (Argon2id)</label><qs-select v-model="f.kdf" :options="KDFS"></qs-select></div>
          </div>
          <div class="grid2">
            <algo-card :info="f.qea === 5 ? ALGO.qscrypt : ALGO.ea[f.qea]" kind="خوارزمية التشفير"></algo-card>
            <algo-card :info="ALGO.kdf[f.kdf]" kind="اشتقاق المفتاح"></algo-card>
          </div>
          <div class="t-label" style="margin:14px 0 8px">الحماية</div><protection-editor :p="prot"></protection-editor></template>
      </div>
    </div>
    <div v-if="err" class="note coral" style="margin-top:14px"><i class="ic i-alert"></i><span>{{ err }}</span></div>
  </div>
  <div class="foot" style="align-items:center">
    <template v-if="busy">
      <div style="flex:1"><div class="t-small">{{ busy.title }}… {{ busy.total ? Math.round(busy.done / busy.total * 100) + '%' : '' }}</div><qs-progress :done="busy.done" :total="busy.total" style="margin-top:6px"></qs-progress></div>
      <button class="btn secondary" @click="cancel">إلغاء</button>
    </template>
    <template v-else-if="step === 1"><span style="flex:1"></span><button class="btn primary" style="width:200px" @click="next">التالي<i class="ic i-chev"></i></button></template>
    <template v-else>
      <span class="t-small" style="flex:1">{{ problems.length ? problems[0] : (props.usb ? 'سيُمسح القرص ويُشفَّر كاملاً' : 'يُنشأ ملف بحجم ' + sizeText) }}</span>
      <button class="btn primary" style="width:200px" :disabled="problems.length > 0" @click="create"><i class="ic i-lock"></i>{{ props.usb ? 'شفّر القرص' : 'أنشئ الحاوية' }}</button>
    </template>
  </div>`,
};

/** Fills the free space of a new volume with encrypted data, in the background. */
export function startFill(s) {
  const name = s.title.replace(/\.[^.]+$/, '');
  return C.startJob(`ملء المساحة الفارغة · ${name}`, async (job) => {
    let cursor = (S.prefs.fill && S.prefs.fill[s.key]) || 0;
    job.detail = 'تُكتب بيانات مشفّرة في المساحة غير المستخدمة';
    for (;;) {
      if (job.state === 'cancelled') return null;
      while (job.state === 'paused') await C.sleep(400);
      if (!C.sessionOf(s.handle)) return null;
      const r = await new C.Call('vault.zeroFree').put('handle', s.handle).put('cursor', cursor).put('max', 16 << 20).run();
      if (!r.ok) { if (r.code === 'invalid_argument') return null; C.check(r); }
      cursor = r.json.cursor;
      job.total = r.json.total; job.fixedTotal = true;
      job.done = Math.min(cursor, r.json.total);
      S.prefs.fill = Object.assign({}, S.prefs.fill, { [s.key]: cursor });
      C.saveProfile();
      if (r.json.done) { delete S.prefs.fill[s.key]; C.saveProfile(); return null; }
    }
  }, { kind: 'encrypt', quiet: true });
}
