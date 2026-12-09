// Encrypting a USB stick or a data partition without erasing it: the files
// stay where they are, sector by sector encrypted in place. A power cut or a
// pause resumes where it stopped (see core inplace.rs).

import { ref, computed, onMounted } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S } from '../core.js';
import { newProtection, policyOf, recipientCards, showRecoveryKey, ProtectionEditor, addPaired } from './protect.js';
import { ALGO, AlgoCard } from './algoinfo.js';

const WHY = {
  start: 'هذا القسم يبدأ في أول القرص، ولا مكان قبله لرأس التشفير. شفّره بالطريقة العادية (تمسح ما عليه) بعد نسخ ملفاتك.',
  gap: 'المساحة قبل هذا القسم مستخدمة (برنامج إقلاع أو أداة أخرى)، فلا يُشفَّر دون مسح.',
  protected: 'القرص محمي من الكتابة.',
  done: 'هذا القسم مشفّر بالفعل.',
  running: 'تشفير هذا القسم بدأ ولم يكتمل: تابع من حيث توقف.',
};

/** Runs (or continues) the encryption as a job; true when finished. */
export async function runInPlace(t, unlock) {
  const job = C.startJob(`تشفير «${t.title}» دون مسح`, async (job) => {
    job.total = t.size; job.fixedTotal = true;
    const c = new C.Call('inplace.run').srcUsb(t);
    await unlock(c);
    const r = await c.context().run({ job: job.id });
    C.check(r);
    if (!r.json.finished) return { paused: true, done: r.json.done };
    return { finished: true };
  }, { kind: 'encrypt', quiet: true });
  const res = await job.promise;
  if (res && res.finished) { C.inform('اكتمل التشفير', `«${t.title}» مشفّر الآن، ويُفتح من «الأقراص» في QsCrypt.\nإن عرض ويندوز تهيئة القرص فاضغط «إلغاء».`); return true; }
  if (res && res.paused) C.toast(`توقف التشفير عند ${C.size(res.done)}. تابعه من قائمة القسم متى شئت.`);
  return false;
}

/** Continues an encryption that was paused or cut: asks how to unlock it. */
export async function resumeInPlace(t) {
  const pw = await C.dialog({
    title: 'متابعة التشفير', icon: 'lock',
    text: `«${t.title}» مشفّر جزئياً. اكتب كلمة المرور التي اخترتها عند البدء لمتابعته من حيث توقف. لا تفصل القرص أثناء العمل.`,
    input: { label: 'كلمة المرور', password: true, value: '' },
    buttons: [{ label: 'إلغاء', value: null, kind: 'secondary' }, { label: 'تابع', value: 'ok', kind: 'primary' }],
  });
  if (!pw) return false;
  return runInPlace(t, async (c) => { c.put('unlock', 'password').blob('password', C.utf8(pw)); });
}

export const InPlace = {
  components: { ProtectionEditor, AlgoCard },
  props: { usb: Object },
  setup(props) {
    const probe = ref(null);
    const pw = ref(''), confirm = ref('');
    const prot = newProtection();
    const busy = ref(false), err = ref('');
    const sure = ref(false);
    const qea = ref(5), kdf = ref('normal');
    const QS_EAS = [[5, 'AES-Twofish-Serpent · الافتراضي'], [1, 'AES'], [2, 'Serpent'], [3, 'Twofish'], [4, 'AES-Twofish'], [6, 'Serpent-AES'], [7, 'Serpent-Twofish-AES'], [8, 'Twofish-Serpent']].map(([value, label]) => ({ value, label }));
    const KDFS = [{ value: 'normal', label: 'عادي · 64MB' }, { value: 'strong', label: 'قوي · 256MB' }, { value: 'max', label: 'أقصى · 1GB' }];
    onMounted(async () => {
      const r = await new C.Call('inplace.probe').srcUsb(props.usb).run();
      probe.value = r.ok ? r.json : { possible: false, why: r.error };
    });
    const strongEnough = computed(() => pw.value.length >= 8 && pw.value === confirm.value);
    const canStart = computed(() => probe.value && probe.value.possible && sure.value && (strongEnough.value || (prot.recipients.length && !pw.value)) && !busy.value);
    async function start() {
      busy.value = true; err.value = '';
      try {
        const c = new C.Call('inplace.begin').srcUsb(props.usb).put('policy', policyOf(prot)).put('recipients', await recipientCards(prot)).put('ea', qea.value).put('kdf', kdf.value);
        if (pw.value) c.blob('password', C.utf8(pw.value));
        if (prot.recovery) c.put('recovery', true);
        if (prot.duress && prot.duressPassword) c.blob('duress', C.utf8(prot.duressPassword));
        await addPaired(c, prot.recipients, prot.includeMe && prot.recipients.length > 0);
        const r = await c.run();
        if (!r.ok) { err.value = r.error; return; }
        if (r.json.recovery) await showRecoveryKey(r.json.recovery, 'القرص');
        const password = pw.value;
        pw.value = ''; confirm.value = '';
        C.back();
        // From here on the partition changes, piece by piece; it can be paused from the jobs panel.
        runInPlace(props.usb, async (call) => {
          if (password) call.put('unlock', 'password').blob('password', C.utf8(password));
          else { call.put('unlock', 'identity').blob('identity', await C.secretRead('identity')); }
        });
      } finally { busy.value = false; }
    }
    return { props, probe, pw, confirm, prot, busy, err, sure, canStart, start, strongEnough, WHY, ALGO, S, C, qea, kdf, QS_EAS, KDFS };
  },
  template: `<div class="scroll">
    <div class="head"><button class="back" @click="C.back()"><i class="ic i-back"></i></button><div class="grow"><h1 style="font-size:19px">تشفير دون مسح البيانات</h1><div class="t-small">{{ props.usb.title }} · {{ C.size(props.usb.size) }}</div></div></div>
    <div v-if="!probe" class="t-small" style="margin-top:14px">جارٍ الفحص…</div>
    <div v-else-if="!probe.possible" class="note coral" style="margin-top:14px"><i class="ic i-alert"></i><span>{{ WHY[probe.why] || probe.why }}</span></div>
    <template v-else>
      <div class="grid2" style="gap:18px;align-items:start;margin-top:12px">
        <div>
          <div class="note"><i class="ic i-info"></i><span>تبقى ملفاتك في مكانها وتُشفَّر قطعة قطعة. إن انقطعت الكهرباء أو فُصل القرص يُكمل التشفير من حيث توقف دون أن يضيع شيء، ويمكن إيقافه مؤقتاً من قائمة العمليات ومتابعته لاحقاً. بعد الاكتمال لا يُفتح القرص إلا بـ QsCrypt.</span></div>
          <div class="note coral" style="margin-top:8px"><i class="ic i-alert"></i><span>أثناء التشفير وبعده قد يقول ويندوز إن القرص «يحتاج إلى تهيئة». اضغط «إلغاء» دائماً: التهيئة تمسح القرص.</span></div>
          <label class="lbl">كلمة المرور</label>
          <qs-field v-model="pw" icon="key" password></qs-field><qs-strength :pw="pw"></qs-strength>
          <qs-field v-model="confirm" password placeholder="أعد كتابتها" style="margin-top:8px"><i v-if="confirm && confirm === pw" class="ic s16 i-check mint"></i></qs-field>
          <div class="t-small muted" style="margin-top:4px">8 أحرف على الأقل. أو اتركها فارغة واختر جهات اتصال تفتحه بهويتها.</div>
          <div class="grid2" style="margin-top:10px">
            <div><label class="lbl">الخوارزمية</label><qs-select v-model="qea" :options="QS_EAS"></qs-select></div>
            <div><label class="lbl">قوة Argon2id</label><qs-select v-model="kdf" :options="KDFS"></qs-select></div>
          </div>
          <algo-card :info="qea === 5 ? ALGO.qscrypt : ALGO.ea[qea]" kind="التشفير"></algo-card>
          <label class="t-small" style="display:flex;gap:8px;align-items:flex-start;margin-top:14px;line-height:1.7"><qs-switch v-model="sure"></qs-switch><span>نسختُ ما يهمني من هذا القرص احتياطياً، وسأُبقيه موصولاً حتى ينتهي. (الطريقة آمنة من الانقطاع، لكن النسخة الاحتياطية تحميك من عطل القرص نفسه.)</span></label>
          <div v-if="err" class="note coral" style="margin-top:12px"><i class="ic i-alert"></i><span>{{ err }}</span></div>
        </div>
        <div><div class="t-label" style="margin-bottom:8px">من يستطيع الفتح والحماية</div><protection-editor :p="prot"></protection-editor></div>
      </div>
    </template>
  </div>
  <div class="foot"><span style="flex:1"></span>
    <button class="btn primary" style="width:220px" :disabled="!canStart" @click="start"><i class="ic i-lock"></i>{{ busy ? 'جارٍ البدء…' : 'ابدأ التشفير' }}</button>
  </div>`,
};
