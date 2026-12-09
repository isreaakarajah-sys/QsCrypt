// Short cards on the encryption choices offered when a container is made:
// how safe, how fast, who it suits, and which one is recommended. Only the
// options the engine actually offers (see EAS, VC_PRFS, TC_PRFS and METHODS
// in newvol.js, and the fixed QsCrypt format).

/** sec / speed: 1 (low) to 5 (high). */
export const ALGO = {
  ea: {
    1: { name: 'AES', sec: 5, speed: 5, rec: true, who: 'الاختيار الأفضل لمعظم الناس', note: 'المعيار العالمي، بمفتاح 256 بت. معالجات اليوم تسرّعه في العتاد (AES-NI)، فهو الأسرع بفارق كبير ولا يُعرف عنه ضعف عملي.' },
    2: { name: 'Serpent', sec: 5, speed: 2, who: 'من يفضّل هامش أمان أكبر على السرعة', note: 'من نهائيي مسابقة AES، بتصميم محافظ وجولات أكثر. أبطأ من AES بعدة مرات لأنه بلا تسريع عتادي.' },
    3: { name: 'Twofish', sec: 5, speed: 3, who: 'بديل جيد لمن لا يريد AES', note: 'من نهائيي مسابقة AES أيضاً، وما زال بلا ثغرة عملية. أبطأ من AES وأسرع من Serpent.' },
    4: { name: 'AES-Twofish', sec: 5, speed: 3, who: 'حماية مضاعفة بسرعة مقبولة', note: 'طبقتان بمفتاحين مستقلين: تبقى البيانات محمية لو كُسرت إحدى الخوارزميتين يوماً. أبطأ من AES وحده.' },
    5: { name: 'AES-Twofish-Serpent', sec: 5, speed: 1, who: 'أقصى حذر لبيانات طويلة العمر', note: 'ثلاث طبقات. أبطأ الخيارات بكثير، ويناسب الحاويات الصغيرة والملفات التي لا تُقرأ باستمرار.' },
    6: { name: 'Serpent-AES', sec: 5, speed: 2, who: 'حماية مضاعفة', note: 'طبقتان؛ Serpent يحدّ السرعة.' },
    7: { name: 'Serpent-Twofish-AES', sec: 5, speed: 1, who: 'أقصى حذر', note: 'ثلاث طبقات كسابقتها بترتيب آخر. بطيء.' },
    8: { name: 'Twofish-Serpent', sec: 5, speed: 2, who: 'حماية مضاعفة بلا AES', note: 'طبقتان لا تعتمدان على AES.' },
  },
  prf: {
    1: { name: 'SHA-512', sec: 5, speed: 4, rec: true, who: 'الاختيار الافتراضي والموصى به', note: 'يشتق المفتاح من كلمة المرور بمئات آلاف التكرارات، فيبطئ تخمين كلمة المرور كثيراً. سريع الفتح على الحواسيب الحديثة.' },
    2: { name: 'SHA-256', sec: 4, speed: 3, who: 'مقبول، بلا ميزة على SHA-512 هنا', note: 'آمن، لكن معالجات الرسوميات تخمّن به أسرع قليلاً من SHA-512.' },
    3: { name: 'Whirlpool', sec: 4, speed: 2, who: 'لمن يفضّل دالة غير SHA', note: 'آمنة وأقل انتشاراً، والفتح بها أبطأ.' },
    4: { name: 'RIPEMD-160', sec: 2, speed: 4, who: 'للتوافق مع حاويات TrueCrypt القديمة فقط', note: 'قديمة بناتج 160 بت، وصيغة TrueCrypt تكررها مرات قليلة، فالتخمين أسهل. للحاويات الجديدة اختر VeraCrypt أو QsCrypt.' },
  },
  method: {
    xts128: { name: 'XTS-AES 128', sec: 4, speed: 5, rec: true, who: 'الافتراضي في ويندوز 10 و11', note: 'الطريقة الحديثة لتشفير الأقراص، وأسرعها. مفتاح 128 بت ما زال بعيداً عن أي كسر عملي.' },
    xts256: { name: 'XTS-AES 256', sec: 5, speed: 4, who: 'لمن يريد مفتاحاً أطول', note: 'مثل السابقة بمفتاح 256 بت؛ الفرق في السرعة صغير.' },
    cbc128: { name: 'AES-CBC 128', sec: 3, speed: 4, who: 'للتوافق مع ويندوز 7 و8 فقط', note: 'طريقة أقدم وأضعف أمام تعديل البيانات على القرص.' },
    cbc256: { name: 'AES-CBC 256', sec: 3, speed: 4, who: 'للتوافق مع ويندوز 7 و8 فقط', note: 'مثل السابقة بمفتاح أطول.' },
  },
  kdf: {
    normal: { name: 'Argon2id · عادي', sec: 4, speed: 4, rec: true, who: 'معظم الناس، ويُفتح بسرعة على الحاسوب والجوال', note: '64 ميغابايت من الذاكرة و3 تمريرات لكل محاولة تخمين: تخمين كلمة المرور بمعالجات الرسوميات بطيء ومكلف جداً.' },
    strong: { name: 'Argon2id · قوي', sec: 5, speed: 3, who: 'كلمات مرور أقصر، أو بيانات أهم', note: '256 ميغابايت و4 تمريرات: كل محاولة تخمين أغلى بنحو 5 مرات. الفتح يأخذ ثانية أو اثنتين.' },
    max: { name: 'Argon2id · أقصى', sec: 5, speed: 1, who: 'الحاسوب فقط، لأقصى مقاومة للتخمين', note: '1 غيغابايت و4 تمريرات. الفتح أبطأ، وقد لا تكفي ذاكرة بعض الجوالات لفتحها.' },
  },
  qscrypt: { name: 'AES-Twofish-Serpent + Argon2id', sec: 5, speed: 2, rec: true, who: 'صيغة QsCrypt، خوارزميتها الافتراضية', note: 'ثلاث طبقات تشفير، ومفتاح يُشتق من كلمة المرور بـ Argon2id الذي يستهلك ذاكرة كبيرة، فيصعب التخمين بمعالجات الرسوميات. ومعها صلاحيات الأصدقاء والتوقيع.' },
};

/** Option lists with "موصى به" on the recommended one. */
export function marked(options, table) {
  return options.map((o) => (table[o.value] && table[o.value].rec ? { ...o, label: `${o.label} · موصى به` } : o));
}

export const AlgoCard = {
  props: { info: Object, kind: String },
  template: `<div v-if="info" class="algocard">
    <div class="ac-head"><span class="t-item">{{ info.name }}</span><span v-if="kind" class="t-small muted">{{ kind }}</span><span v-if="info.rec" class="tag mint">موصى به</span></div>
    <div class="ac-meters">
      <span>الأمان</span><i v-for="n in 5" :key="'s' + n" :class="{on: n <= info.sec}"></i>
      <span style="margin-inline-start:14px">السرعة</span><i v-for="n in 5" :key="'p' + n" :class="{on: n <= info.speed, sp: true}"></i>
    </div>
    <div class="t-small" style="margin-top:6px"><b>يناسب:</b> {{ info.who }}</div>
    <div class="t-small muted" style="margin-top:4px;line-height:1.7">{{ info.note }}</div>
  </div>`,
};
