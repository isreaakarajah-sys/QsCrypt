// QsCrypt Setup: the installer's screens (no framework, no network).
//
// The app's Hacen fonts are sealed with the activation code. Before the code
// is typed, fixed texts are outlines of those fonts (art.css, made by
// tools/setup_art.py), like the app's activation screen. Once the code opens
// the installer, the real fonts are opened in memory (setup_font) and the
// remaining screens are set in them. The uninstaller gets them from QsCrypt's
// own copy on this Windows account.
'use strict';

(() => {
  const T = window.__TAURI__;
  const invoke = (cmd, args) => T.core.invoke(cmd, args);
  const win = () => T.window.getCurrentWindow();
  const ART = window.QS_ART || {};

  const S = {
    info: null,
    mode: 'install',
    step: 'welcome',
    code: '',
    reveal: false,
    status: null, // { kind: 'busy' | 'bad' | 'good' | 'wait', art, n }
    waitUntil: 0,
    files: [],
    dir: '',
    desktop: true,
    startMenu: true,
    dokany: true,
    free: null,
    prog: { stage: '', done: 0, total: 1, file: '' },
    report: null,
    error: '',
    busy: false,
    removeData: false,
    launch: true,
    modal: null,
    fonts: false,
  };

  // ------------------------------------------------------------ icons and outlines

  const P = {
    minus: '<path d="M6 12h12"/>',
    x: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
    next: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
    back: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14.5 8.5l2 2"/>',
    eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    eyeOff: '<path d="M3 3l18 18M10.6 5.1C11 5 11.5 5 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4.2M6.6 6.6C3.9 8.4 2 12 2 12s3.6 7 10 7c1.6 0 3-.4 4.3-1M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
    shield: '<path d="M12 3l8 3v6c0 4.6-3.4 8.4-8 9-4.6-.6-8-4.4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
    folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/>',
    monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    grid: '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>',
    hdd: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M5 13l2.5-8h9L19 13M7 16.5h.01M11 16.5h6"/>',
    link: '<path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1"/>',
    offline: '<path d="M3 3l18 18M8.5 16.5a5 5 0 0 1 7 0M5 12.5a10 10 0 0 1 4-2.4M19 12.5a10 10 0 0 0-2.8-2M2 8.8a15 15 0 0 1 4.2-2.6M22 8.8A15 15 0 0 0 10.7 5.1M12 20h.01"/>',
    vault: '<rect x="3" y="4" width="18" height="16" rx="2.5"/><circle cx="12" cy="12" r="4"/><path d="M12 8v1.5M12 14.5V16M8 12h1.5M14.5 12H16M6.5 20v1.5M17.5 20v1.5"/>',
    alert: '<path d="M12 3.5l9.5 17h-19L12 3.5z"/><path d="M12 10v4.5M12 17.5h.01"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14.7-4.3L4 8M4 4v4h4M4 13a8 8 0 0 0 14.7 4.3L20 16M20 20v-4h-4"/>',
    download: '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
    trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
    lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  };
  const ic = (name, cls = '') => `<svg class="ic ${cls}" viewBox="0 0 24 24" aria-hidden="true">${P[name] || ''}</svg>`;

  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  /** A fixed text, drawn in the app's own font (see art.css). */
  const A = (name, cls = '') => `<i class="art a-${name} ${cls}" role="img" aria-label="${esc(ART[name] || '')}"></i>`;
  const ltr = (s) => `<bdi class="ltr">${esc(s)}</bdi>`;
  const num = (s) => `<span class="num">${esc(s)}</span>`;
  const $ = (sel) => document.querySelector(sel);

  function size(bytes) {
    if (bytes == null || !isFinite(bytes)) return '—';
    const units = ['بايت', 'كيلوبايت', 'ميغابايت', 'غيغابايت', 'تيرابايت'];
    let v = Number(bytes);
    let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
    const n = i === 0 ? String(Math.round(v)) : v >= 100 ? String(Math.round(v)) : v.toFixed(1).replace(/\.0$/, '');
    return `${ltr(n)} ${units[i]}`;
  }

  function errorText(e) {
    const s = String(e || '');
    if (s.startsWith('app_running')) return 'QsCrypt يعمل الآن. أغلقه من أيقونته بجانب الساعة (اختر «خروج»)، ثم اضغط «إعادة المحاولة».';
    if (s.startsWith('no_write')) return 'لا يمكن الكتابة في هذا المجلد. ارجع واختر مجلداً آخر، مثل المجلد المقترح.';
    if (s.startsWith('no_space')) return 'لا توجد مساحة كافية على هذا القرص. ارجع واختر قرصاً آخر، أو أفرغ بعض المساحة.';
    if (s.startsWith('bad_dir')) return 'مسار المجلد غير صالح. ارجع واختر مجلداً آخر.';
    if (s.startsWith('locked')) return 'انتهت الجلسة. ارجع وأدخل كلمة التفعيل من جديد.';
    if (s.startsWith('broken')) return 'هذا المثبّت ناقص أو تالف. اطلب نسخة جديدة منه.';
    if (s.startsWith('not_installed')) return 'QsCrypt غير مثبّت على هذا الجهاز.';
    return 'تعذّر الإكمال: ' + s.replace(/^failed:/, '');
  }

  const installed = () => S.info && S.info.installed;
  const hasDokany = () => S.files.some((f) => f.toLowerCase() === 'dokansetup.exe');
  const willDokany = () => S.dokany && hasDokany() && !(S.info && S.info.dokany);
  const btn = (cls, act, label, before = '', extra = '', after = '') => `<button class="btn ${cls}" data-act="${act}" ${extra}>${before}${A(label)}${after}</button>`;

  // ------------------------------------------------------------ the real fonts

  const FACES = [['HacenXXL', 'hacen_xxl.ttf'], ['HacenXL', 'hacen_xl.ttf'], ['HacenPrint', 'hacen_print.ttf']];

  async function loadFonts() {
    if (S.fonts) return true;
    try {
      for (const [family, file] of FACES) {
        const data = await invoke('setup_font', { name: file });
        const face = new FontFace(family, data);
        await face.load();
        document.fonts.add(face);
      }
      document.documentElement.classList.add('hacen');
      S.fonts = true;
    } catch (_) {
      S.fonts = false;
    }
    return S.fonts;
  }

  // ------------------------------------------------------------ frame

  const INSTALL_STEPS = [['welcome', 'st_welcome'], ['password', 'st_code'], ['options', 'st_options'], ['progress', 'st_install'], ['done', 'st_ready']];
  const UNINSTALL_STEPS = [['confirm', 'st_confirm'], ['progress', 'st_remove'], ['done', 'st_removed']];

  function titlebar() {
    const version = S.mode === 'uninstall' ? installed() && installed().version : S.info && S.info.version;
    return `<header class="tb">
      <div class="brand"><img src="img/emblem.svg" alt=""><span class="name">QsCrypt</span>${A(S.mode === 'uninstall' ? 'tb_uninstall' : 'tb_install', 'what')}${version ? `<span class="pill">${esc(version)}</span>` : ''}</div>
      <div class="drag" data-tauri-drag-region></div>
      <button class="wbtn" data-act="min" title="تصغير" aria-label="تصغير">${ic('minus')}</button>
      <button class="wbtn x" data-act="close" title="إغلاق" aria-label="إغلاق" ${S.busy ? 'disabled' : ''}>${ic('x')}</button>
    </header>`;
  }

  function sidebar() {
    const steps = S.mode === 'uninstall' ? UNINSTALL_STEPS : INSTALL_STEPS;
    const at = Math.max(0, steps.findIndex(([k]) => k === S.step));
    const doneAll = S.step === 'done' && !S.error;
    const items = steps.map(([, label], i) => {
      const cls = i < at || (doneAll && i === at) ? 'done' : i === at ? 'cur' : '';
      return `<li class="${cls}"><span class="dot">${cls === 'done' ? ic('check') : ''}</span>${A(label)}</li>`;
    }).join('');
    return `<aside class="side ${S.busy ? 'busy' : ''}">
      <div class="halo"></div>
      <div class="logo">
        <img class="emblem" src="img/emblem.svg" alt="">
        <img class="wordmark" src="img/wordmark.svg" alt="QsCrypt">
        ${A('tagline', 'tag')}
      </div>
      ${S.mode === 'broken' ? '' : `<ol class="steps">${items}</ol>`}
      <div class="foot">${ic('offline')}${A('foot')}</div>
    </aside>`;
  }

  // ------------------------------------------------------------ before the code: outlines

  function welcome() {
    const i = installed();
    const mb = S.info.size ? (S.info.size / 1048576).toFixed(1).replace(/\.0$/, '') : '—';
    const tail = i
      ? `<div class="note brass">${ic('refresh')}${A('w_update')}</div>`
      : `<div class="meta"><span>${A('m_version')}${num(S.info.version || '')}</span><span>${A('m_size')}${num(mb)}${A('m_mb')}</span><span>${A('m_user')}</span></div>`;
    return {
      body: `<div class="welcome"><div class="eyebrow">${A('eb1')}</div>
        <h1>${A('w_title')}</h1>
        <div class="lead">${A('w_lead')}</div>
        <div class="feats">
          <div class="feat"><span class="fi">${ic('vault')}</span><div class="tx">${A('f1_t')}${A('f1_d')}</div></div>
          <div class="feat"><span class="fi">${ic('link')}</span><div class="tx">${A('f2_t')}${A('f2_d')}</div></div>
          <div class="feat"><span class="fi">${ic('shield')}</span><div class="tx">${A('f3_t')}${A('f3_d')}</div></div>
        </div>
        ${tail}</div>`,
      foot: `${btn('text', 'close', 'b_cancel')}<span class="grow"></span>${btn('primary', 'toPassword', 'b_next', '', 'data-primary', ic('next'))}`,
    };
  }

  function statusHtml() {
    const st = S.status;
    if (!st) return '';
    if (st.kind === 'busy') return `<span class="spin"></span>${A('s_checking')}`;
    if (st.kind === 'good') return `${ic('check')}${A('s_good')}`;
    if (st.kind === 'wait') return `${ic('alert')}${A('s_wait')}${num(st.n)}${A('s_seconds')}`;
    return `${ic('alert')}${A(st.art || 's_wrong')}`;
  }

  function password() {
    const locked = S.waitUntil > Date.now();
    const busy = S.status && S.status.kind === 'busy';
    const cls = S.status && (S.status.kind === 'bad' || S.status.kind === 'wait') ? 'bad' : S.status && S.status.kind === 'good' ? 'good' : '';
    return {
      body: `<div class="eyebrow">${A('eb2')}</div>
        <h1>${A('p_title')}</h1>
        <div class="lead">${A('p_lead')}</div>
        <div class="code ${cls} ${S.code ? 'filled' : ''}" id="codebox">
          <span class="kic">${ic('key')}</span>
          <span class="ph">${A('p_placeholder')}</span>
          <input id="code" type="${S.reveal ? 'text' : 'password'}" value="${esc(S.code)}" aria-label="${esc(ART.p_placeholder || '')}" autocomplete="off" autocorrect="off" spellcheck="false" maxlength="64" ${locked || busy ? 'disabled' : ''}>
          <button class="eye" data-act="reveal" title="${S.reveal ? 'إخفاء' : 'إظهار'}" aria-label="${S.reveal ? 'إخفاء' : 'إظهار'}">${ic(S.reveal ? 'eyeOff' : 'eye')}</button>
        </div>
        <div class="status ${cls}" id="status" role="status" aria-live="polite">${statusHtml()}</div>
        <div class="note">${ic('lock')}${A('p_note')}</div>`,
      foot: `${btn('ghost', 'toWelcome', 'b_back', ic('back'))}<span class="grow"></span>
        <button class="btn primary" id="unlock" data-act="unlock" data-primary ${!S.code.trim() || locked || busy ? 'disabled' : ''}>${busy ? '<span class="spin"></span>' : ''}${A('b_unlock')}${ic('next')}</button>`,
    };
  }

  function broken() {
    return {
      body: `<svg class="okmark bad" viewBox="0 0 84 84" aria-hidden="true"><circle cx="42" cy="42" r="37"/><path d="M42 26v20M42 57v.5"/></svg>
        <h1>${A('x_title')}</h1>
        <div class="lead">${A('x_lead')}</div>`,
      foot: `<span class="grow"></span>${btn('primary', 'exit', 'b_close', '', 'data-primary')}`,
    };
  }

  // ------------------------------------------------------------ after the code: the real fonts

  function eyebrow(n) {
    return `<div class="eyebrow">${A('eb' + n)}</div>`;
  }

  function spaceLine() {
    const need = S.info && S.info.size;
    if (S.free == null) return `<div class="space" id="space">يحتاج البرنامج ${size(need)}</div>`;
    const short = need && S.free < need + 32 * 1024 * 1024;
    return `<div class="space ${short ? 'bad' : ''}" id="space">${short ? 'المساحة غير كافية: ' : ''}المتاح على القرص ${size(S.free)} · يحتاج البرنامج ${size(need)}</div>`;
  }

  function options() {
    const dok = !hasDokany() ? '' : S.info.dokany
      ? `<div class="opt fixed">${ic('hdd')}<div class="tx"><div class="a">فتح الحاويات كأقراص (Dokany)</div><div class="b">مثبّت على هذا الجهاز من قبل.</div></div><span class="badge">مثبّت</span></div>`
      : `<div class="opt" data-act="toggle" data-key="dokany" role="switch" aria-checked="${S.dokany}" tabindex="0">${ic('hdd')}<div class="tx"><div class="a">فتح الحاويات كأقراص (Dokany)</div><div class="b">برنامج تشغيل مجاني وموقّع، يُثبَّت مرة واحدة ويطلب موافقة المدير.</div></div><span class="sw ${S.dokany ? 'on' : ''}"></span></div>`;
    const short = S.free != null && S.info.size && S.free < S.info.size + 32 * 1024 * 1024;
    return {
      body: `${eyebrow(3)}
        <h1>خيارات التثبيت</h1>
        <p class="lead">الإعداد المقترح يناسب أغلب الناس. يُثبَّت البرنامج لهذا المستخدم فقط، ولا يحتاج صلاحيات المدير.</p>
        <div class="label">مكان البرنامج</div>
        <div class="loc">${ic('folder')}<span class="path" id="path" title="${esc(S.dir)}">${esc(S.dir)}</span>
          ${btn('ghost sm', 'browse', 'b_change')}</div>
        ${spaceLine()}
        <div class="opts">
          <div class="opt" data-act="toggle" data-key="desktop" role="switch" aria-checked="${S.desktop}" tabindex="0">${ic('monitor')}<div class="tx"><div class="a">اختصار على سطح المكتب</div></div><span class="sw ${S.desktop ? 'on' : ''}"></span></div>
          <div class="opt" data-act="toggle" data-key="startMenu" role="switch" aria-checked="${S.startMenu}" tabindex="0">${ic('grid')}<div class="tx"><div class="a">اختصار في قائمة ابدأ</div></div><span class="sw ${S.startMenu ? 'on' : ''}"></span></div>
          ${dok}
        </div>`,
      foot: `${btn('ghost', 'toWelcome', 'b_back', ic('back'))}<span class="grow"></span>
        ${btn('primary', 'install', 'b_install', ic('download'), `data-primary ${short || !S.dir.trim() ? 'disabled' : ''}`)}`,
    };
  }

  function stagesFor() {
    if (S.mode === 'uninstall') {
      const list = [['files', 'حذف ملفات البرنامج'], ['shortcuts', 'الاختصارات وأنواع الملفات']];
      if (S.removeData) list.push(['data', 'حذف الإعدادات']);
      list.push(['done', 'حذفه من قائمة التطبيقات']);
      return list;
    }
    const list = [['unlock', 'فك تشفير البرنامج'], ['files', 'نسخ الملفات'], ['shortcuts', 'الاختصارات والتسجيل في ويندوز'], ['activate', 'تفعيل QsCrypt على هذا الجهاز']];
    if (willDokany()) list.push(['dokany', 'تثبيت Dokany (بموافقة المدير)']);
    return list;
  }

  function percent() {
    const p = S.prog;
    if (S.mode === 'uninstall') return { files: 25, shortcuts: 55, data: 80, done: 100 }[p.stage] ?? 5;
    const dok = willDokany();
    if (p.stage === 'files') return Math.round(4 + 76 * Math.min(1, p.done / Math.max(1, p.total)));
    if (p.stage === 'shortcuts') return 84;
    if (p.stage === 'activate') return dok ? 89 : 93;
    if (p.stage === 'dokany') return 95;
    if (p.stage === 'done') return 100;
    return 3;
  }

  function stageRows() {
    const list = stagesFor();
    const order = list.map(([k]) => k);
    let at = order.indexOf(S.prog.stage);
    if (S.prog.stage === 'done') at = order.length;
    if (at < 0) at = S.mode === 'uninstall' ? 0 : 1;
    return list.map(([k, label], i) => {
      const cls = i < at ? 'done' : i === at ? (S.error ? '' : 'cur') : '';
      const sd = cls === 'done' ? ic('check') : cls === 'cur' ? '<span class="spin"></span>' : '';
      return `<div class="stage ${cls}" data-stage="${k}"><span class="sd">${sd}</span><span>${label}</span></div>`;
    }).join('');
  }

  function progressWhat() {
    const p = S.prog;
    if (S.error) return 'توقّف';
    if (p.stage === 'files' && p.file) return (S.mode === 'uninstall' ? 'حذف ' : 'نسخ ') + ltr(p.file);
    if (p.stage === 'dokany') return 'وافِق على نافذة ويندوز لإكمال Dokany';
    if (p.stage === 'activate') return 'تجهيز الخطوط والتفعيل';
    return '';
  }

  function progress() {
    const un = S.mode === 'uninstall';
    const pct = percent();
    const err = S.error ? `<div class="note coral prog-note">${ic('alert')}<div>${esc(errorText(S.error))}</div></div>` : '';
    return {
      still: true,
      body: `${un ? `<div class="eyebrow">${A('eb_un')}</div>` : eyebrow(4)}
        <h1>${S.error ? (un ? 'توقّفت الإزالة' : 'توقّف التثبيت') : un ? 'جارٍ إزالة QsCrypt' : 'جارٍ تثبيت QsCrypt'}</h1>
        <p class="lead">${S.error ? 'لم يتغيّر شيء من إعداداتك. صحّح ما يلي ثم أعد المحاولة.' : 'لحظات قليلة. لا تغلق هذه النافذة.'}</p>
        <div class="prog">
          <div class="row"><span class="pct" id="pct">${pct}<small>%</small></span><span class="what" id="what">${progressWhat()}</span></div>
          <div class="bar ${S.error ? 'stop' : ''}"><i id="bar" style="width:${pct}%"></i></div>
        </div>
        ${S.error ? err : `<div class="stages" id="stages">${stageRows()}</div>`}`,
      foot: S.error
        ? `${btn('ghost', un ? 'toConfirm' : 'toOptions', 'b_back', ic('back'))}<span class="grow"></span>
           ${btn('primary', un ? 'uninstall' : 'install', 'b_retry', ic('refresh'), 'data-primary')}`
        : `<span class="grow"></span><button class="btn primary" disabled><span class="spin"></span>${A(un ? 'b_removing' : 'b_installing')}</button>`,
    };
  }

  function okMark() {
    return `<svg class="okmark" viewBox="0 0 84 84" aria-hidden="true"><circle cx="42" cy="42" r="37"/><path d="M27 43.5l10 10L58 32"/></svg>`;
  }

  function done() {
    const r = S.report || {};
    const where = [S.startMenu && 'قائمة ابدأ', S.desktop && 'سطح المكتب'].filter(Boolean);
    const whereText = where.length ? ` ستجده في ${where.join(' وعلى ')}.` : '';
    const notes = [];
    if (!r.activated) notes.push(`<div class="note brass">${ic('key')}<div>سيطلب QsCrypt كلمة التفعيل مرة واحدة عند أول تشغيل.</div></div>`);
    if (r.dokany === 'installed') notes.push(`<div class="note mint">${ic('hdd')}<div>ثُبِّت Dokany. افتح أي حاوية واختر «ركّب كقرص» لتظهر في «هذا الكمبيوتر».</div></div>`);
    if (r.dokany === 'cancelled') notes.push(`<div class="note">${ic('hdd')}<div>لم يُثبَّت Dokany لأن موافقة المدير لم تُعطَ. تستطيع تثبيته لاحقاً من «الإعدادات ← حول» داخل البرنامج.</div></div>`);
    if (r.dokany === 'failed') notes.push(`<div class="note coral">${ic('alert')}<div>تعذّر تثبيت Dokany. تستطيع تثبيته لاحقاً من «الإعدادات ← حول» داخل البرنامج.</div></div>`);
    if (r.shortcuts === false) notes.push(`<div class="note">${ic('alert')}<div>تعذّر إنشاء بعض الاختصارات. البرنامج موجود في مجلده: ${ltr(r.dir || S.dir)}</div></div>`);
    return {
      body: `${okMark()}
        <h1>QsCrypt جاهز</h1>
        <p class="lead">${r.activated ? 'تم التثبيت والتفعيل على هذا الجهاز.' : 'تم التثبيت على هذا الجهاز.'}${whereText}</p>
        ${notes.join('')}
        <div class="check" data-act="toggle" data-key="launch" role="checkbox" aria-checked="${S.launch}" tabindex="0"><span class="box ${S.launch ? 'on' : ''}">${ic('check')}</span><span>شغّل QsCrypt الآن</span></div>`,
      foot: `<span class="grow"></span>${btn('primary', 'finish', 'b_finish', '', 'data-primary')}`,
    };
  }

  function confirmUninstall() {
    const dir = S.info.target || (installed() && installed().dir) || '';
    const warn = S.removeData ? `<div class="note coral">${ic('alert')}<div>تُحذف هويتك ومفاتيحك من هذا الجهاز نهائياً، فلا تُفتح عليه الرسائل المشفّرة لك بعد ذلك. تأكد أن عندك نسخة احتياطية أو جهازاً مربوطاً.</div></div>` : '';
    return {
      body: `<div class="eyebrow">${A('eb_un')}</div>
        <h1>إزالة QsCrypt</h1>
        <p class="lead">سيُحذف البرنامج واختصاراته وتسجيله من هذا الجهاز.</p>
        ${dir ? `<div class="loc ro">${ic('folder')}<span class="path" title="${esc(dir)}">${esc(dir)}</span></div>` : ''}
        <div class="note mint">${ic('shield')}<div>حاوياتك وملفاتك المشفّرة لا تُمسّ: هي ملفاتك أنت، وتبقى حيث وضعتها.</div></div>
        <div class="opts" style="margin-top:16px">
          <div class="opt" data-act="toggle" data-key="removeData" role="switch" aria-checked="${S.removeData}" tabindex="0">${ic('trash')}<div class="tx"><div class="a">احذف إعدادات QsCrypt أيضاً</div><div class="b">الهوية وجهات الاتصال ورمز القفل والمفضلة على هذا الجهاز.</div></div><span class="sw ${S.removeData ? 'on' : ''}"></span></div>
        </div>
        <div style="margin-top:12px">${warn}</div>`,
      foot: `${btn('text', 'exit', 'b_cancel')}<span class="grow"></span>${btn('danger', 'uninstall', 'b_remove', ic('trash'), 'data-primary')}`,
    };
  }

  function uninstalled() {
    const dok = S.info && S.info.dokany ? `<div class="note">${ic('hdd')}<div>بقي Dokany مثبّتاً لأنه برنامج مستقل. تستطيع إزالته من «التطبيقات المثبتة» في ويندوز إن لم تعد تحتاجه.</div></div>` : '';
    return {
      body: `${okMark()}
        <h1>تمت إزالة QsCrypt</h1>
        <p class="lead">${S.removeData ? 'حُذف البرنامج وإعداداته من هذا الجهاز.' : 'حُذف البرنامج، وبقيت إعداداتك إن أعدت تثبيته.'} حاوياتك ما زالت في مكانها.</p>
        ${dok}`,
      foot: `<span class="grow"></span>${btn('primary', 'exit', 'b_finish', '', 'data-primary')}`,
    };
  }

  function modal() {
    if (!S.modal) return '';
    const m = S.modal;
    const head = m.art ? `<h2>${A(m.title)}</h2><div class="p">${A(m.text)}</div>` : `<h2>${m.title}</h2><p>${m.text}</p>`;
    return `<div class="scrim" data-act="modalNo"><div class="dlg" role="dialog" aria-modal="true" data-act="none">
      ${head}
      <div class="acts">${btn('ghost sm', 'modalNo', m.no)}${btn((m.danger ? 'danger' : 'primary') + ' sm', 'modalYes', m.yes, '', 'data-primary')}</div>
    </div></div>`;
  }

  function current() {
    if (S.mode === 'broken') return broken();
    if (S.mode === 'uninstall') {
      if (S.step === 'confirm') return confirmUninstall();
      if (S.step === 'progress') return progress();
      return uninstalled();
    }
    switch (S.step) {
      case 'welcome': return welcome();
      case 'password': return password();
      case 'options': return options();
      case 'progress': return progress();
      default: return done();
    }
  }

  let lastStep = '';
  function render() {
    const scr = current();
    const animate = lastStep !== S.mode + S.step && !scr.still;
    lastStep = S.mode + S.step;
    document.getElementById('app').innerHTML = `<div class="shell">${titlebar()}<div class="body">${sidebar()}
      <main class="main"><section class="page ${animate ? '' : 'still'}">${scr.body}</section><footer class="footer">${scr.foot}</footer></main></div>${modal()}</div>`;
    const code = $('#code');
    if (code && !code.disabled) {
      code.addEventListener('input', () => {
        S.code = code.value;
        const box = $('#codebox');
        if (box) box.classList.toggle('filled', !!S.code);
        if (S.status && S.status.kind !== 'busy' && S.status.kind !== 'wait') { S.status = null; paintStatus(); }
        const b = $('#unlock');
        if (b) b.disabled = !S.code.trim() || S.waitUntil > Date.now();
      });
      code.focus();
      code.setSelectionRange(code.value.length, code.value.length);
    }
    if (S.modal) { const n = document.querySelector('.dlg [data-act="modalNo"]'); if (n) n.focus(); }
  }

  function paintStatus() {
    const st = $('#status');
    const box = $('#codebox');
    if (!st || !box) return;
    const kind = S.status ? S.status.kind : '';
    const cls = kind === 'bad' || kind === 'wait' ? 'bad' : kind === 'good' ? 'good' : '';
    st.className = 'status ' + cls;
    st.innerHTML = statusHtml();
    box.classList.remove('bad', 'good');
    if (cls) { void box.offsetWidth; box.classList.add(cls); }
  }

  function paintProgress() {
    if (S.step !== 'progress') return;
    const pct = percent();
    const b = $('#bar'); if (b) b.style.width = pct + '%';
    const p = $('#pct'); if (p) p.innerHTML = `${pct}<small>%</small>`;
    const w = $('#what'); if (w) w.innerHTML = progressWhat();
    const s = $('#stages'); if (s) s.innerHTML = stageRows();
  }

  // ------------------------------------------------------------ actions

  function go(step) { S.step = step; S.modal = null; render(); }

  async function refreshSpace() {
    try {
      const r = await invoke('setup_space', { dir: S.dir });
      S.free = r && typeof r.free === 'number' ? r.free : null;
    } catch (_) { S.free = null; }
    if (S.step === 'options') render();
  }

  let waitTimer = 0;
  function startWait(secs) {
    S.waitUntil = Date.now() + secs * 1000;
    clearInterval(waitTimer);
    const tick = () => {
      const left = Math.ceil((S.waitUntil - Date.now()) / 1000);
      if (left <= 0) {
        clearInterval(waitTimer);
        S.waitUntil = 0;
        S.status = { kind: 'bad', art: 's_again' };
        if (S.step === 'password') render();
        return;
      }
      S.status = { kind: 'wait', n: left };
      if (S.step === 'password') paintStatus();
    };
    tick();
    waitTimer = setInterval(tick, 1000);
    if (S.step === 'password') render();
  }

  async function unlock() {
    if (!S.code.trim() || S.waitUntil > Date.now() || (S.status && S.status.kind === 'busy')) return;
    S.status = { kind: 'busy' };
    render();
    let r;
    try { r = await invoke('setup_unlock', { code: S.code }); } catch (e) { r = { ok: false, error: String(e) }; }
    if (r && r.ok) {
      S.files = Array.isArray(r.files) ? r.files : [];
      await loadFonts();
      S.status = { kind: 'good' };
      render();
      setTimeout(() => { if (S.step === 'password') { S.status = null; go('options'); refreshSpace(); } }, 450);
      return;
    }
    if (r && r.broken) { S.mode = 'broken'; render(); return; }
    if (r && r.wait > 0) { S.status = null; startWait(r.wait); return; }
    S.status = { kind: 'bad', art: r && r.tries >= 3 ? 's_wrong_hint' : 's_wrong' };
    render();
  }

  async function browse() {
    try {
      const picked = await T.dialog.open({ directory: true, multiple: false, defaultPath: S.dir, title: 'اختر مكان QsCrypt' });
      if (!picked || Array.isArray(picked)) return;
      let dir = String(picked).replace(/[\\/]+$/, '');
      if (!/(^|[\\/])QsCrypt$/i.test(dir)) dir += '\\QsCrypt';
      S.dir = dir;
      S.free = null;
      render();
      refreshSpace();
    } catch (_) { /* closed */ }
  }

  async function install() {
    S.step = 'progress';
    S.error = '';
    S.busy = true;
    S.prog = { stage: 'files', done: 0, total: 1, file: '' };
    render();
    try {
      S.report = await invoke('setup_install', { dir: S.dir, desktop: S.desktop, startMenu: S.startMenu, dokany: willDokany() });
      S.busy = false;
      S.prog = { stage: 'done', done: 1, total: 1, file: '' };
      paintProgress();
      setTimeout(() => go('done'), 380);
    } catch (e) {
      S.busy = false;
      S.error = String(e);
      render();
    }
  }

  async function uninstall() {
    S.step = 'progress';
    S.error = '';
    S.busy = true;
    S.prog = { stage: 'files', done: 0, total: 4, file: '' };
    render();
    try {
      await invoke('setup_uninstall', { removeData: S.removeData });
      S.busy = false;
      S.prog = { stage: 'done', done: 4, total: 4, file: '' };
      paintProgress();
      setTimeout(() => go('done'), 380);
    } catch (e) {
      S.busy = false;
      S.error = String(e);
      render();
    }
  }

  function exit() { invoke('setup_exit').catch(() => win().close()); }

  async function finish() {
    if (S.launch && S.report && S.report.dir) {
      try { await invoke('setup_launch', { dir: S.report.dir }); } catch (_) { /* nothing to do */ }
    }
    exit();
  }

  function requestClose() {
    if (S.busy) return;
    if (S.step === 'done' || S.mode === 'broken') { exit(); return; }
    if (S.mode === 'uninstall' && S.step === 'confirm') { exit(); return; }
    S.modal = S.mode === 'uninstall'
      ? { title: 'إيقاف الإزالة؟', text: 'سيبقى QsCrypt مثبّتاً كما هو.', yes: 'b_stop', no: 'b_continue', danger: false, then: exit }
      : { art: true, title: 'd_title', text: 'd_text', yes: 'b_cancel_install', no: 'b_continue', danger: true, then: exit };
    render();
  }

  const actions = {
    min: () => win().minimize(),
    close: requestClose,
    exit,
    finish,
    toWelcome: () => { S.status = null; go('welcome'); },
    toPassword: () => { if (S.files.length) { go('options'); refreshSpace(); } else go('password'); },
    toOptions: () => { S.error = ''; go('options'); refreshSpace(); },
    toConfirm: () => { S.error = ''; go('confirm'); },
    unlock,
    reveal: () => { S.reveal = !S.reveal; render(); },
    browse,
    install,
    uninstall,
    toggle: (el) => { const k = el.dataset.key; S[k] = !S[k]; render(); },
    none: () => {},
    modalNo: () => { S.modal = null; render(); },
    modalYes: () => { const then = S.modal && S.modal.then; S.modal = null; render(); if (then) then(); },
  };

  document.addEventListener('click', (e) => {
    const el = e.target.closest('[data-act]');
    if (!el || el.disabled) return;
    const fn = actions[el.dataset.act];
    if (fn) { e.preventDefault(); fn(el); }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { e.preventDefault(); if (S.modal) actions.modalNo(); else requestClose(); return; }
    if (e.key === 'Enter') {
      const t = e.target;
      if (t && t.matches && t.matches('[role="switch"], [role="checkbox"]')) { e.preventDefault(); t.click(); return; }
      if (t && t.tagName === 'BUTTON') return;
      const b = document.querySelector(S.modal ? '.dlg [data-primary]' : '.footer [data-primary]');
      if (b && !b.disabled) { e.preventDefault(); b.click(); }
    }
    if (e.key === ' ' && e.target && e.target.matches && e.target.matches('[role="switch"], [role="checkbox"]')) { e.preventDefault(); e.target.click(); }
    // No reload, no find, no zoom: it is a program, not a page.
    if ((e.ctrlKey && ['r', 'f', 'p', 'g', 'u', '+', '-', '=', '0'].includes(e.key.toLowerCase())) || e.key === 'F5' || e.key === 'F3') e.preventDefault();
  });
  document.addEventListener('contextmenu', (e) => { if (!(e.target && e.target.id === 'code')) e.preventDefault(); });
  document.addEventListener('dragover', (e) => e.preventDefault());
  document.addEventListener('drop', (e) => e.preventDefault());

  // ------------------------------------------------------------ start

  async function start() {
    try { S.info = await invoke('setup_info'); } catch (e) { S.info = { mode: 'broken' }; }
    S.mode = S.info.mode || 'broken';
    S.step = S.mode === 'uninstall' ? 'confirm' : 'welcome';
    S.dir = S.info.defaultDir || '';
    S.dokany = !S.info.dokany;
    // The uninstaller reads the fonts QsCrypt keeps on this Windows account.
    if (S.info.fonts) await loadFonts();
    await T.event.listen('setup-progress', (ev) => {
      const p = ev.payload || {};
      S.prog = { stage: p.stage || '', done: Number(p.done) || 0, total: Number(p.total) || 1, file: p.file || '' };
      paintProgress();
    });
    await T.event.listen('setup-close-requested', requestClose);
    if (S.mode === 'uninstall') { try { await win().setTitle('إزالة QsCrypt'); } catch (_) { /* fine */ } }
    render();
    if (window.__qsSetupPreview) window.__qsSetupPreview({ S, render, go, paintProgress, startWait, loadFonts });
    requestAnimationFrame(() => { win().show(); win().setFocus(); });
  }

  start();
})();
