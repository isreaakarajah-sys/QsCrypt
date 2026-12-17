// The vault browser: folders and files of an open vault, adding and saving
// files, copy / cut / paste (also between vaults), search, and mounting the
// vault as a drive letter.

import { ref, computed, watch, onMounted, onBeforeUnmount } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';
import { openMenu } from '../ui.js';

const spoolDir = () => C.winJoin(S.info.dataDir, 'spool');

/** Adds files and folders of this PC into a vault folder, as one job. */
export function importInto(s, destDir, paths) {
  if (s.info.readOnly) { C.fail('الخزنة مفتوحة للقراءة فقط.'); return null; }
  const title = paths.length === 1 ? `إضافة «${C.baseName(paths[0])}»` : `إضافة ${C.count(paths.length, ['عنصر', 'عنصرين', 'عناصر', 'عنصراً'])}`;
  return C.startJob(title, async (job) => {
    // Shown in the vault itself while it runs: the rows being added, and the progress.
    job.handle = s.handle;
    job.destDir = destDir;
    job.pending = paths.map((p) => ({ dest: C.joinPath(destDir, C.baseName(p)), name: C.baseName(p), dir: false, size: 0 }));
    job.detail = 'تحضير القائمة…';
    // What to copy: files, and folders with everything in them.
    const plan = [];
    for (const p of paths) {
      const st = await invoke('fs_stat', { path: p });
      if (!st.exists) continue;
      const name = C.baseName(p);
      const top = job.pending.find((x) => x.dest === C.joinPath(destDir, name));
      if (top) { top.dir = !!st.dir; top.size = st.dir ? 0 : st.size; }
      if (!st.dir) { plan.push({ src: p, dest: C.joinPath(destDir, name), size: st.size }); continue; }
      plan.push({ dir: true, dest: C.joinPath(destDir, name) });
      const w = await invoke('fs_walk', { path: p, max: 200000 });
      if (w.truncated) C.toast('المجلد كبير جداً؛ أُضيفت أول 200000 عنصر');
      for (const it of w.items) {
        const dest = C.joinPath(destDir, name) + '/' + it.rel;
        if (it.dir) plan.push({ dir: true, dest });
        else plan.push({ src: C.winJoin(p, it.rel.replaceAll('/', '\\')), dest, size: it.size });
      }
    }
    job.total = plan.reduce((a, x) => a + (x.size || 0), 0);
    job.fixedTotal = true;
    job.count = plan.filter((x) => !x.dir).length;
    job.files = 0;
    // The list of the vault follows: a refresh after each item, at most ~3 a second.
    let last = 0, later = null;
    const refresh = (now = false) => {
      clearTimeout(later);
      const run = () => { last = Date.now(); vaultChanged(s.handle); };
      if (now || Date.now() - last > 350) run(); else later = setTimeout(run, 350);
    };
    let policy = ''; // '' ask | replace | skip | keep
    let done = 0, files = 0;
    for (const it of plan) {
      if (job.state === 'cancelled') break;
      while (job.state === 'paused') await C.sleep(200);
      if (it.dir) {
        const r = C.parseJson(await invoke('vault_mkdir', { handle: s.handle, path: it.dest }));
        if (!r.ok && r.code !== 'exists') throw Object.assign(new Error(C.errorText(r.code, r.message)), { text: `«${C.baseName(it.dest)}»: ${C.errorText(r.code, r.message)}` });
        if (r.ok) tellDrive(s, it.dest, 'create', true);
        refresh();
        continue;
      }
      job.current = it.dest;
      job.currentSize = it.size;
      job.base = done;
      job.detail = C.baseName(it.src);
      let dest = it.dest, overwrite = false;
      let r = C.parseJson(await invoke('vault_import', { handle: s.handle, src: it.src, dest, overwrite, job: job.id }).catch((e) => JSON.stringify({ ok: false, code: 'host', message: C.hostError(e) })));
      if (!r.ok && r.code === 'exists') {
        if (!policy) {
          const v = await C.dialog({ title: 'يوجد ملف بالاسم نفسه', text: `«${C.baseName(dest)}» موجود في الخزنة.`, icon: 'file', buttons: [{ label: 'تخطَّ', value: 'skip', kind: 'secondary' }, { label: 'احتفظ بالاثنين', value: 'keep', kind: 'secondary' }, { label: 'استبدل', value: 'replace', kind: 'primary' }], all: true });
          policy = v || 'skip';
        }
        if (policy === 'skip') { done += it.size; continue; }
        if (policy === 'replace') overwrite = true;
        else dest = await freeVaultName(s.handle, dest);
        r = C.parseJson(await invoke('vault_import', { handle: s.handle, src: it.src, dest, overwrite, job: job.id }).catch((e) => JSON.stringify({ ok: false, code: 'host', message: C.hostError(e) })));
      }
      if (!r.ok) {
        if (r.code === 'cancelled') { job.state = 'cancelled'; break; }
        const t = r.code === 'host' ? r.message : C.errorText(r.code, r.message);
        throw Object.assign(new Error(t), { text: `«${C.baseName(it.src)}»: ${t}` });
      }
      done += it.size;
      files++;
      job.files = files;
      job.done = done;
      job.pending = job.pending.filter((x) => x.dest !== it.dest);
      tellDrive(s, dest, overwrite ? 'update' : 'create');
      refresh();
    }
    clearTimeout(later);
    job.current = '';
    job.pending = [];
    vaultChanged(s.handle);
    C.refreshInfo(s);
    return { files };
  }, { kind: 'import' });
}

/** A mounted vault changed from the app: an open Explorer window on its drive shows it at once. */
export function tellDrive(s, path, kind, dir = false, from = null) {
  if (s && s.mount) invoke('mount_notify', { handle: s.handle, path, dir, kind, from }).catch(() => {});
}

/** Lists showing this vault read it again (all vaults when no handle is given). */
export function vaultChanged(handle) {
  S.vaultChangedHandle = handle ?? null;
  S.vaultChanged = (S.vaultChanged || 0) + 1;
}

async function freeVaultName(handle, path) {
  const dir = C.parentPath(path), name = path.slice(dir === '/' ? 1 : dir.length + 1);
  const dot = name.lastIndexOf('.');
  const stem = dot > 0 ? name.slice(0, dot) : name, ext = dot > 0 ? name.slice(dot) : '';
  const list = C.parseJson(await invoke('vault_list', { handle, path: dir }));
  const names = new Set((list.entries || []).map((e) => e.name.toLowerCase()));
  for (let i = 2; i < 10000; i++) { const n = `${stem} (${i})${ext}`; if (!names.has(n.toLowerCase())) return C.joinPath(dir, n); }
  return path;
}

/** Everything under a vault folder (folders first), by listing it. */
async function vaultWalk(handle, path, out = [], base = path) {
  const r = C.parseJson(await invoke('vault_list', { handle, path }));
  if (!r.ok) throw Object.assign(new Error(C.errorText(r.code, r.message)), { text: C.errorText(r.code, r.message) });
  for (const e of r.entries) {
    const p = C.joinPath(path, e.name);
    const rel = p.slice(base.length + 1);
    out.push({ path: p, rel, dir: e.dir, size: e.size });
    if (e.dir) await vaultWalk(handle, p, out, base);
  }
  return out;
}

/** Saves files / folders of a vault into a folder of this PC. */
export function exportItems(s, dir, items, target) {
  if (C.isViewOnly(s)) { C.fail('هذه الخزنة «عرض فقط»: لا يُحفظ منها شيء خارجها.'); return null; }
  const title = items.length === 1 ? `حفظ «${items[0].name}»` : `حفظ ${C.count(items.length, ['عنصر', 'عنصرين', 'عناصر', 'عنصراً'])}`;
  return C.startJob(title, async (job) => {
    const plan = [];
    for (const e of items) {
      const p = C.joinPath(dir, e.name);
      if (!e.dir) { plan.push({ src: p, dest: C.winJoin(target, e.name), size: e.size }); continue; }
      const root = C.winJoin(target, e.name);
      plan.push({ mk: root });
      for (const it of await vaultWalk(s.handle, p)) {
        const d = C.winJoin(root, it.rel.replaceAll('/', '\\'));
        if (it.dir) plan.push({ mk: d });
        else plan.push({ src: it.path, dest: d, size: it.size });
      }
    }
    job.total = plan.reduce((a, x) => a + (x.size || 0), 0);
    job.fixedTotal = true;
    let done = 0;
    for (const it of plan) {
      if (job.state === 'cancelled') break;
      if (it.mk) { await invoke('fs_mkdirs', { path: it.mk }); continue; }
      job.base = done;
      job.detail = C.baseName(it.src);
      let dest = it.dest;
      const st = await invoke('fs_stat', { path: dest });
      if (st.exists) dest = await invoke('fs_free_name', { dir: C.dirName(dest), name: C.baseName(dest) });
      const r = C.parseJson(await invoke('vault_export', { handle: s.handle, path: it.src, dest, overwrite: false, job: job.id }).catch((e) => JSON.stringify({ ok: false, code: 'host', message: C.hostError(e) })));
      if (!r.ok) {
        if (r.code === 'cancelled') { job.state = 'cancelled'; break; }
        const t = r.code === 'host' ? r.message : C.errorText(r.code, r.message);
        throw Object.assign(new Error(t), { text: `«${C.baseName(it.src)}»: ${t}` });
      }
      done += it.size;
      job.done = done;
    }
    return { dest: target };
  }, { kind: 'export' });
}

/** Copies or moves items between folders of the same or two vaults. */
export function pasteInto(clip, s, destDir) {
  const from = C.sessionOf(clip.handle);
  if (!from) { C.fail('الخزنة التي نسخت منها أُقفلت.'); return; }
  const move = clip.op === 'cut' && clip.handle === s.handle;
  const title = (clip.op === 'cut' ? 'نقل ' : 'نسخ ') + (clip.items.length === 1 ? `«${clip.items[0].name}»` : C.count(clip.items.length, ['عنصر', 'عنصرين', 'عناصر', 'عنصراً']));
  return C.startJob(title, async (job) => {
    await invoke('fs_mkdirs', { path: spoolDir() });
    job.total = clip.items.reduce((a, e) => a + (e.dir ? 0 : e.size), 0);
    let base = 0;
    for (const e of clip.items) {
      if (job.state === 'cancelled') break;
      const src = C.joinPath(clip.dir, e.name);
      if (move) {
        if (C.parentPath(src) === destDir) continue;
        const r = await new C.Call('fs.move').put('handle', s.handle).put('path', src).put('dest', destDir).run();
        C.check(r);
        continue;
      }
      job.base = base;
      job.detail = e.name;
      let r = await new C.Call('fs.copy').put('from', clip.handle).put('path', src).put('to', s.handle).put('dest', destDir).put('existing', 'fail').put('spool', spoolDir()).run({ job: job.id });
      if (!r.ok && r.code === 'exists') {
        const name = C.baseName(await freeVaultName(s.handle, C.joinPath(destDir, e.name)));
        r = await new C.Call('fs.copy').put('from', clip.handle).put('path', src).put('to', s.handle).put('dest', destDir).put('name', name).put('existing', 'fail').put('spool', spoolDir()).run({ job: job.id });
      }
      C.check(r);
      base += e.dir ? 0 : e.size;
      if (clip.op === 'cut') {
        // Between two vaults: the original goes once the copy is complete.
        const d = C.parseJson(await invoke('vault_remove', { handle: clip.handle, path: src }));
        if (!d.ok) throw Object.assign(new Error(C.errorText(d.code, d.message)), { text: C.errorText(d.code, d.message) });
      }
    }
    if (clip.op === 'cut') S.clip = null;
    vaultChanged();
    C.refreshInfo(s);
    if (from !== s) C.refreshInfo(from);
  }, { kind: 'copy' });
}

/** Opens the drive of a mounted vault in Explorer, or one of its files with its program. */
async function openMounted(s, openPath) {
  if (!openPath) { invoke('mount_open', { handle: s.handle }); return; }
  const ok = await invoke('mount_open_file', { handle: s.handle, path: openPath }).catch(() => false);
  if (!ok) C.fail(`لا يوجد على هذا الحاسوب برنامج يفتح «${C.baseName(openPath)}». يمكنك فتحه من القرص ${s.mount} بالبرنامج الذي تختاره.`);
}

/** Opens the vault as a drive letter (Dokany), then in Explorer (or `openPath`, a file of it, with its program). */
export async function mountSession(s, { openPath = null } = {}) {
  if (C.isViewOnly(s)) { C.fail('هذه الخزنة «عرض فقط»: لا تُركَّب كقرص.'); return; }
  if (s.mount) { openMounted(s, openPath); return; }
  const st = await invoke('mount_status');
  if (!st.available) {
    const ok = await C.ask('تركيب كقرص', 'لفتح الخزنة كقرص في «هذا الكمبيوتر» يلزم تثبيت Dokany مرة واحدة على هذا الجهاز (برنامج مجاني مفتوح المصدر). ستجد DokanSetup.exe بجانب QsCrypt.exe. بعد التثبيت أعد تشغيل QsCrypt.', 'حسناً', { cancel: 'لاحقاً', icon: 'hdd' });
    void ok;
    return;
  }
  const letters = st.letters || [];
  if (!letters.length) { C.fail('لا يوجد حرف قرص متاح.'); return; }
  const v = await C.dialog({
    title: 'تركيب كقرص', icon: 'hdd',
    text: 'تظهر الخزنة كقرص في «هذا الكمبيوتر» وتعمل مع كل البرامج. الملفات تُفك وتُشفَّر في الذاكرة فقط، وما يُكتب يعود مشفّراً إلى الخزنة عند حفظه.',
    html: '', select: { options: letters.map((l) => ({ value: l, label: l })) },
    buttons: [{ label: 'إلغاء', value: null, kind: 'secondary' }, ...letters.slice(0, 3).map((l) => ({ label: 'تركيب ' + l, value: l, kind: l === letters[0] ? 'primary' : 'secondary' }))],
  });
  if (!v || s.mounting) return;
  s.mounting = true;
  const t0 = Date.now();
  try {
    const letter = await invoke('mount_vault', { handle: s.handle, letter: v, readOnly: !!s.info.readOnly });
    s.mount = letter;
    const sec = (Date.now() - t0) / 1000;
    C.toast(`الخزنة متاحة الآن كقرص ${letter}` + (sec >= 2 ? ` (خلال ${sec.toFixed(1)} ث)` : ''), 'ok');
    openMounted(s, openPath);
  } catch (e) { C.fail(C.hostError(e)); } finally { s.mounting = false; }
}

export async function unmountSession(s) {
  try {
    await invoke('unmount_vault', { handle: s.handle, force: false });
  } catch (e) {
    const t = String(e);
    if (t.startsWith('busy|')) {
      if (!(await C.ask('ملفات مفتوحة', `برامج ما زالت تستخدم ${C.count(Number(t.split('|')[1]), ['ملفاً واحداً', 'ملفين', 'ملفات', 'ملفاً'])} على القرص ${s.mount}. احفظ عملك فيها وأغلقها، أو افصل القرص الآن (قد تضيع التغييرات غير المحفوظة).`, 'افصل الآن', { danger: true }))) return;
      await invoke('unmount_vault', { handle: s.handle, force: true });
    } else { C.fail(C.hostError(e)); return; }
  }
  s.mount = null;
  C.toast('فُصل القرص');
}

export const Vault = {
  props: { handle: Number, path: { type: String, default: '/' } },
  setup(props) {
    const s = computed(() => C.sessionOf(props.handle));
    const path = ref(props.path || '/');
    const entries = ref([]);
    const loading = ref(false);
    const err = ref('');
    const sel = ref(new Set());
    const anchor = ref(-1);
    const query = ref('');
    const searching = ref(false);
    const found = ref(null);

    const sorted = computed(() => {
      const by = S.prefs.sortBy || 'name', desc = S.prefs.sortDesc ? -1 : 1;
      const list = [...(found.value || entries.value)];
      list.sort((a, b) => {
        if (a.dir !== b.dir) return a.dir ? -1 : 1;
        let c = 0;
        if (by === 'size') c = a.size - b.size;
        else if (by === 'mtime') c = a.mtime - b.mtime;
        else c = a.name.localeCompare(b.name, 'ar', { numeric: true, sensitivity: 'base' });
        return c * desc;
      });
      return list;
    });

    async function load(keepSel = false) {
      if (!s.value) return;
      const before = sel.value;
      loading.value = true;
      try {
        const r = C.parseJson(await invoke('vault_list', { handle: props.handle, path: path.value }));
        if (r.ok) { entries.value = r.entries; err.value = ''; }
        else if (r.code === 'not_found' && path.value !== '/') { path.value = C.parentPath(path.value); return load(); }
        else err.value = C.errorText(r.code, r.message);
      } catch (e) { err.value = C.hostError(e); }
      finally { loading.value = false; }
      sel.value = keepSel ? new Set([...before].filter((n) => entries.value.some((e) => e.name === n))) : new Set();
    }
    watch(path, () => { found.value = null; query.value = ''; load(); });
    watch(() => S.vaultChanged, () => { if (S.vaultChangedHandle == null || S.vaultChangedHandle === props.handle) load(true); });
    onMounted(() => load());

    // Imports into this vault, running now: their progress, and the rows on their way into this folder.
    const imports = computed(() => S.jobs.filter((j) => j.kind === 'import' && j.handle === props.handle && (j.state === 'running' || j.state === 'paused')));
    const incoming = computed(() => {
      const have = new Set(entries.value.map((e) => e.name.toLowerCase()));
      const out = [];
      for (const j of imports.value) {
        for (const x of j.pending || []) {
          if (C.parentPath(x.dest) !== path.value || have.has(x.name.toLowerCase())) continue;
          const cur = j.current && (j.current === x.dest || j.current.startsWith(x.dest + '/'));
          const own = cur && !x.dir && j.currentSize ? Math.min(100, Math.floor(((j.done - (j.base || 0)) / j.currentSize) * 100)) : null;
          out.push({ ...x, job: j, cur, own });
        }
      }
      return out;
    });
    const jobLine = (j) => {
      const st = C.jobStats(j);
      const parts = [`${st.pct}%`, `${C.size(j.done)} / ${C.size(j.total)}`];
      if (j.count > 1) parts.push(`${j.files || 0} من ${j.count} ملف`);
      if (st.bps) parts.push(`${C.size(st.bps)}/ث`);
      if (st.left > 1) parts.push('متبقٍ ' + C.duration(st.left));
      return parts.join(' · ');
    };

    const crumbs = computed(() => {
      const parts = path.value.split('/').filter(Boolean);
      const out = [{ name: s.value ? s.value.title : '', path: '/' }];
      let acc = '';
      for (const p of parts) { acc += '/' + p; out.push({ name: p, path: acc }); }
      return out;
    });
    const cd = (p) => { path.value = p; };
    const up = () => { if (path.value !== '/') path.value = C.parentPath(path.value); else C.back(); };
    const full = (e) => e.path || C.joinPath(path.value, e.name);
    const items = () => sorted.value.filter((e) => sel.value.has(e.name));

    const click = (ev, e, i) => {
      const set = new Set(sel.value);
      if (ev.shiftKey && anchor.value >= 0) {
        const [a, b] = [anchor.value, i].sort((x, y) => x - y);
        for (let k = a; k <= b; k++) set.add(sorted.value[k].name);
      } else if (ev.ctrlKey) { set.has(e.name) ? set.delete(e.name) : set.add(e.name); anchor.value = i; }
      else { set.clear(); set.add(e.name); anchor.value = i; }
      sel.value = set;
    };

    async function openItem(e) {
      if (e.dir) { cd(full(e)); return; }
      if (C.canViewDoc(e.name)) { C.go('DocViewer', { handle: props.handle, path: full(e), title: e.name, size: e.size }); return; }
      const k = C.kindOf(e.name, false);
      if (['img', 'vid', 'aud', 'pdf', 'txt'].includes(k)) {
        const list = sorted.value.filter((x) => !x.dir && C.kindOf(x.name) === k).map((x) => ({ name: x.name, path: full(x), size: x.size, mtime: x.mtime }));
        C.go('Viewer', { handle: props.handle, path: full(e), list, kind: k, title: e.name });
        return;
      }
      if (k === 'vault' && s.value.plain) {
        C.go('Unlock', { inside: { handle: props.handle, path: full(e), title: s.value.title, key: s.value.key }, title: e.name, size: e.size });
        return;
      }
      if (C.isViewOnly(s.value)) { C.fail('هذا النوع لا يُعرض داخل QsCrypt، والخزنة «عرض فقط» فلا يُفتح ببرنامج آخر.'); return; }
      const v = await C.dialog({
        title: `«${e.name}»`, icon: 'file',
        text: k === 'doc'
          ? 'العارض البسيط في QsCrypt يقرأ Word وExcel وPowerPoint بصيغها الحديثة (docx وxlsx وpptx) وCSV، وهذا الملف بصيغة أخرى. افتحه ببرنامجه من الخزنة كقرص (يبقى مشفّراً على القرص)، أو احفظ نسخة غير مشفّرة.'
          : 'لا يعرضه QsCrypt داخلياً. افتحه ببرنامجه من الخزنة كقرص (الأفضل: يبقى مشفّراً على القرص)، أو احفظ نسخة غير مشفّرة على هذا الحاسوب.',
        vertical: true,
        buttons: [{ label: s.value.mount ? `افتحه ببرنامجه من القرص ${s.value.mount}` : 'ركّب الخزنة كقرص وافتحه ببرنامجه', value: 'mount', kind: 'primary', icon: 'open' }, { label: 'احفظ نسخة على الحاسوب…', value: 'save', kind: 'secondary', icon: 'download' }, { label: 'إلغاء', value: null, kind: 'ghost' }],
      });
      if (v === 'mount') mountSession(s.value, { openPath: full(e) });
      else if (v === 'save') saveOne(e);
    }

    async function addFiles() {
      const got = await C.pickFiles({ title: 'اختر ملفات لإضافتها إلى الخزنة' });
      if (got.length) importInto(s.value, path.value, got);
    }
    // Adding in one step: the files dialog opens straight away (a folder has its own button).
    const addOne = addFiles;
    const showLog = async () => {
      const { openLog } = await import('./unlock.js');
      const lines = await openLog(props.handle);
      C.inform('سجل الفتح', lines.length ? lines.slice(0, 40).join('\n') : 'لا يوجد سجل بعد.');
    };
    async function addFolder() {
      const got = await C.pickFolder('اختر مجلداً لإضافته إلى الخزنة');
      if (got) importInto(s.value, path.value, [got]);
    }
    async function saveOne(e) {
      if (C.isViewOnly(s.value)) { C.fail('هذه الخزنة «عرض فقط»: لا يُحفظ منها شيء خارجها.'); return; }
      if (e.dir) { const d = await C.pickFolder('اختر مكان الحفظ'); if (d) exportItems(s.value, path.value, [e], d); return; }
      const dest = await C.saveAs({ defaultPath: e.name, title: 'حفظ نسخة غير مشفّرة' });
      if (!dest) return;
      const job = C.startJob(`حفظ «${e.name}»`, async (job) => {
        job.total = e.size; job.fixedTotal = true;
        const r = C.parseJson(await invoke('vault_export', { handle: props.handle, path: full(e), dest, overwrite: true, job: job.id }));
        if (!r.ok) throw Object.assign(new Error(C.errorText(r.code, r.message)), { text: C.errorText(r.code, r.message) });
        job.done = e.size;
        return { dest };
      }, { kind: 'export' });
      void job;
    }
    async function saveSelected() {
      const list = items();
      if (list.length === 1) return saveOne(list[0]);
      const d = await C.pickFolder('اختر مكان الحفظ');
      if (d) exportItems(s.value, found.value ? '/' : path.value, list.map((e) => found.value ? { ...e, name: e.path.slice(1) } : e), d);
    }
    async function newFolder() {
      const name = await C.promptText('مجلد جديد', { label: 'الاسم', value: 'مجلد جديد', ok: 'إنشاء', validate: (v) => (!v.trim() ? 'اكتب اسماً' : /[\\/:*?"<>|]/.test(v) ? 'رموز غير مسموحة' : '') });
      if (!name) return;
      const r = C.parseJson(await invoke('vault_mkdir', { handle: props.handle, path: C.joinPath(path.value, name.trim()) }));
      if (!r.ok) C.fail(C.errorText(r.code, r.message)); else { tellDrive(s.value, C.joinPath(path.value, name.trim()), 'create', true); load(); }
    }
    async function rename(e) {
      const name = await C.promptText('إعادة تسمية', { label: 'الاسم الجديد', value: e.name, ok: 'حفظ', validate: (v) => (!v.trim() ? 'اكتب اسماً' : /[\\/:*?"<>|]/.test(v) ? 'رموز غير مسموحة' : '') });
      if (!name || name === e.name) return;
      const r = C.parseJson(await invoke('vault_rename', { handle: props.handle, path: full(e), name: name.trim() }));
      if (!r.ok) C.fail(C.errorText(r.code, r.message)); else { tellDrive(s.value, C.joinPath(path.value, name.trim()), 'rename', e.dir, full(e)); load(); }
    }
    async function remove(list) {
      if (!list.length) return;
      const what = list.length === 1 ? `«${list[0].name}»` : C.count(list.length, ['عنصر واحد', 'عنصرين', 'عناصر', 'عنصراً']);
      if (!(await C.ask('حذف نهائي؟', `سيُحذف ${what} من الخزنة نهائياً${list.some((e) => e.dir) ? ' مع كل ما في المجلدات' : ''}. لا يمكن التراجع.`, 'حذف', { danger: true, icon: 'trash' }))) return;
      for (const e of list) {
        const r = C.parseJson(await invoke('vault_remove', { handle: props.handle, path: full(e) }));
        if (!r.ok) { C.fail(`«${e.name}»: ${C.errorText(r.code, r.message)}`); break; }
        tellDrive(s.value, full(e), 'delete', e.dir);
      }
      C.refreshInfo(s.value);
      load();
    }
    const copy = (op) => {
      if (C.isViewOnly(s.value)) { C.fail('هذه الخزنة «عرض فقط»: لا يُنسخ منها شيء خارجها.'); return; }
      const list = items();
      if (!list.length) return;
      S.clip = { op, handle: props.handle, dir: path.value, items: list.map((e) => ({ name: e.name, dir: e.dir, size: e.size })) };
      C.toast(op === 'cut' ? 'جاهز للنقل: افتح المجلد الهدف واضغط «لصق»' : 'نُسخ: افتح المجلد الهدف واضغط «لصق»');
    };
    const paste = () => { if (S.clip) pasteInto(S.clip, s.value, path.value); };

    async function search() {
      const t = query.value.trim();
      if (!t) { found.value = null; return; }
      searching.value = true;
      const r = await new C.Call('fs.find').put('handle', props.handle).put('path', path.value).put('query', t).put('max', 500).run();
      searching.value = false;
      if (!r.ok) { C.fail(r.error); return; }
      found.value = r.json.entries;
      sel.value = new Set();
    }

    const rowMenu = (ev, e, i) => {
      if (!sel.value.has(e.name)) click({}, e, i);
      const many = sel.value.size > 1;
      const ro = s.value.info.readOnly;
      openMenu(ev, [
        !many && { label: e.dir ? 'فتح' : 'عرض', icon: e.dir ? 'folder' : 'eye', action: () => openItem(e) },
        !many && !e.dir && !C.isViewOnly(s.value) && { label: 'افتح ببرنامجه (من القرص)', icon: 'open', action: () => mountSession(s.value, { openPath: full(e) }) },
        { label: 'حفظ نسخة على الحاسوب…', icon: 'download', action: saveSelected },
        { sep: true },
        { label: 'نسخ', icon: 'copy', hint: 'Ctrl+C', action: () => copy('copy') },
        !ro && { label: 'قص', icon: 'cut', hint: 'Ctrl+X', action: () => copy('cut') },
        !ro && !many && { label: 'إعادة تسمية', icon: 'edit', hint: 'F2', action: () => rename(e) },
        { sep: true },
        !ro && { label: 'حذف', icon: 'trash', danger: true, hint: 'Del', action: () => remove(items()) },
      ]);
    };
    const moreMenu = (ev) => openMenu(ev, [
      { label: s.value.mount ? `فتح القرص ${s.value.mount}` : 'ركّب كقرص', icon: 'hdd', action: () => mountSession(s.value) },
      s.value.mount && { label: 'افصل القرص', icon: 'eject', action: () => unmountSession(s.value) },
      { label: 'أدوات الحاوية', icon: 'tools', action: () => C.go('VaultTools', { handle: props.handle, title: s.value.title }) },
      s.value.path && s.value.info.format === 'QsCrypt' && { label: 'تمويه الحاوية…', icon: 'mask', action: async () => {
        // Renaming or carrying needs the file closed: lock it, then the disguise screen.
        if (!(await C.ask('تمويه الحاوية', 'تُقفل الخزنة أولاً، ثم تختار امتداداً آخر أو تخفيها داخل فيديو أو صورة أو PDF.', 'أقفل وتابع', { icon: 'mask' }))) return;
        const p = s.value.path;
        await C.closeSession(s.value);
        C.go('Disguise', { path: p, title: 'تمويه حاوية' });
      } },
      !s.value.info.readOnly && { label: 'التقاط صورة بالكاميرا', icon: 'camera', action: () => C.go('Camera', { handle: props.handle, path: path.value, title: 'الكاميرا الآمنة' }) },
      { sep: true },
      { label: 'ترتيب بالاسم', icon: S.prefs.sortBy === 'name' ? 'check' : 'dot', action: () => setSort('name') },
      { label: 'ترتيب بالحجم', icon: S.prefs.sortBy === 'size' ? 'check' : 'dot', action: () => setSort('size') },
      { label: 'ترتيب بالتاريخ', icon: S.prefs.sortBy === 'mtime' ? 'check' : 'dot', action: () => setSort('mtime') },
      { label: 'تحديث', icon: 'refresh', hint: 'F5', action: load },
      { sep: true },
      { label: 'أقفل الخزنة', icon: 'lock', action: () => C.closeSession(s.value) },
    ]);
    const setSort = (by) => { if (S.prefs.sortBy === by) S.prefs.sortDesc = !S.prefs.sortDesc; else { S.prefs.sortBy = by; S.prefs.sortDesc = by !== 'name'; } C.saveProfile(); };

    const key = (ev) => {
      if (S.dialogs.length || S.menu || (ev.target && ev.target.tagName === 'INPUT')) return;
      const ro = s.value && s.value.info.readOnly;
      if (ev.ctrlKey && ev.key.toLowerCase() === 'a') { sel.value = new Set(sorted.value.map((e) => e.name)); ev.preventDefault(); }
      else if (ev.ctrlKey && ev.key.toLowerCase() === 'c') copy('copy');
      else if (ev.ctrlKey && ev.key.toLowerCase() === 'x' && !ro) copy('cut');
      else if (ev.ctrlKey && ev.key.toLowerCase() === 'v' && !ro) paste();
      else if (ev.key === 'Delete' && !ro) remove(items());
      else if (ev.key === 'F2' && !ro && sel.value.size === 1) rename(items()[0]);
      else if (ev.key === 'F5') load();
      else if (ev.key === 'Enter' && sel.value.size === 1) openItem(items()[0]);
      else if (ev.key === 'Backspace') up();
      else if (ev.key === 'Escape' && sel.value.size) sel.value = new Set();
    };
    onMounted(() => {
      window.addEventListener('keydown', key);
      S.dropTarget = (paths) => { if (s.value && !s.value.info.readOnly) importInto(s.value, path.value, paths); else C.fail('الخزنة مفتوحة للقراءة فقط.'); };
      S.dropLabel = 'أفلت هنا لإضافتها إلى الخزنة';
    });
    onBeforeUnmount(() => { window.removeEventListener('keydown', key); S.dropTarget = null; S.dropLabel = ''; });

    const used = computed(() => (s.value ? (s.value.info.total || 0) - (s.value.info.free || 0) : 0));
    const pct = computed(() => (s.value && s.value.info.total ? Math.round((used.value / s.value.info.total) * 100) : 0));
    const fmtLine = computed(() => {
      if (!s.value) return '';
      const i = s.value.info;
      return [i.format, i.ea, i.prf, i.fs].filter(Boolean).join(' · ');
    });
    const childCount = (e) => '';
    return { S, s, path, entries, loading, err, sel, sorted, crumbs, cd, up, click, openItem, addFiles, addFolder, addOne, imports, incoming, jobLine, showLog, saveSelected, newFolder, rename, remove, copy, paste, query, search, searching, found,
      rowMenu, moreMenu, items, used, pct, fmtLine, C, childCount, mountSession, unmountSession, full,
      addMenu: (ev) => openMenu(ev, [{ label: 'ملفات…', icon: 'file', action: addFiles }, { label: 'مجلد كامل…', icon: 'folder', action: addFolder }, !S.info.elevated ? null : { label: 'السحب والإفلات لا يعمل والبرنامج يعمل كمدير', icon: 'info', disabled: true }]),
      clearSearch: () => { query.value = ''; found.value = null; } };
  },
  template: `<template v-if="s">
  <div class="vbar">
    <button class="back" title="رجوع" @click="up"><i class="ic i-back"></i></button>
    <div class="crumbs" v-if="!found">
      <template v-for="(c, i) in crumbs" :key="c.path"><i v-if="i" class="ic i-chev"></i><span class="c" :class="{cur: i === crumbs.length - 1}" @click="cd(c.path)">{{ c.name }}</span></template>
    </div>
    <div class="crumbs" v-else><span class="c cur">نتائج «{{ query }}» · {{ found.length }}</span><button class="btn ghost sm" @click="clearSearch">إلغاء البحث</button></div>
    <qs-field v-model="query" icon="search" placeholder="بحث في كل المجلدات" style="width:200px;height:34px" @enter="search"></qs-field>
    <button v-if="!s.info.readOnly" class="iconbtn" title="مجلد جديد" @click="newFolder"><i class="ic i-folderplus"></i></button>
    <button v-if="S.clip && !s.info.readOnly" class="iconbtn on" :title="'لصق ' + S.clip.items.length" @click="paste"><i class="ic i-paste"></i></button>
    <button v-if="!s.info.readOnly" class="iconbtn" title="إضافة مجلد كامل بكل ما فيه" @click="addFolder"><i class="ic i-folder"></i></button>
    <button v-if="!s.info.readOnly" class="btn primary sm" style="margin-inline-start:4px" title="اختر ملفات، أو اسحبها وأفلتها هنا (والمجلدات أيضاً)" @click="addOne"><i class="ic i-plus"></i>إضافة</button>
    <button class="iconbtn" title="المزيد" @click="moreMenu"><i class="ic i-more"></i></button>
  </div>
  <div class="vinfo">
    <div class="tile"><i class="ic" :class="s.info.format === 'QsCrypt' ? 'i-shield' : s.usb ? 'i-usb' : 'i-vault'"></i></div>
    <div style="flex:1;min-width:0">
      <div class="nm">{{ s.title }} <span v-if="s.info.readOnly" class="tag outline">للقراءة فقط</span> <span v-if="s.info.hidden" class="tag mint">مخفية</span> <span v-if="s.info.protected" class="tag mint">المخفي محمي</span></div>
      <div class="t-mono">{{ fmtLine }}</div>
    </div>
    <span v-if="C.isViewOnly(s)" class="tag outline" title="لا حفظ ولا نسخ ولا تركيب، ولقطات الشاشة تظهر سوداء"><i class="ic s14 i-eye"></i> عرض فقط</span>
    <button v-if="s.mount" class="btn secondary sm" :class="{ 'drive-busy': s.mountBusy }" @click="mountSession(s)" :title="s.mountBusy ? 'القرص مشغول: QsCrypt يعمل على الخزنة الآن، والمستكشف ينتظر انتهاءه' : 'فتح في المستكشف'"><i class="ic i-hdd"></i>{{ s.mount }}<span v-if="s.mountBusy" class="busy-dot">مشغول</span><span v-else-if="s.mountSaving" class="busy-dot" :title="'ملفات أُغلقت على القرص وتُحفظ الآن داخل الخزنة'">يحفظ {{ s.mountSaving }}</span></button>
    <button v-else-if="!C.isViewOnly(s)" class="btn ghost sm" :disabled="s.mounting" @click="mountSession(s)"><i class="ic i-hdd"></i>{{ s.mounting ? 'جارٍ التركيب…' : 'ركّب كقرص' }}</button>
    <button v-if="C.sessionPolicy(s).logOpens" class="btn ghost sm" @click="showLog"><i class="ic i-log"></i>سجل الفتح</button>
    <div style="text-align:left">
      <div class="usage"><i :style="{width: pct + '%'}"></i></div>
      <div class="t-small" style="margin-top:4px">{{ C.size(s.info.free || 0) }} متاحة من {{ C.size(s.info.total || 0) }}</div>
    </div>
    <button class="btn secondary sm" @click="C.closeSession(s)"><i class="ic i-lock"></i>أقفل</button>
  </div>
  <div v-if="s.seal && s.seal.owned && !s.seal.checking" class="note" :class="s.seal.intact ? 'mint' : 'coral'" style="margin:0 0 10px">
    <i class="ic" :class="s.seal.intact ? 'i-shield' : 'i-alert'"></i>
    <span v-if="s.seal.intact">موقّعة من صاحبها ولم تُعدَّل منذ توقيعه.</span>
    <span v-else-if="!s.seal.sealed">صاحب هذه الحاوية لم يوقّعها بعد.</span>
    <span v-else>عُدّلت هذه الحاوية بعد آخر توقيع من صاحبها{{ s.seal.byOwner === false ? '، والتوقيع ليس منه' : '' }}. تحقّق ممن غيّرها.</span>
  </div>
  <div v-for="j in imports" :key="j.id" class="importbar">
    <i class="ic s18 i-plus"></i>
    <div class="grow" style="min-width:0">
      <div class="t-item ell">{{ j.title }}<span v-if="j.state === 'paused'" class="tag outline" style="margin-inline-start:8px">متوقفة مؤقتاً</span></div>
      <qs-progress :done="j.done" :total="j.total" style="margin:6px 0 4px"></qs-progress>
      <div class="t-mono ell">{{ jobLine(j) }}<template v-if="j.detail"> · {{ j.detail }}</template></div>
    </div>
    <button class="iconbtn" :title="j.state === 'paused' ? 'متابعة' : 'إيقاف مؤقت'" @click="C.pauseJob(j, j.state !== 'paused')"><i class="ic s16" :class="j.state === 'paused' ? 'i-play' : 'i-pause'"></i></button>
    <button class="btn ghost sm" style="color:var(--coral)" @click="C.cancelJob(j)"><i class="ic i-close"></i>إلغاء</button>
  </div>
  <div class="flist" @mousedown.self="sel = new Set()">
    <div class="fhead"><span></span><span class="sortable" @click="S.prefs.sortBy='name'">الاسم</span><span style="text-align:right">الحجم</span><span style="text-align:right">آخر تعديل</span></div>
    <div v-if="err" class="note coral" style="margin:10px"><i class="ic i-alert"></i><span>{{ err }}</span></div>
    <div v-for="(e, i) in sorted" :key="(e.path || '') + e.name" class="frow" :class="{sel: sel.has(e.name)}" @click="click($event, e, i)" @dblclick="openItem(e)" @contextmenu.prevent="rowMenu($event, e, i)">
      <i class="ic" :class="[C.ICON[C.kindOf(e.name, e.dir)], C.kindOf(e.name, e.dir)]"></i>
      <span class="n" :title="e.path || e.name">{{ e.name }}<span v-if="e.path" class="t-mono" style="margin-inline-start:8px">{{ C.parentPath(e.path) }}</span></span>
      <span class="s">{{ e.dir ? '' : C.size(e.size) }}</span>
      <span class="d">{{ C.date(e.mtime) }}</span>
    </div>
    <div v-for="x in incoming" :key="'in:' + x.dest" class="frow incoming" :title="'قيد الإضافة: ' + x.name">
      <i class="ic" :class="[C.ICON[C.kindOf(x.name, x.dir)], C.kindOf(x.name, x.dir)]"></i>
      <span class="n">{{ x.name }}<span class="t-mono" style="margin-inline-start:8px">{{ x.cur ? (x.own != null ? 'تُضاف الآن · ' + x.own + '%' : 'تُضاف الآن…') : 'في الانتظار' }}</span><i class="inbar" v-if="x.cur && x.own != null" :style="{width: x.own + '%'}"></i></span>
      <span class="s">{{ x.dir ? '' : C.size(x.size) }}</span>
      <span class="d"></span>
    </div>
    <div v-if="!sorted.length && !incoming.length && !loading && !err" class="empty">
      <div class="tile"><i class="ic" :class="found ? 'i-search' : 'i-folder'" style="width:26px;height:26px"></i></div>
      <div class="t-title">{{ found ? 'لا نتائج' : 'المجلد فارغ' }}</div>
      <div v-if="!found && !s.info.readOnly" class="t-body muted" style="margin-top:4px">اسحب الملفات من المستكشف وأفلتها هنا، أو اضغط «إضافة».</div>
    </div>
  </div>
  <div v-if="sel.size" class="selbar">
    <span class="cnt">{{ sel.size === 1 ? 'عنصر محدد' : sel.size + ' محددة' }}</span>
    <button v-if="!C.isViewOnly(s)" class="btn ghost sm" @click="saveSelected"><i class="ic i-download"></i>حفظ على الحاسوب</button>
    <button v-if="!C.isViewOnly(s)" class="btn ghost sm" @click="copy('copy')"><i class="ic i-copy"></i>نسخ</button>
    <button v-if="!s.info.readOnly" class="btn ghost sm" @click="copy('cut')"><i class="ic i-cut"></i>قص</button>
    <button v-if="!s.info.readOnly && sel.size === 1" class="btn ghost sm" @click="rename(items()[0])"><i class="ic i-edit"></i>إعادة تسمية</button>
    <button v-if="!s.info.readOnly" class="btn ghost sm" style="color:var(--coral)" @click="remove(items())"><i class="ic i-trash"></i>حذف</button>
    <span class="grow"></span>
    <button class="iconbtn" title="إلغاء التحديد" @click="sel = new Set()"><i class="ic s16 i-close"></i></button>
  </div>
  </template>
  <div v-else class="scroll"><div class="empty"><div class="t-title">الخزنة أُقفلت</div><button class="btn secondary" style="margin-top:12px" @click="C.back()">رجوع</button></div></div>`,
};
