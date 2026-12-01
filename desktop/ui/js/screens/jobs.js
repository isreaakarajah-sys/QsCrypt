// The jobs panel: copies into and out of vaults, encryption, checks, with
// pause, resume and cancel.

import { computed } from '../vendor/vue.esm-browser.prod.js';
import * as C from '../core.js';
import { S, invoke } from '../core.js';

export const JobsPanel = {
  setup() {
    const list = computed(() => S.jobs);
    const pct = (j) => (j.total ? Math.min(100, Math.round((j.done / j.total) * 100)) : 0);
    const speed = (j) => {
      const sec = (Date.now() - j.started) / 1000;
      if (sec < 1 || !j.done) return '';
      const bps = j.done / sec;
      const left = j.total > j.done ? (j.total - j.done) / bps : 0;
      return `${C.size(bps)}/ث` + (left > 2 ? ' · متبقٍ ' + C.duration(left) : '');
    };
    const state = (j) => ({ running: 'جارية', paused: 'متوقفة مؤقتاً', done: 'اكتملت', failed: 'فشلت', cancelled: 'أُلغيت' }[j.state]);
    const clear = () => { for (let i = S.jobs.length - 1; i >= 0; i--) if (!['running', 'paused'].includes(S.jobs[i].state)) S.jobs.splice(i, 1); };
    const reveal = (j) => { if (j.result && j.result.dest) invoke('reveal', { path: j.result.dest }).catch(() => {}); };
    return { S, list, pct, speed, state, clear, reveal, C };
  },
  template: `<div class="jobs-panel" @mousedown.self="S.jobsOpen = false">
    <div class="jp card">
      <div class="head" style="min-height:30px"><div class="grow"><div class="t-title">العمليات</div></div>
        <button v-if="list.some(j => !['running','paused'].includes(j.state))" class="btn ghost sm" @click="clear">مسح المنتهية</button>
        <button class="iconbtn" @click="S.jobsOpen = false"><i class="ic s16 i-close"></i></button></div>
      <div v-if="!list.length" class="t-small" style="padding:18px 4px">لا توجد عمليات.</div>
      <div v-for="j in list" :key="j.id" class="job">
        <div style="display:flex;align-items:center;gap:8px">
          <i class="ic s18" :class="j.kind === 'export' ? 'i-download' : j.kind === 'import' ? 'i-plus' : j.kind === 'encrypt' ? 'i-lock' : 'i-copy'" :style="{color: j.state === 'failed' ? 'var(--coral)' : 'var(--brass)'}"></i>
          <div style="flex:1;min-width:0"><div class="t-item" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">{{ j.title }}</div>
            <div class="t-small" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">{{ state(j) }}<template v-if="j.state === 'running' && j.detail"> · {{ j.detail }}</template><template v-if="j.state === 'failed'"> · {{ j.error }}</template></div></div>
          <template v-if="j.state === 'running' || j.state === 'paused'">
            <button class="iconbtn" :title="j.state === 'paused' ? 'متابعة' : 'إيقاف مؤقت'" @click="C.pauseJob(j, j.state !== 'paused')"><i class="ic s16" :class="j.state === 'paused' ? 'i-play' : 'i-pause'"></i></button>
            <button class="iconbtn" title="إلغاء" @click="C.cancelJob(j)"><i class="ic s16 i-close"></i></button>
          </template>
          <button v-else-if="j.state === 'done' && j.result && j.result.dest" class="iconbtn" title="إظهار في المستكشف" @click="reveal(j)"><i class="ic s16 i-folder"></i></button>
        </div>
        <template v-if="j.state === 'running' || j.state === 'paused'">
          <qs-progress :done="j.done" :total="j.total" style="margin-top:8px"></qs-progress>
          <div class="t-mono" style="margin-top:5px;display:flex;justify-content:space-between"><span>{{ pct(j) }}%</span><span>{{ C.size(j.done) }} / {{ C.size(j.total) }}</span><span>{{ speed(j) }}</span></div>
        </template>
      </div>
    </div>
  </div>`,
};
