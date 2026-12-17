// This Mac: `vscbox doctor`, and the VMs vscbox knows of — orphans included,
// with the commands doctor prints and never a delete button.
import { html, reactive, onMounted } from '../vue.js';
import { api } from '../api.js';
import { errorBanner } from './common.js';

export const Doctor = {
  setup() {
    const s = reactive({ d: null, error: null });
    onMounted(async () => { try { s.d = await api('GET', '/doctor'); } catch (e) { s.error = e; } });
    const cls = { ok: 'ok', warn: 'w', bad: 'leak', info: '' };
    const sections = [['host', 'This Mac'], ['prereq', 'Prerequisites'], ['runtime', 'Runtime'], ['config', 'Configuration']];
    return () => html`<div class="titlebar"><h3>Doctor</h3><div class="actions"><a class="btn" href="#/vms">Manage VMs →</a></div></div>${errorBanner(s.error)}
      ${s.d && s.d.code !== 0 ? html`<div class="banner bad"><span class="ic">!</span><strong>Not ready</strong><p>${s.d.reason}</p></div>` : ''}
      ${s.d ? html`<div class="card">${sections.map(([id, title]) => html`<div key=${id}><div class="vsec">${title}</div>
        ${s.d.items.filter((i) => i.section === id).map((i, n) => html`<div class="vl" key=${n}><span class=${'tag ' + cls[i.status]}>${i.status}</span>
          <span class="svc">${i.name}</span><span>${i.detail}${s.d.hints.filter((h) => h.name === i.name).map((h, k) => html`<div key=${k} class="small muted"><code>${h.text}</code></div>`)}</span></div>`)}
      </div>`)}</div>` : html`<p class="muted">Running vscbox doctor…</p>`}`;
  },
};
