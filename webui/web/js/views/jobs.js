// Jobs: what the server is running, or ran. A job belongs to the
// server; closing this page stops nothing. The output is followed from the
// last line seen, so a reload or a sleep misses nothing.
import { html, reactive, onMounted, onUnmounted } from '../vue.js';
import { api, stream } from '../api.js';
import { state, vmByName } from '../store.js';
import { errorBanner, boxText } from './common.js';
import { Dialog, StepUp } from './dialog.js';

export function goJob(job) { location.hash = '#/jobs/' + job.id; }

export async function startJob(path, body) {
  const out = await api('POST', path, body || {});
  goJob(out.job);
  return out.job;
}

export const JobList = {
  setup() {
    const s = reactive({ jobs: [] });
    onMounted(async () => { try { s.jobs = await api('GET', '/jobs'); } catch { /* shown empty */ } });
    return () => {
      const jobs = state.jobList && state.jobList.length ? state.jobList : s.jobs;
      return html`<div class="titlebar"><h3>Jobs</h3></div>
      <p class="muted small">What the console started. Closing the browser stops none of it; ctrl-C on <code>vscbox ui</code> interrupts what is running.</p>
      <div class="card"><table><thead><tr><th>Command</th><th>Started</th><th>State</th></tr></thead><tbody>
        ${jobs.map((j) => html`<tr key=${j.id}><td><a href=${'#/jobs/' + j.id}><code>${j.argv.join(' ')}</code></a></td>
          <td class="muted small">${new Date(j.started).toLocaleString()}</td><td>${jobState(j)}</td></tr>`)}
      </tbody></table></div>`;
    };
  },
};

export function jobState(j) {
  if (!j.done) return html`<span class="pill acc"><span class="d"></span>running</span>`;
  if (j.interrupted) return html`<span class="pill warn">interrupted</span>`;
  if (j.exit === 0) return html`<span class="pill ok">done</span>`;
  return html`<span class="pill bad">${j.class || 'failed'} (${j.exit})</span>`;
}

export const JobView = {
  props: ['id'],
  setup(props) {
    const s = reactive({ info: null, out: [], warns: [], checks: [], other: [], last: 0, error: null, switching: false, typed: '', switchError: null });
    let stop = null;
    const follow = () => {
      stop = stream('/jobs/' + props.id + '/output?from=' + s.last, (ev) => {
        if (ev.end) { s.info = ev.end; return; }
        s.last = ev.n;
        if (ev.kind === 'out') s.out.push(ev.fields.join(' '));
        else if (ev.kind === 'warn') s.warns.push(ev.fields.join(' '));
        else if (ev.kind === 'check') s.checks.push(ev.fields);
        else s.other.push(ev.kind + ' ' + ev.fields.join(' '));
      }, (e) => { if (e) s.error = e; else if (!s.info || !s.info.done) setTimeout(follow, 1000); });
    };
    onMounted(async () => {
      try { const all = await api('GET', '/jobs'); s.info = all.find((j) => j.id === props.id) || null; } catch (e) { s.error = e; }
      follow();
    });
    onUnmounted(() => stop && stop());
    async function stopJob() { try { await api('POST', '/jobs/' + props.id + '/stop', {}); } catch (e) { s.error = e; } }
    const info = () => (state.jobList || []).find((j) => j.id === props.id) || s.info;
    return () => {
      const j = info();
      const ws = j && j.workspace;
      const vm = j && j.vm;
      const vmUnavailable = !!(vm && j.done && (
        (j.exit === 0 && j.argv[1] === 'vm' && j.argv[2] === 'delete') ||
        (j.exit !== 0 && j.argv[1] === 'vm' && j.argv[2] === 'create' && !vmByName(vm))
      ));
      // --switch-vm is offered only when up refused for exactly that reason.
      const vmSwitch = j && j.done && j.argv[1] === 'up' && j.class === 'refused'
        ? (j.reason || '').match(/is set to run in VM ([^\s,]+), but last ran in VM ([^\s,]+)/)
        : null;
      const targetVM = vmSwitch ? vmSwitch[1] : '';
      const sourceVM = vmSwitch ? vmSwitch[2] : '';
      return html`<div class="crumbs"><a href="#/jobs">Jobs</a> / ${props.id}</div>
        <div class="titlebar"><h3><code>${j ? j.argv.join(' ') : props.id}</code></h3>${j ? jobState(j) : ''}
          <div class="actions">${j && !j.done ? html`<button class="btn" type="button" onClick=${stopJob}>Stop (ctrl-C)</button>` : ''}
            ${ws ? html`<a class="btn" href=${'#/w/' + encodeURIComponent(ws)}>${ws}</a>` : ''}
            ${!ws && vm ? (vmUnavailable ? html`<a class="btn" href="#/vms">All VMs</a>` : html`<a class="btn" href=${'#/vms/' + encodeURIComponent(vm)}>VM ${vm}</a>`) : ''}</div></div>
        ${errorBanner(s.error)}
        ${j && j.interrupted ? html`<div class="banner warn"><span class="ic">!</span><strong>Interrupted — the console stopped while this ran</strong>
          <p>Every vscbox command is safe to run again. In a terminal: <code>${j.argv.join(' ')}</code></p></div>` : ''}
        ${j && j.done && j.exit !== 0 && !j.interrupted ? html`<div class="banner bad"><span class="ic">!</span><strong>${j.class}</strong><p>${j.reason}</p></div>` : ''}
        ${s.warns.map((w, i) => html`<div class="banner warn" key=${'w' + i}><span class="ic">!</span><strong>vscbox</strong><p>${w}</p></div>`)}
        ${s.checks.length ? html`<div class="card">${s.checks.map((c, i) => html`<div class="vl" key=${i}><span class=${'tag ' + ({ ok: 'ok', warn: 'w' }[c[1]] || 'leak')}>${c[1]}</span><span class="svc">${c[2] === '-' ? '' : c[2]}</span><span>${c[3]}</span></div>`)}</div>` : ''}
        ${vmSwitch ? html`<div class="banner bad"><span class="ic">!</span><strong>Its code is still in VM ${sourceVM}</strong>
          <p>Moving <code>${ws}</code> from VM <code>${sourceVM}</code> to VM <code>${targetVM}</code> deletes its code and other volumes in VM <code>${sourceVM}</code>, and starts it empty in VM <code>${targetVM}</code>. VM <code>${sourceVM}</code> itself is not deleted. To keep the code, push it first, or copy it out with <code>vscbox cp</code>.</p>
          <div class="row"><button class="btn danger" type="button" onClick=${() => { s.switching = true; s.typed = ''; s.switchError = null; }}>Move to VM ${targetVM}, deleting its code in VM ${sourceVM}…</button></div></div>` : ''}
        ${s.switching ? html`<${Dialog} title=${'Move ' + ws + ' from VM ' + sourceVM + ' to VM ' + targetVM} onClose=${() => { s.switching = false; }}>
          <div class="banner bad"><span class="ic">!</span><strong>Its code in VM ${sourceVM} is in its volume and nowhere else</strong>
            <p>Moving deletes what <code>${ws}</code> has in VM <code>${sourceVM}</code> (its volumes, containers, networks, and image — not VM <code>${sourceVM}</code> itself). To keep it, cancel and <code>git push</code> from the box first, or run <code>vscbox set ${ws} VSCBOX_VM=${sourceVM}</code> and <code>vscbox cp ${ws}:/workspace ~/Desktop/${ws}.tar</code>.</p></div>
          <p>Type <code>${ws}</code> to confirm:</p>
          <input class="field" value=${s.typed} onInput=${(e) => { s.typed = e.target.value; }} />
          ${errorBanner(s.switchError)}
          ${s.typed === ws ? html`<${StepUp} change=${{ action: 'switch-vm', workspace: ws }}
              onAssertion=${async (a) => {
                s.switchError = null;
                try {
                  await startJob('/workspaces/' + encodeURIComponent(ws) + '/up', { switchVm: true, typedName: s.typed, stepUp: a });
                  s.switching = false;
                } catch (e) { s.switchError = e; }
              }} />` : ''}
          <div class="foot"><button class="btn" type="button" onClick=${() => { s.switching = false; }}>Cancel</button></div>
        <//>` : ''}
        ${boxText('Output of ' + (j ? j.argv.join(' ') : 'the job') + ' — vscbox\'s own, and what the build and the containers printed', s.out, j && j.done ? '(no output)' : 'Waiting for output…')}`;
    };
  },
};
