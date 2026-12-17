// One workspace and its tabs.
import { html, reactive, onMounted, onUnmounted, watch } from '../vue.js';
import { api, stream } from '../api.js';
import { state, byName, vmByName } from '../store.js';
import { statePill, errorBanner, boxText, human, CopyPassword } from './common.js';
import { extraTabs } from './tabs.js';
import { WorkspaceActions, ApplyButton } from './lifecycle.js';
import { EgressList } from './editors.js';
import { refusedTracker, RefusedHosts } from './credentials.js';
import { VerifyTab } from './verify.js';

const TABS = [['overview', 'Overview'], ['verify', 'Verify'], ['logs', 'Logs'], ['network', 'Network']];

// Saved changes not yet applied, on every tab: the changes are made on Image,
// Services, Secrets, Network and Settings, so a banner only on Overview was
// never where you were. `status` lists them only while the box runs.
function pendingBanner(name, w, pending) {
  if (!w || w.state !== 'running' || !pending.length) return '';
  const narrows = pending.some((p) => p.change === 'narrows');
  return html`<div class=${'banner ' + (narrows ? 'bad' : 'warn')}><span class="ic">↻</span>
    <strong>Saved changes not applied yet</strong>
    ${narrows ? html`<p>A saved change narrows what the box may do, so the running box is less contained than the files say.</p>` : ''}
    <p>Changed since it started:</p>
    <ul class="changes">${pending.map((p) => html`<li key=${p.file}><code>${p.file}</code> (${p.change})</li>`)}</ul>
    <p>Apply changes runs <code>vscbox up</code>, which rebuilds the image if it changed and recreates what changed. Restart applies none of it.</p>
    <div class="row"><${ApplyButton} name=${name} busy=${!!w.busy} pending=${pending} /></div></div>`;
}

export const Workspace = {
  props: ['name', 'tab'],
  setup(props) {
    // The workspace's detail (status, stats, last verify), fetched here once
    // for every tab: the title bar and the banner need its pending list, and
    // Overview shows the rest. Fetched again when a job finishes — a save is
    // a job, and so is the up that applies it — so neither waits for the poll.
    const s = reactive({ data: null, error: null });
    const load = async () => {
      const name = props.name;
      try { const d = await api('GET', '/workspaces/' + encodeURIComponent(name)); if (name === props.name) { s.data = d; s.error = null; } }
      catch (e) { if (name === props.name) s.error = e; }
    };
    let t; onMounted(() => { load(); t = setInterval(load, 5000); }); onUnmounted(() => clearInterval(t));
    watch(() => props.name, () => { s.data = null; load(); });
    watch(() => byName(props.name)?.state, load);
    watch(() => state.jobList.filter((j) => j.done).length, load);
    return () => {
      const w = byName(props.name);
      const tabs = [...TABS, ...extraTabs];
      const Tab = { overview: Overview, verify: Verify, logs: Logs, network: Network, ...Object.fromEntries(extraTabs.map((t) => [t[0], t[2]])) }[props.tab] || Overview;
      const pending = s.data ? s.data.pending : [];
      return html`<div class="crumbs"><a href="#/workspaces">Workspaces</a> / ${props.name}</div>
        <div class="titlebar"><h3><code>${props.name}</code></h3>${w ? statePill(w.state) : ''}
          ${w && w.state === 'running' ? html`<a class="btn go" href=${w.url} target="_blank" rel="noopener noreferrer">Open the editor <span aria-hidden="true">↗</span></a>` : ''}
          ${w && w.state === 'running' ? html`<${CopyPassword} name=${props.name} />` : ''}
          <${WorkspaceActions} name=${props.name} w=${w} pending=${pending} /></div>
        ${w && w.busy ? html`<div class="banner warn"><span class="ic">…</span><strong>${props.name} is busy</strong>
          <p>Running: <code>${w.busy}</code>. Another action waits until it finishes; nothing is queued.</p></div>` : ''}
        ${w && w.detail ? html`<div class="banner bad"><span class="ic">!</span><strong>vscbox refuses this workspace</strong><p>${w.detail}</p></div>` : ''}
        ${pendingBanner(props.name, w, pending)}
        <nav class="tabs">${tabs.map(([id, label]) => html`<a key=${id} class=${props.tab === id ? 'on' : ''} href=${'#/w/' + encodeURIComponent(props.name) + '/' + id}>${label}</a>`)}</nav>
        <${Tab} name=${props.name} detail=${s.data} detailError=${s.error} key=${props.name + '/' + props.tab} />`;
    };
  },
};

// The workspace page fetches the detail; Overview only shows it.
const Overview = {
  props: ['name', 'detail', 'detailError'],
  setup(props) {
    return () => {
      const w = byName(props.name); const d = props.detail;
      const v = w && w.vm ? vmByName(w.vm) : null;
      // As vmNeighbours counts them: a broken or refused folder runs nowhere.
      const neighbours = w && w.vm ? state.workspaces.filter((o) => o.vm === w.vm && o.name !== w.name && o.state !== 'broken' && o.state !== 'refused') : [];
      const dockerNeighbours = neighbours.filter((o) => o.docker).map((o) => o.name);
      return html`${errorBanner(props.detailError)}
        <div class="grid2">
          <div class="card"><div class="card-h"><h4>Containers</h4></div>
            ${d && d.containers.length ? html`<table><thead><tr><th>Service</th><th>State</th><th>CPU</th><th>Memory</th><th>Net in / out</th></tr></thead><tbody>
              ${d.containers.map((c) => { const st = d.stats.find((x) => x.service === c.service);
                return html`<tr key=${c.service}><td><code>${c.service}</code></td><td>${c.state}${c.health ? html` <span class="muted small">${c.health}</span>` : ''}</td>
                  <td class="tnum">${st ? st.cpu + '%' : ''}</td><td class="tnum">${st ? human(st.mem) : ''}</td>
                  <td class="tnum">${st ? human(st.netRx) + ' / ' + human(st.netTx) : ''}</td></tr>`; })}
            </tbody></table>` : html`<div class="card-b muted">${d ? 'Not running.' : 'Reading…'}</div>`}</div>
          <div class="card"><div class="card-h"><h4>Where it runs</h4></div><div class="card-b"><dl class="kv">
            <dt>VM</dt><dd>${w && w.vm ? html`<a href=${'#/vms/' + encodeURIComponent(w.vm)}><code>${w.vm}</code></a>${w.vm !== 'default' ? html` <span class="muted small">(Colima profile vscbox-${w.vm})</span>` : ''}${v && v.docker ? html` <span class="pill warn">Docker allowed</span>` : ''}` : ''}</dd>
            ${w && w.vm ? html`<dt>Shares it with</dt><dd>${neighbours.length ? neighbours.map((o) => o.name).join(', ') : html`<span class="muted">no other workspace</span>`}
              ${neighbours.length ? html`<div class="small muted">A container escape from any of these reaches the others (known gap 3).${dockerNeighbours.length ? html` <span class="warn-ink">Docker-enabled: ${dockerNeighbours.join(', ')}.</span>` : ''}</div>` : ''}</dd>` : ''}
            <dt>Egress</dt><dd>${w ? (w.egress === 'open' ? 'open: any host' : 'only egress.allow, through the proxy') : ''}</dd>
            <dt>Docker</dt><dd>${w && w.docker ? 'a daemon of its own, with reduced confinement' : 'none'}</dd>
            <dt>Last verify</dt><dd>${d && d.verify ? html`${d.verify.code === 0 ? 'passed' : 'FAILED'} <span class="muted small">${new Date(d.verify.at).toLocaleString()}</span>` : html`<span class="muted">not run from the console</span>`}</dd>
          </dl></div></div>
        </div>`;
    };
  },
};

const Verify = VerifyTab;

// A followed stream, shown as text the box wrote.
function follow(path, toLine) {
  const s = reactive({ lines: [], ended: '', error: null });
  let stop = null;
  const start = () => {
    s.lines = []; s.ended = '';
    stop = stream(path(), (ev) => {
      if (ev.end !== undefined) { s.ended = ev.reason || 'the stream ended'; return; }
      s.lines.push(toLine(ev)); if (s.lines.length > 2000) s.lines.splice(0, s.lines.length - 2000);
    }, (e) => { if (e) s.error = e; });
  };
  onMounted(start); onUnmounted(() => stop && stop());
  return { s, restart: () => { stop && stop(); start(); } };
}

const Logs = {
  props: ['name'],
  setup(props) {
    const f = reactive({ service: '' });
    const { s, restart } = follow(() => '/workspaces/' + encodeURIComponent(props.name) + '/logs' + (f.service ? '?service=' + encodeURIComponent(f.service) : ''),
      (ev) => ev.service.padEnd(10) + ' | ' + ev.text);
    return () => html`<div class="row"><input class="field" style="max-width:220px" placeholder="all services" value=${f.service}
        onChange=${(e) => { f.service = e.target.value.trim(); restart(); }} /><span class="muted small">Filter by service, e.g. editor or postgres</span></div>
      ${errorBanner(s.error)}${s.ended ? html`<p class="muted small">${s.ended}</p>` : ''}
      ${boxText('Output from the containers — written by what runs in the box', s.lines, 'Waiting for output…')}`;
  },
};

const Network = {
  props: ['name'],
  setup(props) {
    const refused = refusedTracker();
    // egress.allow is shown twice on this tab, as the list and as the Refused
    // card's "already listed"; a change through either re-reads both so a
    // newly allowed host appears in the list immediately without reopening.
    const allow = reactive({ gen: 0 });
    const changed = () => { allow.gen++; };
    const { s } = follow(() => '/workspaces/' + encodeURIComponent(props.name) + '/egress',
      (ev) => { refused.note(ev); return `${ev.time.slice(11, 19)} ${ev.verdict.padEnd(6)} ${ev.target}${ev.reason ? '  (' + ev.reason + ')' : ''}`; });
    return () => html`<${EgressList} name=${props.name} gen=${allow.gen} changed=${changed} />
      <${RefusedHosts} name=${props.name} rows=${refused.rows} gen=${allow.gen} changed=${changed} />
      <h4 style="margin-top:8px">The egress log</h4>
      <p class="muted small">Every connection the box asked the egress proxy for, allowed or refused, and why.
        The box chooses what it asks for, so this is its text, not the console's.</p>
      ${errorBanner(s.error)}${s.ended ? html`<p class="muted small">${s.ended}</p>` : ''}
      ${boxText('The egress proxy\'s log — hosts the box asked for', s.lines, 'Waiting for connections…')}`;
  },
};
