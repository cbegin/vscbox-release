// First-class named VMs: All VMs (#/vms) and Single VM (#/vms/<name> with
// Overview and Settings tabs). Every action runs `vscbox vm ...` via the
// console API.
import { html, reactive, onMounted, watch } from '../vue.js';
import { api, ApiError } from '../api.js';
import { state, vmByName, refreshVMs } from '../store.js';
import { Dialog, StepUp } from './dialog.js';
import { startJob } from './jobs.js';
import { statePill, errorBanner, CopyPassword } from './common.js';
import { COST, needsStepUp, widens, riskPill, sourcePill, field } from './settings.js';
import { NewWorkspace } from './lifecycle.js';
import { NewVMDialog } from './newvm.js';
import { openVaultModal } from './vault.js';

const enc = encodeURIComponent;

const SHARE_RATING = {
  home: ['bad', 'your home directory'],
  workspace: ['bad', "every workspace's settings"],
  unknown: ['warn', 'no such path'],
  ok: ['', 'shared'],
};

function isExternalVM(v) {
  return !!(v && (v.profile === 'external' || (v.detail && v.detail.startsWith('external runtime ('))));
}

function runningWorkspacesIn(vmName) {
  return state.workspaces.filter((w) => w.vm === vmName && w.state === 'running').map((w) => w.name);
}

function allWorkspacesIn(vmName) {
  return state.workspaces.filter((w) => w.vm === vmName);
}

function fmtConfigured(v) {
  if (!v.cfgCpus && !v.cfgMemory && !v.cfgDisk) return '—';
  return `${v.cfgCpus || '?'}c / ${v.cfgMemory || '?'}G / ${v.cfgDisk || '?'}G`;
}

function fmtLive(v) {
  if (!v.liveCpus && !v.liveMemory && !v.liveDisk) return '';
  return `${v.liveCpus || '?'}c / ${v.liveMemory || '?'} / ${v.liveDisk || '?'}`;
}

function shareBadge(v) {
  if (isExternalVM(v)) return html`<span class="pill warn">unknown</span>`;
  const shares = v.shares || [];
  if (!shares.length) return html`<span class="pill ok">none</span>`;
  const bad = shares.some((x) => x.rating === 'home' || x.rating === 'workspace');
  const warn = shares.some((x) => x.rating === 'unknown');
  const cls = bad ? 'bad' : warn ? 'warn' : 'mac';
  return html`<span class=${'pill ' + cls}>${shares.length} path${shares.length === 1 ? '' : 's'}</span>`;
}

function pendingPill(v) {
  if (v.state !== 'running' || !v.pending) return '';
  if (v.pending === 'narrows') return html`<span class="pill bad">pending (narrows)</span>`;
  if (v.pending === 'widens') return html`<span class="pill warn">pending (widens)</span>`;
  return html`<span class="pill warn">pending change</span>`;
}

const VMStopDialog = {
  props: ['name', 'onClose'],
  setup(props) {
    const s = reactive({ error: null, busy: false });
    watch(() => props.name, () => { s.error = null; s.busy = false; });
    async function confirm() {
      s.error = null; s.busy = true;
      try { await startJob('/vms/' + enc(props.name) + '/stop', {}); s.busy = false; props.onClose(); }
      catch (e) { s.error = e; s.busy = false; }
    }
    return () => {
      if (!props.name) return null;
      const running = runningWorkspacesIn(props.name);
      return html`<${Dialog} title=${'Stop VM ' + props.name} onClose=${() => { if (!s.busy) props.onClose(); }}>
        <p>Frees the memory this VM holds. Every workspace running in it is stopped cleanly first, then the VM stops. Starting any workspace in it boots the VM again.</p>
        <p>${running.length ? html`Stopped first: ${running.map((n) => html`<code key=${n}>${n}</code> `)}` : 'No workspace is currently running in this VM.'}</p>
        <p class="small muted">If non-workspace containers are running in this VM, vscbox refuses and names them (never forces).</p>
        ${errorBanner(s.error)}
        <div class="foot">
          <button class="btn" type="button" disabled=${s.busy} onClick=${props.onClose}>Cancel</button>
          <button class="btn caution" type="button" disabled=${s.busy} onClick=${confirm}>Stop VM</button>
        </div>
      <//>`;
    };
  },
};

const VMRestartDialog = {
  props: ['name', 'onClose'],
  setup(props) {
    const s = reactive({ error: null, busy: false });
    watch(() => props.name, () => { s.error = null; s.busy = false; });
    async function confirm() {
      s.error = null; s.busy = true;
      try { await startJob('/vms/' + enc(props.name) + '/restart', {}); s.busy = false; props.onClose(); }
      catch (e) { s.error = e; s.busy = false; }
    }
    return () => {
      if (!props.name) return null;
      const running = runningWorkspacesIn(props.name);
      const refused = state.workspaces.filter((w) => w.vm === props.name && w.state === 'refused').map((w) => w.name);
      const needsVault = !state.vault.unlocked && (running.length > 0 || refused.length > 0 || s.error?.status === 423);
      return html`<${Dialog} title=${'Restart VM ' + props.name} onClose=${() => { if (!s.busy) props.onClose(); }}>
        <p>Stops workspaces running in VM <code>${props.name}</code>, restarts the VM with its saved settings, and brings those workspaces back up.</p>
        <p>${running.length ? html`Restarted: ${running.map((n) => html`<code key=${n}>${n}</code> `)}` : refused.length ? html`Refused workspaces in this VM: ${refused.map((n) => html`<code key=${n}>${n}</code> `)}` : 'No workspace is currently running in this VM.'}</p>
        ${needsVault ? html`<div class="banner warn"><span class="ic">!</span><strong>VSCBox vault is locked</strong>
          <p class="small">Unlock the VSCBox vault first so workspaces in this VM can be brought back up after the VM restarts.</p>
          <div class="row"><button class="btn primary sm" type="button" disabled=${s.busy} onClick=${openVaultModal}>Unlock VSCBox vault…</button></div></div>` : ''}
        ${errorBanner(s.error)}
        <div class="foot">
          <button class="btn" type="button" disabled=${s.busy} onClick=${props.onClose}>Cancel</button>
          <button class="btn primary" type="button" disabled=${s.busy} onClick=${confirm}>Restart VM</button>
        </div>
      <//>`;
    };
  },
};

const VMDeleteDialog = {
  props: ['name', 'vm', 'onClose'],
  setup(props) {
    const s = reactive({ typed: '', error: null });
    watch(() => props.name, () => { s.typed = ''; s.error = null; });
    async function runDelete(assertion) {
      s.error = null;
      try {
        await startJob('/vms/' + enc(props.name) + '/delete', { confirm: s.typed, stepUp: assertion });
        props.onClose();
      } catch (e) { s.error = e; }
    }
    return () => {
      if (!props.name) return null;
      const v = props.vm || {};
      const prof = v.profile || ('vscbox-' + props.name);
      return html`<${Dialog} title=${'Delete VM ' + props.name} onClose=${props.onClose}>
        <div class="banner bad"><span class="ic">!</span><strong>Permanently deletes VM ${props.name} and its Colima disk</strong>
          <p>Deletes Colima profile <code>${prof}</code> (every image, container, and volume inside it) and removes <code>~/.vscbox/vms/${props.name}.conf</code>.${v.state && v.state !== 'running' && v.state !== 'not-created' ? ' Because this VM is not running, its volumes were not inspected and will be deleted with it.' : ''}</p></div>
        <p>Type <code>${props.name}</code> to confirm:</p>
        <input class="field" value=${s.typed} onInput=${(e) => { s.typed = e.target.value; }} />
        ${errorBanner(s.error)}
        ${s.typed === props.name ? html`<${StepUp} change=${{ action: 'vm-delete', vm: props.name }} onAssertion=${runDelete} />` : ''}
        <div class="foot"><button class="btn" type="button" onClick=${props.onClose}>Cancel</button></div>
      <//>`;
    };
  },
};

// All VMs (#/vms)
export const VMs = {
  setup() {
    const s = reactive({ newOpen: false, stopVm: '', restartVm: '', error: null });
    onMounted(refreshVMs);
    async function startVM(name) {
      s.error = null;
      try { await startJob('/vms/' + enc(name) + '/start', {}); } catch (e) { s.error = e; }
    }
    return () => {
      const registered = state.vms.filter((v) => !v.orphan);
      const orphans = state.vms.filter((v) => v.orphan);
      return html`<div class="titlebar"><h3>VMs</h3>
          <div class="actions"><button class="btn primary" type="button" onClick=${() => { s.newOpen = true; }}>New VM</button></div></div>
        <p class="muted small">Each VM is a separate Colima trust zone with its own resources, host shares, and Docker policy (<code>~/.vscbox/vms/&lt;name&gt;.conf</code>). Workspaces target an existing VM and never resize or widen it.</p>
        ${errorBanner(s.error)}${errorBanner(state.vmsError)}
        ${orphans.length ? html`<div class="banner warn"><span class="ic">!</span><strong>Unregistered Colima profile${orphans.length === 1 ? '' : 's'} found</strong>
          <p class="small">These <code>vscbox-*</code> profiles exist in Colima with no config in <code>~/.vscbox/vms/</code>. Inspect them before deleting in a terminal:</p>
          <ul class="changes">${orphans.map((o) => html`<li key=${o.profile}><code>${o.profile}</code> (${o.state}${fmtLive(o) ? ', ' + fmtLive(o) : ''}) — <code>colima -p ${o.profile} ssh -- docker volume ls</code> · <code>colima delete -f --data -p ${o.profile}</code></li>`)}</ul></div>` : ''}
        ${!state.vmsLoaded && !state.vmsError ? html`<p class="muted">Reading VMs…</p>` : ''}
        ${state.vmsLoaded && registered.length > 0 ? html`<div class="card"><table>
          <thead><tr><th>VM</th><th>State</th><th>Resources</th><th>Docker</th><th>Mac shares</th><th>Workspaces</th><th>Actions</th></tr></thead>
          <tbody>${registered.map((v) => {
            const ws = allWorkspacesIn(v.name);
            const runCount = ws.filter((w) => w.state === 'running').length;
            const totalCount = Math.max(ws.length, (v.workspaces || []).length);
            const live = fmtLive(v);
            const cfg = fmtConfigured(v);
            const busy = !!v.holder;
            const refused = v.state === 'refused';
            return html`<tr key=${v.name}>
              <td>
                <div class="row">
                  <a href=${'#/vms/' + enc(v.name)}><code>${v.name}</code></a>
                  ${v.name === 'default' ? html`<span class="pill acc">built-in</span>` : ''}
                  ${pendingPill(v)}
                </div>
                ${busy ? html`<div class="small muted">busy: <code>${v.holder}</code></div>` : ''}
                ${v.detail ? html`<div class=${'small ' + (refused ? 'err-line' : 'muted')}>${v.detail}</div>` : ''}
              </td>
              <td>${statePill(v.state)}</td>
              <td class="tnum">
                <div>${cfg}</div>
                ${v.state === 'running' && live ? html`<div class="small muted">live: ${live}</div>` : ''}
              </td>
              <td>${v.docker ? html`<span class="pill warn">allowed</span>` : html`<span class="muted">off</span>`}</td>
              <td>${shareBadge(v)}</td>
              <td class="tnum">
                <div>${runCount}/${totalCount}</div>
                ${totalCount ? html`<div class="small muted">${(v.workspaces && v.workspaces.length ? v.workspaces : ws.map((w) => w.name)).join(', ')}</div>` : ''}
              </td>
              <td><div class="row">
                ${v.state !== 'running' ? html`<button class="btn sm primary" type="button" disabled=${busy || refused || isExternalVM(v)} title=${isExternalVM(v) ? 'Managed outside vscbox (external runtime)' : ''} onClick=${() => startVM(v.name)}>Start</button>` : ''}
                ${v.state === 'running' ? html`<button class="btn sm" type="button" disabled=${busy || refused || isExternalVM(v)} title=${isExternalVM(v) ? 'Managed outside vscbox (external runtime)' : ''} onClick=${() => { s.restartVm = v.name; }}>Restart…</button>` : ''}
                ${v.state === 'running' ? html`<button class="btn sm caution" type="button" disabled=${busy || refused || isExternalVM(v)} title=${isExternalVM(v) ? 'Managed outside vscbox (external runtime)' : ''} onClick=${() => { s.stopVm = v.name; }}>Stop…</button>` : ''}
              </div></td>
            </tr>`;
          })}</tbody></table></div>` : ''}
        <${NewVMDialog} open=${s.newOpen} onClose=${() => { s.newOpen = false; }} />
        <${VMStopDialog} name=${s.stopVm} onClose=${() => { s.stopVm = ''; }} />
        <${VMRestartDialog} name=${s.restartVm} onClose=${() => { s.restartVm = ''; }} />`;
    };
  },
};

// Single VM (#/vms/<name> and #/vms/<name>/<tab>)
export const VMPage = {
  props: ['name', 'tab'],
  setup(props) {
    const s = reactive({ dialog: '', error: null });
    onMounted(refreshVMs);
    watch(() => state.jobList.filter((j) => j.done).length, refreshVMs);
    async function startVM() {
      s.error = null;
      try { await startJob('/vms/' + enc(props.name) + '/start', {}); } catch (e) { s.error = e; }
    }
    return () => {
      const v = vmByName(props.name);
      const isDefault = props.name === 'default';
      const ws = allWorkspacesIn(props.name);
      const refCount = Math.max(ws.length, v && v.workspaces ? v.workspaces.length : 0);
      const busy = !!(v && v.holder);
      const refused = !!(v && v.state === 'refused');
      const running = !!(v && v.state === 'running');
      const external = isExternalVM(v);
      const deleteDisabled = isDefault || refCount > 0 || busy || !v;
      const deleteReason = isDefault
        ? 'The built-in default VM cannot be deleted; stop it instead.'
        : refCount > 0
          ? `Still referenced by ${refCount} workspace${refCount === 1 ? '' : 's'}; move or destroy them first.`
          : '';
      const activeTab = props.tab === 'settings' ? 'settings' : 'overview';
      return html`<div class="crumbs"><a href="#/vms">VMs</a> / ${props.name}</div>
        <div class="titlebar">
          <h3><code>${props.name}</code></h3>
          ${isDefault ? html`<span class="pill acc">built-in</span>` : ''}
          ${v ? statePill(v.state) : ''}
          <div class="actions">
            ${!running ? html`<button class="btn primary" type="button" disabled=${busy || refused || external || !v} title=${external ? 'Managed outside vscbox (external runtime)' : ''} onClick=${startVM}>Start</button>` : ''}
            ${running ? html`<button class="btn" type="button" disabled=${busy || refused || external} title=${external ? 'Managed outside vscbox (external runtime)' : ''} onClick=${() => { s.dialog = 'restart'; }}>Restart…</button>` : ''}
            ${running ? html`<button class="btn caution" type="button" disabled=${busy || refused || external} title=${external ? 'Managed outside vscbox (external runtime)' : ''} onClick=${() => { s.dialog = 'stop'; }}>Stop…</button>` : ''}
            <button class="btn danger" type="button" disabled=${deleteDisabled} title=${deleteReason || 'Permanently delete this VM'} onClick=${() => { s.dialog = 'delete'; }}>Delete…</button>
          </div>
        </div>
        ${errorBanner(s.error)}${errorBanner(state.vmsError)}
        ${!state.vmsLoaded && !state.vmsError ? html`<p class="muted">Reading VMs…</p>` : ''}
        ${state.vmsLoaded && !v ? html`<div class="banner bad"><span class="ic">!</span><strong>VM not found</strong>
          <p>No registered VM named <code>${props.name}</code> exists. <a href="#/vms">Back to all VMs →</a></p></div>` : ''}
        ${busy ? html`<div class="banner warn"><span class="ic">…</span><strong>VM ${props.name} is busy</strong>
          <p>Running: <code>${v.holder}</code>. Another action waits until it finishes; nothing is queued.</p></div>` : ''}
        ${refused ? html`<div class="banner bad"><span class="ic">!</span><strong>vscbox refuses VM ${props.name}</strong><p>${v.detail}</p></div>` : ''}
        ${!refused && v && v.detail ? html`<div class=${'banner ' + (v.state === 'unknown' || v.state === 'broken' ? 'warn' : 'info')}><span class="ic">${v.state === 'unknown' || v.state === 'broken' ? '!' : 'i'}</span><strong>VM ${props.name}</strong><p>${v.detail}</p></div>` : ''}
        ${running && v.pending ? html`<div class=${'banner ' + (v.pending === 'narrows' ? 'bad' : 'warn')}><span class="ic">↻</span>
          <strong>${v.pending === 'narrows'
            ? 'VM settings narrowed — running VM is wider than its config'
            : v.pending === 'widens'
              ? 'Pending VM restart widens what this VM can reach or permit'
              : 'Saved VM settings not active yet'}</strong>
          <p>${v.pending === 'narrows'
            ? 'A saved change removes a host mount or disables Docker-in-box, so the running VM is wider than its configuration until you restart it.'
            : v.pending === 'widens'
              ? 'Restarting applies a saved host mount or enables Docker-in-box (userns=0), widening access for every workspace in this VM.'
              : 'Saved VM size, type, or mount changes take effect when this VM next restarts.'}</p>
          <div class="row"><button class="btn primary sm" type="button" disabled=${busy || external} onClick=${() => { s.dialog = 'restart'; }}>Restart VM…</button></div></div>` : ''}
        ${v ? html`<nav class="tabs">
            <a class=${activeTab === 'overview' ? 'on' : ''} href=${'#/vms/' + enc(props.name) + '/overview'}>Overview</a>
            <a class=${activeTab === 'settings' ? 'on' : ''} href=${'#/vms/' + enc(props.name) + '/settings'}>Settings</a>
          </nav>
          ${activeTab === 'settings'
            ? html`<${VMSettings} name=${props.name} vm=${v} key=${'vs:' + props.name} />`
            : html`<${VMOverview} name=${props.name} vm=${v} deleteReason=${deleteReason} />`}` : ''}
        <${VMStopDialog} name=${s.dialog === 'stop' ? props.name : ''} onClose=${() => { s.dialog = ''; }} />
        <${VMRestartDialog} name=${s.dialog === 'restart' ? props.name : ''} onClose=${() => { s.dialog = ''; }} />
        <${VMDeleteDialog} name=${s.dialog === 'delete' ? props.name : ''} vm=${v} onClose=${() => { s.dialog = ''; }} />`;
    };
  },
};

const VMOverview = {
  props: ['name', 'vm', 'deleteReason'],
  setup(props) {
    return () => {
      const v = props.vm || {};
      const external = isExternalVM(v);
      const ws = allWorkspacesIn(props.name);
      const shares = v.shares || [];
      const live = fmtLive(v);
      const dockerNeighbours = ws.filter((w) => w.docker);
      return html`<div class="grid2">
          <div class="card"><div class="card-h"><h4>Configuration & runtime</h4></div><div class="card-b"><dl class="kv">
            <dt>${external ? 'Runtime' : 'Colima profile'}</dt><dd><code>${external ? v.detail : (v.profile || (props.name === 'default' ? 'default' : 'vscbox-' + props.name))}</code></dd>
            <dt>Docker context</dt><dd><code>${v.context || (external ? 'external' : (props.name === 'default' ? 'colima' : 'colima-vscbox-' + props.name))}</code></dd>
            <dt>Configured size</dt><dd class="tnum">${fmtConfigured(v)}${v.vmType ? html` <span class="muted small">(${v.vmType}, ${v.mountType || 'virtiofs'})</span>` : ''}</dd>
            <dt>Live size</dt><dd class="tnum">${v.state === 'running' && live ? live : html`<span class="muted">${v.state === 'running' ? 'unknown' : 'not running'}</span>`}</dd>
            <dt>Docker-in-box</dt><dd>${v.docker
              ? html`<span class="pill warn">allowed (VSCBOX_VM_DOCKER=true)</span>
                <div class="small warn-ink" style="margin-top:4px">Unprivileged user namespaces (<code>userns=0</code>) are enabled across this VM kernel, reducing confinement for every workspace here.</div>`
              : html`<span class="pill ok">disabled</span>${props.name === 'default' ? html`<div class="small muted" style="margin-top:4px">Unconditionally disallowed on the built-in default VM.</div>` : ''}`}</dd>
            ${props.deleteReason ? html`<dt>Deletion</dt><dd class="small muted">${props.deleteReason}</dd>` : ''}
          </dl></div></div>
          <div class="card"><div class="card-h"><h4>What VM ${props.name} sees of your Mac</h4>
            ${!external ? html`<a class="aside" href=${'#/vms/' + enc(props.name) + '/settings'}>Edit mounts →</a>` : ''}</div>
            <div class="card-b">
              ${external ? html`<p class="small muted" style="margin:0">Managed outside vscbox (<code>${v.detail}</code>); vscbox cannot inspect or change what it shares.</p>`
                : shares.length ? html`<div class="stack">${shares.map((x) => {
                  const r = SHARE_RATING[x.rating] || ['', x.rating];
                  return html`<div key=${x.path} class="row"><code>${x.path}</code><span class=${'pill ' + r[0]}>${r[1]}</span></div>`;
                })}</div>`
                : html`<p class="small" style="margin:0"><span class="pill ok">nothing</span> <span class="muted">No directory on your Mac is shared with this VM (<code>--mount none</code>).</span></p>`}
            </div></div>
        </div>
        <div class="card">
          <div class="card-h"><h4>Workspaces in VM ${props.name}</h4>
            <div class="aside"><${NewWorkspace} defaultVm=${props.name} label="New workspace in this VM" /></div></div>
          ${ws.length > 1 ? html`<div class="card-b" style="padding-bottom:0">
            <p class="small muted" style="margin:0">These ${ws.length} workspaces share VM <code>${props.name}</code>: a container escape from any of them reaches the others (known gap 3).${dockerNeighbours.length ? html` <span class="warn-ink">Docker-enabled: ${dockerNeighbours.map((w) => w.name).join(', ')}.</span>` : ''}</p>
          </div>` : ''}
          ${ws.length ? html`<table>
            <thead><tr><th>Workspace</th><th>State</th><th>Egress</th><th>Docker</th><th>Secrets</th><th>Editor</th></tr></thead>
            <tbody>${ws.map((w) => html`<tr key=${w.name}>
              <td><a href=${'#/w/' + enc(w.name)}><code>${w.name}</code></a>
                ${w.busy ? html`<div class="small muted">busy: <code>${w.busy}</code></div>` : ''}
                ${w.detail ? html`<div class="small err-line">${w.detail.length > 120 ? w.detail.slice(0, 120) + '…' : w.detail}</div>` : ''}</td>
              <td>${statePill(w.state)}</td>
              <td>${w.egress === 'open' ? html`<span class="pill warn">open</span>` : html`<span class="pill">allowlist</span>`}</td>
              <td>${w.docker ? html`<span class="pill warn">own daemon</span>` : html`<span class="muted">—</span>`}</td>
              <td class="tnum">${w.secrets}</td>
              <td>${w.state === 'running' ? html`<a href=${w.url} target="_blank" rel="noopener noreferrer">${w.url}</a> <${CopyPassword} name=${w.name} small=${true} />` : html`<span class="muted">${w.url}</span>`}</td>
            </tr>`)}</tbody></table>`
            : html`<div class="card-b muted small">No workspace is assigned to VM <code>${props.name}</code> yet.</div>`}
        </div>`;
    };
  },
};

const VMSettings = {
  props: ['name', 'vm'],
  setup(props) {
    const s = reactive({ schema: [], values: {}, version: '', edits: {}, error: null, review: null, confirmed: false, loaded: false });
    const base = () => '/vms/' + enc(props.name) + '/settings';
    async function load(keepError = false) {
      if (isExternalVM(props.vm)) {
        s.loaded = true;
        if (!keepError) s.error = null;
        return;
      }
      try {
        const [sc, v] = await Promise.all([api('GET', '/settings'), api('GET', base())]);
        s.schema = sc; s.version = v.version;
        s.values = Object.fromEntries((v.values || []).map((x) => [x.key, x]));
        s.edits = {}; s.loaded = true;
        if (!keepError) s.error = null;
      } catch (e) { s.error = e; s.loaded = true; }
    }
    onMounted(() => load(false));
    watch(() => props.name, () => { s.loaded = false; load(false); });

    const cur = (k) => (s.values[k] ? s.values[k].value : '');
    function review(row, unset) {
      const next = unset ? null : (s.edits[row.key] ?? cur(row.key));
      s.review = { row, next, cur: cur(row.key) }; s.confirmed = false; s.error = null;
    }
    async function save(stepUp) {
      const { row, next } = s.review;
      try {
        await startJob(base(), { key: row.key, value: next, expect: s.version, stepUp });
        s.review = null;
      } catch (e) {
        s.error = e;
        if (e instanceof ApiError && e.cls === 'conflict') { s.review = null; await load(true); }
      }
    }

    return () => {
      if (isExternalVM(props.vm)) {
        return html`<div class="banner info"><span class="ic">i</span><strong>External runtime</strong>
          <p>VM settings apply only under <code>VSCBOX_RUNTIME=colima</code>. This runtime (<code>${props.vm.detail}</code>) is managed outside vscbox.</p></div>`;
      }
      if (!s.loaded) return html`${errorBanner(s.error)}<p class="muted">Reading VM settings…</p>`;
      const rows = s.schema.filter((row) => row.scope === 'vm');
      const r = s.review;
      const isDefault = props.name === 'default';
      return html`${errorBanner(s.error)}
        <p class="muted small">Stored in <code>~/.vscbox/vms/${props.name}.conf</code>. Saved VM changes take effect when this VM next starts or restarts.</p>
        <div class="card">${rows.map((row) => {
          const v = s.values[row.key] || { value: row.default || '', source: 'default' };
          const lockedDefaultDocker = isDefault && row.key === 'VSCBOX_VM_DOCKER' && v.value === 'false';
          const edited = s.edits[row.key] !== undefined && s.edits[row.key] !== v.value;
          return html`<div class="set" key=${row.key}>
            <div><div class="k">${row.key}</div><div class="h">${row.help}</div></div>
            <div class="v">${lockedDefaultDocker
              ? html`<code>false</code><div class="small muted">Unconditionally disabled on the built-in default VM. Create a named VM for Docker-in-box instead.</div>`
              : html`${field(row, s.edits[row.key] ?? v.value, (x) => { s.edits = { ...s.edits, [row.key]: x }; })}
                <div class="row">${edited ? html`<button class="btn sm primary" type="button" onClick=${() => review(row, false)}>Review…</button>` : ''}
                  ${v.source === 'vm' && !row.required ? html`<button class="btn sm ghost" type="button" onClick=${() => review(row, true)}>Unset</button>` : ''}</div>`}</div>
            <div class="tags">${sourcePill(v.source)}${riskPill(row.risk)}</div></div>`;
        })}</div>
        ${r ? html`<${Dialog} title=${'Change ' + r.row.key + ' on VM ' + props.name} onClose=${() => { s.review = null; }}>
          <div class="diff"><div class="del">- ${r.row.key}=${r.cur}</div><div class="add">+ ${r.next === null ? '(unset: the default applies)' : r.row.key + '=' + r.next}</div></div>
          ${widens(r.row, r.cur, r.next) ? html`<div class=${'banner ' + (r.row.risk === 'reaches-mac' ? 'mac' : 'warn')}><span class="ic">!</span>
            <strong>This widens what VM ${props.name} can reach or permit</strong><p>${COST[r.row.key] || ''}</p></div>
            <label class="row"><input type="checkbox" checked=${s.confirmed} onChange=${(e) => { s.confirmed = e.target.checked; }} /> I want ${r.row.key} changed on VM ${props.name} as above</label>` : ''}
          ${errorBanner(s.error)}
          ${needsStepUp(r.row, r.cur, r.next)
            ? html`${s.confirmed ? html`<${StepUp} change=${{ action: 'vm-set', vm: props.name, key: r.row.key, value: r.next }} onAssertion=${(a) => save(a)} />` : ''}
                <div class="foot"><button class="btn" type="button" onClick=${() => { s.review = null; }}>Cancel</button></div>`
            : html`<div class="foot"><button class="btn" type="button" onClick=${() => { s.review = null; }}>Cancel</button>
                <button class="btn primary" type="button" disabled=${widens(r.row, r.cur, r.next) && !s.confirmed} onClick=${() => save(undefined)}>Save</button></div>`}
        <//>` : ''}`;
    };
  },
};
