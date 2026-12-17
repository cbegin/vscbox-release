// Settings: a form generated from `vscbox settings` — no setting is
// written into the page; a new one reaches it by being added once, to
// vscbox's schema (internal/conf/schema.go).
//
// Every change shows a diff first. One that widens the box also shows what it
// costs and needs an explicit confirm naming it; one that reaches the Mac also
// needs a fresh passkey assertion for exactly that change.
import { html, reactive, onMounted } from '../vue.js';
import { api, ApiError } from '../api.js';
import { state, vmByName } from '../store.js';
import { Dialog, StepUp } from './dialog.js';
import { startJob } from './jobs.js';
import { errorBanner } from './common.js';
import { KeyCard } from './credentials.js';

// Plain-language explanation of what widening each setting costs.
export const COST = {
  VSCBOX_EGRESS: 'With egress open, the box can connect to any host on the internet, and anything it can read it can send there. The allowlist is not in force, and proxy secrets are refused.',
  VSCBOX_DOCKER: 'The box runs its own Docker daemon, which needs it to run without seccomp, AppArmor, the masked-path protections and no-new-privileges, and needs unprivileged user namespaces in its VM. A container escape from it is easier than from an ordinary box. It needs a named VM with VSCBOX_VM_DOCKER=true.',
  VSCBOX_EXTRA_PORTS: 'Each port is published on your Mac, on the same interface as the editor. A dev server usually has no password.',
  VSCBOX_VM: 'Moving a workspace to another VM changes which workspaces it shares a kernel with, and moving it with up --switch-vm deletes its code and other volumes in the VM it leaves.',
  VSCBOX_BASE_IMAGE: 'The box is built FROM this image. Whatever it contains runs in the box.',
  VSCBOX_EXTRA_MOUNTS: 'The box can read — and unless :ro, write — these directories of your Mac. Anything the box can read, it can send to a host it may reach.',
  VSCBOX_VM_MOUNTS: 'This VM can reach these directories of your Mac, so a container escape from any workspace in it can too.',
  VSCBOX_VM_DOCKER: 'Permits rootless Docker-in-box in this VM by enabling unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=0) across the VM kernel, reducing confinement for every workspace in this VM.',
  VSCBOX_BIND_ADDRESS: 'Anything but 127.0.0.1 publishes the editor and its ports beyond your Mac, to the network you are on.',
  VSCBOX_EGRESS_ALLOW_PRIVATE: 'Boxes may connect to these private ranges: your office network, an internal mirror — and whatever else lives there.',
  VSCBOX_SSH_KEY: 'The key is copied into the box, where code you did not write can read it.',
};

const LIST_TYPES = ['cidrs', 'ports', 'mounts', 'paths'];

// needsStepUp mirrors the server's rule, only to say so before the prompt;
// the server decides again.
export function needsStepUp(row, cur, next) {
  if (row.risk !== 'reaches-mac' || row.ui !== 'edit' || next === null) return false;
  if (row.narrowing && next === row.narrowing) return false;
  if (LIST_TYPES.includes(row.type)) {
    const have = new Set(cur.split(/\s+/).filter(Boolean));
    return next.split(/\s+/).filter(Boolean).some((e) => !have.has(e));
  }
  return next !== cur;
}
export function widens(row, cur, next) {
  if (row.risk === 'neutral' || next === null) return false;
  if (row.narrowing && next === row.narrowing) return false;
  if (LIST_TYPES.includes(row.type)) {
    const have = new Set(cur.split(/\s+/).filter(Boolean));
    return next.split(/\s+/).filter(Boolean).some((e) => !have.has(e));
  }
  return next !== cur;
}

export const riskPill = (r) => ({ 'reaches-mac': html`<span class="pill mac">reaches the Mac</span>`, widens: html`<span class="pill warn">widens the box</span>` }[r] || '');
export const sourcePill = (s) => html`<span class="pill">${{ workspace: 'this workspace', vm: 'this VM', global: 'global', default: 'default', env: 'environment' }[s] || s}</span>`;

export function vmOptionLabel(v) {
  const parts = [];
  if (v.state) parts.push(v.state === 'not-created' ? 'not created' : v.state);
  if (v.docker) parts.push('Docker allowed');
  if (v.shares && v.shares.length) parts.push(`${v.shares.length} Mac share${v.shares.length === 1 ? '' : 's'}`);
  return parts.length ? `${v.name} (${parts.join(' · ')})` : v.name;
}

export function field(row, value, onInput) {
  const t = row.type;
  if (t === 'vm') {
    const registered = state.vms.filter((v) => !v.orphan);
    const list = registered.length ? registered : [{ name: 'default', state: '', docker: false, shares: [] }];
    const hasCurrent = !value || list.some((v) => v.name === value);
    const chosen = vmByName(value);
    return html`<select class="field" value=${value} onChange=${(e) => onInput(e.target.value)} aria-label=${row.key}>
        ${!hasCurrent ? html`<option value=${value}>${value} (not registered)</option>` : ''}
        ${list.map((v) => html`<option key=${v.name} value=${v.name}>${vmOptionLabel(v)}</option>`)}
      </select>
      ${chosen ? html`<div class="small muted">
        ${chosen.docker ? html`<span class="warn-ink">Docker-in-box allowed (userns=0).</span> ` : ''}
        ${chosen.shares && chosen.shares.length ? `Shares ${chosen.shares.length} host path${chosen.shares.length === 1 ? '' : 's'}. ` : 'No Mac shares. '}
        <a href=${'#/vms/' + encodeURIComponent(chosen.name)}>Inspect VM ${chosen.name} →</a>
      </div>` : ''}`;
  }
  if (t === 'bool') return html`<div class="seg" role="group" aria-label=${row.key}>${['true', 'false'].map((v) => html`<button key=${v} type="button" class=${value === v ? 'on' : ''} aria-pressed=${value === v ? 'true' : 'false'} onClick=${() => onInput(v)}>${v}</button>`)}</div>`;
  if (t.startsWith('enum:')) return html`<div class="seg" role="group" aria-label=${row.key}>${t.slice(5).split(',').map((v) => html`<button key=${v} type="button" class=${value === v ? 'on' : ''} aria-pressed=${value === v ? 'true' : 'false'} onClick=${() => onInput(v)}>${v}</button>`)}</div>`;
  const ph = { mounts: '/Users/you/src/lib:/home/coder/lib:ro', ports: '3000 5173', cidrs: '10.20.0.0/16', paths: '/Users/you/src', port: '8443', size: '4' }[t] || '';
  return html`<input class="field" value=${value} placeholder=${ph} onInput=${(e) => onInput(e.target.value)} />`;
}

export const SettingsForm = {
  props: ['target'], // a workspace name, or '--global'
  setup(props) {
    const s = reactive({ schema: [], values: {}, version: '', edits: {}, error: null, review: null, confirmed: false, loaded: false });
    const global = props.target === '--global';
    const base = global ? '/settings/global' : '/workspaces/' + encodeURIComponent(props.target) + '/settings';
    async function load() {
      try {
        const [sc, v] = await Promise.all([api('GET', '/settings'), api('GET', base)]);
        s.schema = sc; s.version = v.version;
        s.values = Object.fromEntries(v.values.map((x) => [x.key, x]));
        s.edits = {}; s.loaded = true;
      } catch (e) { s.error = e; }
    }
    onMounted(load);
    const visible = (row) => row.scope !== 'vm' && (global ? row.scope !== 'workspace' : row.scope !== 'global');
    const cur = (k) => (s.values[k] ? s.values[k].value : '');
    function review(row, unset) {
      const next = unset ? null : (s.edits[row.key] ?? cur(row.key));
      s.review = { row, next, cur: cur(row.key) }; s.confirmed = false; s.error = null;
    }
    async function save(stepUp) {
      const { row, next } = s.review;
      try {
        await startJob(base, { key: row.key, value: next, expect: s.version, stepUp });
        s.review = null;
      } catch (e) {
        s.error = e;
        if (e instanceof ApiError && e.cls === 'conflict') { s.review = null; await load(); }
      }
    }
    return () => {
      if (!s.loaded) return html`${errorBanner(s.error)}<p class="muted">Reading the settings…</p>`;
      const rows = s.schema.filter(visible);
      const r = s.review;
      return html`${errorBanner(s.error)}
        ${global ? '' : html`<p class="muted small">Global defaults are on the <a href="#/global">global form</a>; per-VM sizing, host shares, and Docker policy are under <a href="#/vms">VMs</a>. Changes apply at the next start, or now with Apply changes.</p>`}
        <div class="card">${rows.map((row) => {
          const v = s.values[row.key] || { value: '', source: 'default' };
          const edited = s.edits[row.key] !== undefined && s.edits[row.key] !== v.value;
          return html`<div class="set" key=${row.key}>
            <div><div class="k">${row.key}</div><div class="h">${row.help}</div></div>
            <div class="v">${row.ui === 'terminal'
              ? html`<code>${v.value || '(unset)'}</code><div class="small muted">Set from a terminal: <code>vscbox set --global ${row.key}=…</code></div>`
              : html`${field(row, s.edits[row.key] ?? v.value, (x) => { s.edits = { ...s.edits, [row.key]: x }; })}
                <div class="row">${edited ? html`<button class="btn sm primary" type="button" onClick=${() => review(row, false)}>Review…</button>` : ''}
                  ${v.source === (global ? 'global' : 'workspace') && !row.required ? html`<button class="btn sm ghost" type="button" onClick=${() => review(row, true)}>Unset</button>` : ''}</div>`}</div>
            <div class="tags">${sourcePill(v.source)}${riskPill(row.risk)}</div></div>`;
        })}</div>
        ${r ? html`<${Dialog} title=${'Change ' + r.row.key} onClose=${() => { s.review = null; }}>
          <div class="diff"><div class="del">- ${r.row.key}=${r.cur}</div><div class="add">+ ${r.next === null ? '(unset: the ' + (global ? 'default' : 'global or default') + ' applies)' : r.row.key + '=' + r.next}</div></div>
          ${widens(r.row, r.cur, r.next) ? html`<div class=${'banner ' + (r.row.risk === 'reaches-mac' ? 'mac' : 'warn')}><span class="ic">!</span>
            <strong>This widens what the box may do</strong><p>${COST[r.row.key] || ''}</p></div>
            <label class="row"><input type="checkbox" checked=${s.confirmed} onChange=${(e) => { s.confirmed = e.target.checked; }} /> I want ${r.row.key} changed as above</label>` : ''}
          ${errorBanner(s.error)}
          ${needsStepUp(r.row, r.cur, r.next)
            ? (s.confirmed ? html`<${StepUp} change=${{ action: 'set', workspace: props.target, key: r.row.key, value: r.next }} onAssertion=${(a) => save(a)} />` : '')
            : html`<div class="foot"><button class="btn" type="button" onClick=${() => { s.review = null; }}>Cancel</button>
                <button class="btn primary" type="button" disabled=${widens(r.row, r.cur, r.next) && !s.confirmed} onClick=${() => save(undefined)}>Save</button></div>`}
        <//>` : ''}`;
    };
  },
};

export const GlobalSettings = {
  setup() {
    return () => html`<div class="titlebar"><h3>Global settings</h3></div>
      <p class="muted small">Every workspace's defaults: <code>~/.vscbox/vscbox.conf</code>. Per-VM sizing, host shares, and Docker policy live under <a href="#/vms">VMs</a>.</p>
      <${KeyCard} />
      <${SettingsForm} target="--global" />`;
  },
};

export const WorkspaceSettings = {
  props: ['name'],
  setup(props) { return () => html`<${SettingsForm} target=${props.name} />`; },
};
