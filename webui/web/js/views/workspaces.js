// Every workspace, from `vscbox list`.
import { html } from '../vue.js';
import { state } from '../store.js';
import { statePill, CopyPassword } from './common.js';
import { NewWorkspace } from './lifecycle.js';

export const Workspaces = {
  setup() {
    return () => html`<div class="titlebar"><h3>Workspaces</h3>
        <div class="actions"><${NewWorkspace} /></div></div>
      ${!state.loaded ? html`<p class="muted">Reading the workspaces…</p>` : ''}
      ${state.loaded && state.workspaces.length === 0 ? html`<div class="banner info"><span class="ic">i</span>
        <strong>No workspaces yet.</strong><p>Create one with <code>vscbox new myproject</code>.</p></div>` : ''}
      ${state.workspaces.length > 0 ? html`<div class="card"><table>
        <thead><tr><th>Workspace</th><th>State</th><th>VM</th><th>Egress</th><th>Docker</th><th>Secrets</th><th>Editor</th></tr></thead>
        <tbody>${state.workspaces.map((w) => html`<tr key=${w.name}>
          <td><a href=${'#/w/' + encodeURIComponent(w.name)}><code>${w.name}</code></a>
            ${w.busy ? html`<div class="small muted">busy: <code>${w.busy}</code></div>` : ''}
            ${w.detail ? html`<div class="small err-line">${w.detail.length > 140 ? w.detail.slice(0, 140) + '…' : w.detail}</div>` : ''}</td>
          <td>${statePill(w.state)}</td>
          <td>${w.vm ? html`<a class="vm-link" href=${'#/vms/' + encodeURIComponent(w.vm)}><span class="pill">${w.vm}</span></a>` : html`<span class="muted">—</span>`}</td>
          <td>${w.egress === 'open' ? html`<span class="pill warn">open</span>` : html`<span class="pill">allowlist</span>`}</td>
          <td>${w.docker ? html`<span class="pill warn">own daemon</span>` : html`<span class="muted">—</span>`}</td>
          <td class="tnum">${w.secrets}</td>
          <td>${w.state === 'running' ? html`<a href=${w.url} target="_blank" rel="noopener noreferrer">${w.url}</a> <${CopyPassword} name=${w.name} small=${true} />` : html`<span class="muted">${w.url}</span>`}</td>
        </tr>`)}</tbody></table></div>` : ''}`;
  },
};
