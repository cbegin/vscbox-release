// Global modal for pending terminal vault-access approval requests.
// Every request comes from agent.sock with kernel-verified peer metadata and
// requires a fresh WebAuthn passkey step-up bound to that exact request hash.
import { html, reactive, watch, onMounted, onBeforeUnmount } from '../vue.js';
import { api } from '../api.js';
import * as webauthn from '../webauthn.js';
import { state, refreshApprovals } from '../store.js';

function formatTarget(req) {
  if (req.workspace) return req.workspace;
  if (Array.isArray(req.workspaces) && req.workspaces.length) return req.workspaces.join(', ');
  return '';
}

function formatFallbackSummary(req) {
  const target = formatTarget(req);
  return `vscbox ${req.command || ''}${target ? ' ' + target : ''}`.trim();
}

export const ApprovalPrompt = {
  setup() {
    const s = reactive({ busy: '', busyId: '', error: '', now: Date.now() });
    let timer = null;

    function stopTimer() {
      if (timer !== null) {
        clearInterval(timer);
        timer = null;
      }
    }

    function startTimer() {
      stopTimer();
      s.now = Date.now();
      timer = setInterval(() => { s.now = Date.now(); }, 1000);
    }

    onMounted(() => {
      if (state.approvals.length > 0) startTimer();
    });

    onBeforeUnmount(() => {
      stopTimer();
    });

    watch(() => state.approvals[0]?.id, (id) => {
      s.error = '';
      if (id) startTimer();
      else stopTimer();
    });

    function remainingSeconds(req) {
      const exp = Date.parse(req.expiresAt);
      if (!Number.isFinite(exp)) return 0;
      return Math.max(0, Math.ceil((exp - s.now) / 1000));
    }

    async function approve(req) {
      if (s.busy || !req || !req.id) return;
      const id = req.id;
      const enc = encodeURIComponent(id);
      s.busy = 'approve';
      s.busyId = id;
      s.error = '';
      try {
        const ch = await api('POST', `/agent/requests/${enc}/challenge`, {});
        const assertion = await webauthn.get(ch);
        await api('POST', `/agent/requests/${enc}/approve`, { stepUp: assertion });
        s.error = '';
        await refreshApprovals();
      } catch (e) {
        if (e && (e.status === 404 || e.status === 410)) {
          s.error = '';
          await refreshApprovals();
        } else if (state.approvals[0]?.id === id) {
          s.error = (e && e.message) ? e.message : String(e);
        }
      } finally {
        s.busy = '';
        s.busyId = '';
      }
    }

    async function deny(req) {
      if (s.busy || !req || !req.id) return;
      const id = req.id;
      const enc = encodeURIComponent(id);
      s.busy = 'deny';
      s.busyId = id;
      s.error = '';
      try {
        await api('POST', `/agent/requests/${enc}/deny`, {});
        s.error = '';
        await refreshApprovals();
      } catch (e) {
        if (e && (e.status === 404 || e.status === 410)) {
          s.error = '';
          await refreshApprovals();
        } else if (state.approvals[0]?.id === id) {
          s.error = (e && e.message) ? e.message : String(e);
        }
      } finally {
        s.busy = '';
        s.busyId = '';
      }
    }

    return () => {
      if (!state.approvals.length) return null;
      const req = state.approvals[0];
      const peer = req.peer || {};
      const total = state.approvals.length;
      const secs = remainingSeconds(req);
      const target = formatTarget(req);
      const keys = Array.isArray(req.keys) && req.keys.length ? req.keys.join(', ') : '';
      const noTty = !req.peer || !req.peer.tty || req.peer.tty === 'none';
      const program = `${peer.exe || peer.comm || '(unknown)'} (PID ${peer.pid ?? '?'}, UID ${peer.uid ?? '?'})`;
      const argv = (Array.isArray(peer.argv) && peer.argv.length) ? peer.argv.join(' ') : '(unavailable)';
      const parent = `${peer.parentExe || peer.parentComm || '(unknown)'}${peer.ppid ? ' (PID ' + peer.ppid + ')' : ''}`;
      const tty = peer.tty || 'none';
      const summary = req.summary || formatFallbackSummary(req);

      return html`<div class="modal-bg approval-bg">
        <div class="modal approval-modal" role="dialog" aria-modal="true" aria-label="Terminal request for VSCBox vault access">
          <div class="approval-head">
            <h4>Terminal request for VSCBox vault access</h4>
            ${total > 1 ? html`<span class="pill acc">1 of ${total}</span>` : ''}
            <span class=${'pill tnum ' + (secs <= 10 ? 'bad' : 'warn')}>Expires in ${secs}s</span>
          </div>
          <p class="approval-summary">${summary}</p>
          ${!req.exeMatchesVscbox ? html`<div class="banner bad">
            <span class="ic">!</span>
            <strong>Unexpected program — this executable does not match the installed vscbox binary.</strong>
          </div>` : ''}
          ${noTty ? html`<div class="banner warn">
            <span class="ic">!</span>
            <strong>No controlling terminal — this request came from a background or non-interactive process.</strong>
          </div>` : ''}
          <dl class="kv approval-kv">
            <dt>Command</dt>
            <dd>
              <code>vscbox ${req.command || ''}${target ? ' ' + target : ''}</code>
              ${keys ? html` <span class="muted">(${keys})</span>` : ''}
              ${req.scope ? html` <span class="pill">${req.scope}</span>` : ''}
            </dd>
            <dt>Program (kernel-verified)</dt>
            <dd><code>${program}</code></dd>
            <dt>Arguments</dt>
            <dd><code>${argv}</code></dd>
            <dt>Parent process</dt>
            <dd><code>${parent}</code></dd>
            <dt>Terminal</dt>
            <dd><code>${tty}</code></dd>
          </dl>
          <p class="small muted">Only approve if you just ran this command in a terminal. Each request requires a fresh passkey check.</p>
          ${!webauthn.supported() ? html`<p class="err-line">This browser has no passkey support.</p>` : ''}
          ${s.error ? html`<p class="err-line">${s.error}</p>` : ''}
          <div class="foot">
            <button class="btn danger" type="button" disabled=${!!s.busy} onClick=${() => deny(req)}>
              ${s.busy === 'deny' && s.busyId === req.id ? 'Denying…' : 'Deny'}
            </button>
            <button class="btn primary" type="button" disabled=${!!s.busy || !webauthn.supported()} onClick=${() => approve(req)}>
              ${s.busy === 'approve' && s.busyId === req.id ? 'Waiting for passkey…' : 'Approve with passkey'}
            </button>
          </div>
        </div>
      </div>`;
    };
  },
};
