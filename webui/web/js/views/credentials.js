// Credentials, network and the code download: secrets the page can set
// but never read back, the git key's public half, "allow this host" from the
// egress log, and the workspace's code as one download with its warning.
import { html, reactive, onMounted, watch } from '../vue.js';
import { api, session, ApiError, stream } from '../api.js';
import { state } from '../store.js';
import { Dialog } from './dialog.js';
import { errorBanner, APPLIES, isIP } from './common.js';
import { waitJob } from './editors.js';
import { openVaultModal } from './vault.js';

const enc = encodeURIComponent;

// The aliases vscbox knows, and where each value comes from — the guidance
// `vscbox secret <name> <alias>` prints, said once more here.
const ALIASES = {
  claude: { key: 'CLAUDE_CODE_OAUTH_TOKEN', hosts: 'api.anthropic.com',
    how: html`<b>claude</b> is a subscription token. Run <code>claude setup-token</code> in a terminal on your Mac and paste what it prints. It can spend your subscription's inference and nothing else, lasts a year, and you can revoke it at claude.ai → Settings → Claude Code.` },
  'claude-api': { key: 'ANTHROPIC_API_KEY', hosts: 'api.anthropic.com',
    how: html`<b>claude-api</b> is a Console API key, from console.anthropic.com → API keys. It is pay-per-use billing, with a spend cap and a revoke button in the Console. Claude Code prefers it over a subscription token when both are set. OpenCode and Aider read it too; a subscription token is for Claude Code only.` },
  github: { key: 'GH_TOKEN', hosts: 'github.com, api.github.com',
    how: html`<b>github</b> is a token from github.com/settings/tokens. Prefer a fine-grained one scoped to the repositories this box needs. It covers the API and git over HTTPS; git over SSH uses the key instead.` },
  openai: { key: 'OPENAI_API_KEY', hosts: 'api.openai.com',
    how: html`<b>openai</b> is an API key from platform.openai.com → API keys: pay-per-use, and a project key with a budget limits what a box can spend. OpenCode, Codex and Aider read it.` },
  openrouter: { key: 'OPENROUTER_API_KEY', hosts: 'openrouter.ai',
    how: html`<b>openrouter</b> is a key from openrouter.ai → Keys: one key for many providers' models. Give it a credit limit. OpenCode and Aider read it.` },
  gemini: { key: 'GEMINI_API_KEY', hosts: 'generativelanguage.googleapis.com',
    how: html`<b>gemini</b> is a Gemini API key from aistudio.google.com → Get API key. OpenCode, Antigravity CLI and Aider read it.` },
  opencode: { key: 'OPENCODE_API_KEY', hosts: 'opencode.ai',
    how: html`<b>opencode</b> is an OpenCode Zen key, from opencode.ai/zen: OpenCode's own pay-per-use gateway to many models.` },
  xai: { key: 'XAI_API_KEY', hosts: 'api.x.ai',
    how: html`<b>xai</b> is an xAI API key from console.x.ai → API keys, for Grok models (pay-per-use). Grok CLI, OpenCode and Aider read it.` },
};

const ENV_COST = 'With env, the real value is in the box: anything running there can read it and send it to any host the box may reach. With proxy, the box holds a placeholder and the egress proxy adds the value only for the hosts named.';

// runJob: a write is a job; wait for it and turn a failure into an error.
async function runJob(method, path, body) {
  const out = await api(method, path, body);
  const j = await waitJob(out.job);
  if (j.exit !== 0) throw Object.assign(new Error(j.reason || 'failed'), { cls: j.class });
  return j;
}

// jobWarnings reads any warn records recorded by a finished job.
function jobWarnings(id) {
  return new Promise((resolve) => {
    const warns = [];
    stream('/jobs/' + enc(id) + '/output?from=0', (ev) => {
      if (ev.kind === 'warn' && ev.fields && ev.fields.length) warns.push(ev.fields.join(' '));
    }, () => resolve(warns));
  });
}

export const SecretsTab = {
  props: ['name'],
  setup(props) {
    const s = reactive({ list: null, error: null, pick: 'claude', key: '', mode: 'proxy', domains: '', header: '', busy: false,
      confirm: null, replace: null, done: '', warns: [] });
    const cp = reactive({ open: false, from: '', loading: false, list: null, selected: {}, force: false, error: null });
    // The value lives in the field, not in reactive state: it is read once on
    // save and the field is cleared.
    let valueEl = null;
    const base = () => '/workspaces/' + enc(props.name) + '/secrets';
    const load = async () => { try { s.list = await api('GET', base()); } catch (e) { s.error = e; } };
    onMounted(load);

    async function act(fn, done) {
      s.busy = true; s.error = null; s.done = ''; s.warns = [];
      try { await fn(); s.done = done; await load(); } catch (e) { s.error = e; }
      s.busy = false; s.confirm = null;
    }
    function save() {
      const value = valueEl ? valueEl.value : '';
      const key = s.pick === 'other' ? s.key.trim() : s.pick;
      const body = { value };
      if (s.pick === 'other') { body.mode = s.mode; if (s.mode === 'proxy') { body.domains = s.domains.trim(); if (s.header.trim()) body.header = s.header.trim(); } }
      const go = () => act(async () => { await runJob('POST', base() + '/' + enc(key), body); if (valueEl) valueEl.value = ''; }, 'Saved. ' + APPLIES);
      if (body.mode === 'env') s.confirm = { title: 'Put ' + key + '’s real value in the box?', text: ENV_COST, go };
      else go();
    }
    function replaceValue(row) {
      const value = valueEl ? valueEl.value : '';
      act(async () => { await runJob('POST', base() + '/' + enc(row.key), { value }); if (valueEl) valueEl.value = ''; s.replace = null; }, 'Replaced. ' + APPLIES);
    }
    function switchMode(row) {
      if (row.mode === 'proxy') {
        s.confirm = { title: 'Switch ' + row.key + ' to env?', text: ENV_COST,
          go: () => act(() => runJob('POST', base() + '/' + enc(row.key), { mode: 'env' }), 'Switched. ' + APPLIES) };
      } else {
        const domains = prompt('Which hosts is ' + row.key + ' sent to? (comma-separated; blank for the ones vscbox knows)') ;
        if (domains === null) return;
        act(() => runJob('POST', base() + '/' + enc(row.key), { mode: 'proxy', domains: domains.trim() }), 'Switched. ' + APPLIES);
      }
    }
    const remove = (row) => { s.confirm = { title: 'Remove ' + row.key + '?', text: 'Its value is removed from this workspace’s .vault. The box keeps it until the change is applied.',
      go: () => act(() => runJob('DELETE', base() + '/' + enc(row.key)), 'Removed. ' + APPLIES) }; };

    const sources = () => state.workspaces
      .filter((w) => w.name !== props.name && w.state !== 'broken')
      .map((w) => w.name)
      .sort();

    async function loadSource(from) {
      cp.from = from;
      cp.list = null;
      cp.selected = {};
      cp.force = false;
      cp.error = null;
      if (!from) return;
      cp.loading = true;
      try {
        const list = await api('GET', '/workspaces/' + enc(from) + '/secrets');
        if (cp.from !== from) return;
        cp.list = list;
        const sel = {};
        for (const r of list) { if (r.hasValue) sel[r.key] = true; }
        cp.selected = sel;
      } catch (e) {
        if (cp.from === from) cp.error = e;
      } finally {
        if (cp.from === from) cp.loading = false;
      }
    }

    function openCopy() {
      cp.open = true;
      const avail = sources();
      loadSource(avail.length ? avail[0] : '');
    }

    // Reconcile source selection if workspaces arrive or change while the dialog is open.
    watch(() => (cp.open ? sources().join(',') : ''), () => {
      if (!cp.open) return;
      const avail = sources();
      if (!avail.length) {
        cp.from = ''; cp.list = null; cp.selected = {}; cp.force = false;
      } else if (!avail.includes(cp.from)) {
        loadSource(avail[0]);
      }
    });

    async function doCopy() {
      const selected = (cp.list || []).filter((r) => r.hasValue && cp.selected[r.key]).map((r) => r.key);
      if (!cp.from || !selected.length || !state.vault.unlocked) return;
      const existing = new Set((s.list || []).filter((r) => r.hasValue).map((r) => r.key));
      const force = cp.force && selected.some((k) => existing.has(k));
      s.busy = true; cp.error = null; s.error = null; s.done = ''; s.warns = [];
      try {
        const j = await runJob('POST', '/workspaces/' + enc(props.name) + '/secrets/copy', { from: cp.from, keys: selected, force });
        s.warns = await jobWarnings(j.id);
        s.done = `Copied ${selected.length} ${selected.length === 1 ? 'secret' : 'secrets'} from ${cp.from} (re-sealed for ${props.name}). ` + APPLIES;
        cp.open = false;
        await load();
      } catch (e) {
        cp.error = e;
      } finally {
        s.busy = false;
      }
    }

    const how = (r) => r.mode === 'proxy'
      ? html`<span class="pill ok">proxy</span> <span class="small muted">${r.hosts} · the box holds a placeholder</span>`
      : html`<span class="pill warn">env</span> <span class="small muted">its real value is in the box</span>`;

    return () => {
      const avail = sources();
      const dstMap = {};
      for (const r of (s.list || [])) dstMap[r.key] = r;
      const copyable = (cp.list || []).filter((r) => r.hasValue);
      const selectedRows = copyable.filter((r) => cp.selected[r.key]);
      const anyExists = selectedRows.some((r) => dstMap[r.key] && dstMap[r.key].hasValue);
      const anyDowngrade = selectedRows.some((r) => dstMap[r.key] && dstMap[r.key].mode === 'proxy' && r.mode === 'env');
      return html`${errorBanner(s.error)}${s.done ? html`<div class="banner info"><span class="ic">✓</span><strong>${s.done}</strong>
        <p class="small">Use Apply changes above, or <code>vscbox up ${props.name}</code>.</p>
        ${s.warns.length ? html`<ul class="changes small">${s.warns.map((w, i) => html`<li key=${i} class="warn-ink">${w}</li>`)}</ul>` : ''}</div>` : ''}
      <div class="grid2" style="grid-template-columns:minmax(0,1.3fr) minmax(0,1fr)">
        <div class="card"><div class="card-h"><h4>Secrets</h4><span class="aside">names only; values are never shown</span>
            <button class="btn sm" type="button" disabled=${s.busy} onClick=${openCopy}>Copy from another workspace…</button></div>
          ${s.list === null ? html`<div class="card-b muted small">Loading…</div>` : !s.list.length ? html`<div class="card-b muted small">None yet.</div>` : html`<table>
            <thead><tr><th>Name</th><th>How it reaches the box</th><th></th></tr></thead>
            <tbody>${s.list.map((r) => html`<tr key=${r.key}><td class="mono small">${r.key}${r.hasValue ? '' : html`<div class="small" style="color:var(--warn)">no value yet</div>`}</td><td>${how(r)}</td>
              <td style="text-align:right;white-space:nowrap">
                <button class="btn sm ghost" type="button" disabled=${s.busy} onClick=${() => { s.replace = r; }}>${r.hasValue ? 'Replace value' : 'Set value'}</button>
                ${r.hasValue ? html`<button class="btn sm ghost" type="button" disabled=${s.busy} onClick=${() => switchMode(r)}>${r.mode === 'proxy' ? 'Switch to env' : 'Switch to proxy'}</button>` : ''}
                <button class="btn sm ghost" type="button" disabled=${s.busy} onClick=${() => remove(r)}>Remove</button></td></tr>`)}</tbody></table>`}
        </div>
        <div class="card"><div class="card-h"><h4>${s.replace ? (s.replace.hasValue ? 'Replace ' : 'Set ') + s.replace.key : 'Add a secret'}</h4>
            ${s.replace ? html`<span class="aside"><a href="" onClick=${(e) => { e.preventDefault(); s.replace = null; }}>Cancel</a></span>` : ''}</div>
          <div class="card-b" style="display:grid;gap:12px">
            ${s.replace ? '' : html`<div style="display:flex;flex-wrap:wrap;gap:6px">${[...Object.keys(ALIASES), 'other'].map((k) => html`<button key=${k} type="button"
                class=${'pill' + (s.pick === k ? ' acc' : '')} style="cursor:pointer" onClick=${() => { s.pick = k; }}>${k === 'other' ? 'other…' : k}</button>`)}</div>
              ${s.pick !== 'other' ? html`<p class="small" style="margin:0;color:var(--ink-2)">${ALIASES[s.pick].how}</p>` : html`
                <label class="small">Name<input class="field mono" placeholder="NPM_TOKEN" value=${s.key} onInput=${(e) => { s.key = e.target.value; }} /></label>
                <div class="row small"><label><input type="radio" checked=${s.mode === 'proxy'} onChange=${() => { s.mode = 'proxy'; }} /> proxy</label>
                  <label><input type="radio" checked=${s.mode === 'env'} onChange=${() => { s.mode = 'env'; }} /> env</label></div>
                ${s.mode === 'proxy' ? html`<label class="small">Hosts it is sent to<input class="field mono" placeholder="registry.npmjs.org" value=${s.domains} onInput=${(e) => { s.domains = e.target.value; }} /></label>
                  <label class="small">Header <span class="muted">(authorization if blank)</span><input class="field mono" value=${s.header} onInput=${(e) => { s.header = e.target.value; }} /></label>` : ''}`}`}
            <label class="small">Value<input class="field" type="password" autocomplete="off" spellcheck="false" ref=${(el) => { valueEl = el; }} /></label>
            <div class="small muted">${s.replace ? (s.replace.mode === 'proxy' ? 'The box keeps its placeholder; the proxy adds the new value for ' + s.replace.hosts + '.' : 'The new value replaces the one in the box when the change is applied.')
              : s.pick !== 'other' ? html`Sealed in this workspace's <code>.vault</code>. The box gets a placeholder; the egress proxy adds the real value for <code>${ALIASES[s.pick].hosts}</code> only.`
              : s.mode === 'proxy' ? 'The box gets a placeholder; the egress proxy adds the real value for the hosts named, each of which must be in egress.allow.' : 'Its real value is passed into the box.'}</div>
            <div style="display:flex;gap:8px;justify-content:flex-end"><button class="btn primary" type="button" disabled=${s.busy}
              onClick=${() => (s.replace ? replaceValue(s.replace) : save())}>${s.busy ? 'Saving…' : 'Save secret'}</button></div>
          </div></div>
      </div>
      ${cp.open ? html`<${Dialog} title=${'Copy secrets into ' + props.name} onClose=${() => { cp.open = false; }}>
        <p class="small">Secrets are decrypted on the server and re-sealed directly for <code>${props.name}</code>. Secret values never reach the browser.</p>
        ${!state.vault.unlocked ? html`<div class="banner warn"><span class="ic">!</span>
          <strong>${state.vault.initialized ? 'VSCBox vault is locked' : 'VSCBox vault is not set up'}</strong>
          <p class="small">${state.vault.initialized ? html`Unlock the VSCBox vault to re-seal secrets for <code>${props.name}</code>.` : html`Set up your VSCBox vault to re-seal secrets for <code>${props.name}</code>.`}</p>
          <div class="row"><button class="btn primary sm" type="button" onClick=${openVaultModal}>${state.vault.initialized ? 'Unlock VSCBox vault…' : 'Set up VSCBox vault…'}</button></div></div>` : ''}
        ${errorBanner(cp.error)}
        ${!avail.length ? html`<p class="small muted">No other workspaces to copy from.</p>` : html`
          <label class="small" style="display:grid;gap:4px">Source workspace
            <select class="field" value=${cp.from} disabled=${s.busy} onChange=${(e) => loadSource(e.target.value)}>
              ${avail.map((w) => html`<option key=${w} value=${w} selected=${w === cp.from}>${w}</option>`)}
            </select></label>
          ${cp.loading ? html`<p class="small muted">Reading secret names from <code>${cp.from}</code>…</p>`
            : !copyable.length ? html`<p class="small muted"><code>${cp.from}</code> has no secrets with values to copy.</p>`
            : html`<div class="copy-list">${copyable.map((r) => {
                const dst = dstMap[r.key];
                const exists = !!(dst && dst.hasValue);
                const downgrade = !!(dst && dst.mode === 'proxy' && r.mode === 'env');
                return html`<label key=${r.key} class="copy-row">
                  <input type="checkbox" checked=${!!cp.selected[r.key]} disabled=${s.busy}
                    onChange=${(e) => { cp.selected[r.key] = e.target.checked; }} />
                  <div class="stack" style="gap:3px">
                    <div class="copy-meta">
                      <code class="small">${r.key}</code>
                      ${r.mode === 'proxy'
                        ? html`<span class="pill ok">proxy</span><span class="small muted">${r.hosts}</span>`
                        : html`<span class="pill warn">env</span>`}
                      ${exists ? html`<span class="small muted">exists in ${props.name}</span>` : ''}
                    </div>
                    ${downgrade ? html`<span class="small err-line">cannot downgrade proxy to env — switch mode in ${props.name} first</span>` : ''}
                  </div>
                </label>`;
              })}</div>
              ${anyExists ? html`<label class="tp-check"><input type="checkbox" checked=${cp.force} disabled=${s.busy}
                onChange=${(e) => { cp.force = e.target.checked; }} /> Overwrite existing secrets in ${props.name} (--force)</label>` : ''}`}`}
        <div class="foot">
          <button class="btn" type="button" onClick=${() => { cp.open = false; }}>Cancel</button>
          <button class="btn primary" type="button"
            disabled=${s.busy || !state.vault.unlocked || !cp.from || !selectedRows.length || anyDowngrade || (anyExists && !cp.force)}
            onClick=${doCopy}>${s.busy ? 'Copying…' : 'Copy secrets'}</button>
        </div>
      <//>` : ''}
      ${s.confirm ? html`<${Dialog} title=${s.confirm.title} onClose=${() => { s.confirm = null; }}>
        <p class="small">${s.confirm.text}</p>
        <div class="row" style="justify-content:flex-end"><button class="btn" type="button" onClick=${() => { s.confirm = null; }}>Cancel</button>
          <button class="btn primary" type="button" disabled=${s.busy} onClick=${() => s.confirm.go()}>${s.confirm.title.replace(/\?$/, '')}</button></div><//>` : ''}`;
    };
  },
};

// The banner's wording is kept explicit on purpose. It has no close button
// and no "don't show again": a warning you can close once is one you never
// see again.
const BANNER_TITLE = 'What you download here was written by the box. Treat it as untrusted code.';
const banner = html`<div class="banner bad" role="note"><span class="ic">!</span>
  <strong>${BANNER_TITLE}</strong>
  <div class="small" style="display:grid;gap:6px">
    <p>Once it is unpacked on your Mac, its files can run commands as you without you opening any of them. A shell prompt that shows git status runs the repository's <code>.git/config</code> — which can name a command to run — the moment you <code>cd</code> into it. Its git hooks run on your next commit. Your editor may run its tasks and settings when you open the folder, and <code>direnv</code> or <code>make</code> run what it contains. None of this is stopped by the box.</p>
    <p>Unpack it with <code>tar -xf</code> into a new, empty folder you chose, never into one you already work in, and look before you <code>cd</code> in. To keep work, <code>git push</code> from the box is safer than a download.</p>
  </div></div>`;

const today = () => new Date().toISOString().slice(0, 10).replace(/-/g, '');

export const CodeTab = {
  props: ['name'],
  setup(props) {
    const s = reactive({ path: '/workspace', busy: false, got: 0, error: null, saved: '' });
    const file = () => props.name + '-workspace-' + today() + '.vscbox-tar';
    // A plain link cannot carry the bearer token, and a cookie is what this
    // console does without, so the page fetches the archive with the
    // token and saves what arrived. It is held in the browser's memory until
    // it is saved; for a very large workspace, `vscbox cp` streams to disk.
    async function download() {
      s.busy = true; s.got = 0; s.error = null; s.saved = '';
      try {
        const res = await fetch('/api/v1/workspaces/' + enc(props.name) + '/code?path=' + enc(s.path.trim()), {
          headers: { Authorization: 'Bearer ' + session.get() }, credentials: 'omit', cache: 'no-store' });
        if (!res.ok) throw new ApiError(res.status, await res.json().catch(() => null));
        const m = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '');
        const reader = res.body.getReader(); const parts = [];
        for (;;) { const { done, value } = await reader.read(); if (done) break; parts.push(value); s.got += value.length; }
        const url = URL.createObjectURL(new Blob(parts, { type: 'application/octet-stream' }));
        const a = document.createElement('a'); a.href = url; a.download = m ? m[1] : file();
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
        s.saved = a.download;
      } catch (e) { s.error = e instanceof ApiError ? e : { cls: 'failed', message: 'The download did not complete: ' + e.message }; }
      s.busy = false;
    }
    const mb = (n) => (n / 1048576).toFixed(1) + ' MB';
    return () => html`${banner}
      <div class="grid2">
        <div class="card"><div class="card-h"><h4>Download</h4></div>
          <div class="card-b" style="display:grid;gap:10px">
            <label class="small">Path in the box<input class="field mono" value=${s.path} onInput=${(e) => { s.path = e.target.value; }} /></label>
            <div class="small muted">Saves as one file: <code>${file()}</code>. No app opens this extension, so it stays a single file until you unpack it.</div>
            <pre class="term" style="border-radius:6px;white-space:pre-wrap;word-break:break-all">mkdir ~/unpacked-${props.name} && tar -xf ~/Downloads/${file()} -C ~/unpacked-${props.name}</pre>
            ${errorBanner(s.error)}
            ${s.saved ? html`<div class="small">Saved as <code>${s.saved}</code> (${mb(s.got)}).</div>` : ''}
            <div style="display:flex;justify-content:flex-end;gap:10px;align-items:center">${s.busy ? html`<span class="small muted">${mb(s.got)} so far…</span>` : ''}
              <button class="btn primary" type="button" disabled=${s.busy} onClick=${download}>${s.busy ? 'Downloading…' : 'Download'}</button></div>
          </div></div>
        <div class="card"><div class="card-h"><h4>Bringing code in</h4><span class="aside">not from this console</span></div>
          <div class="card-b" style="display:grid;gap:10px">
            <p class="small" style="margin:0">From the editor's own terminal:</p>
            <pre class="term" style="border-radius:6px">git clone git@github.com:you/project.git .</pre>
            <p class="small" style="margin:0">From a terminal on your Mac, where the source path can be checked:</p>
            <pre class="term" style="border-radius:6px">vscbox cp ~/src/project ${props.name}:/workspace</pre>
            <div class="banner warn"><span class="ic">!</span><strong>Your code is only in the <code>${props.name}_work</code> volume.</strong><p class="small">No folder on your Mac holds it and Time Machine does not see it. Push your work.</p></div>
          </div></div>
      </div>`;
  },
};

// ---------------------------------------------------------------- allow ----
// The box chooses what reaches the egress log, so a refused name is a prompt
// the box wrote. The page shows who controls the name more prominently
// than the name itself, collapses repeats, offers nothing for a refusal the
// allowlist cannot change or a host already listed, and adds exactly the host.

// Suffixes under which each name belongs to a different owner: country
// second levels, and hosting platforms that give every customer a subdomain.
// Without this, evil.github.io would show as "github.io". A short list, not the
// public suffix list: a name under a platform not listed here shows the
// platform as its owner, which is why the full name is always shown too.
const SHARED = new Set(('co.uk org.uk ac.uk gov.uk me.uk com.au net.au org.au co.nz co.jp ne.jp or.jp co.kr co.in com.br com.cn com.mx co.za com.tw com.sg com.hk com.tr ' +
  'github.io githubusercontent.com gitlab.io pages.dev workers.dev r2.dev vercel.app netlify.app herokuapp.com appspot.com web.app firebaseapp.com ' +
  'cloudfront.net s3.amazonaws.com elasticbeanstalk.com azurewebsites.net blob.core.windows.net azureedge.net ngrok.io ngrok-free.app ngrok.app ' +
  'fly.dev onrender.com glitch.me repl.co replit.app trycloudflare.com blogspot.com surge.sh deno.dev').split(' '));

export function registrable(host) {
  if (/^[0-9.]+$/.test(host) || host.includes(':')) return null;
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length < 2) return null;
  for (let i = 0; i < labels.length - 1; i++) {
    if (SHARED.has(labels.slice(i).join('.'))) return i > 0 ? labels.slice(i - 1).join('.') : null;
  }
  return labels.slice(-2).join('.');
}

// A name in any script is shown as the ASCII form the resolver sees (URL does
// the IDNA conversion), so a lookalike letter cannot pass for a familiar one.
// The proxy logs such a name decoded — gïthub.com, not xn--gthub-cta.com —
// which is exactly the rendering that must not be the one shown alone.
const ascii = (h) => { try { return new URL('http://' + h + '/').hostname; } catch { return h; } };

function splitTarget(t) {
  if (t.startsWith('[')) {
    const j = t.indexOf(']');
    if (j > 0) return [t.slice(0, j + 1), t[j + 1] === ':' ? t.slice(j + 2) : '443'];
  }
  const i = t.lastIndexOf(':');
  return i > 0 ? [t.slice(0, i), t.slice(i + 1)] : [t, '443'];
}

function normalizeAllow(line) {
  const s = line.replace(/#.*/, '').trim().toLowerCase();
  if (!s || s.includes('*')) return s;
  if (s.startsWith('[')) {
    const j = s.indexOf(']');
    return j > 0 ? ascii(s.slice(0, j + 1)) + s.slice(j + 1) : s;
  }
  const i = s.indexOf(':');
  return i > 0 ? ascii(s.slice(0, i)) + s.slice(i) : ascii(s);
}

export function refusedTracker() {
  const rows = reactive([]);
  function note(ev) {
    if (ev.verdict !== 'deny') return;
    const [raw, port] = splitTarget(ev.target);
    const host = ascii(raw);
    const key = host + ':' + port;
    const r = rows.find((x) => x.key === key);
    if (r) { r.count++; r.time = ev.time; return; }
    rows.unshift({ key, host, port, shown: raw !== host ? raw : '', count: 1, time: ev.time, reason: ev.reason || '',
      // Only this reason is one the allowlist can change; a private address,
      // your Mac, a name that does not resolve are refused whatever it says.
      listable: /is not in egress\.allow$/.test(ev.reason || '') });
    if (rows.length > 200) rows.pop();
  }
  return { rows, note };
}

export const RefusedHosts = {
  props: ['name', 'rows', 'gen', 'changed'],
  setup(props) {
    const s = reactive({ allowed: new Set(), ask: null, busy: false, error: null, added: new Set(), more: false });
    const load = async () => {
      try {
        const f = await api('GET', '/workspaces/' + enc(props.name) + '/files/egress');
        s.allowed = new Set(f.content.split('\n').map(normalizeAllow).filter(Boolean));
      } catch { /* the buttons still show; vscbox says if it is already there */ }
    };
    onMounted(load);
    watch(() => props.gen, load);
    // A bare host in egress.allow covers both 80 and 443, so either adds the bare host.
    const entry = (r) => (r.port === '443' || r.port === '80' ? r.host : r.host + ':' + r.port);
    const offered = (r) => r.listable && !s.allowed.has(entry(r)) && !s.added.has(entry(r));
    async function allow(r) {
      s.busy = true; s.error = null;
      try { await runJob('POST', '/workspaces/' + enc(props.name) + '/allow', { host: entry(r) }); s.added.add(entry(r)); s.ask = null; await load(); if (props.changed) props.changed(); } catch (e) { s.error = e; }
      s.busy = false;
    }
    return () => {
      const rows = s.more ? props.rows : props.rows.slice(0, 20);
      return html`<div class="card"><div class="card-h"><h4>Refused</h4><span class="aside">the box chose these names; repeats are counted, not repeated</span></div>
        ${errorBanner(s.error)}
        ${s.ask ? html`<div class="card-b" style="border-bottom:1px solid var(--line)"><div class="banner warn"><span class="ic">!</span>
          <strong>Allow ${s.ask.host} on port ${s.ask.port}? ${isIP(s.ask.host) ? html`<span class="pill" style="margin-left:6px">private IP</span>` : registrable(s.ask.host) ? html`<span class="pill" style="margin-left:6px">domain: ${registrable(s.ask.host)}</span>` : ''}</strong>
          <div class="small" style="display:grid;gap:8px">
            <span>Adds exactly <code>${entry(s.ask)}</code> to egress.allow and, if the box is running, restarts its egress proxy, which drops connections open through it. ${isIP(s.ask.host) ? 'The box asked for this private IP (exempted by VSCBOX_EGRESS_ALLOW_PRIVATE); allow it only if you know why it needs it.' : 'The box asked for this name; allow it only if you know why it needs it.'}${registrable(s.ask.host) && registrable(s.ask.host) !== s.ask.host ? html` A wildcard such as <code>*.${registrable(s.ask.host)}</code> would allow every other host under it too; add one only by editing the list.` : ''}</span>
            <span style="display:flex;gap:8px"><button class="btn primary sm" type="button" disabled=${s.busy} onClick=${() => allow(s.ask)}>${s.busy ? 'Allowing…' : (isIP(s.ask.host) ? 'Allow this IP' : 'Allow this host')}</button>
              <button class="btn sm ghost" type="button" onClick=${() => { s.ask = null; }}>Cancel</button></span></div></div></div>` : ''}
        ${!props.rows.length ? html`<div class="card-b muted small">Nothing refused in the recent log.</div>` : html`<div class="log">
          ${rows.map((r) => { const dom = registrable(r.host), ip = isIP(r.host); return html`<div class="r refused" key=${r.key}>
            <span class="t">${r.time.slice(11, 19)}</span><span>${r.count > 1 ? html`<span class="pill bad">×${r.count}</span>` : html`<span class="pill bad">refused</span>`}</span>
            <span>${ip ? html`<strong style="font-size:13px">${r.host}:${r.port}</strong> <span class="pill">${r.listable ? 'private IP' : 'IP address'}</span>`
              : html`${dom ? html`<strong style="font-size:13px">${dom}</strong><br />` : ''}<span>${r.host}:${r.port}</span>${r.host.split('.').some((l) => l.startsWith('xn--')) ? html` <span class="pill warn">internationalised name${r.shown ? ', logged as ' + r.shown : ''}</span>` : ''}`}
              <br /><span class="muted">${r.reason}</span></span>
            ${s.added.has(entry(r)) ? html`<span class="pill ok">added</span>` : offered(r) ? html`<button class="btn sm" type="button" disabled=${s.busy} onClick=${() => { s.ask = r; }}>Allow…</button>` : html`<span></span>`}
          </div>`; })}</div>
          ${props.rows.length > 20 && !s.more ? html`<div class="card-b small"><a href="" onClick=${(e) => { e.preventDefault(); s.more = true; }}>${props.rows.length - 20} more</a></div>` : ''}`}
      </div>`;
    };
  },
};

// ------------------------------------------------------------------ key ----
export const KeyCard = {
  setup() {
    const s = reactive({ k: null, error: null, busy: false, copied: false });
    const load = async () => { try { s.k = await api('GET', '/key'); } catch (e) { s.error = e; } };
    onMounted(load);
    async function make() { s.busy = true; s.error = null; try { await runJob('POST', '/key'); await load(); } catch (e) { s.error = e; } s.busy = false; }
    async function copy() { try { await navigator.clipboard.writeText(s.k.public); s.copied = true; setTimeout(() => { s.copied = false; }, 2000); } catch { /* select it by hand */ } }
    return () => html`<div class="card"><div class="card-h"><h4>Git key</h4><span class="aside">shared by every workspace that does not name its own</span></div>
      <div class="card-b" style="display:grid;gap:8px">${errorBanner(s.error)}
        ${!s.k ? html`<span class="muted small">Loading…</span>` : s.k.disabled ? html`<span class="small">Off: <code>VSCBOX_SSH_KEY=none</code>. Boxes get no git key.</span>`
          : !s.k.exists ? html`<span class="small">No key yet. Making one creates an ed25519 key in <code>~/.vscbox/keys</code>, which is copied into each box that uses it.</span>
            <div><button class="btn sm" type="button" disabled=${s.busy} onClick=${make}>${s.busy ? 'Making…' : 'Make the key'}</button></div>`
          : html`<pre class="term" style="border-radius:6px;white-space:pre-wrap;word-break:break-all">${s.k.public}</pre>
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"><button class="btn sm" type="button" onClick=${copy}>${s.copied ? 'Copied' : 'Copy public key'}</button>
              <span class="small muted">Register it as a deploy key on the repositories you need, not on your personal account. Revoke it the moment a workspace looks wrong.</span></div>`}
      </div></div>`;
  },
};
