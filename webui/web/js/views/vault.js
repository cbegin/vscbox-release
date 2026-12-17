// Passphrase vault setup, unlock and modal.
// Passphrases stay strictly inside DOM password inputs via refs: they are read
// once on submit and cleared immediately in finally and on unmount, never kept
// in reactive state, browser storage, or logs.
import { html, reactive, ref, watch, onMounted, onBeforeUnmount } from '../vue.js';
import { api } from '../api.js';
import { state, setVault } from '../store.js';
import { Dialog } from './dialog.js';

const lockIcon = html`<svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>`;

// Non-dismissable notice rendered on both setup and unlock screens (full-screen
// and modal) so the prompt is clearly for VSCBox's own secrets vault and never
// mistaken for a macOS, FileVault, Keychain, or password-manager vault prompt.
const VAULT_NOTICE_TITLE = 'Not your OS or password-safe vault key';
const vaultNotice = (creating) => html`<div class="banner bad vault-notice" role="note">
  <span class="ic">!</span>
  <strong>${VAULT_NOTICE_TITLE}</strong>
  <p class="small">${creating
    ? html`This is not your macOS, FileVault, Keychain, or password-manager password. Choose a dedicated passphrase for VSCBox secrets (<code>~/.vscbox/vault/vault.json</code>) that is different from those and all others.`
    : html`This is not your macOS, FileVault, Keychain, or password-manager password. It is a dedicated passphrase for VSCBox secrets (<code>~/.vscbox/vault/vault.json</code>) and should be different from those and all others.`}</p>
</div>`;

export const vaultModal = reactive({ open: false });
export function openVaultModal() { vaultModal.open = true; }

export const VaultSetup = {
  props: ['onDone', 'onSkip', 'inline'],
  setup(props) {
    const s = reactive({ busy: false, error: null, short: false });
    const passEl = ref(null);
    const confirmEl = ref(null);

    function clearInputs() {
      if (passEl.value) passEl.value.value = '';
      if (confirmEl.value) confirmEl.value.value = '';
    }
    const onPassInput = () => {
      const v = passEl.value ? passEl.value.value : '';
      s.short = v.length > 0 && v.length < 12;
    };
    onMounted(() => { if (passEl.value) passEl.value.focus(); });
    onBeforeUnmount(clearInputs);

    async function go() {
      if (s.busy) return;
      s.busy = true;
      s.error = null;
      try {
        const passphrase = passEl.value ? passEl.value.value : '';
        const confirm = confirmEl.value ? confirmEl.value.value : '';
        if (!passphrase) { s.error = { cls: 'usage', message: 'Enter a VSCBox vault passphrase.' }; return; }
        if (passphrase.includes('\n') || passphrase.includes('\r')) { s.error = { cls: 'usage', message: 'Passphrase must be a single line.' }; return; }
        if (passphrase !== confirm) { s.error = { cls: 'usage', message: 'Passphrases do not match.' }; return; }
        const out = await api('POST', '/vault/init', { passphrase, confirm });
        setVault(out.vault);
        if (props.onDone) props.onDone(out);
      } catch (e) {
        s.error = e;
      } finally {
        clearInputs();
        s.short = false;
        s.busy = false;
      }
    }

    return () => {
      const stray = state.vault.strayPlaintext || [];
      const body = html`<div class="stack" style="text-align:left">
        ${vaultNotice(true)}
        <p class="small" style="margin:0;color:var(--ink-2)">The VSCBox vault encrypts workspace secrets, editor passwords, egress CAs, and the default git key on disk. The passphrase is never stored anywhere — if forgotten, run <code>vscbox vault reset</code> and reissue tokens.</p>
        ${state.vault.error ? html`<div class="banner bad"><span class="ic">!</span><strong>VSCBox vault error</strong><p class="small">${state.vault.error}</p></div>` : ''}
        ${stray.length ? html`<div class="banner info"><span class="ic">i</span>
          <strong>Existing plaintext files will be migrated automatically</strong>
          <ul class="changes small">${stray.map((p) => html`<li key=${p}><code>${p}</code></li>`)}</ul></div>` : ''}
        <form class="stack" onSubmit=${(e) => { e.preventDefault(); go(); }}>
          <label class="small" style="display:grid;gap:4px">VSCBox vault passphrase
            <input class="field" type="password" autocomplete="off" spellcheck="false" ref=${passEl} onInput=${onPassInput} disabled=${s.busy} /></label>
          ${s.short ? html`<p class="small warn-ink" style="margin:-6px 0 0">Passphrases shorter than 12 characters are weak against an offline copy of vault.json — consider a longer passphrase.</p>` : ''}
          <label class="small" style="display:grid;gap:4px">Confirm VSCBox vault passphrase
            <input class="field" type="password" autocomplete="off" spellcheck="false" ref=${confirmEl} disabled=${s.busy} /></label>
          ${s.error ? html`<p class="err-line" style="margin:0">${s.error.message}</p>` : ''}
          <div class=${props.inline ? 'foot' : 'stack'}>
            ${props.inline && props.onSkip ? html`<button class="btn" type="button" disabled=${s.busy} onClick=${() => props.onSkip()}>Cancel</button>` : ''}
            <button class="btn primary" type="submit" style=${props.inline ? '' : 'justify-content:center'} disabled=${s.busy}>${s.busy ? 'Creating VSCBox vault…' : 'Create VSCBox vault'}</button>
            ${!props.inline && props.onSkip ? html`<button class="btn ghost" type="button" style="justify-content:center" disabled=${s.busy} onClick=${() => props.onSkip()}>Continue without setting up</button>` : ''}
          </div>
        </form>
      </div>`;
      if (props.inline) return body;
      return html`<div class="signin"><div class="box">
        <div class="key">${lockIcon}</div>
        <h3>Set up your VSCBox vault</h3>
        ${body}
      </div></div>`;
    };
  },
};

export const VaultUnlock = {
  props: ['onDone', 'onSkip', 'inline'],
  setup(props) {
    const s = reactive({ busy: false, error: null });
    const passEl = ref(null);

    function clearInput() {
      if (passEl.value) passEl.value.value = '';
    }
    onMounted(() => { if (passEl.value) passEl.value.focus(); });
    onBeforeUnmount(clearInput);

    async function go() {
      if (s.busy) return;
      s.busy = true;
      s.error = null;
      try {
        const passphrase = passEl.value ? passEl.value.value : '';
        if (!passphrase) { s.error = { cls: 'usage', message: 'Enter your VSCBox vault passphrase.' }; return; }
        const out = await api('POST', '/vault/unlock', { passphrase });
        setVault(out);
        if (props.onDone) props.onDone();
      } catch (e) {
        s.error = e;
      } finally {
        clearInput();
        s.busy = false;
      }
    }

    return () => {
      const body = html`<div class="stack" style="text-align:left">
        ${vaultNotice(false)}
        <p class="small" style="margin:0;color:var(--ink-2)">Unlocking holds the VSCBox vault key in console memory only for your session lifetime (4 hours idle / 12 hours max, or until you click Lock or the last tab signs out).</p>
        ${s.error && s.error.cls === 'tampered' ? html`<div class="banner bad"><span class="ic">!</span>
          <strong>SECURITY ERROR</strong>
          <p class="small">${s.error.message}</p>
          <p class="small">Do not re-enter secrets. Inspect <code>~/.vscbox/vault/vault.json</code> before continuing.</p></div>` : ''}
        <form class="stack" onSubmit=${(e) => { e.preventDefault(); go(); }}>
          <label class="small" style="display:grid;gap:4px">VSCBox vault passphrase
            <input class="field" type="password" autocomplete="off" spellcheck="false" ref=${passEl} disabled=${s.busy} /></label>
          ${s.error && s.error.cls !== 'tampered' ? html`<p class="err-line" style="margin:0">${s.error.message}</p>` : ''}
          <div class=${props.inline ? 'foot' : 'stack'}>
            ${props.inline && props.onSkip ? html`<button class="btn" type="button" disabled=${s.busy} onClick=${() => props.onSkip()}>Cancel</button>` : ''}
            <button class="btn primary" type="submit" style=${props.inline ? '' : 'justify-content:center'} disabled=${s.busy}>${s.busy ? 'Unlocking…' : 'Unlock VSCBox vault'}</button>
            ${!props.inline && props.onSkip ? html`<button class="btn ghost" type="button" style="justify-content:center" disabled=${s.busy} onClick=${() => props.onSkip()}>Continue locked</button>` : ''}
          </div>
        </form>
      </div>`;
      if (props.inline) return body;
      return html`<div class="signin"><div class="box">
        <div class="key">${lockIcon}</div>
        <h3>Unlock your VSCBox vault</h3>
        ${body}
      </div></div>`;
    };
  },
};

export const VaultUnreadable = {
  props: ['onSkip', 'inline'],
  setup(props) {
    return () => {
      const body = html`<div class="stack" style="text-align:left">
        <div class="banner bad"><span class="ic">!</span>
          <strong>VSCBox vault unreadable</strong>
          <p class="small">${state.vault.error}</p></div>
        <p class="small" style="margin:0;color:var(--ink-2)">Inspect <code>~/.vscbox/vault/vault.json</code> before taking action. If the file is corrupt beyond recovery, run <code>vscbox vault reset</code> in a terminal and re-enter your secrets.</p>
        ${props.onSkip ? html`<div class=${props.inline ? 'foot' : 'stack'}>
          <button class="btn" type="button" style=${props.inline ? '' : 'justify-content:center'} onClick=${() => props.onSkip()}>${props.inline ? 'Close' : 'Continue locked'}</button>
        </div>` : ''}
      </div>`;
      if (props.inline) return body;
      return html`<div class="signin"><div class="box">
        <div class="key">${lockIcon}</div>
        <h3>VSCBox vault unreadable</h3>
        ${body}
      </div></div>`;
    };
  },
};

export const VaultModal = {
  setup() {
    const close = () => { vaultModal.open = false; };
    return () => {
      if (!vaultModal.open) return null;
      const unreadable = !state.vault.initialized && !!state.vault.error;
      const title = unreadable ? 'VSCBox vault unreadable' : state.vault.initialized ? 'Unlock VSCBox vault' : 'Set up your VSCBox vault';
      return html`<${Dialog} title=${title} onClose=${close}>
        ${unreadable
          ? html`<${VaultUnreadable} inline=${true} onSkip=${close} />`
          : state.vault.initialized
            ? html`<${VaultUnlock} inline=${true} onDone=${close} onSkip=${close} />`
            : html`<${VaultSetup} inline=${true} onDone=${close} onSkip=${close} />`}
      <//>`;
    };
  },
};

export const passphraseModal = reactive({ open: false });
export function openPassphraseModal() { passphraseModal.open = true; }

export const VaultChangePassphrase = {
  props: ['onClose'],
  setup(props) {
    const s = reactive({ busy: false, error: null, short: false, done: false, warnings: [] });
    const currentEl = ref(null);
    const nextEl = ref(null);
    const confirmEl = ref(null);

    function clearInputs() {
      if (currentEl.value) currentEl.value.value = '';
      if (nextEl.value) nextEl.value.value = '';
      if (confirmEl.value) confirmEl.value.value = '';
    }
    const onNextInput = () => {
      const v = nextEl.value ? nextEl.value.value : '';
      s.short = v.length > 0 && v.length < 12;
    };
    onMounted(() => { if (currentEl.value) currentEl.value.focus(); });
    onBeforeUnmount(clearInputs);

    async function go() {
      if (s.busy) return;
      s.busy = true;
      s.error = null;
      try {
        const current = currentEl.value ? currentEl.value.value : '';
        const next = nextEl.value ? nextEl.value.value : '';
        const confirm = confirmEl.value ? confirmEl.value.value : '';
        if (!current) { s.error = { cls: 'usage', message: 'Enter your current VSCBox vault passphrase.' }; return; }
        if (!next) { s.error = { cls: 'usage', message: 'Enter a new VSCBox vault passphrase.' }; return; }
        if (current.includes('\n') || current.includes('\r') || next.includes('\n') || next.includes('\r')) {
          s.error = { cls: 'usage', message: 'Passphrase must be a single line.' };
          return;
        }
        if (next !== confirm) { s.error = { cls: 'usage', message: 'Passphrases do not match.' }; return; }
        const out = await api('POST', '/vault/passphrase', { current, next, confirm });
        if (out.vault) setVault(out.vault);
        s.warnings = Array.isArray(out.warnings) ? out.warnings : [];
        s.done = true;
      } catch (e) {
        s.error = e;
      } finally {
        clearInputs();
        s.short = false;
        s.busy = false;
      }
    }

    return () => {
      if (s.done) {
        return html`<div class="stack" style="text-align:left">
          <div class="banner info"><span class="ic">✓</span>
            <strong>VSCBox vault passphrase updated</strong>
            <p class="small">Sealed workspace values are untouched.</p></div>
          ${s.warnings.map((w) => html`<div key=${w} class="banner warn"><span class="ic">!</span><p class="small">${w}</p></div>`)}
          <div class="foot">
            <button class="btn primary" type="button" onClick=${() => props.onClose && props.onClose()}>Done</button>
          </div>
        </div>`;
      }
      return html`<div class="stack" style="text-align:left">
        ${vaultNotice(true)}
        <p class="small" style="margin:0;color:var(--ink-2)">Re-wraps <code>~/.vscbox/vault/vault.json</code> under a new passphrase without re-encrypting workspaces. If an old passphrase may have leaked with a backup copy of <code>vault.json</code>, run <code>vscbox vault reset</code> in a terminal instead.</p>
        ${s.error && s.error.cls === 'tampered' ? html`<div class="banner bad"><span class="ic">!</span>
          <strong>SECURITY ERROR</strong>
          <p class="small">${s.error.message}</p>
          <p class="small">Do not re-enter secrets. Inspect <code>~/.vscbox/vault/vault.json</code> before continuing.</p></div>` : ''}
        <form class="stack" onSubmit=${(e) => { e.preventDefault(); go(); }}>
          <label class="small" style="display:grid;gap:4px">Current VSCBox vault passphrase
            <input class="field" type="password" autocomplete="off" spellcheck="false" ref=${currentEl} disabled=${s.busy} /></label>
          <label class="small" style="display:grid;gap:4px">New VSCBox vault passphrase
            <input class="field" type="password" autocomplete="off" spellcheck="false" ref=${nextEl} onInput=${onNextInput} disabled=${s.busy} /></label>
          ${s.short ? html`<p class="small warn-ink" style="margin:-6px 0 0">Passphrases shorter than 12 characters are weak against an offline copy of vault.json — consider a longer passphrase.</p>` : ''}
          <label class="small" style="display:grid;gap:4px">Confirm new VSCBox vault passphrase
            <input class="field" type="password" autocomplete="off" spellcheck="false" ref=${confirmEl} disabled=${s.busy} /></label>
          ${s.error && s.error.cls !== 'tampered' ? html`<p class="err-line" style="margin:0">${s.error.message}</p>` : ''}
          <div class="foot">
            <button class="btn" type="button" disabled=${s.busy} onClick=${() => props.onClose && props.onClose()}>Cancel</button>
            <button class="btn primary" type="submit" disabled=${s.busy}>${s.busy ? 'Updating…' : 'Change VSCBox passphrase'}</button>
          </div>
        </form>
      </div>`;
    };
  },
};

export const VaultPassphraseModal = {
  setup() {
    const close = () => { passphraseModal.open = false; };
    watch(() => state.vault.initialized, (init) => { if (!init) passphraseModal.open = false; });
    return () => {
      if (!passphraseModal.open || !state.vault.initialized) return null;
      return html`<${Dialog} title="Change VSCBox vault passphrase" onClose=${close}>
        <${VaultChangePassphrase} onClose=${close} />
      <//>`;
    };
  },
};
