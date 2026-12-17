// The VSCBox console. The page keeps no state the server does not have:
// the route is in the URL, and everything shown is fetched. A reload rebuilds
// it all.
import { createApp, html, reactive, onMounted, watch } from './vue.js';
import { api, session, whenSignedOut } from './api.js';
import { Enrol, SignIn, Passkeys } from './views/auth.js';
import { VaultSetup, VaultUnlock, VaultUnreadable, VaultModal, openVaultModal, vaultModal, VaultPassphraseModal, openPassphraseModal, passphraseModal } from './views/vault.js';
import { ApprovalPrompt } from './views/approvals.js';
import { routes } from './views/index.js';
import { state, setVault, refreshVault, refreshApprovals, refreshVMs, startEvents, stopEvents } from './store.js';

// The enrolment token arrives in the fragment, which the browser never sends
// to a server. It is read once and removed from the address bar.
function takeEnrolToken() {
  const m = location.hash.match(/^#enrol=([A-Za-z0-9_-]{16,})$/);
  if (!m) return '';
  history.replaceState(null, '', location.pathname + '#/');
  return m[1];
}

const App = {
  setup() {
    const s = reactive({ state: null, signedIn: !!session.get(), enrolToken: takeEnrolToken(), route: location.hash || '#/', dismissedVault: false, locking: false });
    whenSignedOut(() => { s.signedIn = false; s.dismissedVault = false; vaultModal.open = false; passphraseModal.open = false; stopEvents(); });
    window.addEventListener('hashchange', () => { s.route = location.hash || '#/'; });
    // Once a session has seen the vault unlocked, locking it later (from the
    // sidebar or dashboard tile) keeps the user on their current screen rather
    // than hijacking the view with the full-screen unlock prompt.
    watch(() => state.vault.unlocked, (u) => { if (u) s.dismissedVault = true; });
    onMounted(async () => {
      s.state = await api('GET', '/auth/state').catch(() => null);
      if (s.signedIn) { startEvents(); refreshVMs(); refreshVault(); refreshApprovals(); }
    });
    async function signOut() {
      await api('POST', '/auth/logout', {}).catch(() => {});
      session.clear(); s.signedIn = false; s.dismissedVault = false; vaultModal.open = false; passphraseModal.open = false; stopEvents();
    }
    async function lockVault() {
      if (s.locking) return;
      s.locking = true;
      try {
        const v = await api('POST', '/vault/lock', {});
        setVault(v);
        s.dismissedVault = true;
      } catch { /* events stream reconciles state */ } finally { s.locking = false; }
    }
    const done = () => { s.signedIn = true; s.enrolToken = ''; s.dismissedVault = false; startEvents(); refreshVMs(); refreshVault(); refreshApprovals(); };
    const dismissVault = () => { s.dismissedVault = true; };
    const vaultSide = () => {
      const pending = state.approvals.length > 0
        ? html`<div class="vs-row vs-pending"><span class="vs-state"><span class="dot warn"></span>${state.approvals.length} pending approval${state.approvals.length === 1 ? '' : 's'}</span></div>`
        : '';
      if (!state.vault.loaded) return html`<div class="vault-side"><div class="vs-row"><span class="vs-state muted">Vault…</span></div>${pending}</div>`;
      if (!state.vault.initialized) {
        if (state.vault.error) {
          return html`<div class="vault-side"><div class="vs-row">
            <span class="vs-state"><span class="dot bad"></span>Vault unreadable</span>
            <button class="btn sm" type="button" onClick=${openVaultModal}>Details…</button></div>${pending}</div>`;
        }
        return html`<div class="vault-side"><div class="vs-row">
          <span class="vs-state"><span class="dot warn"></span>Vault not set up</span>
          <button class="btn sm" type="button" onClick=${openVaultModal}>Set up…</button></div>${pending}</div>`;
      }
      const changeRow = html`<div class="vs-row vs-actions"><button class="btn sm ghost" type="button" onClick=${openPassphraseModal}>Change passphrase…</button></div>`;
      if (state.vault.unlocked) {
        return html`<div class="vault-side"><div class="vs-row">
          <span class="vs-state"><span class="dot ok"></span>Vault unlocked</span>
          <button class="btn sm ghost" type="button" disabled=${s.locking} onClick=${lockVault}>Lock</button></div>${changeRow}${pending}</div>`;
      }
      return html`<div class="vault-side"><div class="vs-row">
        <span class="vs-state"><span class="dot warn"></span>Vault locked</span>
        <button class="btn sm" type="button" onClick=${openVaultModal}>Unlock…</button></div>${changeRow}${pending}</div>`;
    };
    return () => {
      if (s.enrolToken) return html`<${Enrol} token=${s.enrolToken} onDone=${done} />`;
      if (!s.signedIn) return html`<${SignIn} state=${s.state} onDone=${done} />`;
      if (!state.vault.loaded && !s.dismissedVault) {
        return html`<div class="signin"><div class="box"><p class="muted small">Checking VSCBox vault…</p></div></div>`;
      }
      if (state.vault.loaded && !state.vault.unlocked && !s.dismissedVault) {
        if (!state.vault.initialized && state.vault.error) return html`<${VaultUnreadable} onSkip=${dismissVault} />`;
        if (!state.vault.initialized) return html`<${VaultSetup} onDone=${dismissVault} onSkip=${dismissVault} />`;
        return html`<${VaultUnlock} onDone=${dismissVault} onSkip=${dismissVault} />`;
      }
      const view = routes(s.route);
      return html`<div class="app">
        <aside class="side">
          <div class="brand"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 10l3 2-3 2M12 14h5"/></svg>VSCBox</div>
          ${view.nav}
          <div class="side-label">This console</div>
          <nav><a href="#/passkeys" class=${s.route === '#/passkeys' ? 'on' : ''}>Passkeys</a></nav>
          ${vaultSide()}
          <div class="foot">Signed in · <a href="#/" onClick=${(e) => { e.preventDefault(); signOut(); }}>Sign out</a></div>
        </aside>
        <main class="main">${s.route === '#/passkeys' ? html`<div class="titlebar"><h3>Passkeys</h3></div><${Passkeys} />` : view.main}</main>
        <${VaultModal} />
        <${VaultPassphraseModal} />
        <${ApprovalPrompt} />
      </div>`;
    };
  },
};

createApp(App).mount('#app');
