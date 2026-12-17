// Enrolment, sign-in and passkey management.
import { html, reactive, onMounted } from '../vue.js';
import { api, session } from '../api.js';
import * as webauthn from '../webauthn.js';

const keyIcon = html`<svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><circle cx="8" cy="8" r="4"/><path d="M11 11l9 9M16 16l2-2M18 18l2-2"/></svg>`;

export const Enrol = {
  props: ['token', 'onDone'],
  setup(props) {
    const s = reactive({ busy: false, error: '' });
    async function go() {
      s.busy = true; s.error = '';
      try {
        const ch = await api('POST', '/auth/enrol/challenge', { token: props.token });
        const reg = await webauthn.create(ch);
        const out = await api('POST', '/auth/enrol', { token: props.token, name: 'first passkey', ...reg });
        session.set(out.session);
        props.onDone();
      } catch (e) { s.error = e.message; } finally { s.busy = false; }
    }
    return () => html`<div class="signin"><div class="box">
      <div class="key">${keyIcon}</div>
      <h3>Set up your VSCBox passkey</h3>
      <p>The link you opened carried a one-time code from your terminal. It works once, for ten minutes.</p>
      <button class="btn primary" type="button" disabled=${s.busy || !webauthn.supported()} onClick=${go}>
        ${s.busy ? 'Waiting for the passkey…' : 'Create passkey'}</button>
      ${s.error && html`<p class="err-line">${s.error}</p>`}
      ${!webauthn.supported() && html`<p class="err-line">This browser has no passkey support.</p>`}
      <p class="small muted">After this, only a passkey signs in. To start over, run <code>vscbox ui --enrol</code>.</p>
    </div></div>`;
  },
};

export const SignIn = {
  props: ['state', 'onDone'],
  setup(props) {
    const s = reactive({ busy: false, error: '' });
    async function go() {
      s.busy = true; s.error = '';
      try {
        const ch = await api('POST', '/auth/login/challenge', {});
        const a = await webauthn.get(ch);
        const out = await api('POST', '/auth/login', a);
        session.set(out.session);
        props.onDone();
      } catch (e) { s.error = e.message; } finally { s.busy = false; }
    }
    return () => props.state && !props.state.enrolled
      ? html`<div class="signin"><div class="box">
          <div class="key">${keyIcon}</div><h3>No VSCBox passkey yet</h3>
          <p>Open the link <code>vscbox ui</code> printed in your terminal to set one up.
             If it has expired, run <code>vscbox ui --enrol</code> for a new one.</p></div></div>`
      : html`<div class="signin"><div class="box">
          <div class="key">${keyIcon}</div>
          <h3>Sign in to VSCBox</h3>
          <p>Use the VSCBox passkey you created for this Mac.</p>
          <button class="btn primary" type="button" disabled=${s.busy} onClick=${go}>
            ${s.busy ? 'Waiting for the passkey…' : 'Sign in with passkey'}</button>
          ${s.error && html`<p class="err-line">${s.error}</p>`}
          <p class="small muted">Each tab signs in on its own. Restarting <code>vscbox ui</code> signs every tab out; nothing running is stopped.</p>
        </div></div>`;
  },
};

export const Passkeys = {
  setup() {
    const s = reactive({ keys: [], name: '', busy: false, error: '' });
    const load = async () => { try { s.keys = await api('GET', '/auth/passkeys'); } catch (e) { s.error = e.message; } };
    onMounted(load);
    async function add() {
      s.busy = true; s.error = '';
      try {
        const ch = await api('POST', '/auth/passkeys/challenge', {});
        const reg = await webauthn.create(ch);
        await api('POST', '/auth/passkeys', { name: s.name || 'another passkey', ...reg });
        s.name = ''; await load();
      } catch (e) { s.error = e.message; } finally { s.busy = false; }
    }
    async function revoke(k) {
      s.error = '';
      try { await api('DELETE', '/auth/passkeys/' + encodeURIComponent(k.id)); await load(); } catch (e) { s.error = e.message; }
    }
    const when = (t) => (t && !t.startsWith('0001')) ? new Date(t).toLocaleString() : 'never';
    return () => html`<div class="card">
      <div class="card-h"><h4>Passkeys</h4><span class="aside">Any of these signs in</span></div>
      <table><thead><tr><th>Name</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>
        ${s.keys.map((k) => html`<tr key=${k.id}>
          <td>${k.name}</td><td class="muted">${when(k.created)}</td><td class="muted">${when(k.lastUsed)}</td>
          <td><button class="btn sm danger" type="button" disabled=${s.keys.length < 2}
               title=${s.keys.length < 2 ? 'The last passkey cannot be removed here: vscbox ui --enrol replaces a lost one' : ''}
               onClick=${() => revoke(k)}>Remove</button></td></tr>`)}
      </tbody></table>
      <div class="card-b row">
        <input class="field" style="max-width:260px" placeholder="Name, e.g. phone" value=${s.name}
               onInput=${(e) => { s.name = e.target.value; }} />
        <button class="btn" type="button" disabled=${s.busy} onClick=${add}>${s.busy ? 'Waiting…' : 'Add a passkey'}</button>
        ${s.error && html`<span class="err-line">${s.error}</span>`}
      </div></div>`;
  },
};
