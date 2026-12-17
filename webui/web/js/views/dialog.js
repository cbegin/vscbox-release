// A dialog, and the passkey confirmation (step-up) some changes need.
import { html, reactive, onMounted, onUnmounted, nextTick } from '../vue.js';
import { api } from '../api.js';
import * as webauthn from '../webauthn.js';

export const Dialog = {
  props: ['title', 'onClose'],
  setup(props, { slots }) {
    return () => html`<div class="modal-bg" onClick=${(e) => { if (e.target === e.currentTarget) props.onClose(); }}>
      <div class="modal" role="dialog" aria-modal="true"><h4>${props.title}</h4>${slots.default && slots.default()}</div></div>`;
  },
};

// StepUp: asks the server for a challenge bound to exactly this change, shows
// the server's own wording of it beside the system prompt, and hands the
// assertion back. The system dialog's text belongs to the browser and is
// generic; this is what says what the finger is for.
export const StepUp = {
  props: ['change', 'onAssertion'],
  setup(props) {
    const s = reactive({ summary: '', ch: null, busy: false, error: '' });
    let unmounted = false;
    async function loadChallenge() {
      s.ch = null;
      try {
        const ch = await api('POST', '/stepup/challenge', props.change);
        if (!unmounted) {
          s.ch = ch;
          s.summary = ch.summary;
        }
      } catch (e) {
        if (!unmounted) s.error = e.message;
      }
    }
    onMounted(loadChallenge);
    onUnmounted(() => { unmounted = true; });
    async function go() {
      if (!s.ch || s.busy) return;
      const ch = s.ch;
      s.busy = true; s.error = '';
      let submitted = false;
      try {
        const assertion = await webauthn.get(ch);
        // Once submitted to the server, the single-use challengeId is spent.
        s.ch = null;
        submitted = true;
        await props.onAssertion(assertion);
      } catch (e) {
        if (!unmounted) s.error = e.message;
      } finally {
        if (!unmounted) s.busy = false;
      }
      // If the parent kept this dialog open (e.g., server returned 403/422/423
      // and the parent caught the error), fetch a fresh challenge for retry.
      if (submitted) {
        await nextTick();
        if (!unmounted) await loadChallenge();
      }
    }
    return () => html`<div class="stepup">
      <div class="fp"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><path d="M12 3a7 7 0 0 0-7 7v3M19 13v-3a7 7 0 0 0-11-5.7"/><path d="M9 21c1-2 1.5-4 1.5-7a1.5 1.5 0 0 1 3 0c0 3-.5 5.5-1.5 7.5M6 18c.7-1.5 1-3 1-5a5 5 0 0 1 10 0v1"/></svg></div>
      <div><h4>Confirm with your passkey</h4><div class="change">${s.summary || '…'}</div>
        <p class="small muted" style="margin-top:6px">Touch ID confirms exactly this change and nothing else.</p></div>
      <div class="row"><button class="btn primary" type="button" disabled=${!s.ch || s.busy} onClick=${go}>${s.busy ? 'Waiting for the passkey…' : 'Confirm with passkey'}</button>
        ${s.error && html`<span class="err-line">${s.error}</span>`}</div></div>`;
  },
};
