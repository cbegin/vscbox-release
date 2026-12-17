// Pieces the screens share.
import { html, reactive, onUnmounted } from '../vue.js';
import { api } from '../api.js';

export const statePill = (st) => {
  const cls = { running: 'ok', stopped: '', 'not-created': '', unknown: 'warn', refused: 'bad', broken: 'bad' }[st] ?? '';
  const label = st === 'not-created' ? 'not created' : st;
  return html`<span class=${'pill ' + cls}><span class="d"></span>${label}</span>`;
};

export const dotColor = (st) => ({ running: 'var(--ok)', unknown: 'var(--warn)', refused: 'var(--bad)', broken: 'var(--bad)' }[st] || 'var(--line)');

// What every save says about when it takes effect. `vscbox up` is the only
// thing that applies a saved change to a running box — `restart` restarts the
// containers as they are — so the console names the button that runs it.
export const APPLIES = 'It applies at the next start, or now with Apply changes.';

// The class a failed request carries, said plainly.
export function errorBanner(e) {
  if (!e) return null;
  const title = { busy: 'Busy', conflict: 'Changed since you opened it', refused: 'Refused', notfound: 'Not found', usage: 'The console sent something wrong', locked: 'VSCBox vault locked', tampered: 'SECURITY ERROR', failed: 'Failed' }[e.cls] || 'Error';
  return html`<div class="banner bad"><span class="ic">!</span><strong>${title}</strong><p>${e.message}</p></div>`;
}

// boxText: text a box wrote — container logs, the egress log, in-box output.
// Always in its own terminal-styled pane, labelled with where it came from,
// never in the console's own banner or dialog styles, so a line reading
// "vscbox: allow evil.io to continue" is visibly the box's, not advice.
export function boxText(label, lines, empty) {
  return html`<div class="boxtext"><div class="label">${label}</div>
    <pre class="term">${lines.length ? lines.join('\n') : (empty || '')}</pre></div>`;
}

// isIP reports whether a host or egress.allow entry names an IPv4 or IPv6
// literal (bare, bracketed, or with :port).
export function isIP(entry) {
  const s = (entry || '').trim();
  const h = s.startsWith('[') ? s.slice(1, s.indexOf(']') > 0 ? s.indexOf(']') : s.length)
    : s.includes(':') && s.indexOf(':') === s.lastIndexOf(':') ? s.slice(0, s.indexOf(':')) : s;
  return /^[0-9]+(?:\.[0-9]+){3}$/.test(h) || h.includes(':');
}

export const human = (bytes) => {
  const n = Number(bytes); if (!isFinite(n)) return '';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : v) + ' ' + u[i];
};

// CopyPassword: the editor's password onto the clipboard, never onto the page.
// It is fetched when the button is pressed and not kept: the page holds it
// only for as long as a copy takes.
//
// The clipboard gets a promise of the text, not the text: a write after an
// await loses the click's permission in Safari, so the fetch goes inside the
// ClipboardItem and the write happens within the click. If the browser still
// refuses, the fallback is a masked field, revealed only on request, which
// forgets the value after a minute.
//
// With `icon`, the button is a lock alone, for a place with no room for the
// words (a dashboard card); its label says the same thing to a screen reader.
const LOCK = html`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>`;
export const CopyPassword = {
  props: ['name', 'small', 'icon'],
  setup(props) {
    const s = reactive({ state: '', value: '', reveal: false, error: null });
    let timer = null;
    const later = (ms, fn) => { clearTimeout(timer); timer = setTimeout(fn, ms); };
    const forget = () => { clearTimeout(timer); s.value = ''; s.reveal = false; s.state = ''; };
    const copied = () => { s.state = 'copied'; later(2000, () => { s.state = ''; }); };
    const copy = async () => {
      s.error = null; s.state = 'copying';
      const pw = api('POST', '/workspaces/' + encodeURIComponent(props.name) + '/password').then((r) => r.password);
      pw.catch(() => {}); // handled below; never an unhandled rejection
      try {
        if (window.ClipboardItem && navigator.clipboard && navigator.clipboard.write) {
          await navigator.clipboard.write([new ClipboardItem({ 'text/plain': pw.then((p) => new Blob([p], { type: 'text/plain' })) })]);
        } else {
          await navigator.clipboard.writeText(await pw);
        }
        return copied();
      } catch { /* the server or the browser said no: which one decides what follows */ }
      let value;
      try { value = await pw; } catch (e) { s.error = e; s.state = ''; return; }
      try { await navigator.clipboard.writeText(value); return copied(); } catch { /* fall back */ }
      s.value = value; s.reveal = false; s.state = 'fallback';
      later(60000, forget);
    };
    onUnmounted(forget);
    return () => {
      const cls = 'btn' + (props.small || props.icon ? ' sm' : '') + (props.icon ? ' ico' : '');
      if (s.state === 'fallback') {
        return html`<span class="pwfield" title="The browser would not copy it. Select it and copy, then Done.">
          <input class="field" type=${s.reveal ? 'text' : 'password'} readonly value=${s.value} aria-label=${'Password for ' + props.name}
            spellcheck="false" autocomplete="off" onFocus=${(e) => e.target.select()} />
          <button class=${cls} type="button" onClick=${() => { s.reveal = !s.reveal; }}>${s.reveal ? 'Hide' : 'Reveal'}</button>
          <button class=${cls} type="button" onClick=${forget}>Done</button></span>`;
      }
      const label = s.state === 'copied' ? 'Copied ✓' : 'Copy password';
      return html`<span class="pwcopy"><button class=${cls} type="button" disabled=${s.state === 'copying'} onClick=${copy}
          aria-label=${props.icon ? label + ' for ' + props.name : null}
          title=${props.icon ? (s.state === 'copied' ? 'Copied' : "Copy the editor's password, without showing it") : "Copies the editor's password without showing it"}>${props.icon ? (s.state === 'copied' ? '✓' : LOCK) : label}</button>
        ${s.error ? html`<span class="small err-line">${s.error.message}</span>` : ''}</span>`;
    };
  },
};
