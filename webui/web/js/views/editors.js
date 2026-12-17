// Editors: the Dockerfile with its stanza panel, compose.yaml and the
// services, and egress.allow as a list. Each file is
// read and written through the server's `vscbox file` endpoints; `vscbox
// check` runs a moment after typing stops, its findings shown against the
// lines they name; and a save that would add something `up` refuses is not
// offered (the server refuses it anyway).
import { html, reactive, onMounted, onUnmounted, ref, watch } from '../vue.js';
import { api } from '../api.js';
import { EditorView, basicSetup, EditorState, Compartment, StreamLanguage, dockerFile, yaml, MergeView, lintGutter, setDiagnostics, HighlightStyle, syntaxHighlighting, tags } from '/static/vendor/codemirror.js';
import { Dialog } from './dialog.js';
import { errorBanner, boxText, APPLIES, isIP } from './common.js';

const enc = encodeURIComponent;

// waitJob: a write is a job; wait for it and report how it ended.
export async function waitJob(job) {
  for (;;) {
    const all = await api('GET', '/jobs');
    const j = all.find((x) => x.id === job.id);
    if (j && j.done) return j;
    await new Promise((r) => setTimeout(r, 400));
  }
}

const langFor = (kind) => (kind === 'dockerfile' ? StreamLanguage.define(dockerFile) : kind === 'egress' ? [] : yaml());

// shadowHost: CodeMirror styles itself at runtime. In a document it injects a
// <style> element, which the CSP's style-src 'self' refuses; inside a shadow
// root it uses constructable stylesheets, which style-src does not govern. So
// every editor lives in a shadow root, and the CSP stays as it is (otherwise
// CSP blocks style injection and leaves the editor unstyled).
function shadowHost(el) {
  const root = el.shadowRoot || el.attachShadow({ mode: 'open' });
  const inner = document.createElement('div');
  root.replaceChildren(inner);
  return { root, inner };
}
// The page's own colours: custom properties inherit into a shadow root, so
// the editor follows the page's light and dark themes.
const colours = EditorView.theme({
  '&': { fontSize: '12.5px', backgroundColor: 'var(--panel)', color: 'var(--ink)' },
  '.cm-scroller': { overflow: 'auto', fontFamily: 'var(--mono)' },
  '.cm-gutters': { backgroundColor: 'var(--sunk)', color: 'var(--ink-3)', borderRight: '1px solid var(--line)' },
  '.cm-activeLine': { backgroundColor: 'color-mix(in srgb, var(--accent) 8%, transparent)' },
  '.cm-activeLineGutter': { backgroundColor: 'color-mix(in srgb, var(--accent) 14%, transparent)', color: 'var(--ink)' },
  '&.cm-focused .cm-cursor': { borderLeftColor: 'var(--ink)' },
  '&.cm-focused .cm-selectionBackground, .cm-selectionBackground, ::selection': { backgroundColor: 'color-mix(in srgb, var(--accent) 30%, transparent)' },
  '.cm-panels, .cm-tooltip': { backgroundColor: 'var(--panel)', color: 'var(--ink)', border: '1px solid var(--line)' },
});
// Syntax colours from the same tokens. CodeMirror's default style is fixed
// colours drawn for a light page — its dark blue keys are unreadable on the
// dark theme — and basicSetup installs it only as the fallback, so this wins.
const syntax = syntaxHighlighting(HighlightStyle.define([
  { tag: [tags.comment, tags.meta], color: 'var(--ink-3)', fontStyle: 'italic' },
  { tag: [tags.keyword, tags.propertyName, tags.definition(tags.propertyName)], color: 'var(--accent)' },
  { tag: [tags.string, tags.special(tags.string)], color: 'var(--ok)' },
  { tag: [tags.number, tags.bool, tags.null, tags.atom], color: 'var(--warn)' },
  { tag: [tags.variableName, tags.special(tags.variableName)], color: 'var(--ink)' },
  { tag: [tags.operator, tags.punctuation, tags.separator], color: 'var(--ink-2)' },
  { tag: tags.invalid, color: 'var(--bad)' },
]));
const look = [colours, syntax];
const sizing = EditorView.theme({ '&': { height: '460px' } });

// Code: a CodeMirror editor as a Vue component.
const Code = {
  props: ['doc', 'kind', 'diagnostics', 'readOnly', 'onChange'],
  setup(props) {
    const el = ref(null); let view = null; const ro = new Compartment();
    onMounted(() => {
      const { root, inner } = shadowHost(el.value);
      view = new EditorView({
        parent: inner, root,
        state: EditorState.create({
          doc: props.doc || '',
          extensions: [basicSetup, look, sizing, langFor(props.kind), lintGutter(), ro.of(EditorState.readOnly.of(!!props.readOnly)),
            EditorView.updateListener.of((u) => { if (u.docChanged && props.onChange) props.onChange(u.state.doc.toString()); })],
        }),
      });
    });
    onUnmounted(() => view && view.destroy());
    watch(() => props.doc, (d) => { if (view && d !== view.state.doc.toString()) view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: d } }); });
    watch(() => props.readOnly, (r) => view && view.dispatch({ effects: ro.reconfigure(EditorState.readOnly.of(!!r)) }));
    watch(() => props.diagnostics, (ds) => {
      if (!view) return;
      const doc = view.state.doc;
      const out = (ds || []).filter((d) => d.line && Number(d.line) >= 1 && Number(d.line) <= doc.lines).map((d) => {
        const l = doc.line(Number(d.line));
        return { from: l.from, to: l.to, severity: d.status === 'warn' ? 'warning' : 'error', message: d.text };
      });
      view.dispatch(setDiagnostics(view.state, out));
    }, { deep: true });
    return () => html`<div ref=${el} class="cm-host"></div>`;
  },
};

// Diff: disk against yours, yours editable — the conflict view. No
// merge and no per-change accept: you read the diff and type what you keep.
const Diff = {
  props: ['disk', 'mine', 'kind', 'onChange'],
  setup(props) {
    const el = ref(null); let mv = null;
    onMounted(() => {
      const { root, inner } = shadowHost(el.value);
      mv = new MergeView({
        parent: inner, root,
        a: { doc: props.disk, extensions: [basicSetup, look, langFor(props.kind), EditorState.readOnly.of(true)] },
        b: { doc: props.mine, extensions: [basicSetup, look, langFor(props.kind), EditorView.updateListener.of((u) => { if (u.docChanged) props.onChange(u.state.doc.toString()); })] },
      });
    });
    onUnmounted(() => mv && mv.destroy());
    return () => html`<div ref=${el} class="cm-host"></div>`;
  },
};

const problemKey = (c) => [c.section, c.status, c.service || '', c.text.replace(/\(line \d+\)/, '')].join('|');
const problems = (checks) => checks.filter((c) => c.status === 'LEAK' || c.status === 'BROKEN');

// FileEditor: one file, with check-as-you-type, save, undo, template, and
// the conflict view when the file moved under you.
export const FileEditor = {
  props: ['name', 'kind', 'onSaved', 'locked'],
  setup(props) {
    const s = reactive({ disk: '', version: '', text: '', dirty: false, checks: [], baseline: [], checking: false, saving: false,
      error: null, jobError: null, conflict: null, restore: '', note: '' });
    const base = () => '/workspaces/' + enc(props.name) + '/files/' + enc(props.kind);
    async function load() {
      try {
        const f = await api('GET', base());
        s.disk = f.content; s.version = f.version; s.text = f.content; s.dirty = false; s.conflict = null;
        const b = await api('POST', '/workspaces/' + enc(props.name) + '/check', {});
        s.baseline = problems(b.checks).map(problemKey);
        s.checks = b.checks;
      } catch (e) { s.error = e; }
    }
    onMounted(load);
    let timer = null;
    function changed(t) {
      s.text = t; s.dirty = t !== s.disk; if (s.dirty) s.note = '';
      clearTimeout(timer); timer = setTimeout(runCheck, 700);
    }
    async function runCheck() {
      s.checking = true;
      try { const r = await api('POST', '/workspaces/' + enc(props.name) + '/check', { kind: props.kind, content: s.text }); s.checks = r.checks; } catch (e) { s.error = e; }
      s.checking = false;
    }
    const added = () => problems(s.checks).filter((c) => !s.baseline.includes(problemKey(c)));
    async function run(p, body, method, done) {
      s.saving = true; s.jobError = null; s.note = '';
      try {
        const out = await api(method || 'POST', p, body);
        const j = await waitJob(out.job);
        if (j.exit === 0) { await load(); s.note = done + ' ' + APPLIES; props.onSaved && props.onSaved(); }
        else if (j.class === 'conflict') {
          const now = await api('GET', base());
          s.conflict = { disk: now.content, version: now.version, mine: s.text };
        } else s.jobError = j;
      } catch (e) { s.error = e; }
      s.saving = false;
    }
    const save = () => run(base(), { content: s.text, expect: s.version }, 'PUT', 'Saved.');
    const saveAgainst = () => { const c = s.conflict; s.version = c.version; s.text = c.mine; s.conflict = null; save(); };
    return () => html`${errorBanner(s.error)}
      ${s.jobError ? html`<div class="banner bad"><span class="ic">!</span><strong>Not saved (${s.jobError.class})</strong><p>${s.jobError.reason}</p>
        <p><a href=${'#/jobs/' + s.jobError.id}>The job's output</a></p></div>` : ''}
      ${s.conflict ? html`<div class="banner warn"><span class="ic">!</span><strong>The file changed since you opened it; your edits are not saved</strong>
          <p>On the left, what is on disk now; on the right, your version, still editable. Bring in what you want to keep, then save — against the version you are looking at.</p>
          <div class="row"><button class="btn primary" type="button" disabled=${s.saving} onClick=${saveAgainst}>Save my version</button>
            <button class="btn" type="button" onClick=${load}>Reload, discarding my edits</button></div></div>
        <${Diff} disk=${s.conflict.disk} mine=${s.conflict.mine} kind=${props.kind} onChange=${(t) => { s.conflict.mine = t; }} />`
      : html`<${Code} doc=${s.disk} kind=${props.kind} diagnostics=${s.checks} onChange=${changed} />`}
      <div class="row">
        <button class="btn primary" type="button" disabled=${!s.dirty || s.saving || s.checking || added().length > 0 || props.locked} onClick=${save}>${s.saving ? 'Saving…' : 'Save'}</button>
        <button class="btn" type="button" disabled=${!s.dirty} onClick=${() => { s.text = s.disk; s.disk = s.disk + ''; load(); }}>Revert</button>
        <button class="btn ghost" type="button" disabled=${s.saving} onClick=${() => run(base() + '/restore', { which: 'previous', expect: s.version }, 'POST', 'Restored.')}>Undo the last save</button>
        <button class="btn ghost" type="button" disabled=${s.saving} onClick=${() => { s.restore = 'template'; }}>Reset to the template…</button>
        <span class="muted small">${s.checking ? 'checking…' : added().length ? 'vscbox up would refuse this: fix what is marked' : s.dirty ? 'unsaved' : s.note}</span></div>
      ${problems(s.checks).length ? html`<div class="card">${problems(s.checks).map((c, i) => html`<div class="vl" key=${i}>
        <span class="tag leak">${c.status}</span><span class="svc">${c.service || c.section}</span><span>${c.text}${c.line ? ' (line ' + c.line + ')' : ''}
        ${s.baseline.includes(problemKey(c)) ? html` <span class="muted small">— already on disk</span>` : ''}</span></div>`)}</div>` : ''}
      ${s.restore ? html`<${Dialog} title="Reset to the shipped template" onClose=${() => { s.restore = ''; }}>
        <p>The file is replaced by the one vscbox ships. The version it replaces is kept, so "Undo the last save" brings it back.</p>
        <div class="foot"><button class="btn" type="button" onClick=${() => { s.restore = ''; }}>Cancel</button>
          <button class="btn danger" type="button" onClick=${() => { s.restore = ''; run(base() + '/restore', { which: 'template', expect: s.version }, 'POST', 'Restored.'); }}>Reset</button></div><//>` : ''}`;
  },
};

// The Image tab: the Dockerfile, and its stanzas as toggles. With unsaved
// edits the toggles are off: the CLI switches the file on disk, not your
// buffer. A mixed stanza shows as such and is not switched.
export const ImageTab = {
  props: ['name'],
  setup(props) {
    const s = reactive({ st: null, error: null, busy: '', gen: 0, dirty: false, note: '' });
    const load = async () => { try { s.st = await api('GET', '/workspaces/' + enc(props.name) + '/stanzas'); } catch (e) { s.error = e; } };
    onMounted(load);
    async function toggle(z) {
      s.busy = z.id; s.error = null; s.note = '';
      try {
        const out = await api('POST', '/workspaces/' + enc(props.name) + '/stanzas/' + enc(z.id), { on: z.state !== 'on', expect: s.st.version });
        const j = await waitJob(out.job);
        if (j.exit !== 0) s.error = { cls: j.class, message: j.reason };
        else s.note = (z.state === 'on' ? 'Switched off: ' : 'Switched on: ') + z.title + '. ' + APPLIES;
        await load(); s.gen++;
      } catch (e) { s.error = e; }
      s.busy = '';
    }
    const onOf = (id) => (s.st ? (s.st.stanzas.find((z) => z.id === id) || {}).state : '');
    return () => html`<p class="muted small">What is installed in the box, built on every start. A <code>COPY</code> needs its file next to the Dockerfile, in <code>image/</code>; the console cannot place one there — use a terminal.</p>
      ${errorBanner(s.error)}
      <div class="editor"><div><${FileEditor} key=${s.gen} name=${props.name} kind="dockerfile" onSaved=${load} /></div>
        <div class="stanzas"><h5>Stanzas</h5>${s.note ? html`<p class="small">${s.note}</p>` : ''}
          ${s.st ? s.st.stanzas.map((z) => html`<div class="stz" key=${z.id}>
            <input type="checkbox" checked=${z.state === 'on'} disabled=${z.state === 'mixed' || !!s.busy} onChange=${() => toggle(z)} />
            <span class="t">${z.title}</span>
            ${z.state === 'mixed' ? html`<span class="w">edited by hand — finish it in the editor</span>` : ''}
            ${z.needs ? z.needs.split(',').filter((n) => onOf(n) !== 'on' && z.state === 'on').map((n) => html`<span class="w" key=${n}>needs <code>${n}</code>, which is off</span>`) : ''}
            ${z.hosts ? html`<span class="m">egress: ${z.hosts.split(',').map((h) => html`<code key=${h}>${h} </code>`)}</span>` : ''}
            ${z.service ? html`<span class="m">server: <a href=${'#/w/' + enc(props.name) + '/services'}>add ${z.service}</a></span>` : ''}
          </div>`) : html`<p class="muted small" style="padding:0 14px">Reading…</p>`}</div></div>`;
  },
};

// The Services tab: compose.yaml, each file in services/, and the shipped
// templates not yet added.
export const ServicesTab = {
  props: ['name'],
  setup(props) {
    const s = reactive({ sv: null, open: 'compose', error: null, removing: '', gen: 0 });
    const load = async () => { try { s.sv = await api('GET', '/workspaces/' + enc(props.name) + '/services'); } catch (e) { s.error = e; } };
    onMounted(load);
    async function add(t) {
      try { const out = await api('POST', '/workspaces/' + enc(props.name) + '/services', { template: t }); const j = await waitJob(out.job); if (j.exit !== 0) s.error = { cls: j.class, message: j.reason }; await load(); s.open = 'service:' + t; s.gen++; } catch (e) { s.error = e; }
    }
    async function remove(svc) {
      try { const out = await api('DELETE', '/workspaces/' + enc(props.name) + '/files/' + enc('service:' + svc)); const j = await waitJob(out.job); if (j.exit !== 0) s.error = { cls: j.class, message: j.reason }; s.removing = ''; s.open = 'compose'; await load(); } catch (e) { s.error = e; }
    }
    return () => html`${errorBanner(s.error)}
      <div class="row"><button class=${'btn sm ' + (s.open === 'compose' ? 'primary' : '')} type="button" onClick=${() => { s.open = 'compose'; }}>compose.yaml</button>
        ${s.sv ? s.sv.services.map((x) => html`<span key=${x}><button class=${'btn sm ' + (s.open === 'service:' + x ? 'primary' : '')} type="button" onClick=${() => { s.open = 'service:' + x; }}>services/${x}.yaml</button></span>`) : ''}</div>
      <${FileEditor} key=${s.open + s.gen} name=${props.name} kind=${s.open} onSaved=${load} />
      ${s.open.startsWith('service:') ? html`<div class="row"><button class="btn danger sm" type="button" onClick=${() => { s.removing = s.open.slice(8); }}>Remove this service…</button></div>` : ''}
      ${s.sv ? html`<div class="card"><div class="card-h"><h4>Add a service</h4><span class="aside">The client for it is a stanza on the Image tab</span></div>
        <table><tbody>${s.sv.templates.filter((t) => !t.added).map((t) => html`<tr key=${t.name}><td><code>${t.name}</code></td><td class="muted small">${t.summary}</td>
          <td><button class="btn sm" type="button" onClick=${() => add(t.name)}>Add</button></td></tr>`)}</tbody></table></div>` : ''}
      ${s.removing ? html`<${Dialog} title=${'Remove ' + s.removing} onClose=${() => { s.removing = ''; }}>
        <p>Its file goes; <strong>its data stays</strong>, in its volume, and adding the service again brings it back. <code>reset --hard</code> or destroy removes it. It stops when the change is applied.</p>
        <div class="foot"><button class="btn" type="button" onClick=${() => { s.removing = ''; }}>Cancel</button>
          <button class="btn danger" type="button" onClick=${() => remove(s.removing)}>Remove</button></div><//>` : ''}`;
  },
};

// egress.allow as a list: a row per host, validated by `vscbox check` against
// the syntax `up` accepts, the raw file one click away. The hosts the
// Dockerfile's stanzas bring are shown read-only, with the stanza named.
export const EgressList = {
  // gen and changed: the Network tab's link to its Refused card, which also
  // writes egress.allow (workspace.js, Network).
  props: ['name', 'gen', 'changed'],
  setup(props) {
    const s = reactive({ f: null, host: '', why: '', raw: false, error: null, busy: false, stanzas: [], gen: 0 });
    const base = () => '/workspaces/' + enc(props.name) + '/files/egress';
    const load = async () => {
      try { s.f = await api('GET', base()); s.stanzas = (await api('GET', '/workspaces/' + enc(props.name) + '/stanzas')).stanzas.filter((z) => z.state === 'on' && z.hosts); } catch (e) { s.error = e; }
    };
    onMounted(load);
    watch(() => props.gen, load);
    const saved = async () => { await load(); if (props.changed) props.changed(); };
    const entries = () => (s.f ? s.f.content.split('\n').map((l, i) => ({ i, l, h: l.replace(/#.*/, '').trim() })).filter((x) => x.h) : []);
    async function write(content) {
      s.busy = true; s.error = null;
      try { const out = await api('PUT', base(), { content, expect: s.f.version }); const j = await waitJob(out.job); if (j.exit !== 0) s.error = { cls: j.class, message: j.reason }; await saved(); s.gen++; } catch (e) { s.error = e; }
      s.busy = false;
    }
    async function add() {
      s.why = '';
      const lines = s.f.content.replace(/\n?$/, '\n') + s.host.trim() + '\n';
      const r = await api('POST', '/workspaces/' + enc(props.name) + '/check', { kind: 'egress', content: lines });
      // A BROKEN line is what up would refuse; a warn naming the host is a
      // private IP the global exemption does not cover, which up would leave
      // out. `vscbox allow` refuses to add either, so the list does too.
      const bad = r.checks.find((c) => c.section === 'egress' && (c.status === 'BROKEN' || c.status === 'LEAK' || c.status === 'warn') && c.text.includes("'" + s.host.trim() + "'"));
      if (bad) { s.why = bad.text.replace(/^egress\.allow: /, ''); return; }
      await write(lines); s.host = '';
    }
    const remove = (x) => write(s.f.content.split('\n').filter((_, i) => i !== x.i).join('\n'));
    return () => s.raw ? html`<div class="row"><button class="btn sm" type="button" onClick=${() => { s.raw = false; load(); }}>Back to the list</button></div>
        <${FileEditor} name=${props.name} kind="egress" onSaved=${saved} />`
      : html`${errorBanner(s.error)}
      <div class="card hosts"><div class="card-h"><h4>egress.allow</h4><span class="aside">Adding a host widens the box. ${APPLIES}</span></div>
        ${entries().map((x) => html`<div class="h" key=${x.i}><code>${x.h}</code><span>${isIP(x.h) ? html`<span class="pill">private IP</span>` : ''}</span><button class="btn sm ghost" type="button" disabled=${s.busy} onClick=${() => remove(x)}>Remove</button></div>`)}
        <div class="add"><input class="field" placeholder="pkg.example.com, *.example.com, git.example.com:22, 192.168.1.50:11434" value=${s.host} onInput=${(e) => { s.host = e.target.value; s.why = ''; }} />
          <button class="btn" type="button" disabled=${!s.host.trim() || s.busy} onClick=${add}>Add</button>
          ${s.why ? html`<div class="err">${s.why}</div>` : ''}</div></div>
      ${s.stanzas.length ? html`<div class="card"><div class="card-h"><h4>From the Dockerfile's stanzas</h4><span class="aside">read-only: switch the stanza off to drop them</span></div>
        <div class="card-b">${s.stanzas.map((z) => html`<div key=${z.id} class="small"><strong>${z.title}</strong>: ${z.hosts.split(',').map((h) => html`<code key=${h}>${h} </code>`)}</div>`)}</div></div>` : ''}
      <div class="row"><button class="btn sm ghost" type="button" onClick=${() => { s.raw = true; }}>Edit the raw file</button></div>`;
  },
};
