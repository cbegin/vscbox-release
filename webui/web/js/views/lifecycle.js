// Acting on a workspace: each button starts a job and shows it.
//
// The buttons run from least to most consequence, and their colour says which
// tier: Restart and Apply changes are plain (nothing is lost, and running
// either again is harmless); Stop and Reset… are amber (they interrupt work,
// and nothing is lost unless you choose --hard); Destroy… is red. Each of the
// amber and red ones opens a dialog saying what it does; Restart opens none,
// and Apply only when it has something to say.
import { html, reactive } from '../vue.js';
import { state, vmByName } from '../store.js';
import { Dialog, StepUp } from './dialog.js';
import { startJob } from './jobs.js';
import { errorBanner } from './common.js';
import { vmOptionLabel } from './settings.js';
import { NewVMDialog } from './newvm.js';

// Apply changes: `vscbox up` on a running box, the one command that applies
// what was saved since it started — it rebuilds the image and recreates what
// changed, then records the new baseline, which clears the banner. Restart
// cannot stand in for it: `vscbox restart` is `compose restart`, the same
// containers from the same image, and the banner it was once named in stayed
// up after it. The title bar and the banner both use this one button.
//
// In the title bar it is there whenever the box runs, not only while status
// lists something pending: what status tracks is not everything up applies,
// and a saved change it missed (a secret's new value, before .secrets was
// tracked) left no way to apply it from the page. Pending only makes it the
// primary button.
//
// With something pending it asks first, because then there is something to
// say: what is about to change, and whether it gives the box more than it has.
// With nothing pending it runs at once — up again changes nothing, and a
// dialog with nothing in it is the one that gets clicked through unread.
export const ApplyButton = {
  props: ['name', 'busy', 'primary', 'pending'],
  setup(props) {
    const s = reactive({ error: null, open: false });
    const apply = async () => {
      s.error = null; s.open = false;
      try { await startJob('/workspaces/' + encodeURIComponent(props.name) + '/up', {}); } catch (e) { s.error = e; }
    };
    const press = () => { if (props.pending && props.pending.length) s.open = true; else apply(); };
    return () => {
      const p = props.pending || [];
      const widens = p.filter((x) => x.change === 'widens'); const narrows = p.filter((x) => x.change === 'narrows');
      return html`<button class=${props.primary === false ? 'btn' : 'btn primary'} type="button" disabled=${props.busy}
        title="Runs vscbox up: rebuilds the image if it changed and recreates what changed" onClick=${press}>Apply changes</button>${errorBanner(s.error)}
      ${s.open ? html`<${Dialog} title=${'Apply changes to ' + props.name} onClose=${() => { s.open = false; }}>
        <p>Runs <code>vscbox up</code>: the image is rebuilt if it changed, and each container whose setup changed is recreated, so terminals and connections open in it end. Your code and editor state are kept.</p>
        <p>What it applies: ${p.map((x) => html`<code key=${x.file}>${x.file}</code> (${x.change}) `)}</p>
        ${widens.length ? html`<div class="banner warn"><span class="ic">!</span><strong>This gives the box more than it has now</strong>
          <p>${widens.map((x) => html`<code key=${x.file}>${x.file}</code> `)}widens what it may reach or holds. You saved it; this is the moment it takes effect.</p></div>` : ''}
        ${narrows.length ? html`<div class="banner info"><span class="ic">i</span><strong>Until this runs, the box is wider than its files</strong>
          <p>${narrows.map((x) => html`<code key=${x.file}>${x.file}</code> `)}narrows it.</p></div>` : ''}
        <div class="foot"><button class="btn" type="button" onClick=${() => { s.open = false; }}>Cancel</button>
          <button class="btn primary" type="button" onClick=${apply}>Apply changes</button></div><//>` : ''}`;
    };
  },
};

export const WorkspaceActions = {
  props: ['name', 'w', 'pending'],
  setup(props) {
    const s = reactive({ dialog: '', typed: '', error: null });
    const path = (a) => '/workspaces/' + encodeURIComponent(props.name) + '/' + a;
    const run = async (a, body) => { s.error = null; try { await startJob(path(a), body); s.dialog = ''; } catch (e) { s.error = e; } };
    return () => {
      const w = props.w || {}; const running = w.state === 'running'; const busy = !!w.busy;
      return html`<div class="actions">
        ${!running ? html`<button class="btn primary" type="button" disabled=${busy} onClick=${() => run('up')}>Start</button>` : ''}
        ${running ? html`<button class="btn" type="button" disabled=${busy} title="Restarts the containers as they are. It applies no saved change: Apply changes does."
            onClick=${() => run('restart')}>Restart</button>` : ''}
        ${running ? html`<${ApplyButton} name=${props.name} busy=${busy} primary=${!!(props.pending && props.pending.length)} pending=${props.pending} />` : ''}
        ${running ? html`<button class="btn caution" type="button" disabled=${busy} onClick=${() => { s.error = null; s.dialog = 'down'; }}>Stop</button>` : ''}
        <button class="btn caution" type="button" disabled=${busy} onClick=${() => { s.error = null; s.dialog = 'reset'; }}>Reset…</button>
        <button class="btn danger" type="button" disabled=${busy} onClick=${() => { s.error = null; s.dialog = 'destroy'; s.typed = ''; }}>Destroy…</button>
        ${errorBanner(s.error)}
        ${s.dialog === 'down' ? html`<${Dialog} title=${'Stop ' + props.name} onClose=${() => { s.dialog = ''; }}>
          <p>The containers stop; the code, extensions and settings are kept.</p>
          ${errorBanner(s.error)}
          <div class="foot"><button class="btn" type="button" onClick=${() => { s.dialog = ''; }}>Cancel</button>
            <button class="btn primary" type="button" onClick=${() => run('down', {})}>Stop</button></div><//>` : ''}
        ${s.dialog === 'reset' ? html`<${Dialog} title=${'Reset ' + props.name} onClose=${() => { s.dialog = ''; }}>
          <p><strong>Reset</strong> re-fetches the base image, rebuilds and recreates the container. Extensions, settings and credentials are kept.</p>
          <p><strong>Reset --hard</strong> also deletes extensions, editor settings and any credentials stored in the box (gh tokens, agent logins, known_hosts), and rebuilds without cache. <strong>Your code is not touched.</strong></p>
          ${errorBanner(s.error)}
          <div class="foot"><button class="btn" type="button" onClick=${() => { s.dialog = ''; }}>Cancel</button>
            <button class="btn" type="button" onClick=${() => run('reset', { hard: false })}>Reset</button>
            <button class="btn danger" type="button" onClick=${() => run('reset', { hard: true })}>Reset --hard</button></div><//>` : ''}
        ${s.dialog === 'destroy' ? html`<${Dialog} title=${'Destroy ' + props.name} onClose=${() => { s.dialog = ''; }}>
          <div class="banner bad"><span class="ic">!</span><strong>Your code is in its volume and nowhere else</strong>
            <p>Not on your Mac, not in a backup. To keep it, cancel and <code>git push</code> from the box first, or <code>vscbox cp ${props.name}:/workspace ~/Desktop/${props.name}.tar</code>.</p></div>
          <p>Type <code>${props.name}</code> to confirm:</p>
          <input class="field" value=${s.typed} onInput=${(e) => { s.typed = e.target.value; }} />
          ${errorBanner(s.error)}
          ${s.typed === props.name ? html`<${StepUp} change=${{ action: 'destroy', workspace: props.name }}
              onAssertion=${(a) => run('destroy', { typedName: s.typed, stepUp: a })} />` : ''}
          <div class="foot"><button class="btn" type="button" onClick=${() => { s.dialog = ''; }}>Cancel</button></div><//>` : ''}
      </div>`;
    };
  },
};

export const NewWorkspace = {
  props: ['defaultVm', 'label'],
  setup(props) {
    const s = reactive({ open: false, name: '', vm: 'default', newVmOpen: false, busy: false, error: null });
    const ok = () => /^[a-z0-9][a-z0-9_-]*$/.test(s.name);
    function openDialog() {
      s.open = true;
      s.name = '';
      s.vm = props.defaultVm || 'default';
      s.newVmOpen = false;
      s.busy = false;
      s.error = null;
    }
    async function create() {
      if (s.busy || !ok()) return;
      s.error = null;
      s.busy = true;
      try {
        await startJob('/workspaces', { name: s.name, vm: s.vm });
        s.open = false;
      } catch (e) { s.error = e; }
      finally { s.busy = false; }
    }
    return () => {
      const registered = state.vms.filter((v) => !v.orphan);
      const list = registered.length ? registered : [{ name: 'default', state: '', docker: false, shares: [] }];
      const hasSelected = list.some((v) => v.name === s.vm);
      const chosen = vmByName(s.vm);
      return html`<button class="btn primary" type="button" onClick=${openDialog}>${props.label || 'New workspace'}</button>
        ${s.open ? html`<${Dialog} title="New workspace" onClose=${() => { if (!s.busy) s.open = false; }}>
          <p>A folder in <code>~/vscboxes</code> with its own config, image and allowlist. Its code will be a Docker volume, not a folder on your Mac.</p>
          <div class="vm-form-field">
            <label class="small muted" for="new-ws-name">Workspace name</label>
            <input id="new-ws-name" class="field" placeholder="myproject" value=${s.name} disabled=${s.busy} onInput=${(e) => { s.name = e.target.value; }} />
            ${s.name && !ok() ? html`<p class="err-line">Lowercase letters, digits, - and _, starting with a letter or digit.</p>` : ''}
          </div>
          <div class="vm-form-field">
            <label class="small muted" for="new-ws-vm">VM</label>
            <div class="vm-pick">
              <select id="new-ws-vm" class="field" value=${s.vm} disabled=${s.busy} onChange=${(e) => { s.vm = e.target.value; }} aria-label="Target VM">
                ${!hasSelected ? html`<option value=${s.vm}>${s.vm}</option>` : ''}
                ${list.map((v) => html`<option key=${v.name} value=${v.name}>${vmOptionLabel(v)}</option>`)}
              </select>
              <button class="btn sm" type="button" disabled=${s.busy} onClick=${() => { s.newVmOpen = true; }}>+ Create new VM…</button>
            </div>
            ${chosen ? html`<div class="small muted">
              ${chosen.docker ? html`<span class="warn-ink">Docker-in-box allowed (userns=0).</span> ` : ''}
              ${chosen.shares && chosen.shares.length ? `Shares ${chosen.shares.length} host path${chosen.shares.length === 1 ? '' : 's'}.` : 'No Mac shares.'}
            </div>` : ''}
          </div>
          ${errorBanner(s.error)}
          <div class="foot"><button class="btn" type="button" disabled=${s.busy} onClick=${() => { s.open = false; }}>Cancel</button>
            <button class="btn primary" type="button" disabled=${!ok() || s.busy} onClick=${create}>${s.busy ? 'Creating…' : 'Create'}</button></div><//>` : ''}
        <${NewVMDialog} open=${s.newVmOpen} onClose=${() => { s.newVmOpen = false; }}
          onCreated=${(vmName) => { s.vm = vmName; s.newVmOpen = false; }} />`;
    };
  },
};
