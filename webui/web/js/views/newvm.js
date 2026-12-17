// New VM dialog: creates a named VM via POST /api/v1/vms. Kept in its own
// module so both vms.js and lifecycle.js (NewWorkspace inline creation) import
// it without a circular ESM dependency.
import { html, reactive, onUnmounted, watch } from '../vue.js';
import { api, ApiError, stream } from '../api.js';
import { refreshVMs } from '../store.js';
import { Dialog } from './dialog.js';
import { startJob } from './jobs.js';
import { errorBanner } from './common.js';

const enc = encodeURIComponent;
const VM_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;

function validateNewVMName(name) {
  if (!name) return '';
  if (name === 'default') return 'default is the built-in VM and cannot be created.';
  if (name.startsWith('vscbox-')) return "Do not include the 'vscbox-' prefix; vscbox adds it to Colima profiles automatically.";
  if (!VM_NAME_RE.test(name)) return 'Use 1–40 lowercase letters, digits, - and _, starting with a letter or digit.';
  return '';
}

function sizeErr(label, x) {
  const v = String(x || '').trim();
  if (!v) return `${label} is required.`;
  if (!/^[0-9]+(?:\.[0-9]+)?$/.test(v) || Number(v) <= 0) return `${label} must be a positive number.`;
  return '';
}

// NewVMDialog creates a named VM via POST /api/v1/vms. When `onCreated` is
// given (inline from New workspace), it waits for the job inline so any error
// stays in context and a successful creation refreshes state.vms and hands the
// new name back to auto-select it.
export const NewVMDialog = {
  props: ['open', 'onClose', 'onCreated'],
  setup(props) {
    const s = reactive({
      name: '', cpus: '4', memory: '8', disk: '60',
      vmType: 'vz', mountType: 'virtiofs', docker: false, start: false,
      busy: false, jobId: '', error: null,
    });
    let stopStream = null;
    const abortStream = () => { if (stopStream) { stopStream(); stopStream = null; } };
    const reset = () => {
      abortStream();
      s.name = ''; s.cpus = '4'; s.memory = '8'; s.disk = '60';
      s.vmType = 'vz'; s.mountType = 'virtiofs'; s.docker = false; s.start = false;
      s.busy = false; s.jobId = ''; s.error = null;
    };
    watch(() => props.open, (o) => { if (o) reset(); else abortStream(); });
    onUnmounted(abortStream);

    const nameErr = () => validateNewVMName(s.name);
    const cpusErr = () => sizeErr('CPUs', s.cpus);
    const memErr = () => sizeErr('Memory', s.memory);
    const diskErr = () => sizeErr('Disk', s.disk);
    const canSubmit = () => !!s.name && !nameErr() && !cpusErr() && !memErr() && !diskErr() && !s.busy;

    function waitInlineJob(id, vmName) {
      return new Promise((resolve, reject) => {
        abortStream();
        let settled = false;
        stopStream = stream('/jobs/' + enc(id) + '/output?from=0', (ev) => {
          if (ev.end && !settled) {
            settled = true;
            abortStream();
            if (ev.end.exit === 0) resolve(vmName);
            else reject(new ApiError(422, { error: { class: ev.end.class || 'failed', reason: ev.end.reason || 'Could not create VM' } }));
          }
        }, (err) => {
          stopStream = null;
          if (!settled) {
            settled = true;
            reject(err || new Error('Connection closed before VM creation finished; check Jobs.'));
          }
        });
      });
    }

    async function submit() {
      if (!canSubmit()) return;
      s.error = null;
      const body = {
        name: s.name,
        cpus: String(s.cpus).trim(),
        memory: String(s.memory).trim(),
        disk: String(s.disk).trim(),
        vmType: s.vmType,
        mountType: s.mountType,
        docker: !!s.docker,
        start: !!s.start,
      };
      if (props.onCreated) {
        s.busy = true;
        try {
          const out = await api('POST', '/vms', body);
          s.jobId = out.job.id;
          await waitInlineJob(out.job.id, body.name);
          await refreshVMs();
          s.busy = false;
          props.onCreated(body.name);
        } catch (e) {
          s.error = e;
          s.busy = false;
          // A failed `vm create --start` may still have registered the VM conf;
          // refresh state.vms so the UI reflects what exists on disk.
          if (s.jobId) refreshVMs();
        }
        return;
      }
      s.busy = true;
      try {
        await startJob('/vms', body);
        s.busy = false;
        props.onClose();
      } catch (e) {
        s.error = e;
        s.busy = false;
      }
    }

    return () => {
      if (!props.open) return null;
      const nErr = nameErr();
      const cErr = cpusErr();
      const mErr = memErr();
      const dErr = diskErr();
      return html`<${Dialog} title="New VM" onClose=${() => { if (!s.busy) props.onClose(); }}>
        <p class="small">Registers a Colima VM configuration in <code>~/.vscbox/vms/&lt;name&gt;.conf</code> (profile <code>vscbox-&lt;name&gt;</code>). VMs boot lazily on first use unless you start it now.</p>
        <div class="vm-form-field">
          <label class="small muted" for="new-vm-name">VM name</label>
          <input id="new-vm-name" class="field" placeholder="work" value=${s.name} disabled=${s.busy} onInput=${(e) => { s.name = e.target.value; }} />
          ${nErr ? html`<p class="err-line">${nErr}</p>` : ''}
        </div>
        <div class="grid3">
          <div class="vm-form-field">
            <label class="small muted" for="new-vm-cpus">CPUs</label>
            <input id="new-vm-cpus" class="field" value=${s.cpus} disabled=${s.busy} onInput=${(e) => { s.cpus = e.target.value; }} />
            ${cErr ? html`<p class="err-line">${cErr}</p>` : ''}
          </div>
          <div class="vm-form-field">
            <label class="small muted" for="new-vm-memory">Memory (GB)</label>
            <input id="new-vm-memory" class="field" value=${s.memory} disabled=${s.busy} onInput=${(e) => { s.memory = e.target.value; }} />
            ${mErr ? html`<p class="err-line">${mErr}</p>` : ''}
          </div>
          <div class="vm-form-field">
            <label class="small muted" for="new-vm-disk">Disk (GB)</label>
            <input id="new-vm-disk" class="field" value=${s.disk} disabled=${s.busy} onInput=${(e) => { s.disk = e.target.value; }} />
            ${dErr ? html`<p class="err-line">${dErr}</p>` : ''}
          </div>
        </div>
        <div class="grid2">
          <div class="vm-form-field">
            <span id="new-vm-type-lbl" class="small muted vm-lbl">Hypervisor</span>
            <div class="seg" role="group" aria-labelledby="new-vm-type-lbl">${['vz', 'qemu'].map((v) => html`<button key=${v} type="button" class=${s.vmType === v ? 'on' : ''} aria-pressed=${s.vmType === v ? 'true' : 'false'} disabled=${s.busy} onClick=${() => { s.vmType = v; }}>${v}</button>`)}</div>
          </div>
          <div class="vm-form-field">
            <span id="new-vm-mount-lbl" class="small muted vm-lbl">Mount type</span>
            <div class="seg" role="group" aria-labelledby="new-vm-mount-lbl">${['virtiofs', 'sshfs'].map((v) => html`<button key=${v} type="button" class=${s.mountType === v ? 'on' : ''} aria-pressed=${s.mountType === v ? 'true' : 'false'} disabled=${s.busy} onClick=${() => { s.mountType = v; }}>${v}</button>`)}</div>
          </div>
        </div>
        <label class="tp-check"><input type="checkbox" checked=${s.docker} disabled=${s.busy} onChange=${(e) => { s.docker = e.target.checked; }} /> Permit Docker-in-box (<code>VSCBOX_VM_DOCKER=true</code>)</label>
        ${s.docker ? html`<div class="banner warn"><span class="ic">!</span><strong>Reduced kernel confinement for this VM</strong>
          <p class="small">Enables unprivileged user namespaces (<code>userns=0</code>) across this VM so workspaces inside it may opt into <code>VSCBOX_DOCKER=true</code>. Keep untrusted workspaces in another VM.</p></div>` : ''}
        <p class="small muted">Host directory shares (<code>VSCBOX_VM_MOUNTS</code>) start empty (<code>--mount none</code>). Add them on the VM's Settings tab afterwards (requires Touch ID).</p>
        <label class="tp-check"><input type="checkbox" checked=${s.start} disabled=${s.busy} onChange=${(e) => { s.start = e.target.checked; }} /> Start VM now</label>
        ${s.busy ? html`<p class="small muted">${s.start ? 'Creating and starting VM…' : 'Creating VM…'}${s.jobId ? html` <a href=${'#/jobs/' + s.jobId}>View job →</a>` : ''}</p>`
          : (s.jobId && s.error ? html`<p class="small muted"><a href=${'#/jobs/' + s.jobId}>View job →</a></p>` : '')}
        ${errorBanner(s.error)}
        <div class="foot">
          <button class="btn" type="button" disabled=${s.busy} onClick=${props.onClose}>Cancel</button>
          <button class="btn primary" type="button" disabled=${!canSubmit()} onClick=${submit}>${s.busy ? 'Creating…' : (s.start ? 'Create & start' : 'Create VM')}</button>
        </div>
      <//>`;
    };
  },
};
