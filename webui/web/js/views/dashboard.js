// The dashboard: everything that runs, nested as it runs — this Mac, its VMs,
// the workspaces in each — and, for any workspace, where its pieces are on
// disk. It changes nothing itself but creating a workspace (the same dialog as
// All workspaces); everything else is a link to the page that does it.
//
// The words: a workspace is what you create and name; its box is the
// containers it runs as, in a VM. Cards, counts and the filter are workspaces;
// "box" is used only where the running containers are meant.
//
// Every fact here is a command's: the workspace list is the pushed `vscbox
// list`; the VMs and their shares are the pushed `vscbox vm list`; host checks
// are `vscbox doctor`; containers and resource use are the workspace endpoint
// (`status`, `stats`); disk is `vscbox where`. The page decides nothing from
// them, it only lays them out.
import { html, reactive, onMounted, onUnmounted, watch } from '../vue.js';
import { api } from '../api.js';
import { state, setVault } from '../store.js';
import { errorBanner, human, CopyPassword, isIP } from './common.js';
import { NewWorkspace } from './lifecycle.js';
import { openVaultModal } from './vault.js';

const enc = encodeURIComponent;
const go = (href) => { location.hash = href; };

// Small line icons, drawn in currentColor.
const I = {
  mac: html`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M1.5 19.5h21"/></svg>`,
  vm: html`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><path d="M7 6.5h.01M7 17.5h.01"/></svg>`,
  box: html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8.5 4.75v9.5L12 21.5l-8.5-4.75v-9.5z"/><path d="M3.5 7.25L12 12l8.5-4.75M12 12v9.5"/></svg>`,
  shield: html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8 3v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10v-6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>`,
  globe: html`<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5c2.8 3 2.8 16 0 19M12 2.5c-2.8 3-2.8 16 0 19"/></svg>`,
  layers: html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/></svg>`,
  key: html`<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="8" cy="15" r="4.5"/><path d="M11.5 11.5L20 3M16.5 6.5l3 3"/></svg>`,
  lock: html`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>`,
  unlock: html`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 7.6-1.7"/></svg>`,
  disk: html`<svg viewBox="0 0 24 24" aria-hidden="true"><ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg>`,
};

// What reads a file on the Mac, said plainly. From `vscbox where`'s reader field.
const READER = {
  mac: ['vscbox', 'read by vscbox on your Mac; never leaves it'],
  compose: ['compose', 'read by docker compose on your Mac, which turns it into container settings in the VM'],
  build: ['builder', 'sent to the image builder in the VM'],
  copy: ['copied', 'copied into a volume in the VM at up'],
};
// Where each file is edited, so a row on the disk map is a way to it.
function fileHref(name, path) {
  const f = path.slice(path.lastIndexOf('/') + 1);
  const w = '#/w/' + enc(name);
  if (f === 'vscbox.conf') return w + '/settings';
  if (f === 'compose.yaml' || path.includes('/services/')) return w + '/services';
  if (f === 'image') return w + '/image';
  if (f === 'egress.allow') return w + '/network';
  if (f === '.vault' || f === '.secrets' || f === 'secrets.bindings' || f === '.egress-ca.pem') return w + '/secrets';
  return '';
}
const RATING = { home: ['bad', 'your home directory'], workspace: ['bad', 'every workspace\'s settings'], unknown: ['warn', 'no such path'], ok: ['', 'shared'] };
const tilde = (p, home) => (home && p.startsWith(home + '/') ? '~' + p.slice(home.length) : p);

// The workspace detail (containers, stats) for running boxes, two at a time:
// each is a `status` and a `stats`, and a Mac with many boxes should not run
// them all at once.
function detailQueue(onDone) {
  const q = []; let running = 0; let stopped = false;
  const pump = () => {
    while (!stopped && running < 2 && q.length) {
      const name = q.shift(); running++;
      api('GET', '/workspaces/' + enc(name)).then((d) => onDone(name, d), () => onDone(name, null)).finally(() => { running--; pump(); });
    }
  };
  return { add: (n) => { if (!q.includes(n)) { q.push(n); pump(); } }, stop: () => { stopped = true; q.length = 0; } };
}

export const Dashboard = {
  setup() {
    const s = reactive({
      doctor: null, doctorError: null, vaultError: null, mac: null, details: {}, where: {}, whereError: {},
      open: {}, pop: '', allow: {}, filter: '', stopped: true, collapsed: {},
    });
    const loadDoctor = async () => { try { s.doctor = await api('GET', '/doctor'); s.doctorError = null; } catch (e) { s.doctorError = e; } };
    const loadMac = async () => { try { s.mac = await api('GET', '/where'); } catch { /* the Mac card shows without it */ } };
    const queue = detailQueue((name, d) => { if (d) s.details[name] = d; });
    const refreshDetails = () => state.workspaces.filter((w) => w.state === 'running').forEach((w) => queue.add(w.name));
    let t;
    onMounted(() => { loadDoctor(); loadMac(); refreshDetails(); t = setInterval(refreshDetails, 15000); document.addEventListener('keydown', esc); document.addEventListener('click', away); });
    onUnmounted(() => { clearInterval(t); queue.stop(); document.removeEventListener('keydown', esc); document.removeEventListener('click', away); });
    // A box started or stopped, here or in a terminal: VMs may have come or
    // gone with it, so doctor is asked again, once the list settles.
    let debounce;
    watch(() => state.workspaces.map((w) => w.name + ':' + w.state).join(','), () => {
      clearTimeout(debounce); debounce = setTimeout(() => { loadDoctor(); refreshDetails(); }, 1500);
    });
    const esc = (e) => { if (e.key === 'Escape') s.pop = ''; };
    const away = (e) => { if (s.pop && !e.target.closest('.tp-pop, .tp-chip')) s.pop = ''; };

    async function toggleDisk(name) {
      s.open[name] = !s.open[name];
      if (s.open[name] && !s.where[name]) {
        try { s.where[name] = await api('GET', '/workspaces/' + enc(name) + '/where'); delete s.whereError[name]; } catch (e) { s.whereError[name] = e; }
      }
    }
    async function popEgress(w) {
      const id = 'egress:' + w.name;
      s.pop = s.pop === id ? '' : id;
      // Read on every open, not once per page: the list changes from the
      // Network tab, and a copy kept from the first open went stale. The last
      // copy stays on screen while the new one is read.
      if (s.pop && w.egress !== 'open') {
        try {
          const [f, st] = await Promise.all([api('GET', '/workspaces/' + enc(w.name) + '/files/egress'),
            api('GET', '/workspaces/' + enc(w.name) + '/stanzas').catch(() => ({ stanzas: [] }))]);
          const hosts = f.content.split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean);
          const fromStanzas = st.stanzas.filter((z) => z.state === 'on' && z.hosts).map((z) => ({ title: z.title, n: z.hosts.split(',').length }));
          s.allow[w.name] = { hosts, fromStanzas };
        } catch (e) { s.allow[w.name] = { error: e }; }
      }
    }

    // The VMs, grouped by registered VM from `state.vms` (with orphans and any
    // workspace referencing an unregistered/missing VM still visible so nothing
    // disappears). `default` stays pinned first.
    function vmsOf(allList, shownList) {
      const vms = new Map();
      for (const rec of state.vms) {
        const key = rec.orphan ? 'orphan:' + rec.profile : rec.name;
        const kind = rec.orphan ? 'orphan' : (rec.name === 'default' ? 'default' : 'named');
        const ext = rec.detail && rec.detail.startsWith('external runtime (');
        vms.set(key, {
          id: key,
          name: rec.name,
          title: rec.orphan ? rec.profile : rec.name,
          profile: ext ? rec.detail : (rec.profile ? 'colima · ' + rec.profile : ''),
          kind,
          rec,
          allBoxes: [],
          boxes: [],
        });
      }
      if (!vms.has('default')) {
        vms.set('default', { id: 'default', name: 'default', title: 'default', profile: 'colima · default', kind: 'default', rec: null, allBoxes: [], boxes: [] });
      }
      const ensureMissing = (key) => {
        if (!vms.has(key)) {
          vms.set(key, {
            id: key,
            name: key,
            title: key,
            profile: 'unregistered VM',
            kind: 'missing',
            rec: null,
            allBoxes: [],
            boxes: [],
          });
        }
        return vms.get(key);
      };
      // Populate unfiltered allBoxes first so security/isolation claims and
      // counts always reflect every workspace assigned to the VM.
      for (const w of allList) {
        ensureMissing(w.vm || 'default').allBoxes.push(w);
      }
      for (const w of shownList) {
        ensureMissing(w.vm || 'default').boxes.push(w);
      }
      // `default` first, then running VMs, then busiest, then alphabetical; missing/orphans sink.
      return [...vms.values()].sort((a, b) => (a.id === 'default' ? -1 : b.id === 'default' ? 1 : 0)
        || ((a.kind === 'orphan' || a.kind === 'missing') - (b.kind === 'orphan' || b.kind === 'missing'))
        || ((b.rec?.state === 'running') - (a.rec?.state === 'running'))
        || (b.allBoxes.filter((x) => x.state === 'running').length - a.allBoxes.filter((x) => x.state === 'running').length)
        || a.title.localeCompare(b.title));
    }

    const macItem = (n) => s.doctor?.items.find((i) => i.section === 'host' && i.name === n)?.detail || '';
    // Your home directory, to shorten paths to ~: the app's folder is ~/.vscbox
    // unless it was moved, and then paths are shown whole.
    const home = () => { const p = s.mac?.places.find((x) => x.role.startsWith('the app')); return p && p.path.endsWith('/.vscbox') ? p.path.slice(0, -8) : ''; };

    async function toggleVault() {
      if (!state.vault.loaded) return;
      s.vaultError = null;
      if (state.vault.unlocked) {
        try { setVault(await api('POST', '/vault/lock', {})); } catch (e) { s.vaultError = e; }
      } else {
        openVaultModal();
      }
    }

    const vaultBanner = () => {
      if (state.vault.error) {
        return html`<div class="banner bad"><span class="ic">!</span><strong>VSCBox vault error</strong><p class="small">${state.vault.error}</p></div>`;
      }
      if (state.vault.strayPlaintext.length) {
        return html`<div class="banner warn"><span class="ic">!</span><strong>Plaintext secret files found on disk</strong>
          <p class="small">These files are not yet sealed in the VSCBox vault: ${state.vault.strayPlaintext.map((p, i) => html`${i ? ', ' : ''}<code key=${p}>${p}</code>`)}. ${state.vault.initialized ? html`Run <code>vscbox vault migrate</code> to absorb them.` : html`Set up the VSCBox vault to migrate them automatically, or run <code>vscbox vault migrate</code> afterwards.`}</p>
          ${!state.vault.initialized ? html`<div class="row"><button class="btn primary sm" type="button" onClick=${openVaultModal}>Set up VSCBox vault…</button></div>` : ''}</div>`;
      }
      if (state.vault.loaded && !state.vault.initialized) {
        return html`<div class="banner warn"><span class="ic">!</span><strong>VSCBox vault is not set up yet</strong>
          <p class="small">Set up a dedicated VSCBox vault passphrase to encrypt workspace secrets, editor passwords, egress CAs, and the default git key on disk.</p>
          <div class="row"><button class="btn primary sm" type="button" onClick=${openVaultModal}>Set up VSCBox vault…</button></div></div>`;
      }
      if (state.vault.loaded && !state.vault.unlocked) {
        return html`<div class="banner info"><span class="ic">i</span><strong>VSCBox vault is locked</strong>
          <p class="small">Starting boxes, copying secrets, copying passwords, and unlocked verify need the VSCBox vault unlocked.</p>
          <div class="row"><button class="btn primary sm" type="button" onClick=${openVaultModal}>Unlock VSCBox vault…</button></div></div>`;
      }
      return '';
    };

    return () => {
      const all = state.workspaces;
      const f = s.filter.trim().toLowerCase();
      const shown = all.filter((w) => (!f || w.name.toLowerCase().includes(f)) && (s.stopped || w.state !== 'stopped'));
      const vms = vmsOf(all, shown).filter((v) => v.boxes.length || (!f && (v.rec || v.id === 'default' || v.allBoxes.length)));
      const running = all.filter((w) => w.state === 'running').length;
      const regVMs = state.vms.filter((v) => !v.orphan);
      const runningVMs = regVMs.filter((v) => v.state === 'running').length;
      const tiles = [
        ['VMs', state.vmsLoaded ? `${runningVMs}` : '–', state.vmsLoaded ? `of ${regVMs.length} running` : (state.vmsError ? 'could not read VMs' : 'reading VMs…'), I.vm, state.vmsError ? 'bad' : (runningVMs ? 'ok' : ''), () => go('#/vms')],
        ['Workspaces', `${running}`, `of ${all.length} running`, I.box, running ? 'ok' : ''],
        ['Egress open', `${all.filter((w) => w.egress === 'open').length}`, 'reach any host', I.globe, all.some((w) => w.egress === 'open') ? 'warn' : ''],
        ['Own Docker', `${all.filter((w) => w.docker).length}`, 'reduced confinement', I.layers, all.some((w) => w.docker) ? 'warn' : ''],
        ['Secrets', `${all.reduce((n, w) => n + (Number(w.secrets) || 0), 0)}`, 'across all workspaces', I.key, ''],
        ['Vault',
          !state.vault.loaded ? '–' : (!state.vault.initialized && state.vault.error) ? 'Unreadable' : !state.vault.initialized ? 'Not set up' : state.vault.unlocked ? 'Unlocked' : 'Locked',
          !state.vault.loaded ? 'checking…' : (!state.vault.initialized && state.vault.error) ? 'click for details' : !state.vault.initialized ? 'click to set up' : state.vault.unlocked ? 'click to lock' : 'click to unlock',
          state.vault.unlocked ? I.unlock : I.lock,
          state.vault.unlocked ? 'ok' : (!state.vault.initialized && state.vault.error) ? 'bad' : state.vault.loaded ? 'warn' : '',
          toggleVault],
      ];
      return html`<div class="titlebar"><h3>Dashboard</h3>
          <div class="actions"><input class="field tp-filter" type="search" placeholder="Filter workspaces" value=${s.filter} onInput=${(e) => { s.filter = e.target.value; }} aria-label="Filter workspaces by name" />
            <label class="tp-check"><input type="checkbox" checked=${s.stopped} onChange=${(e) => { s.stopped = e.target.checked; }} /> Show stopped</label><${NewWorkspace} /></div></div>
        <p class="muted small tp-lede">Everything vscbox runs on this Mac: each VM, and the workspaces in it. A workspace is what you create and name; its <em>box</em> is the containers it runs as. Select a workspace to open it, or <em>Where it lives</em> to see where its files, volumes and mounts are.</p>
        ${errorBanner(s.doctorError)}${errorBanner(s.vaultError)}${errorBanner(state.vmsError)}
        <div class="tp-tiles">${tiles.map(([label, n, sub, icon, tone, action]) => action
          ? html`<button key=${label} type="button" class=${'tp-tile action ' + tone} onClick=${action}><span class="tp-ic">${icon}</span>
              <div><div class="tp-n tnum">${n}</div><div class="tp-l">${label}</div><div class="tp-s">${sub}</div></div></button>`
          : html`<div key=${label} class=${'tp-tile ' + tone}><span class="tp-ic">${icon}</span>
              <div><div class="tp-n tnum">${n}</div><div class="tp-l">${label}</div><div class="tp-s">${sub}</div></div></div>`)}</div>
        ${vaultBanner()}

        <div class="tp-tree">
          ${MacNode(s, macItem, home())}
          ${!state.loaded ? html`<div class="tp-vm ghost"><p class="muted">Reading the workspaces…</p></div>` : ''}
          ${state.loaded && !all.length ? html`<div class="tp-vm ghost"><div class="tp-empty">${I.box}<div><strong>No workspaces yet.</strong>
            <p class="muted small">Create one with <em>New workspace</em> and start it: its VM appears here, with the workspace in it.</p></div></div></div>` : ''}
          ${vms.map((v) => VMNode(v, s, home(), { toggleDisk, popEgress }))}
          ${state.loaded && all.length && !vms.length ? html`<div class="tp-vm ghost"><p class="muted">No workspace matches “${s.filter}”.</p></div>` : ''}
        </div>
        <div class="tp-legend small muted">
          <span><i class="tp-led running"></i>running</span><span><i class="tp-led stopped"></i>stopped</span><span><i class="tp-led busy"></i>busy</span><span><i class="tp-led refused"></i>refused or broken</span>
          <span class="tp-sep"></span><span>${I.shield} egress through the allowlist</span><span>${I.globe} egress open</span></div>`;
    };
  },
};

function MacNode(s, macItem, home) {
  const vmShares = state.vms.filter((v) => !v.orphan && v.shares && v.shares.length);
  const allShares = vmShares.flatMap((v) => v.shares);
  const hasExternal = state.vms.some((v) => !v.orphan && (v.profile === 'external' || (v.detail && v.detail.startsWith('external runtime ('))));
  const places = s.mac?.places || [];
  const label = {
    'the app: the command, templates and docs': 'The app',
    'the global config': 'Global config',
    'named VM configs (one file per VM)': 'VM configs',
    'one folder per workspace: settings, never code': 'Workspaces',
  };
  const placeHref = (p) => {
    if (p.role === 'the global config' || p.reader === 'copy') return '#/global';
    if (p.role === 'named VM configs (one file per VM)') return '#/vms';
    return '#/doctor';
  };
  return html`<section class="tp-mac" key="mac">
    <header class="tp-head" onClick=${() => go('#/doctor')} title="Open Doctor">
      <span class="tp-badge mac">${I.mac}</span>
      <div class="tp-title"><h4>This Mac</h4><div class="small muted">${[macItem('macOS') && 'macOS ' + macItem('macOS'), macItem('arch')].filter(Boolean).join(' · ') || 'the host'}</div></div>
      <span class="tp-go">Doctor →</span>
    </header>
    <div class="tp-macgrid">
      ${places.map((p) => html`<a key=${p.path} class="tp-place" href=${placeHref(p)} title=${p.role}>
        <span class="tp-pi">${p.reader === 'copy' ? I.key : I.disk}</span>
        <span><span class="tp-pl">${label[p.role] || (p.reader === 'copy' ? 'Git key' : 'Console')}</span><code>${tilde(p.path, home)}</code></span></a>`)}
      <a class=${'tp-place tp-shares ' + (!state.vmsLoaded ? '' : allShares.some((x) => x.rating === 'home' || x.rating === 'workspace') ? 'bad' : allShares.length || hasExternal ? '' : 'ok')} href="#/vms" title="Inspect per-VM host shares">
        <span class="tp-pi">${I.shield}</span>
        <span><span class="tp-pl">What VMs see of your Mac</span>
          ${!state.vmsLoaded ? html`<span class="muted">${state.vmsError ? 'unavailable' : 'reading…'}</span>`
            : hasExternal ? html`<span class="muted">unknown (external runtime)</span>`
            : vmShares.length ? vmShares.map((v) => html`<code key=${v.name}>${v.name}: ${v.shares.map((x) => tilde(x.path, home) + (x.rating !== 'ok' ? ' — ' + (RATING[x.rating]?.[1] || x.rating) : '')).join(', ')}</code>`)
            : html`<strong>nothing</strong>`}</span></a>
    </div>
  </section>`;
}

function VMNode(v, s, home, fns) {
  const rec = v.rec;
  const st = v.kind === 'missing'
    ? 'unregistered'
    : (rec ? (rec.state === 'not-created' ? 'not created' : rec.state) : 'not created');
  // Security/isolation claims and workspace counts always come from unfiltered
  // v.allBoxes so filtering or hiding stopped workspaces can never flip a
  // shared-VM warning into a false green "only workspace" claim.
  const allBoxes = v.allBoxes || v.boxes;
  const run = allBoxes.filter((b) => b.state === 'running').length;
  const collapsed = !!s.collapsed[v.id];
  const validBoxes = allBoxes.filter((b) => b.state !== 'broken' && b.state !== 'refused');
  const others = v.kind !== 'orphan' && v.kind !== 'missing' && validBoxes.length > 1;
  const dockerBoxes = validBoxes.filter((b) => b.docker).map((b) => b.name);
  const shares = (rec && rec.shares) || [];
  const sizes = rec && rec.liveCpus
    ? [`${rec.liveCpus} CPU`, rec.liveMemory, rec.liveDisk && rec.liveDisk + ' disk'].filter(Boolean)
    : rec && rec.cfgCpus
      ? [`${rec.cfgCpus} CPU`, rec.cfgMemory && rec.cfgMemory + ' GB', rec.cfgDisk && rec.cfgDisk + ' GB disk'].filter(Boolean)
      : [];
  const href = (v.kind === 'orphan' || v.kind === 'missing') ? '#/doctor' : '#/vms/' + enc(v.name);
  const stTone = st === 'running' ? 'ok'
    : (st === 'refused' || st === 'broken' || v.kind === 'missing') ? 'bad'
      : (st === 'unknown' || v.kind === 'orphan') ? 'warn' : '';
  const hiddenCount = allBoxes.length - v.boxes.length;
  return html`<section key=${v.id} class=${'tp-vm ' + v.kind + ' ' + (st === 'running' ? 'up' : 'down')}>
    <header class="tp-head">
      <button class="tp-fold" type="button" aria-expanded=${!collapsed} aria-label=${(collapsed ? 'Expand ' : 'Collapse ') + v.title} onClick=${() => { s.collapsed[v.id] = !collapsed; }}>${collapsed ? '▸' : '▾'}</button>
      <span class=${'tp-badge ' + (v.kind === 'orphan' || v.kind === 'missing' ? 'warn' : 'vm')}>${I.vm}</span>
      <a class="tp-title" href=${href} title=${v.kind === 'orphan' || v.kind === 'missing' ? 'Open Doctor' : 'Open VM ' + v.name}>
        <h4><code>${v.title}</code>
          ${v.name === 'default' && v.kind !== 'orphan' && v.kind !== 'missing' ? html`<span class="pill acc">built-in</span>` : ''}
          <span class=${'pill ' + stTone}><span class="d"></span>${st}</span>
          ${rec && rec.docker ? html`<span class="pill warn">Docker allowed</span>` : ''}
          ${rec && rec.state === 'running' && rec.pending ? html`<span class=${'pill ' + (rec.pending === 'narrows' ? 'bad' : 'warn')}>${rec.pending === 'narrows' ? 'pending (narrows)' : rec.pending === 'widens' ? 'pending (widens)' : 'pending change'}</span>` : ''}
        </h4>
        <div class="small muted">${v.profile}${sizes.length ? ' · ' + sizes.join(' · ') : ''}${shares.length ? ' · Mac shares: ' + shares.map((x) => tilde(x.path, home)).join(', ') : ''}</div></a>
      <div class="tp-vmstat"><span class="tnum"><strong>${run}</strong>/${allBoxes.length}</span><span class="muted small">workspaces running</span></div>
    </header>
    ${v.kind === 'orphan' ? html`<p class="tp-note warn">Nothing claims this VM. It keeps a whole image store, and may hold the only copy of a workspace's code: Doctor says how to look inside before deleting it.</p>`
      : v.kind === 'missing' ? html`<p class="tp-note warn">No registered VM named <code>${v.name}</code> exists in <code>~/.vscbox/vms/</code>. Create it under <a href="#/vms">VMs</a> or change each workspace's <code>VSCBOX_VM</code> setting.</p>`
      : rec && rec.docker ? html`<p class="tp-note warn">Docker-in-box is allowed in VM <code>${v.name}</code> (<code>userns=0</code> across this VM kernel).${others ? ` ${validBoxes.length} workspaces share it` + (dockerBoxes.length ? ` (Docker-enabled: ${dockerBoxes.join(', ')})` : '') + '.' : ''}</p>`
      : others ? html`<p class="tp-note">These workspaces share VM <code>${v.name}</code>: a container escape from any of their boxes reaches the others (known gap 3). Create a named VM under <a href="#/vms">VMs</a> to isolate them.</p>`
      : v.kind === 'named' && validBoxes.length === 1 ? html`<p class="tp-note ok">Only workspace in VM <code>${v.name}</code>: an escape from this box reaches no other workspace.</p>` : ''}
    ${collapsed ? '' : html`<div class="tp-boxes">
      ${v.boxes.length ? v.boxes.map((w) => BoxNode(w, s, home, fns))
        : html`<div class="tp-none muted small">${hiddenCount > 0 ? `${hiddenCount} workspace${hiddenCount === 1 ? '' : 's'} hidden by filter.` : 'No workspace runs here.'}</div>`}</div>`}
  </section>`;
}

function BoxNode(w, s, home, fns) {
  const d = s.details[w.name];
  const busy = !!w.busy;
  const tone = busy ? 'busy' : w.state;
  const open = !!s.open[w.name];
  const port = (w.url || '').replace(/^https?:\/\//, '').replace(/\/$/, '');
  const pop = s.pop === 'egress:' + w.name;
  const stop = (e) => e.stopPropagation();
  const containers = w.state === 'running' && d ? d.containers : [];
  // The name has the first line to itself: the address and Copy password used
  // to share it, and crowded the name off the card. They go on the next line,
  // together, since an Open link needs the password beside it (an editor you
  // cannot sign in to is a dead end); the button is a lock alone to fit.
  return html`<article key=${w.name} class=${'tp-box ' + tone + (open ? ' wide' : '')}
      onClick=${(e) => { if (!e.target.closest('a, button, input, .tp-pop, .tp-disk, .tp-pw')) go('#/w/' + enc(w.name)); }}>
    <div class="tp-boxhead">
      <span class=${'tp-led ' + tone}></span>
      <a class="tp-name" href=${'#/w/' + enc(w.name)}><code>${w.name}</code></a>
    </div>
    ${port ? html`<div class="tp-addr">${w.state === 'running'
        ? html`<a class="tp-port" href=${w.url} target="_blank" rel="noopener noreferrer" title="Open the editor">${port} ↗</a>
          <span class="tp-pw" onClick=${stop}><${CopyPassword} name=${w.name} icon=${true} /></span>`
        : html`<span class="tp-port muted">${port}</span>`}</div>` : ''}
    ${busy ? html`<div class="tp-busy small" title=${w.busy}><span class="tp-spin"></span>busy: <code>${w.busy.replace(/ \(pid.*$/, '')}</code></div>` : ''}
    ${w.detail ? html`<div class="small err-line tp-detail">${w.detail.length > 120 ? w.detail.slice(0, 120) + '…' : w.detail}</div>` : ''}
    <div class="tp-chips" onClick=${stop}>
      <button type="button" class=${'tp-chip ' + (w.egress === 'open' ? 'warn' : 'ok')} aria-expanded=${pop} onClick=${() => fns.popEgress(w)}>
        ${w.egress === 'open' ? I.globe : I.shield}${w.egress === 'open' ? 'egress open' : 'allowlist'}</button>
      ${w.docker ? html`<a class="tp-chip warn" href=${'#/w/' + enc(w.name) + '/settings'} title="A Docker daemon of its own, with reduced confinement">${I.layers}own Docker</a>` : ''}
      <a class="tp-chip" href=${'#/w/' + enc(w.name) + '/secrets'} title="Secrets">${I.key}${w.secrets || 0}</a>
      ${pop ? EgressPop(w, s) : ''}
    </div>
    ${containers.length ? html`<div class="tp-ctrs">${containers.map((c) => { const x = d.stats.find((y) => y.service === c.service);
        const pct = x && Number(x.memLimit) ? Math.min(100, (Number(x.mem) / Number(x.memLimit)) * 100) : 0;
        return html`<div key=${c.service} class="tp-ctr" title=${c.service + ': ' + c.state + (c.health ? ', ' + c.health : '') + (x ? ` · ${x.cpu}% CPU · ${human(x.mem)} of ${human(x.memLimit)}` : '')}>
          <span class=${'tp-dot ' + (c.state === 'running' ? (c.health === 'unhealthy' ? 'bad' : 'ok') : c.state === 'exited' ? '' : 'warn')}></span>
          <span class="tp-svc">${c.service}</span>
          <span class="tp-bar"><span style=${'width:' + pct.toFixed(1) + '%'}></span></span>
          <span class="tp-mem tnum muted">${x ? human(x.mem) : ''}</span></div>`; })}</div>`
      : w.state === 'running' ? html`<div class="tp-ctrs muted small">Reading containers…</div>` : ''}
    <button type="button" class="tp-diskbtn" aria-expanded=${open} onClick=${() => fns.toggleDisk(w.name)}>${I.disk}<span>${open ? 'Hide where it lives' : 'Where it lives'}</span><span class="tp-caret">${open ? '▴' : '▾'}</span></button>
    ${open ? DiskMap(w, s, home) : ''}
  </article>`;
}

function EgressPop(w, s) {
  const a = s.allow[w.name];
  const net = '#/w/' + enc(w.name) + '/network';
  return html`<div class="tp-pop" role="dialog" aria-label=${'Egress for ' + w.name}>
    ${w.egress === 'open' ? html`<strong class="warn-ink">Egress is open</strong>
        <p>The box can connect to any host on the internet. The allowlist is not in force, and proxy secrets are refused.</p>
        <a class="btn sm" href=${'#/w/' + enc(w.name) + '/settings'}>Settings →</a>`
      : !a ? html`<p class="muted">Reading egress.allow…</p>`
      : a.error ? html`<p class="err-line">${a.error.message}</p>`
      : html`<strong>Through the egress proxy</strong>
        <p class="muted small">Only these hosts; everything else is refused.</p>
        <div class="tp-hosts">${a.hosts.slice(0, 12).map((h) => html`<code key=${h} title=${isIP(h) ? 'private IP' : null}>${h}</code>`)}
          ${a.hosts.length > 12 ? html`<span class="muted small">and ${a.hosts.length - 12} more</span>` : ''}
          ${!a.hosts.length ? html`<span class="muted small">egress.allow lists no host</span>` : ''}</div>
        ${a.fromStanzas.length ? html`<p class="muted small">Plus ${a.fromStanzas.map((z) => `${z.n} from ${z.title}`).join(', ')}, from the Dockerfile.</p>` : ''}
        <a class="btn sm" href=${net}>Network →</a>`}
  </div>`;
}

// Where a box lives, in three lanes: your Mac, the VM, the box. Each mount is
// one row across them; then the files on the Mac, with what reads each.
function DiskMap(w, s, home) {
  const d = s.where[w.name]; const err = s.whereError[w.name];
  if (err) return html`<div class="tp-disk">${errorBanner(err)}</div>`;
  if (!d) return html`<div class="tp-disk"><p class="muted small">Running vscbox where…</p></div>`;
  const vmName = d.vm ? 'VM ' + d.vm : 'the VM';
  const vol = (k) => d.volumes.find((x) => x.key === k)?.name || k;
  const VOLROLE = { work: 'your code — no path on your Mac holds it', home: 'the box\'s home: settings, extensions, history', 'ssh-keys': 'the git key and ~/.ssh', trust: 'the egress CA, for the box to trust', 'docker-lib': 'the box\'s own Docker images and containers' };
  const order = (m) => (m.service === 'editor' ? 0 : ['box-init', 'egress', 'ingress'].includes(m.service) ? 2 : 1);
  // One row per thing mounted, with every place it is mounted: the ssh-keys
  // volume is the editor's ~/.ssh and box-init's /target, one volume.
  const rows = new Map();
  for (const m of [...d.mounts].sort((a, b) => order(a) - order(b) || a.service.localeCompare(b.service))) {
    const k = m.type === 'tmpfs' ? 'tmpfs:' + m.service + m.target : m.type + ':' + m.source;
    if (!rows.has(k)) rows.set(k, { type: m.type, source: m.source, ro: true, at: [] });
    const r = rows.get(k); r.at.push(m); if (m.mode !== 'ro') r.ro = false;
  }
  const mounts = [...rows.values()];
  const files = d.places.filter((p) => !p.path.endsWith('/' + w.name) || p.kind !== 'dir');
  const folder = d.places.find((p) => p.kind === 'dir' && p.path.endsWith('/' + w.name));
  return html`<div class="tp-disk">
    <p class="small muted tp-from">From the workspace's compose files, as <code>vscbox where ${w.name}</code> reads them: what its box mounts when it runs.</p>
    <div class="tp-lanes"><div class="tp-lane mac">${I.mac}Your Mac</div><span></span><div class="tp-lane vm">${I.vm}${vmName}</div><span></span><div class="tp-lane box">${I.box}In the box</div></div>
    ${mounts.map((m, i) => html`<div class="tp-row" key=${i}>
      <div class=${'tp-cell mac' + (m.type === 'bind' ? '' : ' nil')}>${m.type === 'bind' ? html`<code title=${m.source}>${tilde(m.source, home)}</code><span class=${'pill ' + (m.ro ? '' : 'warn')}>${m.ro ? 'read-only' : 'read-write'}</span>` : html`<span class="tp-nil">not on your Mac</span>`}</div>
      <span class="tp-arrow">${m.type === 'bind' ? '→' : ''}</span>
      <div class="tp-cell vm">${m.type === 'volume' ? html`<code>${vol(m.source)}</code><span class="small muted">${VOLROLE[m.source] || 'a Docker volume'}</span>`
        : m.type === 'bind' ? html`<span class="small muted">shared into the VM</span>` : html`<span class="small muted">${m.type === 'tmpfs' ? 'memory only' : m.type}</span>`}</div>
      <span class="tp-arrow">→</span>
      <div class="tp-cell box">${m.at.map((a) => html`<div key=${a.service + a.target} class="tp-at"><code>${a.target}</code><span class="small muted">${a.service}${a.mode === 'ro' ? ' · read-only' : ''}</span></div>`)}</div>
    </div>`)}
    ${!mounts.length ? html`<p class="muted small">No mounts to show.</p>` : ''}
    ${d.notes.map((n) => html`<p key=${n} class="tp-note">${n}</p>`)}

    <div class="tp-files">
      <h5>On your Mac${folder ? html` — <code>${tilde(folder.path, home)}</code>` : ''}</h5>
      ${files.map((p) => { const href = fileHref(w.name, p.path); const r = READER[p.reader] || [p.reader, ''];
        const label = p.path.startsWith(folder ? folder.path + '/' : '\0') ? p.path.slice(folder.path.length + 1) + (p.kind === 'dir' ? '/' : '') : tilde(p.path, home);
        return html`<div key=${p.path} class="tp-file">
          ${href ? html`<a href=${href}><code>${label}</code></a>` : html`<code>${label}</code>`}
          <span class=${'tp-reader ' + p.reader} title=${r[1]}>${r[0]}</span><span class="small muted">${p.role}</span></div>`; })}
      <p class="small muted tp-key">${Object.entries(READER).map(([k, [n, t]]) => html`<span key=${k}><span class=${'tp-reader ' + k}>${n}</span> ${t}. </span>`)}</p>
    </div>

    ${d.secrets.length ? html`<div class="tp-files"><h5>Secrets <span class="muted small">— names only</span></h5>
      <div class="tp-secrets">${d.secrets.map((x) => html`<span key=${x.key} class=${'tp-secret ' + x.mode}><code>${x.key}</code>
        <span class="small">${x.mode === 'proxy' ? 'the box holds a placeholder; the proxy adds the value' : 'the real value is in the box\'s environment'}</span></span>`)}</div></div>` : ''}

    <div class="tp-files"><h5>What ${d.profile === 'external' ? 'the external runtime' : vmName} sees of your Mac</h5>
      ${d.profile === 'external'
        ? html`<p class="small"><span class="pill warn">unknown</span> <span class="muted">Managed outside vscbox; vscbox cannot see what this runtime shares of your Mac.</span></p>`
        : d.shares.length ? d.shares.map((x) => html`<div key=${x.path} class="tp-file"><code>${tilde(x.path, home)}</code>
          <span class=${'pill ' + (RATING[x.rating] || ['', ''])[0]}>${(RATING[x.rating] || ['', x.rating])[1]}</span></div>`)
          : html`<p class="small"><span class="pill ok">nothing</span> <span class="muted">No path on your Mac is shared with it.</span></p>`}</div>
  </div>`;
}
