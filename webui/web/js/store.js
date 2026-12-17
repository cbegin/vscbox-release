// What the page shows of the server's state. It holds nothing the server does
// not have: the workspace list arrives on /events and is replaced whole each
// time; everything else is fetched by the view that shows it. A reload
// rebuilds it all.
import { reactive } from './vue.js';
import { api, stream } from './api.js';

export const state = reactive({
  workspaces: [],
  vms: [],
  loaded: false,
  vmsLoaded: false,
  vmsError: null,
  connected: false,
  error: '',
  jobList: [],
  approvals: [],
  vault: {
    loaded: false,
    initialized: false,
    unlocked: false,
    vaultId: '',
    iterations: 0,
    unlockedAt: '',
    strayPlaintext: [],
    error: '',
  },
});

export function setVault(v) {
  const x = v || {};
  state.vault.initialized = !!x.initialized;
  state.vault.unlocked = !!x.unlocked;
  state.vault.vaultId = x.vaultId || '';
  state.vault.iterations = Number(x.iterations) || 0;
  state.vault.unlockedAt = (x.unlockedAt && !String(x.unlockedAt).startsWith('0001')) ? x.unlockedAt : '';
  state.vault.strayPlaintext = Array.isArray(x.strayPlaintext) ? x.strayPlaintext : [];
  state.vault.error = x.error || '';
  state.vault.loaded = true;
}

export async function refreshVault() {
  try {
    const v = await api('GET', '/vault/state');
    if (v) setVault(v);
  } catch { /* swallow network/401 errors; events stream updates once connected */ }
}

export function setApprovals(list) {
  state.approvals = Array.isArray(list) ? list : [];
}

export async function refreshApprovals() {
  try {
    const list = await api('GET', '/agent/requests');
    if (Array.isArray(list)) setApprovals(list);
  } catch { /* swallow network/401 errors; events stream updates once connected */ }
}

export function setVMs(list) {
  state.vms = Array.isArray(list) ? list : [];
  state.vmsLoaded = true;
  state.vmsError = null;
}

export async function refreshVMs() {
  try {
    const list = await api('GET', '/vms');
    if (Array.isArray(list)) setVMs(list);
  } catch (e) {
    if (!e || e.status !== 401) state.vmsError = e;
  }
}

let stop = null;
let retry = null;
export function startEvents() {
  if (stop) return;
  clearTimeout(retry); retry = null;
  state.connected = true;
  stop = stream('/events', (ev) => {
    if (ev.type === 'workspaces') { state.workspaces = ev.workspaces; state.loaded = true; state.error = ''; }
    if (ev.type === 'vms') { setVMs(ev.vms); }
    if (ev.type === 'jobs') { state.jobList = ev.jobs; }
    if (ev.type === 'vault') { setVault(ev.vault); }
    if (ev.type === 'approvals') { setApprovals(ev.approvals); }
  }, (err) => {
    // A dropped stream affects only itself: reconnect after a pause.
    stop = null; state.connected = false;
    if (err) state.error = err.message;
    retry = setTimeout(startEvents, 3000);
  });
}
export function stopEvents() {
  clearTimeout(retry); retry = null;
  if (stop) { stop(); stop = null; }
  state.vms = [];
  state.vmsLoaded = false;
  state.vmsError = null;
  state.vault.loaded = false;
  state.vault.initialized = false;
  state.vault.unlocked = false;
  state.vault.vaultId = '';
  state.vault.iterations = 0;
  state.vault.unlockedAt = '';
  state.vault.strayPlaintext = [];
  state.vault.error = '';
  state.approvals = [];
}

export const byName = (name) => state.workspaces.find((w) => w.name === name);
export const vmByName = (name) => state.vms.find((v) => !v.orphan && v.name === name);
