// The console's screens, by route. The route is the URL's fragment, so a
// reload lands where it was.
import { html } from '../vue.js';
import { state } from '../store.js';
import { dotColor } from './common.js';
import { Workspaces } from './workspaces.js';
import { Workspace } from './workspace.js';
import { VMs, VMPage } from './vms.js';
import { Doctor } from './doctor.js';
import { Dashboard } from './dashboard.js';
import { extraRoutes, extraMacNav } from './routes.js';
import { JobList, JobView } from './jobs.js';

const dec = (x) => { try { return decodeURIComponent(x); } catch { return x; } };

export function routes(route) {
  const m = route.match(/^#\/w\/([^/]+)(?:\/([a-z]+))?$/);
  const current = m ? dec(m[1]) : '';
  const vmMatch = route.match(/^#\/vms\/([^/]+)(?:\/([a-z]+))?$/);
  const currentVM = vmMatch ? dec(vmMatch[1]) : '';
  // The dashboard first, and where the console opens: it is the whole
  // picture, and every other screen is a part of it.
  const home = route === '#/' || route === '';
  const nav = html`<nav><a href="#/" class=${'side-top ' + (home ? 'on' : '')}>Dashboard</a></nav>
    <div class="side-label">Workspaces</div>
    <nav><a href="#/workspaces" class=${route === '#/workspaces' ? 'on' : ''}>All workspaces</a>
      ${state.workspaces.map((w) => html`<a key=${w.name} href=${'#/w/' + encodeURIComponent(w.name)} class=${current === w.name ? 'on' : ''}>
        <span>${w.name}</span><span class="dot" style=${'background:' + dotColor(w.state)}></span></a>`)}</nav>
    <div class="side-label">VMs</div>
    <nav><a href="#/vms" class=${route === '#/vms' ? 'on' : ''}>All VMs</a>
      ${state.vms.filter((v) => !v.orphan).map((v) => html`<a key=${v.name} href=${'#/vms/' + encodeURIComponent(v.name)} class=${currentVM === v.name ? 'on' : ''}>
        <span>${v.name}</span><span class="dot" style=${'background:' + dotColor(v.state)}></span></a>`)}</nav>
    <div class="side-label">This Mac</div>
    <nav>${extraMacNav.map(([href, label]) => html`<a key=${href} href=${href} class=${route === href ? 'on' : ''}>${label}</a>`)}
      <a href="#/jobs" class=${route.startsWith('#/jobs') ? 'on' : ''}><span>Jobs</span>${(state.jobList || []).some((j) => !j.done) ? html`<span class="dot" style="background:var(--accent)"></span>` : ''}</a>
      <a href="#/doctor" class=${route === '#/doctor' ? 'on' : ''}>Doctor</a></nav>`;
  let main;
  if (m) main = html`<${Workspace} name=${current} tab=${m[2] || 'overview'} key=${current} />`;
  else if (vmMatch) main = html`<${VMPage} name=${currentVM} tab=${vmMatch[2] || 'overview'} key=${'vm:' + currentVM} />`;
  else if (route === '#/vms') main = html`<${VMs} />`;
  else if (route === '#/doctor') main = html`<${Doctor} />`;
  else if (route === '#/jobs') main = html`<${JobList} />`;
  else if (route.startsWith('#/jobs/')) main = html`<${JobView} id=${route.slice(7)} key=${route} />`;
  else if (extraRoutes[route]) main = html`<${extraRoutes[route]} />`;
  else if (route === '#/workspaces') main = html`<${Workspaces} />`;
  else main = html`<${Dashboard} />`;
  return { nav, main };
}
