// Workspace isolation report (`vscbox verify`), laid out as a responsive
// status board: full-tinted semantic tiles, adaptive widths so long sentences
// never truncate or hide behind popups, and a calm grey card for permanent
// known gaps that the user cannot change. Presentation only; every verdict
// comes straight from vscbox's porcelain records.
import { html, reactive, onMounted } from '../vue.js';
import { api } from '../api.js';
import { errorBanner } from './common.js';

const ORDER = ['compose', 'box', 'egress', 'secrets', 'mounts', 'network', 'vm'];

const TITLES = {
  compose: 'What compose reads on your Mac',
  box: 'The box, from inside and from the runtime',
  egress: 'Network egress',
  secrets: 'Secrets',
  mounts: 'Host paths in the containers',
  network: 'Networks and the loopback block',
  vm: 'What the VM shares',
  gaps: 'Known gaps — not checked here',
};

const I = {
  shieldOk: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8 3v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10v-6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>`,
  shieldWarn: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8 3v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10v-6z"/><path d="M12 8.5v4.5M12 16h.01"/></svg>`,
  shieldBad: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8 3v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10v-6z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/></svg>`,
  ok: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 13l4 4L19 7"/></svg>`,
  warn: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 8v5M12 16.5h.01"/><circle cx="12" cy="12" r="9.5"/></svg>`,
  bad: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10.3 3.6L2.4 17.5A1.8 1.8 0 0 0 4 20.2h16a1.8 1.8 0 0 0 1.6-2.7L13.7 3.6a1.8 1.8 0 0 0-3.4 0z"/><path d="M12 9.5v4M12 16.5h.01"/></svg>`,
  skip: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 12h12"/></svg>`,
  info: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M12 11v5M12 7.5h.01"/></svg>`,
  compose: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M1.5 19.5h21"/></svg>`,
  box: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8.5 4.75v9.5L12 21.5l-8.5-4.75v-9.5z"/><path d="M3.5 7.25L12 12l8.5-4.75M12 12v9.5"/></svg>`,
  egress: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5c2.8 3 2.8 16 0 19M12 2.5c-2.8 3-2.8 16 0 19"/></svg>`,
  secrets: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="8" cy="15" r="4.5"/><path d="M11.5 11.5L20 3M16.5 6.5l3 3"/></svg>`,
  mounts: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg>`,
  network: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.5l8 3v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10v-6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>`,
  vm: () => html`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="7" rx="1.5"/><rect x="3" y="14" width="18" height="7" rx="1.5"/><path d="M7 6.5h.01M7 17.5h.01"/></svg>`,
};

function bucketOf(st) {
  if (st === 'LEAK' || st === 'BROKEN') return 'fail';
  if (st === 'warn') return 'warn';
  if (st === 'ok') return 'ok';
  return 'skip';
}

const PRIORITY = { fail: 0, warn: 1, ok: 2, skip: 3 };

// Split a check into optional monospace subject (service or secret key from
// compose/CLI column padding) and an optional bold lead + detail on ": " or
// "; ", keeping every word of vscbox's text intact.
function parseCheck(c) {
  let svc = c.service || '';
  let text = (c.text || '').trim();
  if (!svc) {
    const m = /^([A-Za-z0-9._-]+)\s{2,}(.+)$/.exec(text);
    if (m) {
      svc = m[1];
      text = m[2].trim();
    }
  }
  let lead = '';
  let rest = text;
  const ci = text.indexOf(': ');
  if (ci > 0 && ci <= 42 && !text.slice(0, ci).includes('://')) {
    lead = text.slice(0, ci);
    rest = text.slice(ci + 2);
  } else if (text.length > 68) {
    const si = text.indexOf('; ');
    if (si > 0 && si <= 46) {
      lead = text.slice(0, si);
      rest = text.slice(si + 2);
    }
  }
  return { svc, lead, rest, len: text.length };
}

// Adaptive column span: failures span the full row, warnings and long checks
// span two columns on wide screens (and fall back to 1 column in narrow cards
// via container queries), while crisp assertions stay compact 1-column tiles.
function spanClass(bucket, len) {
  if (bucket === 'fail') return 'full';
  if (bucket === 'warn') return len > 150 ? 'full' : 'wide';
  if (len > 165) return 'full';
  if (len > 68) return 'wide';
  return '';
}

// Known gaps are neutral grey unless they name a user-configurable setting
// (e.g. VSCBOX_DOCKER / VSCBOX_VM_DOCKER) that the user can actually change.
function gapIsActionable(c) {
  const t = c.text || '';
  return t.includes('VSCBOX_DOCKER') || t.includes('VSCBOX_VM_DOCKER');
}

function sectionRollup(items) {
  let fail = 0, warn = 0, ok = 0, skip = 0;
  for (const c of items) {
    const b = bucketOf(c.status);
    if (b === 'fail') fail++;
    else if (b === 'warn') warn++;
    else if (b === 'ok') ok++;
    else skip++;
  }
  if (fail > 0) return { tone: 'bad', label: `${fail} failed` + (ok ? ` · ${ok} ok` : '') };
  if (warn > 0) return { tone: 'warn', label: `${warn} warn` + (ok ? ` · ${ok} ok` : '') };
  if (ok > 0 && skip === 0) return { tone: 'ok', label: `${ok}/${ok} ok` };
  if (ok > 0) return { tone: 'ok', label: `${ok} ok · ${skip} skipped` };
  return { tone: '', label: `${skip} skipped` };
}

function renderTile(c, idx) {
  const bucket = bucketOf(c.status);
  const p = parseCheck(c);
  const span = spanClass(bucket, p.len);
  const icon = (bucket === 'fail' ? I.bad : bucket === 'warn' ? I.warn : bucket === 'ok' ? I.ok : I.skip)();
  const badge = bucket === 'fail' ? c.status : bucket === 'warn' ? 'warn' : bucket === 'ok' ? 'ok' : 'skip';
  return html`<article key=${idx} class=${'vf-tile ' + bucket + (span ? ' ' + span : '')}>
    <div class="vf-top">
      <span class=${'vf-mark ' + bucket}>${icon}<span>${badge}</span></span>
      ${p.svc ? html`<code class="vf-svc">${p.svc}</code>` : ''}
    </div>
    <div class="vf-body">
      ${p.lead ? html`<strong class="vf-lead">${p.lead}</strong><span class="vf-detail">${p.rest}</span>` : html`<span class="vf-plain">${p.rest}</span>`}
    </div>
  </article>`;
}

export const VerifyTab = {
  props: ['name', 'detail'],
  setup(props) {
    const s = reactive({ result: props.detail?.verify || null, running: false, error: null, filter: 'all' });
    onMounted(async () => {
      try {
        const d = await api('GET', '/workspaces/' + encodeURIComponent(props.name));
        s.result = d.verify || null;
      } catch (e) {
        s.error = e;
      }
    });
    async function run() {
      s.running = true;
      s.error = null;
      try {
        s.result = await api('POST', '/workspaces/' + encodeURIComponent(props.name) + '/verify', {});
        s.filter = 'all';
      } catch (e) {
        s.error = e;
      } finally {
        s.running = false;
      }
    }

    return () => {
      const res = s.result;
      const all = res?.checks || [];
      const live = all.filter((c) => c.section !== 'gaps');
      const gaps = all.filter((c) => c.section === 'gaps');

      const counts = { ok: 0, warn: 0, fail: 0, skip: 0 };
      for (const c of live) counts[bucketOf(c.status)]++;
      const total = live.length;

      // Keep active filter valid if a re-run cleared a bucket.
      const active = (s.filter === 'all' || (s.filter === 'gaps' ? gaps.length > 0 : counts[s.filter] > 0)) ? s.filter : 'all';

      const extraSecs = [...new Set(live.map((c) => c.section))].filter((sec) => !ORDER.includes(sec));
      const secList = [...ORDER, ...extraSecs].filter((sec) => live.some((c) => c.section === sec));

      const heroTone = !res ? '' : res.code !== 0 || counts.fail > 0 ? 'bad' : counts.warn > 0 ? 'warn' : 'ok';
      const heroIcon = (heroTone === 'bad' ? I.shieldBad : heroTone === 'warn' ? I.shieldWarn : I.shieldOk)();
      const heroTitle = !res ? 'No verification run yet'
        : res.code !== 0 || counts.fail > 0 ? 'Verification failed'
          : counts.warn > 0 ? `Checks passed with ${counts.warn} warning${counts.warn === 1 ? '' : 's'}`
            : 'All isolation checks passed';

      const chips = [
        ['all', `All`, total, ''],
        ['fail', `Failed`, counts.fail, 'bad'],
        ['warn', `Warnings`, counts.warn, 'warn'],
        ['ok', `Passed`, counts.ok, 'ok'],
        ['skip', `Skipped`, counts.skip, 'skip'],
      ].filter(([id, , n]) => id === 'all' || n > 0);
      if (gaps.length > 0) chips.push(['gaps', gaps.length === 1 ? 'Known gap' : 'Known gaps', gaps.length, 'gap']);

      return html`<div class="vf-page">
        <section class=${'vf-hero ' + heroTone + (s.running ? ' running' : '')}>
          <div class="vf-hero-main">
            <span class=${'vf-shield ' + heroTone}>${heroIcon}</span>
            <div class="vf-hero-copy">
              <h4>${heroTitle}</h4>
              <div class="small muted">
                ${res
                  ? html`Last run ${new Date(res.at).toLocaleString()} · ${total} check${total === 1 ? '' : 's'} across ${secList.length} area${secList.length === 1 ? '' : 's'}${gaps.length ? ` · ${gaps.length} standing gap${gaps.length === 1 ? '' : 's'}` : ''}`
                  : 'Runs in-box probes and inspects the runtime mounts, networks, secrets, and VM boundary.'}
              </div>
            </div>
            <button class="btn primary vf-run" type="button" disabled=${s.running} onClick=${run}>
              ${s.running ? html`<span class="vf-spin" aria-hidden="true"></span>Running vscbox verify…` : (res ? 'Run verify again' : 'Run verify')}
            </button>
          </div>
          ${res && res.code !== 0 && res.reason ? html`<p class="vf-reason">${res.reason}</p>` : ''}
          ${res && total > 0 ? html`<div class="vf-filters" role="group" aria-label="Filter verification checks">
            ${chips.map(([id, label, n, tone]) => html`<button key=${id} type="button"
                class=${'vf-chip ' + tone + (active === id ? ' on' : '')}
                aria-pressed=${active === id}
                onClick=${() => { s.filter = id; }}>
              <span>${label}</span><span class="vf-cnt tnum">${n}</span>
            </button>`)}
          </div>` : ''}
          ${res && total > 0 ? html`<div class="vf-meter" aria-hidden="true">
            ${counts.ok ? html`<span class="ok" style=${{ flexGrow: counts.ok }}></span>` : ''}
            ${counts.warn ? html`<span class="warn" style=${{ flexGrow: counts.warn }}></span>` : ''}
            ${counts.fail ? html`<span class="bad" style=${{ flexGrow: counts.fail }}></span>` : ''}
            ${counts.skip ? html`<span class="skip" style=${{ flexGrow: counts.skip }}></span>` : ''}
          </div>` : ''}
        </section>

        ${errorBanner(s.error)}

        ${res && active !== 'gaps' ? secList.map((sec) => {
          const allInSec = live.filter((c) => c.section === sec);
          const filtered = active === 'all' ? allInSec : allInSec.filter((c) => bucketOf(c.status) === active);
          if (!filtered.length) return '';
          const ordered = [...filtered].sort((a, b) => PRIORITY[bucketOf(a.status)] - PRIORITY[bucketOf(b.status)]);
          const roll = sectionRollup(allInSec);
          return html`<section class="vf-sec" key=${sec}>
            <header class="vf-sec-h">
              <span class="vf-sec-ic">${(I[sec] || I.box)()}</span>
              <h4>${TITLES[sec] || sec}</h4>
              <span class=${'pill vf-roll ' + roll.tone}>${roll.label}</span>
            </header>
            <div class="vf-grid">${ordered.map((c, i) => renderTile(c, i))}</div>
          </section>`;
        }) : ''}

        ${res && gaps.length > 0 && (active === 'all' || active === 'gaps') ? html`<section class="vf-gaps" key="gaps">
          <header class="vf-gaps-h">
            <span class="vf-sec-ic">${I.info()}</span>
            <h4>${TITLES.gaps}</h4>
            <span class="muted small vf-gaps-note">Standing boundary notes · see <code>README.md</code></span>
          </header>
          <div class="vf-gaps-list">
            ${gaps.map((c, i) => {
              const actionable = gapIsActionable(c);
              return html`<div key=${i} class=${'vf-gap' + (actionable ? ' actionable' : '')}>
                <span class="vf-gap-ic">${(actionable ? I.warn : I.info)()}</span>
                <span>${c.text}</span>
              </div>`;
            })}
          </div>
        </section>` : ''}
      </div>`;
    };
  },
};
