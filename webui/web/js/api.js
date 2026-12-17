// The console's one way to the server. The session is a bearer token kept in
// sessionStorage — scoped to this origin, port included, and gone with the
// tab — and never a cookie: cookies ignore the port, so one set here would
// also be sent to anything served at localhost, a box's dev server included.
const KEY = 'vscbox-session';

export const session = {
  get: () => { try { return sessionStorage.getItem(KEY) || ''; } catch { return ''; } },
  set: (t) => { try { sessionStorage.setItem(KEY, t); } catch { /* private mode: this tab only */ } },
  clear: () => { try { sessionStorage.removeItem(KEY); } catch { /* nothing kept */ } },
};

// ApiError carries the CLI's class, so a view can say "busy" or "conflict"
// rather than "something went wrong".
export class ApiError extends Error {
  constructor(status, body) {
    const e = (body && body.error) || {};
    super(e.reason || `HTTP ${status}`);
    this.status = status;
    this.cls = e.class || 'failed';
    this.checks = e.checks || [];
  }
}

let onUnauthenticated = () => {};
export function whenSignedOut(fn) { onUnauthenticated = fn; }

export async function api(method, path, body) {
  const headers = { 'Accept': 'application/json' };
  const tok = session.get();
  if (tok) headers['Authorization'] = 'Bearer ' + tok;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch('/api/v1' + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'omit', cache: 'no-store', redirect: 'error',
  });
  let data = null;
  try { data = await res.json(); } catch { /* an empty body */ }
  if (res.status === 401) { session.clear(); onUnauthenticated(); }
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}

// stream reads a newline-delimited JSON response as it arrives, calling each
// for every object, until the server ends it or abort() is called. EventSource
// cannot send a bearer token, so streams are fetch bodies.
export function stream(path, each, onEnd) {
  const ctl = new AbortController();
  (async () => {
    try {
      const res = await fetch('/api/v1' + path, {
        headers: { 'Authorization': 'Bearer ' + session.get(), 'Accept': 'application/x-ndjson' },
        signal: ctl.signal, credentials: 'omit', cache: 'no-store',
      });
      if (res.status === 401) { session.clear(); onUnauthenticated(); return; }
      if (!res.ok) throw new ApiError(res.status, await res.json().catch(() => null));
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i); buf = buf.slice(i + 1);
          if (line.trim()) each(JSON.parse(line));
        }
      }
      onEnd && onEnd(null);
    } catch (e) {
      if (e.name !== 'AbortError') onEnd && onEnd(e);
    }
  })();
  return () => ctl.abort();
}
