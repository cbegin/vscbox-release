// Package httpsec is what every request meets before any route: the Host
// check, the Origin check on anything that changes state, the size limit, and
// the headers on every response.
package httpsec

import (
	"fmt"
	"net/http"
)

// MaxBody: nothing the console accepts is larger than a Dockerfile or a
// compose file.
const MaxBody = 1 << 20

// CSP is the page's main defence against script injection. `script-src
// 'self'` with nothing added: Vue's runtime-only build and htm need no
// 'unsafe-eval'.
const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
	"img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// Headers is set on every response, the static files and every refusal
// included.
func Headers(h http.Header) {
	h.Set("Content-Security-Policy", CSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
}

// Guard wraps the whole server.
//   - Host must be exactly localhost:<port>. That defeats DNS rebinding, and a
//     request for 127.0.0.1 or [::1] is refused too: the passkey is bound to
//     `localhost`, and the page must never be same-site with a box, which is
//     served at 127.0.0.1.
//   - Anything but GET and HEAD must carry Origin exactly
//     http://localhost:<port>. Redundant with the bearer token against a
//     browser, and kept because it is cheap.
//   - Bodies are limited to MaxBody.
func Guard(port int, next http.Handler) http.Handler {
	host := fmt.Sprintf("localhost:%d", port)
	origin := "http://" + host
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Headers(w.Header())
		if r.Host != host {
			http.Error(w, "wrong host: this console answers only at "+origin, http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("Origin") != origin {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		next.ServeHTTP(w, r)
	})
}
