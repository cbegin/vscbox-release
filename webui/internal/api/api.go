// Package api maps HTTP requests to vscbox commands and to the auth manager.
// It holds no business logic beyond that mapping: every check a workspace
// needs is made by vscbox, and every credential check by package auth.
//
// Routes are a table, so a test can walk it: every route not marked Public
// must answer 401 without a session, and the public ones are a fixed list.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/cbegin/vscbox/webui/internal/agent"
	"github.com/cbegin/vscbox/webui/internal/auth"
	"github.com/cbegin/vscbox/webui/internal/cli"
	"github.com/cbegin/vscbox/webui/internal/httpsec"
	"github.com/cbegin/vscbox/webui/internal/store"
	"github.com/cbegin/vscbox/webui/internal/uivault"
)

// Server is the console's HTTP side.
type Server struct {
	Port   int
	Auth   *auth.Manager
	CLI    cli.Runner
	Static fs.FS // the page, embedded
	Log    *log.Logger
	Store  *store.Store
	Jobs   *cli.Jobs
	Vault  *uivault.Holder
	Agent  *agent.Manager
}

// Start binds session-expiry cleanup to the vault key holder and console agent
// and launches the background session sweeper until ctx is cancelled. Both main
// and the test suites call this single entry point so session-to-vault wiring
// is always exercised through production code.
func (s *Server) Start(ctx context.Context, sweepInterval time.Duration) {
	if s.Vault != nil && s.Agent != nil {
		s.Vault.OnLock = func() {
			s.Agent.CancelAll("locked", "console vault locked")
			s.Agent.Notify()
		}
	}
	if s.Auth == nil {
		return
	}
	if s.Vault != nil || s.Agent != nil {
		s.Auth.OnEmpty = func() {
			if s.Vault != nil {
				s.Vault.Lock()
			}
			if s.Agent != nil {
				s.Agent.CancelAll("locked", "console session ended")
				s.Agent.Notify()
			}
		}
	}
	if s.Agent != nil && ctx != nil {
		go func() {
			<-ctx.Done()
			s.Agent.CancelAll("shutdown", "console is shutting down")
		}()
	}
	s.Auth.StartSweeper(ctx, sweepInterval)
}

// Route is one API endpoint.
type Route struct {
	Method  string
	Pattern string // net/http pattern, without the method
	Public  bool   // answers without a session: only the sign-in ceremony
	Handle  func(s *Server, w http.ResponseWriter, r *http.Request)
}

// Routes is the whole API. Adding a route here is the only way to add one.
func (s *Server) Routes() []Route {
	r := append(authRoutes(), readRoutes()...)
	r = append(r, vmRoutes()...)
	r = append(r, lifecycleRoutes()...)
	r = append(r, settingsRoutes()...)
	r = append(r, editorRoutes()...)
	r = append(r, credRoutes()...)
	r = append(r, vaultRoutes()...)
	return append(r, agentRoutes()...)
}

// Handler is everything: the Guard, the routes, the page.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.Routes() {
		rt := rt
		h := func(w http.ResponseWriter, r *http.Request) {
			if !rt.Public {
				if err := s.Auth.Check(bearer(r)); err != nil {
					writeErr(w, http.StatusUnauthorized, "unauthenticated", err.Error(), nil)
					return
				}
			}
			rt.Handle(s, w, r)
		}
		mux.HandleFunc(rt.Method+" "+rt.Pattern, h)
	}
	// The page and its files. They hold nothing: no data is in them, and
	// everything they show comes from the API, behind a session.
	static := http.FileServer(http.FS(s.Static))
	mux.Handle("GET /static/", http.StripPrefix("/static/", static))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		b, err := fs.ReadFile(s.Static, "index.html")
		if err != nil {
			http.Error(w, "the page is missing from this build", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})
	// Anything else under /api is a 404 in the API's own shape.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "notfound", "no such endpoint", nil)
	})
	return httpsec.Guard(s.Port, s.logged(mux))
}

// logged writes method, path and status to the terminal: never a body, a
// header value or a token.
func (s *Server) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, status: 200}
		start := time.Now()
		next.ServeHTTP(sw, r)
		if s.Log != nil && !strings.HasPrefix(r.URL.Path, "/static/") {
			s.Log.Printf("%s %s %d %s", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(h, "Bearer ")
}

// --------------------------------------------------------------- JSON ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Check is one `check` record, as the error shape carries it.
type Check struct {
	Section string `json:"section"`
	Status  string `json:"status"`
	Service string `json:"service,omitempty"`
	Text    string `json:"text"`
	Line    string `json:"line,omitempty"`
}

type apiError struct {
	Class  string  `json:"class"`
	Code   int     `json:"code,omitempty"`
	Reason string  `json:"reason"`
	Checks []Check `json:"checks,omitempty"`
}

func writeErr(w http.ResponseWriter, status int, class, reason string, checks []Check) {
	writeJSON(w, status, map[string]apiError{"error": {Class: class, Reason: reason, Checks: checks}})
}

// classStatus maps each CLI failure class to its HTTP status.
func classStatus(class string) int {
	switch class {
	case "usage":
		return http.StatusBadRequest
	case "refused", "cancelled":
		return http.StatusUnprocessableEntity
	case "busy", "locked":
		return http.StatusLocked
	case "conflict":
		return http.StatusConflict
	case "notfound":
		return http.StatusNotFound
	default:
		return http.StatusBadGateway
	}
}

// writeCmdErr reports a vscbox command that did not succeed.
func writeCmdErr(w http.ResponseWriter, res cli.Result, err error) {
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed", err.Error(), nil)
		return
	}
	body := apiError{Class: res.Class, Code: res.Code, Reason: res.Reason, Checks: checksOf(res)}
	writeJSON(w, classStatus(res.Class), map[string]apiError{"error": body})
}

func checksOf(res cli.Result) []Check {
	var out []Check
	for _, r := range res.Of("check") {
		c := Check{}
		f := append(r.Fields, "", "", "", "", "")
		c.Section, c.Status, c.Service, c.Text, c.Line = f[0], f[1], dash(f[2]), f[3], dash(f[4])
		out = append(out, c)
	}
	return out
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// readJSON decodes a body, refusing unknown fields: a typo in a field name
// must not silently mean "not given".
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "usage", "the request body is not what this endpoint takes: "+err.Error(), nil)
		return false
	}
	return true
}

// --------------------------------------------------------- auth routes ----

func authRoutes() []Route {
	return []Route{
		{"GET", "/api/v1/auth/state", true, (*Server).authState},
		{"POST", "/api/v1/auth/enrol/challenge", true, (*Server).enrolChallenge},
		{"POST", "/api/v1/auth/enrol", true, (*Server).enrol},
		{"POST", "/api/v1/auth/login/challenge", true, (*Server).loginChallenge},
		{"POST", "/api/v1/auth/login", true, (*Server).login},
		{"POST", "/api/v1/auth/logout", false, (*Server).logout},
		{"GET", "/api/v1/auth/session", false, (*Server).sessionInfo},
		{"GET", "/api/v1/auth/passkeys", false, (*Server).passkeys},
		{"POST", "/api/v1/auth/passkeys/challenge", false, (*Server).registerChallenge},
		{"POST", "/api/v1/auth/passkeys", false, (*Server).register},
		{"DELETE", "/api/v1/auth/passkeys/{id}", false, (*Server).revoke},
	}
}

func (s *Server) authState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]bool{"enrolled": s.Auth.Enrolled(), "enrolOpen": s.Auth.EnrolOpen()})
}

func authErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrRateLimited):
		writeErr(w, http.StatusTooManyRequests, "refused", err.Error(), nil)
	case errors.Is(err, auth.ErrUnauthenticated):
		writeErr(w, http.StatusUnauthorized, "unauthenticated", err.Error(), nil)
	case errors.Is(err, auth.ErrUnknownPasskey):
		writeErr(w, http.StatusNotFound, "notfound", err.Error(), nil)
	default:
		writeErr(w, http.StatusForbidden, "refused", err.Error(), nil)
	}
}

func (s *Server) enrolChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ch, err := s.Auth.EnrolChallenge(req.Token)
	if err != nil {
		authErr(w, err)
		return
	}
	writeJSON(w, 200, ch)
}

type registration struct {
	Token       string `json:"token,omitempty"`
	ChallengeID string `json:"challengeId"`
	Name        string `json:"name,omitempty"`
	auth.Registration
}

func (s *Server) enrol(w http.ResponseWriter, r *http.Request) {
	var req registration
	if !readJSON(w, r, &req) {
		return
	}
	sess, err := s.Auth.Enrol(req.Token, req.ChallengeID, req.Name, req.Registration)
	if err != nil {
		authErr(w, err)
		return
	}
	s.sessionOut(w, sess)
}

func (s *Server) sessionOut(w http.ResponseWriter, sess string) {
	_, abs := s.Auth.SessionTimes(sess)
	writeJSON(w, 200, map[string]any{"session": sess, "expiresAt": abs})
}

func (s *Server) loginChallenge(w http.ResponseWriter, r *http.Request) {
	ch, err := s.Auth.LoginChallenge()
	if err != nil {
		authErr(w, err)
		return
	}
	writeJSON(w, 200, ch)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var a auth.Assertion
	if !readJSON(w, r, &a) {
		return
	}
	sess, err := s.Auth.Login(a)
	if err != nil {
		authErr(w, err)
		return
	}
	s.sessionOut(w, sess)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.Auth.Logout(bearer(r))
	writeJSON(w, 200, map[string]any{})
}

func (s *Server) sessionInfo(w http.ResponseWriter, r *http.Request) {
	idle, abs := s.Auth.SessionTimes(bearer(r))
	writeJSON(w, 200, map[string]any{"idleExpiresAt": idle, "expiresAt": abs})
}

func (s *Server) passkeys(w http.ResponseWriter, r *http.Request) {
	type pk struct {
		ID       string    `json:"id"`
		Name     string    `json:"name"`
		Created  time.Time `json:"created"`
		LastUsed time.Time `json:"lastUsed,omitempty"`
	}
	out := []pk{}
	for _, k := range s.Auth.Passkeys() {
		out = append(out, pk{k.ID, k.Name, k.Created, k.LastUsed})
	}
	writeJSON(w, 200, out)
}

func (s *Server) registerChallenge(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Auth.RegisterChallenge())
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var req registration
	if !readJSON(w, r, &req) {
		return
	}
	k, err := s.Auth.Register(req.ChallengeID, req.Name, req.Registration)
	if err != nil {
		authErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": k.ID, "name": k.Name, "created": k.Created})
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	if err := s.Auth.Revoke(r.PathValue("id")); err != nil {
		if errors.Is(err, auth.ErrLastPasskey) {
			writeErr(w, http.StatusUnprocessableEntity, "refused", err.Error(), nil)
			return
		}
		authErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{})
}
