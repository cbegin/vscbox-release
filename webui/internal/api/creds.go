package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/cbegin/vscbox/webui/internal/cli"
	"github.com/cbegin/vscbox/webui/internal/uivault"
)

// Credentials, network and the code download: secrets, which the page
// can set but never read back; the shared git key's public half; "allow this
// host" from the egress log; and the workspace's code as one download.

func credRoutes() []Route {
	return []Route{
		{"GET", "/api/v1/workspaces/{name}/secrets", false, (*Server).secrets},
		{"POST", "/api/v1/workspaces/{name}/secrets/{key}", false, (*Server).setSecret},
		{"DELETE", "/api/v1/workspaces/{name}/secrets/{key}", false, (*Server).unsetSecret},
		{"GET", "/api/v1/key", false, (*Server).key},
		{"POST", "/api/v1/key", false, (*Server).makeKey},
		{"POST", "/api/v1/workspaces/{name}/allow", false, (*Server).allow},
		{"GET", "/api/v1/workspaces/{name}/code", false, (*Server).code},
		{"POST", "/api/v1/workspaces/{name}/password", false, (*Server).password},
	}
}

// password: the editor's password, for the page's copy button, and the one
// route that returns a credential's value. It is what
// you type into the editor's own sign-in, and the console can already do
// more than it grants: start the box, open its egress. POST, so the exact
// Origin check applies as well as the session, and every response is
// no-store. Run, never a job: a job's output is saved to disk, which is
// where `up` used to leave it.
func (s *Server) password(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var (
		res cli.Result
		err error
	)
	if s.Vault != nil {
		payload, ok := s.decryptWorkspacePayload(w, r.Context(), name, uivault.ScopePassword, nil)
		if !ok {
			return
		}
		defer clear(payload)
		res, err = s.CLI.RunWithFD(r.Context(), []string{"password", name}, nil, "--vault-fd", payload)
	} else {
		res, err = s.CLI.Run(r.Context(), []string{"password", name}, nil)
	}
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	recs := res.Of("password")
	if len(recs) != 1 || field(recs[0].Fields, 0) == "" {
		writeErr(w, http.StatusBadGateway, "failed", "vscbox password gave no password record", nil)
		return
	}
	writeJSON(w, 200, map[string]string{"password": field(recs[0].Fields, 0)})
}

// A KEY as vscbox accepts it, or one of its aliases. vscbox checks it again.
var validSecret = regexp.MustCompile(`^([A-Z_][A-Za-z0-9_]{0,99}|claude|claude-api|github|openai|openrouter|gemini|opencode|xai)$`)

// The variable each alias stands for (secrets.CredentialAlias in vscbox, internal/secrets/alias.go).
var secretAlias = map[string]string{"claude": "CLAUDE_CODE_OAUTH_TOKEN", "claude-api": "ANTHROPIC_API_KEY", "github": "GH_TOKEN",
	"openai": "OPENAI_API_KEY", "openrouter": "OPENROUTER_API_KEY", "gemini": "GEMINI_API_KEY", "opencode": "OPENCODE_API_KEY", "xai": "XAI_API_KEY"}

func (s *Server) secrets(w http.ResponseWriter, r *http.Request) {
	res, err := s.CLI.Run(r.Context(), []string{"secret", r.PathValue("name")}, nil)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	type secret struct {
		Key      string `json:"key"`
		Mode     string `json:"mode"`
		Hosts    string `json:"hosts,omitempty"`
		Header   string `json:"header,omitempty"`
		HasValue bool   `json:"hasValue"`
	}
	out := []secret{}
	for _, x := range res.Of("secret") {
		f := x.Fields
		out = append(out, secret{field(f, 0), field(f, 1), field(f, 2), field(f, 3), field(f, 4) == "true"})
	}
	writeJSON(w, 200, out)
}

// setSecret: the value travels on stdin, never in argv or the environment,
// and this server logs no request body. With no value, only the
// mode, domains or header change.
func (s *Server) setSecret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Value   *string `json:"value"`
		Mode    string  `json:"mode"`
		Domains string  `json:"domains"`
		Header  string  `json:"header"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	key := r.PathValue("key")
	if !validSecret.MatchString(key) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "a secret's name is an environment variable name, or one of vscbox's aliases (vscbox help)", nil)
		return
	}
	args := []string{"secret", r.PathValue("name"), key}
	switch req.Mode {
	case "env":
		args = append(args, "--env")
	case "proxy":
		args = append(args, "--proxy")
		if req.Domains != "" {
			args = append(args, "--domains", req.Domains)
		}
		if req.Header != "" {
			args = append(args, "--header", req.Header)
		}
	case "":
	default:
		writeErr(w, http.StatusBadRequest, "usage", "mode is env or proxy", nil)
		return
	}
	var stdin []byte
	if req.Value != nil {
		if strings.ContainsAny(*req.Value, "\n\r") {
			writeErr(w, http.StatusUnprocessableEntity, "refused", "a secret's value is one line", nil)
			return
		}
		stdin = []byte(*req.Value + "\n")
	} else if req.Mode == "" {
		writeErr(w, http.StatusBadRequest, "usage", "give a value, a mode, or both", nil)
		return
	}
	if !s.requireVaultInit(w) {
		return
	}
	if req.Value != nil && req.Mode != "" {
		// vscbox reads a value with a mode only for a secret that has none
		// yet; for one that has, a mode alone switches it and the new value
		// would be ignored. So a replacement and a switch are two requests,
		// and this refuses the pair rather than drop the value unsaid.
		has, err := s.secretHasValue(r, r.PathValue("name"), key)
		if err != nil {
			writeErr(w, http.StatusBadGateway, "failed", err.Error(), nil)
			return
		}
		if has {
			writeErr(w, http.StatusUnprocessableEntity, "refused", "this secret has a value: replace the value, or change how it is sent, one at a time", nil)
			return
		}
	}
	s.startJob(w, r.PathValue("name"), args, stdin)
}

func (s *Server) secretHasValue(r *http.Request, name, key string) (bool, error) {
	if k, ok := secretAlias[key]; ok {
		key = k
	}
	res, err := s.CLI.Run(r.Context(), []string{"secret", name}, nil)
	if err != nil {
		return false, err
	}
	for _, x := range res.Of("secret") {
		if field(x.Fields, 0) == key && field(x.Fields, 4) == "true" {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) unsetSecret(w http.ResponseWriter, r *http.Request) {
	if !s.requireVaultInit(w) {
		return
	}
	key := r.PathValue("key")
	if !validSecret.MatchString(key) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "not a secret name", nil)
		return
	}
	s.startJob(w, r.PathValue("name"), []string{"secret", r.PathValue("name"), key, "--unset"}, nil)
}

// key shows the shared git key's public half. A read: `pubkey`, which makes
// nothing. Making the key is POST.
func (s *Server) key(w http.ResponseWriter, r *http.Request) {
	res, err := s.CLI.Run(r.Context(), []string{"pubkey"}, nil)
	if err != nil {
		writeCmdErr(w, res, err)
		return
	}
	switch res.Class {
	case "notfound":
		writeJSON(w, 200, map[string]any{"exists": false})
		return
	case "refused": // VSCBOX_SSH_KEY=none
		writeJSON(w, 200, map[string]any{"exists": false, "disabled": true})
		return
	}
	if res.Code != 0 {
		writeCmdErr(w, res, nil)
		return
	}
	for _, k := range res.Of("key") {
		writeJSON(w, 200, map[string]any{"exists": true, "path": field(k.Fields, 0), "public": field(k.Fields, 1)})
		return
	}
	writeJSON(w, 200, map[string]any{"exists": false})
}

func (s *Server) makeKey(w http.ResponseWriter, r *http.Request) {
	if !s.requireVaultInit(w) {
		return
	}
	s.startJob(w, "", []string{"key"}, nil)
}

// allow adds one host to egress.allow — the "allow this host" button. vscbox
// validates it and applies it to a running proxy.
func (s *Server) allow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Host == "" || len(req.Host) > 260 || strings.ContainsAny(req.Host, " \t\r\n/") || strings.HasPrefix(req.Host, "-") {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "one host name, like pkg.example.com or git.example.com:22", nil)
		return
	}
	name := r.PathValue("name")
	args := []string{"allow", name, req.Host}
	if s.Vault != nil && s.Vault.Unlocked() {
		payload, hasFD, ok := s.tryDecryptWorkspacePayload(w, r.Context(), name, uivault.ScopeEgress, nil)
		if !ok {
			return
		}
		if hasFD {
			defer clear(payload)
			s.startJobWithFD(w, name, args, nil, "--vault-fd", payload)
			return
		}
	}
	s.startJob(w, name, args, nil)
}

// code streams `vscbox cp <name>:/workspace[/path] -` to the browser as one
// file no app claims: application/octet-stream, as an attachment,
// named .vscbox-tar, so Safari's "open safe files" cannot unpack it into
// ~/Downloads by itself. The server writes no file on the Mac.
func (s *Server) code(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validName.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "usage", "not a workspace name", nil)
		return
	}
	// vscbox refuses a path outside /workspace and any '..'. The argument
	// always starts with "<name>:", so no path can arrive as an option; a
	// line break is refused so the command's record of itself stays one line.
	p := strings.TrimPrefix(r.URL.Query().Get("path"), "/workspace")
	p = strings.TrimPrefix(p, "/")
	if strings.ContainsAny(p, "\x00\r\n") {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "not a path in /workspace", nil)
		return
	}
	src := name + ":/workspace"
	if p != "" {
		src += "/" + p
	}
	file := name + "-workspace-" + time.Now().Format("20060102") + DownloadExt
	sw := &startWriter{w: w, start: func() {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
		w.WriteHeader(200)
	}}
	code, reason, err := s.CLI.Stdout(r.Context(), []string{"cp", src, "-"}, sw)
	if sw.started {
		// Headers and part of the tar are gone; a 200 that simply ended would
		// look like a whole, smaller archive. Aborting the connection makes the
		// browser report the download as failed.
		if err != nil || code != 0 {
			panic(http.ErrAbortHandler)
		}
		return
	}
	if err == nil && code == 0 {
		err = errors.New("vscbox wrote nothing")
	}
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed", err.Error(), nil)
		return
	}
	cls := map[int]string{2: "usage", 3: "refused", 4: "busy", 6: "notfound"}[code]
	if cls == "" {
		cls = "failed"
	}
	writeErr(w, classStatus(cls), cls, reason, nil)
}

// DownloadExt is deliberately an extension no app claims.
const DownloadExt = ".vscbox-tar"

// startWriter sends the headers with the first byte, so a command that fails
// before writing anything can still answer as an error.
type startWriter struct {
	w       http.ResponseWriter
	start   func()
	started bool
}

func (sw *startWriter) Write(b []byte) (int, error) {
	if !sw.started {
		sw.started = true
		sw.start()
	}
	n, err := sw.w.Write(b)
	if f, ok := sw.w.(http.Flusher); ok {
		f.Flush()
	}
	return n, err
}
