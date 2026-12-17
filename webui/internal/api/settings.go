package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/cbegin/vscbox/webui/internal/auth"
	"github.com/cbegin/vscbox/webui/internal/cli"
)

// Settings: forms generated from the schema `vscbox settings` prints,
// and writes through `vscbox set`. The five settings that can put a path or an
// interface of your Mac within a box's reach need a fresh passkey assertion
// for a change that widens them; what counts as
// widening is decided here from the schema and the value in effect, and the
// assertion is checked against a binding recomputed from this request.

func settingsRoutes() []Route {
	return []Route{
		{"GET", "/api/v1/settings", false, (*Server).schema},
		{"GET", "/api/v1/settings/global", false, (*Server).globalSettings},
		{"POST", "/api/v1/settings/global", false, (*Server).setGlobal},
		{"GET", "/api/v1/workspaces/{name}/settings", false, (*Server).workspaceSettings},
		{"POST", "/api/v1/workspaces/{name}/settings", false, (*Server).setWorkspace},
	}
}

// Setting is one row of the schema.
type Setting struct {
	Key       string `json:"key"`
	Scope     string `json:"scope"`
	Type      string `json:"type"`
	Default   string `json:"default"`
	Risk      string `json:"risk"`
	Narrowing string `json:"narrowing,omitempty"`
	UI        string `json:"ui"`
	Help      string `json:"help"`
	Required  bool   `json:"required"`
}

func (s *Server) loadSchema(ctx context.Context) ([]Setting, cli.Result, error) {
	res, err := s.CLI.Run(ctx, []string{"settings"}, nil)
	var out []Setting
	if err != nil || res.Code != 0 {
		return nil, res, err
	}
	for _, r := range res.Of("setting") {
		f := r.Fields
		out = append(out, Setting{Key: field(f, 0), Scope: field(f, 1), Type: field(f, 2), Default: field(f, 3),
			Risk: field(f, 4), Narrowing: field(f, 5), UI: field(f, 6), Help: field(f, 7), Required: field(f, 8) == "true"})
	}
	return out, res, nil
}

func (s *Server) schema(w http.ResponseWriter, r *http.Request) {
	sc, res, err := s.loadSchema(r.Context())
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	writeJSON(w, 200, sc)
}

// Value is a setting's value in effect and where it comes from.
type Value struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Source string `json:"source"`
}

func (s *Server) values(ctx context.Context, target string) (string, []Value, cli.Result, error) {
	res, err := s.CLI.Run(ctx, []string{"settings", target}, nil)
	if err != nil || res.Code != 0 {
		return "", nil, res, err
	}
	version := ""
	for _, f := range res.Of("file") {
		version = field(f.Fields, 1)
	}
	var out []Value
	for _, v := range res.Of("value") {
		out = append(out, Value{field(v.Fields, 0), field(v.Fields, 1), field(v.Fields, 2)})
	}
	return version, out, res, nil
}

func (s *Server) showValues(w http.ResponseWriter, r *http.Request, target string) {
	version, vals, res, err := s.values(r.Context(), target)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	writeJSON(w, 200, map[string]any{"version": version, "values": vals})
}

func (s *Server) globalSettings(w http.ResponseWriter, r *http.Request) {
	s.showValues(w, r, "--global")
}
func (s *Server) workspaceSettings(w http.ResponseWriter, r *http.Request) {
	s.showValues(w, r, r.PathValue("name"))
}

type setRequest struct {
	Key    string          `json:"key"`
	Value  *string         `json:"value"` // nil: unset
	Expect string          `json:"expect"`
	StepUp *auth.Assertion `json:"stepUp"`
}

func (s *Server) setGlobal(w http.ResponseWriter, r *http.Request) { s.set(w, r, "--global", "") }
func (s *Server) setWorkspace(w http.ResponseWriter, r *http.Request) {
	s.set(w, r, r.PathValue("name"), r.PathValue("name"))
}

// set checks the one thing that is the server's to check — whether this
// change needs a finger — and hands everything else to `vscbox set`, which
// refuses a wrong type, a wrong scope, a duplicate port and the rest.
func (s *Server) set(w http.ResponseWriter, r *http.Request, target, workspace string) {
	var req setRequest
	if !readJSON(w, r, &req) {
		return
	}
	sc, res, err := s.loadSchema(r.Context())
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	row, ok := findSetting(sc, req.Key)
	if !ok {
		writeErr(w, http.StatusUnprocessableEntity, "refused", req.Key+" is not a setting vscbox knows", nil)
		return
	}
	if row.Scope == "vm" {
		writeErr(w, http.StatusUnprocessableEntity, "refused", req.Key+" is a VM setting; change it under VMs or with: vscbox vm set <vm> "+req.Key+"=…", nil)
		return
	}
	if row.UI == "terminal" {
		// VSCBOX_SECRETS_FILE, VSCBOX_RUNTIME, VSCBOX_WORKSPACES_DIR: install-
		// time choices, set from a terminal only, which keeps the Touch ID list
		// at five.
		writeErr(w, http.StatusUnprocessableEntity, "refused", req.Key+" is set from a terminal only: vscbox set --global "+req.Key+"=…", nil)
		return
	}
	if req.Value != nil && strings.ContainsAny(*req.Value, "\n\r") {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "a value is one line", nil)
		return
	}
	if !validateExpect(w, req.Expect) {
		return
	}
	ver, vals, res, err := s.values(r.Context(), target)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	if ver != "" && req.Expect != "" && req.Expect != ver {
		writeErr(w, http.StatusConflict, "conflict", "settings changed since they were read — reload and try again", nil)
		return
	}
	if NeedsStepUp(row, current(vals, req.Key), req.Value) {
		if !s.checkStepUp(w, req.StepUp, auth.Binding("set", target, req.Key, req.Value)) {
			return
		}
	}
	args := []string{"set", target}
	if req.Value == nil {
		args = append(args, "--unset", req.Key)
	} else {
		args = append(args, req.Key+"="+*req.Value)
	}
	expect := req.Expect
	if expect == "" {
		expect = ver
	}
	if expect != "" {
		args = append(args, "--expect", expect)
	}
	s.startJob(w, workspace, args, nil)
}

func findSetting(sc []Setting, key string) (Setting, bool) {
	for _, x := range sc {
		if x.Key == key {
			return x, true
		}
	}
	return Setting{}, false
}

func current(vals []Value, key string) string {
	for _, v := range vals {
		if v.Key == key {
			return v.Value
		}
	}
	return ""
}

// NeedsStepUp: a "reaches the Mac" setting, changed in a way that does not
// only narrow it. Unsetting it, setting its narrowing value, and removing
// entries from a list need none — they cannot put anything new within reach
// .
func NeedsStepUp(row Setting, cur string, next *string) bool {
	if row.Risk != "reaches-mac" || row.UI != "edit" {
		return false
	}
	if next == nil {
		return false
	}
	if row.Narrowing != "" && *next == row.Narrowing {
		return false
	}
	switch row.Type {
	case "cidrs", "ports", "mounts", "paths":
		have := map[string]bool{}
		for _, e := range strings.Fields(cur) {
			have[e] = true
		}
		for _, e := range strings.Fields(*next) {
			if !have[e] {
				return true
			}
		}
		return false
	}
	return *next != cur
}

// settingSummary is the server's own wording of a global or workspace setting
// change behind the prompt. VSCBOX_VM_MOUNTS belongs exclusively to `vm-set`.
func settingSummary(workspace, key string, value *string) (string, error) {
	if key == "VSCBOX_VM_MOUNTS" {
		return "", errors.New("VSCBOX_VM_MOUNTS is a VM setting; use vm-set")
	}
	where := "every workspace"
	if workspace != "--global" && workspace != "" {
		where = "the workspace " + workspace
	}
	v := ""
	if value != nil {
		v = *value
	}
	switch key {
	case "VSCBOX_EXTRA_MOUNTS":
		return "hand " + where + " these directories of your Mac: " + v, nil
	case "VSCBOX_BIND_ADDRESS":
		return "publish the editor and extra ports of " + where + " on " + v + " — beyond this Mac's own loopback", nil
	case "VSCBOX_EGRESS_ALLOW_PRIVATE":
		return "let the egress proxy connect boxes to these private address ranges: " + v, nil
	case "VSCBOX_SSH_KEY":
		return "copy the key at " + v + " into " + where, nil
	}
	return "", errors.New("that setting needs no passkey confirmation")
}
