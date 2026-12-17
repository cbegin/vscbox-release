package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/cbegin/vscbox/webui/internal/auth"
	"github.com/cbegin/vscbox/webui/internal/cli"
	"github.com/cbegin/vscbox/webui/internal/uivault"
)

// Lifecycle: every change is a job, started by one request that returns
// as soon as the process has started. The confirmations
// vscbox asks for are answered the way a person answers them: destroy's typed
// name goes to its stdin, and vscbox — not this server — decides whether it
// matches; reset --hard reads "y".

func lifecycleRoutes() []Route {
	return []Route{
		{"POST", "/api/v1/workspaces", false, (*Server).newWorkspace},
		{"POST", "/api/v1/workspaces/{name}/up", false, (*Server).up},
		{"POST", "/api/v1/workspaces/{name}/down", false, (*Server).down},
		{"POST", "/api/v1/workspaces/{name}/restart", false, (*Server).restart},
		{"POST", "/api/v1/workspaces/{name}/reset", false, (*Server).reset},
		{"POST", "/api/v1/workspaces/{name}/destroy", false, (*Server).destroy},
		{"POST", "/api/v1/vm/restart", false, (*Server).vmRestart},
		{"POST", "/api/v1/vm/stop", false, (*Server).vmStop},
		{"POST", "/api/v1/stepup/challenge", false, (*Server).stepUpChallenge},
		{"GET", "/api/v1/jobs", false, (*Server).jobList},
		{"GET", "/api/v1/jobs/{id}/output", false, (*Server).jobOutput},
		{"POST", "/api/v1/jobs/{id}/stop", false, (*Server).jobStop},
	}
}

func (s *Server) startJob(w http.ResponseWriter, workspace string, args []string, stdin []byte) {
	info, err := s.Jobs.Start(workspace, args, stdin)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed", "could not start vscbox: "+err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job": info})
}

// The names vscbox accepts. Checked by vscbox too; checked here only so that
// a malformed one is a 400 rather than a job that fails at once.
var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (s *Server) newWorkspace(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		VM   string `json:"vm"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !validName.MatchString(req.Name) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "a workspace name is lowercase letters, digits, - and _, starting with a letter or digit", nil)
		return
	}
	if req.VM != "" && !validateVMTarget(w, req.VM) {
		return
	}
	if !s.requireVaultInit(w) {
		return
	}
	args := []string{"new", req.Name}
	if req.VM != "" {
		args = append(args, "--vm", req.VM)
	}
	s.startJob(w, req.Name, args, nil)
}

func (s *Server) up(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SwitchVM  bool            `json:"switchVm"`
		TypedName string          `json:"typedName"`
		StepUp    *auth.Assertion `json:"stepUp"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	args := []string{"up", name}
	var stdin []byte
	if req.SwitchVM {
		// Guarded as destroy is: vscbox deletes everything the
		// workspace has in the VM it leaves, its code included. The typed
		// name goes to vscbox, which asks for it and decides; the passkey is
		// what a stolen session cannot type.
		if req.TypedName != name {
			writeErr(w, http.StatusUnprocessableEntity, "cancelled", "type the workspace's name to move it to the other VM", nil)
			return
		}
		if !s.checkStepUp(w, req.StepUp, auth.Binding("switch-vm", name, "", nil)) {
			return
		}
		args = append(args, "--switch-vm")
		stdin = []byte(req.TypedName + "\n")
	}
	if s.Vault != nil {
		payload, ok := s.decryptWorkspacePayload(w, r.Context(), name, uivault.ScopeFull, nil)
		if !ok {
			return
		}
		defer clear(payload)
		s.startJobWithFD(w, name, args, stdin, "--vault-fd", payload)
		return
	}
	s.startJob(w, name, args, stdin)
}

func (s *Server) down(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !readJSON(w, r, &req) {
		return
	}
	args := []string{"down", r.PathValue("name")}
	s.startJob(w, r.PathValue("name"), args, nil)
}

func (s *Server) restart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	args := []string{"restart", name}
	if s.Vault != nil {
		payload, hasFD, ok := s.tryDecryptWorkspacePayload(w, r.Context(), name, uivault.ScopeFull, nil)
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

func (s *Server) reset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hard bool `json:"hard"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	args := []string{"reset", name}
	var stdin []byte
	if req.Hard {
		// reset --hard asks "Continue? [y/N]"; the page asked its user first.
		args = append(args, "--hard")
		stdin = []byte("y\n")
	}
	if s.Vault != nil {
		payload, ok := s.decryptWorkspacePayload(w, r.Context(), name, uivault.ScopeFull, nil)
		if !ok {
			return
		}
		defer clear(payload)
		s.startJobWithFD(w, name, args, stdin, "--vault-fd", payload)
		return
	}
	s.startJob(w, name, args, stdin)
}

// destroy needs the typed name and a fresh passkey assertion bound to exactly
// this workspace: the typed name alone is what a stolen session can
// type.
func (s *Server) destroy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TypedName string          `json:"typedName"`
		StepUp    *auth.Assertion `json:"stepUp"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if !s.checkStepUp(w, req.StepUp, auth.Binding("destroy", name, "", nil)) {
		return
	}
	s.startJob(w, name, []string{"destroy", name}, []byte(req.TypedName+"\n"))
}

// checkStepUp verifies the assertion against the binding recomputed from
// this request, and answers 403 if it does not hold.
func (s *Server) checkStepUp(w http.ResponseWriter, a *auth.Assertion, binding [32]byte) bool {
	if a == nil {
		writeErr(w, http.StatusForbidden, "stepup", "this change needs a fresh passkey confirmation", nil)
		return false
	}
	if err := s.Auth.VerifyStepUp(*a, binding); err != nil {
		writeErr(w, http.StatusForbidden, "stepup", "the passkey confirmation does not match this change: "+err.Error(), nil)
		return false
	}
	return true
}

// vmRestart is the legacy alias for restarting the built-in default VM;
// new callers use POST /api/v1/vms/{name}/restart.
func (s *Server) vmRestart(w http.ResponseWriter, r *http.Request) {
	s.runVMRestart(w, r, "default", []string{"vm", "restart"})
}

// vmStop is the legacy alias for stopping the built-in default VM; new
// callers use POST /api/v1/vms/{name}/stop. --force is never sent: containers
// that are not a workspace's are the terminal's to decide about, so the
// console shows vscbox's refusal naming them instead.
func (s *Server) vmStop(w http.ResponseWriter, r *http.Request) {
	s.startVMJob(w, "default", []string{"vm", "stop"}, nil)
}

// stepUpChallenge issues a challenge bound to one change, and the server's
// own wording of it for the page to show beside the system prompt.
func (s *Server) stepUpChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action    string  `json:"action"`
		Workspace string  `json:"workspace"`
		VM        string  `json:"vm"`
		Key       string  `json:"key"`
		Value     *string `json:"value"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Value != nil && strings.ContainsAny(*req.Value, "\n\r") {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "a value is one line", nil)
		return
	}
	target := req.Workspace
	if req.Action == "vm-delete" || req.Action == "vm-set" {
		if req.Workspace != "" {
			writeErr(w, http.StatusUnprocessableEntity, "refused", "specify vm, not workspace, for "+req.Action, nil)
			return
		}
		target = req.VM
	} else if req.VM != "" {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "vm is only valid for vm-delete and vm-set", nil)
		return
	}
	summary, err := s.stepUpSummary(r, req.Action, target, req.Key, req.Value)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "refused", err.Error(), nil)
		return
	}
	ch := s.Auth.StepUpChallenge(auth.Binding(req.Action, target, req.Key, req.Value))
	writeJSON(w, 200, map[string]any{"challengeId": ch.ID, "challenge": ch.Value, "rpId": ch.RPID,
		"credentialIds": ch.CredentialIDs, "summary": summary})
}

var reSwitchVMReason = regexp.MustCompile(`is set to run in VM ([a-z0-9][a-z0-9_-]{0,39}), but last ran in VM ([a-z0-9][a-z0-9_-]{0,39})(?:,|\s|$)`)

func (s *Server) switchVMSummary(r *http.Request, workspace string) string {
	target, source := "", ""
	if r != nil && s.CLI.Vscbox != "" {
		if _, vals, res, err := s.values(r.Context(), workspace); err == nil && res.Code == 0 {
			if v := current(vals, "VSCBOX_VM"); validVMName.MatchString(v) {
				target = v
			}
		}
	}
	if s.Jobs != nil {
		for _, j := range s.Jobs.List() {
			if j.Workspace != workspace || !j.Done || len(j.Argv) < 2 {
				continue
			}
			// A newer successful up or destroy changed or removed .vm, so any
			// earlier switch-vm refusal is stale and must not be reused.
			if j.Exit == 0 && (j.Argv[1] == "up" || j.Argv[1] == "destroy") {
				break
			}
			if j.Class == "refused" && j.Argv[1] == "up" {
				if m := reSwitchVMReason.FindStringSubmatch(j.Reason); m != nil {
					if target == "" || target == m[1] {
						target, source = m[1], m[2]
					}
					break
				}
			}
		}
	}
	if source != "" && target != "" && source != target {
		return "move " + workspace + " from VM " + source + " to VM " + target + ", deleting everything it has in VM " + source + ": its code volume, " + workspace + "_work, with its other volumes (VM " + source + " itself is not deleted)"
	}
	if target != "" {
		return "move " + workspace + " to VM " + target + ", deleting everything it has in the VM it leaves: its code volume, " + workspace + "_work, with its other volumes (no VM is deleted)"
	}
	return "move " + workspace + " to its configured VM, deleting everything it has in the VM it leaves: its code volume, " + workspace + "_work, with its other volumes (no VM is deleted)"
}

func (s *Server) stepUpSummary(r *http.Request, action, target, key string, value *string) (string, error) {
	switch action {
	case "destroy":
		if !validName.MatchString(target) {
			return "", errors.New("no such workspace")
		}
		return "permanently delete the workspace " + target + " and its code volume, " + target + "_work — the only copy of its code", nil
	case "switch-vm":
		if !validName.MatchString(target) {
			return "", errors.New("no such workspace")
		}
		return s.switchVMSummary(r, target), nil
	case "set":
		return settingSummary(target, key, value)
	case "vm-delete":
		if target == "default" {
			return "", errors.New("cannot delete the built-in default VM")
		}
		if !validVMName.MatchString(target) {
			return "", errors.New("no such VM")
		}
		return "permanently delete VM " + target + " and its Colima profile and disk (vscbox-" + target + ")", nil
	case "vm-set":
		if !validVMName.MatchString(target) {
			return "", errors.New("no such VM")
		}
		return vmSettingSummary(target, key, value)
	}
	return "", errors.New("that action needs no passkey confirmation")
}

func (s *Server) jobList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Jobs.List())
}

// jobOutput streams a job's records from line `from`, then its end. A tab
// that reconnects asks from the last line it saw and misses nothing; closing
// the stream affects only the stream.
func (s *Server) jobOutput(w http.ResponseWriter, r *http.Request) {
	from := cli.Atoi(r.URL.Query().Get("from"), 0)
	id := r.PathValue("id")
	if _, err := s.Jobs.Get(id); err != nil {
		writeErr(w, http.StatusNotFound, "notfound", "no such job", nil)
		return
	}
	send := ndjson(w)
	info, err := s.Jobs.Follow(r.Context(), id, from, func(l cli.Line) error { return send(l) })
	if err == nil {
		_ = send(map[string]any{"end": info})
	}
}

func (s *Server) jobStop(w http.ResponseWriter, r *http.Request) {
	if err := s.Jobs.Stop(r.PathValue("id")); err != nil {
		writeErr(w, http.StatusNotFound, "notfound", err.Error(), nil)
		return
	}
	writeJSON(w, 200, map[string]any{})
}
