package api

import (
	"errors"
	"net/http"
	"path/filepath"

	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/webui/internal/agent"
	"github.com/cbegin/vscbox/webui/internal/auth"
	"github.com/cbegin/vscbox/webui/internal/uivault"
)

// Terminal approval routes: list pending terminal unlock requests arriving
// on agent.sock, issue a WebAuthn step-up challenge bound to the server's own
// request hash, approve with least-privilege one-shot bundle delivery, or deny.
// All routes require an authenticated console session; none are public.

func agentRoutes() []Route {
	return []Route{
		{"GET", "/api/v1/agent/requests", false, (*Server).agentRequests},
		{"POST", "/api/v1/agent/requests/{id}/challenge", false, (*Server).agentChallenge},
		{"POST", "/api/v1/agent/requests/{id}/approve", false, (*Server).agentApprove},
		{"POST", "/api/v1/agent/requests/{id}/deny", false, (*Server).agentDeny},
	}
}

func agentReqErr(w http.ResponseWriter, err error) {
	if errors.Is(err, agent.ErrExpired) {
		writeErr(w, http.StatusGone, "expired", err.Error(), nil)
		return
	}
	writeErr(w, http.StatusNotFound, "notfound", "no such pending approval request", nil)
}

func (s *Server) agentRequests(w http.ResponseWriter, r *http.Request) {
	if s.Agent == nil {
		writeJSON(w, http.StatusOK, []agent.PublicRequest{})
		return
	}
	writeJSON(w, http.StatusOK, s.Agent.List())
}

func (s *Server) agentChallenge(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !readJSON(w, r, &body) {
		return
	}
	if s.Agent == nil {
		writeErr(w, http.StatusNotFound, "notfound", "no such pending approval request", nil)
		return
	}
	if s.Vault == nil || !s.Vault.Unlocked() {
		writeErr(w, http.StatusLocked, "locked", "vault is locked — unlock the vault first", nil)
		return
	}
	req, err := s.Agent.Get(r.PathValue("id"))
	if err != nil {
		agentReqErr(w, err)
		return
	}
	binding := auth.Binding("agent-approve", req.ID, req.Hash, nil)
	ch := s.Auth.StepUpChallenge(binding)
	writeJSON(w, http.StatusOK, map[string]any{
		"challengeId":   ch.ID,
		"challenge":     ch.Value,
		"rpId":          ch.RPID,
		"credentialIds": ch.CredentialIDs,
		"summary":       req.Summary,
	})
}

func (s *Server) agentApprove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		StepUp *auth.Assertion `json:"stepUp"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if s.Agent == nil {
		writeErr(w, http.StatusNotFound, "notfound", "no such pending approval request", nil)
		return
	}
	if s.Vault == nil || !s.Vault.Unlocked() {
		writeErr(w, http.StatusLocked, "locked", "vault is locked — unlock the vault first", nil)
		return
	}
	id := r.PathValue("id")
	req, err := s.Agent.Get(id)
	if err != nil {
		agentReqErr(w, err)
		return
	}
	// Recompute the binding strictly from the server's stored request so a
	// step-up issued for one terminal request can never approve another.
	binding := auth.Binding("agent-approve", req.ID, req.Hash, nil)
	if !s.checkStepUp(w, body.StepUp, binding) {
		return
	}

	base, err := s.workspacesDir(r.Context())
	if err != nil {
		vaultDecryptErr(w, err)
		return
	}

	var bundle *vault.Bundle
	switch req.Scope {
	case "password":
		if !validName.MatchString(req.Workspace) {
			writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid workspace name", nil)
			return
		}
		bundle, err = s.Vault.DecryptWorkspace(req.Workspace, filepath.Join(base, req.Workspace), uivault.ScopePassword, nil)
	case "secrets":
		if !validName.MatchString(req.Workspace) {
			writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid workspace name", nil)
			return
		}
		bundle, err = s.Vault.DecryptWorkspace(req.Workspace, filepath.Join(base, req.Workspace), uivault.ScopeSecretsOnly, req.Keys)
	case "egress":
		if !validName.MatchString(req.Workspace) {
			writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid workspace name", nil)
			return
		}
		bundle, err = s.Vault.DecryptWorkspace(req.Workspace, filepath.Join(base, req.Workspace), uivault.ScopeEgress, nil)
	case "full":
		if !validName.MatchString(req.Workspace) {
			writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid workspace name", nil)
			return
		}
		bundle, err = s.Vault.DecryptWorkspace(req.Workspace, filepath.Join(base, req.Workspace), uivault.ScopeFull, nil)
	case "multi":
		wsDirs := make(map[string]string, len(req.Workspaces))
		for _, name := range req.Workspaces {
			if !validName.MatchString(name) {
				writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid workspace name", nil)
				return
			}
			wsDirs[name] = filepath.Join(base, name)
		}
		bundle, err = s.Vault.DecryptWorkspaces(wsDirs)
	default:
		writeErr(w, http.StatusUnprocessableEntity, "refused", "unsupported approval scope", nil)
		return
	}
	if err != nil {
		vaultDecryptErr(w, err)
		return
	}

	if err := s.Agent.Deliver(id, bundle); err != nil {
		if errors.Is(err, uivault.ErrLocked) {
			writeErr(w, http.StatusLocked, "locked", "vault was locked before approval could be delivered", nil)
			return
		}
		if errors.Is(err, agent.ErrNotFound) || errors.Is(err, agent.ErrExpired) {
			writeErr(w, http.StatusGone, "expired", "approval request expired or client disconnected", nil)
			return
		}
		writeErr(w, http.StatusBadGateway, "failed", err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

func (s *Server) agentDeny(w http.ResponseWriter, r *http.Request) {
	var body struct{}
	if !readJSON(w, r, &body) {
		return
	}
	if s.Agent == nil {
		writeErr(w, http.StatusNotFound, "notfound", "no such pending approval request", nil)
		return
	}
	if err := s.Agent.Deny(r.PathValue("id")); err != nil {
		agentReqErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "denied"})
}
