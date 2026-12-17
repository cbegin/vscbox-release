package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/webui/internal/uivault"
)

// Vault routes: vault setup, unlock, lock, status, and direct box-to-box
// secret copying. All routes require an authenticated session; none are public.
// Decrypted values travel only to vscbox over an inherited pipe (--vault-fd 3)
// with the narrowest scope each command needs.

func vaultRoutes() []Route {
	return []Route{
		{"GET", "/api/v1/vault/state", false, (*Server).vaultStateRoute},
		{"POST", "/api/v1/vault/init", false, (*Server).vaultInit},
		{"POST", "/api/v1/vault/unlock", false, (*Server).vaultUnlock},
		{"POST", "/api/v1/vault/lock", false, (*Server).vaultLock},
		{"POST", "/api/v1/vault/passphrase", false, (*Server).vaultPassphrase},
		{"POST", "/api/v1/workspaces/{name}/secrets/copy", false, (*Server).copySecrets},
	}
}

// vaultState combines the holder's in-memory/header state with any stray
// plaintext secret files reported by `vscbox vault status --porcelain`.
type vaultState struct {
	uivault.State
	StrayPlaintext []string `json:"strayPlaintext"`
}

func (s *Server) strayPlaintext(ctx context.Context) []string {
	out := []string{}
	res, err := s.CLI.Run(ctx, []string{"vault", "status"}, nil)
	if err == nil && res.Code == 0 {
		for _, rec := range res.Of("plaintext") {
			if p := field(rec.Fields, 0); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func (s *Server) vaultState(ctx context.Context) vaultState {
	out := vaultState{StrayPlaintext: []string{}}
	if s.Vault == nil {
		return out
	}
	out.State = s.Vault.State()
	out.StrayPlaintext = s.strayPlaintext(ctx)
	return out
}

func (s *Server) vaultStateRoute(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.vaultState(r.Context()))
}

func vaultErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, uivault.ErrSessionEnded):
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "not signed in", nil)
	case errors.Is(err, uivault.ErrNotInitialized):
		writeErr(w, http.StatusUnprocessableEntity, "refused", "vault is not initialized — set up your vault first", nil)
	case errors.Is(err, uivault.ErrRateLimited):
		writeErr(w, http.StatusTooManyRequests, "refused", err.Error(), nil)
	case errors.Is(err, vault.ErrPublicKeyTampered):
		writeErr(w, http.StatusUnprocessableEntity, "tampered", "SECURITY ERROR: "+err.Error(), nil)
	case errors.Is(err, vault.ErrWrongPassphrase):
		writeErr(w, http.StatusForbidden, "refused", "wrong vault passphrase", nil)
	case errors.Is(err, uivault.ErrLocked):
		writeErr(w, http.StatusLocked, "locked", "vault is locked — unlock the vault first", nil)
	default:
		writeErr(w, http.StatusUnprocessableEntity, "refused", err.Error(), nil)
	}
}

func vaultDecryptErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, uivault.ErrSessionEnded):
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "not signed in", nil)
	case errors.Is(err, uivault.ErrNotInitialized):
		writeErr(w, http.StatusLocked, "locked", "vault is not initialized — set up your vault first", nil)
	case errors.Is(err, uivault.ErrLocked):
		writeErr(w, http.StatusLocked, "locked", "vault is locked — unlock the vault first", nil)
	default:
		writeErr(w, http.StatusUnprocessableEntity, "refused", err.Error(), nil)
	}
}

func (s *Server) vaultInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
		Confirm    string `json:"confirm"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Passphrase == "" {
		writeErr(w, http.StatusBadRequest, "usage", "passphrase must not be empty", nil)
		return
	}
	if strings.ContainsAny(req.Passphrase, "\n\r") {
		writeErr(w, http.StatusBadRequest, "usage", "passphrase must be a single line", nil)
		return
	}
	if req.Passphrase != req.Confirm {
		writeErr(w, http.StatusBadRequest, "usage", "passphrases do not match", nil)
		return
	}
	if s.Vault != nil && s.Vault.State().Initialized {
		writeErr(w, http.StatusConflict, "conflict", "vault is already initialized", nil)
		return
	}

	tok := bearer(r)
	passPayload := []byte(req.Passphrase + "\n")
	defer clear(passPayload)
	res, err := s.CLI.RunWithFD(r.Context(), []string{"vault", "init"}, nil, "--passphrase-fd", passPayload)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	if s.Vault != nil {
		keep := func() bool { return s.Auth == nil || s.Auth.Valid(tok) }
		if !keep() {
			writeErr(w, http.StatusUnauthorized, "unauthenticated", "not signed in", nil)
			return
		}
		if err := s.Vault.UnlockIf(req.Passphrase, keep); err != nil {
			vaultErr(w, err)
			return
		}
	}

	warnings := []string{}
	messages := []string{}
	for _, rec := range res.Records {
		msg := field(rec.Fields, 0)
		if msg == "" {
			continue
		}
		switch rec.Kind {
		case "warn":
			warnings = append(warnings, msg)
		case "ok", "info", "out":
			messages = append(messages, msg)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vault":    s.vaultState(r.Context()),
		"warnings": warnings,
		"messages": messages,
	})
}

func (s *Server) vaultUnlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Passphrase == "" {
		writeErr(w, http.StatusBadRequest, "usage", "passphrase must not be empty", nil)
		return
	}
	if s.Vault == nil {
		writeErr(w, http.StatusBadGateway, "failed", "vault is not configured on this server", nil)
		return
	}
	tok := bearer(r)
	if err := s.Vault.UnlockIf(req.Passphrase, func() bool { return s.Auth == nil || s.Auth.Valid(tok) }); err != nil {
		vaultErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.vaultState(r.Context()))
}

func (s *Server) vaultLock(w http.ResponseWriter, r *http.Request) {
	if s.Vault != nil {
		s.Vault.Lock()
	}
	if s.Agent != nil {
		s.Agent.CancelAll("locked", "console vault locked")
		s.Agent.Notify()
	}
	writeJSON(w, http.StatusOK, s.vaultState(r.Context()))
}

func (s *Server) vaultPassphrase(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		Next    string `json:"next"`
		Confirm string `json:"confirm"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Current == "" {
		writeErr(w, http.StatusBadRequest, "usage", "current passphrase must not be empty", nil)
		return
	}
	if req.Next == "" {
		writeErr(w, http.StatusBadRequest, "usage", "new passphrase must not be empty", nil)
		return
	}
	if strings.ContainsAny(req.Current, "\n\r") || strings.ContainsAny(req.Next, "\n\r") {
		writeErr(w, http.StatusBadRequest, "usage", "passphrase must be a single line", nil)
		return
	}
	if req.Next != req.Confirm {
		writeErr(w, http.StatusBadRequest, "usage", "passphrases do not match", nil)
		return
	}
	tok := bearer(r)
	if s.Vault != nil {
		if err := s.Vault.VerifyPassphrase(req.Current); err != nil {
			vaultErr(w, err)
			return
		}
	}
	if s.Auth != nil && !s.Auth.Valid(tok) {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "not signed in", nil)
		return
	}

	passPayload := []byte(req.Current + "\n" + req.Next + "\n")
	defer clear(passPayload)
	res, err := s.CLI.RunWithFD(r.Context(), []string{"vault", "passphrase"}, nil, "--passphrase-fd", passPayload)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}

	warnings := []string{}
	messages := []string{}
	for _, rec := range res.Records {
		msg := field(rec.Fields, 0)
		if msg == "" {
			continue
		}
		switch rec.Kind {
		case "warn":
			warnings = append(warnings, msg)
		case "ok", "info", "out":
			messages = append(messages, msg)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vault":    s.vaultState(r.Context()),
		"warnings": warnings,
		"messages": messages,
	})
}

// workspacesDir asks vscbox (`vscbox where --porcelain`) for the resolved
// workspaces directory instead of re-implementing config parsing or tilde
// expansion in the console, and refuses if vscbox fails or if the workspaces
// directory is a symlink.
func (s *Server) workspacesDir(ctx context.Context) (string, error) {
	res, err := s.CLI.Run(ctx, []string{"where"}, nil)
	if err != nil {
		return "", fmt.Errorf("could not resolve workspaces directory: %w", err)
	}
	if res.Code != 0 {
		msg := res.Reason
		if msg == "" {
			msg = "vscbox where failed"
		}
		return "", errors.New("could not resolve workspaces directory: " + msg)
	}
	var dir string
	for _, p := range res.Of("place") {
		if field(p.Fields, 2) == "one folder per workspace: settings, never code" {
			dir = field(p.Fields, 0)
			break
		}
	}
	if dir == "" || !filepath.IsAbs(dir) {
		return "", errors.New("could not resolve workspaces directory from vscbox where")
	}
	if st, err := os.Lstat(dir); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s %w", dir, vault.ErrSymlink)
	}
	return dir, nil
}

// requireVaultInit refuses commands that require an initialized vault (even
// those that only seal to the public key and work while locked) with 423
// locked before running vscbox. When s.Vault == nil (legacy unit tests), it
// allows the command through unchanged.
func (s *Server) requireVaultInit(w http.ResponseWriter) bool {
	if s.Vault == nil {
		return true
	}
	st := s.Vault.State()
	if !st.Initialized {
		if st.Error != "" {
			writeErr(w, http.StatusUnprocessableEntity, "refused", st.Error, nil)
			return false
		}
		writeErr(w, http.StatusLocked, "locked", "vault is not initialized — set up your vault first", nil)
		return false
	}
	return true
}

// decryptWorkspacePayload validates wsName, enforces that the vault is
// initialized and unlocked, and returns the encoded least-privilege bundle for
// delivery over --vault-fd 3. Callers must clear the returned slice.
func (s *Server) decryptWorkspacePayload(w http.ResponseWriter, ctx context.Context, wsName string, scope uivault.BundleScope, keys []string) ([]byte, bool) {
	if !validName.MatchString(wsName) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid workspace name", nil)
		return nil, false
	}
	if !s.requireVaultInit(w) {
		return nil, false
	}
	if !s.Vault.Unlocked() {
		writeErr(w, http.StatusLocked, "locked", "vault is locked — unlock the vault first", nil)
		return nil, false
	}
	base, err := s.workspacesDir(ctx)
	if err != nil {
		vaultDecryptErr(w, err)
		return nil, false
	}
	wsDir := filepath.Join(base, wsName)
	b, err := s.Vault.DecryptWorkspace(wsName, wsDir, scope, keys)
	if err != nil {
		vaultDecryptErr(w, err)
		return nil, false
	}
	payload, err := uivault.EncodeBundle(b)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed", "could not encode vault bundle: "+err.Error(), nil)
		return nil, false
	}
	return payload, true
}

// tryDecryptWorkspacePayload decrypts wsName's bundle when the vault is
// currently unlocked (for commands like restart, allow, and verify that also
// have valid locked paths). If the vault locks concurrently, it falls back to
// hasFD=false rather than failing the request.
func (s *Server) tryDecryptWorkspacePayload(w http.ResponseWriter, ctx context.Context, wsName string, scope uivault.BundleScope, keys []string) (payload []byte, hasFD bool, ok bool) {
	if s.Vault == nil || !s.Vault.Unlocked() {
		return nil, false, true
	}
	if !validName.MatchString(wsName) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid workspace name", nil)
		return nil, false, false
	}
	base, err := s.workspacesDir(ctx)
	if err != nil {
		vaultDecryptErr(w, err)
		return nil, false, false
	}
	wsDir := filepath.Join(base, wsName)
	b, err := s.Vault.DecryptWorkspace(wsName, wsDir, scope, keys)
	if err != nil {
		if errors.Is(err, uivault.ErrLocked) || errors.Is(err, uivault.ErrNotInitialized) {
			return nil, false, true
		}
		vaultDecryptErr(w, err)
		return nil, false, false
	}
	payload, err = uivault.EncodeBundle(b)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed", "could not encode vault bundle: "+err.Error(), nil)
		return nil, false, false
	}
	return payload, true, true
}

func (s *Server) startJobWithFD(w http.ResponseWriter, workspace string, args []string, stdin []byte, fdFlag string, fdPayload []byte) {
	info, err := s.Jobs.StartWithFD(workspace, args, stdin, fdFlag, fdPayload)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed", "could not start vscbox: "+err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job": info})
}

// copySecrets copies one or more (or all) secrets from another workspace by
// decrypting ONLY the requested secrets from the source workspace and handing
// them to `vscbox secret copy <from> <to>` over --vault-fd 3 so plaintext
// never enters an HTTP response or job log.
func (s *Server) copySecrets(w http.ResponseWriter, r *http.Request) {
	var req struct {
		From  string   `json:"from"`
		Keys  []string `json:"keys"`
		Force bool     `json:"force"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if !validName.MatchString(name) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid workspace name", nil)
		return
	}
	if !validName.MatchString(req.From) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid source workspace name", nil)
		return
	}
	if req.From == name {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "source and destination workspace must be different", nil)
		return
	}
	var resolvedKeys []string
	if len(req.Keys) > 0 {
		resolvedKeys = make([]string, 0, len(req.Keys))
		for _, k := range req.Keys {
			if !validSecret.MatchString(k) {
				writeErr(w, http.StatusUnprocessableEntity, "refused", "a secret's name is an environment variable name, or one of vscbox's aliases (vscbox help)", nil)
				return
			}
			if alias, ok := secretAlias[k]; ok {
				resolvedKeys = append(resolvedKeys, alias)
			} else {
				resolvedKeys = append(resolvedKeys, k)
			}
		}
	}
	if s.Vault == nil {
		writeErr(w, http.StatusLocked, "locked", "vault is not initialized — set up your vault first", nil)
		return
	}
	payload, ok := s.decryptWorkspacePayload(w, r.Context(), req.From, uivault.ScopeSecretsOnly, resolvedKeys)
	if !ok {
		return
	}
	defer clear(payload)

	args := []string{"secret", "copy", req.From, name}
	args = append(args, req.Keys...)
	if req.Force {
		args = append(args, "--force")
	}
	s.startJobWithFD(w, name, args, nil, "--vault-fd", payload)
}
