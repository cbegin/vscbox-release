package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/cbegin/vscbox/webui/internal/cli"
	"github.com/cbegin/vscbox/webui/internal/store"
	"github.com/cbegin/vscbox/webui/internal/uivault"
)

// Read-only console routes: each endpoint runs one or two vscbox read
// commands, their records turned into JSON and nothing else decided here.

func readRoutes() []Route {
	return []Route{
		{"GET", "/api/v1/workspaces", false, (*Server).workspaces},
		{"GET", "/api/v1/workspaces/{name}", false, (*Server).workspace},
		{"POST", "/api/v1/workspaces/{name}/verify", false, (*Server).verify},
		{"GET", "/api/v1/workspaces/{name}/logs", false, (*Server).logs},
		{"GET", "/api/v1/workspaces/{name}/egress", false, (*Server).egress},
		{"GET", "/api/v1/doctor", false, (*Server).doctor},
		{"GET", "/api/v1/where", false, (*Server).where},
		{"GET", "/api/v1/workspaces/{name}/where", false, (*Server).where},
		{"GET", "/api/v1/events", false, (*Server).events},
	}
}

// field returns f[i], with "-" (porcelain's empty field) as "".
func field(f []string, i int) string {
	if i >= len(f) || f[i] == "-" {
		return ""
	}
	return f[i]
}

// Workspace is one `list` record.
type Workspace struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	VM      string `json:"vm"`
	URL     string `json:"url"`
	Egress  string `json:"egress"`
	Docker  bool   `json:"docker"`
	Detail  string `json:"detail,omitempty"`
	Secrets string `json:"secrets"`
	Busy    string `json:"busy,omitempty"`
}

func (s *Server) listWorkspaces(ctx context.Context) ([]Workspace, cli.Result, error) {
	res, err := s.CLI.Run(ctx, []string{"list"}, nil)
	out := []Workspace{}
	if err != nil || res.Code != 0 {
		return out, res, err
	}
	for _, r := range res.Of("workspace") {
		f := r.Fields
		out = append(out, Workspace{Name: field(f, 0), State: field(f, 1), VM: field(f, 2), URL: field(f, 3),
			Egress: field(f, 4), Docker: field(f, 5) == "true", Detail: field(f, 6), Secrets: field(f, 7), Busy: field(f, 8)})
	}
	return out, res, nil
}

func (s *Server) workspaces(w http.ResponseWriter, r *http.Request) {
	ws, res, err := s.listWorkspaces(r.Context())
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	writeJSON(w, 200, ws)
}

// checkJSON is a check record as JSON.
func checkJSON(r cli.Record) Check {
	f := r.Fields
	return Check{Section: field(f, 0), Status: field(f, 1), Service: field(f, 2), Text: field(f, 3), Line: field(f, 4)}
}

// workspace: containers and pending changes (status), resource use (stats),
// and the last verify, each from its own command.
func (s *Server) workspace(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	st, err := s.CLI.Run(r.Context(), []string{"status", name}, nil)
	if err != nil || st.Code != 0 {
		writeCmdErr(w, st, err)
		return
	}
	type container struct {
		Service string `json:"service"`
		State   string `json:"state"`
		Health  string `json:"health,omitempty"`
	}
	type pending struct {
		File   string `json:"file"`
		Change string `json:"change"`
	}
	type stat struct {
		Service  string `json:"service"`
		CPU      string `json:"cpu"`
		Mem      string `json:"mem"`
		MemLimit string `json:"memLimit"`
		NetRx    string `json:"netRx"`
		NetTx    string `json:"netTx"`
	}
	out := struct {
		Containers []container   `json:"containers"`
		Pending    []pending     `json:"pending"`
		Stats      []stat        `json:"stats"`
		Verify     *store.Verify `json:"verify,omitempty"`
	}{Containers: []container{}, Pending: []pending{}, Stats: []stat{}}
	for _, c := range st.Of("container") {
		out.Containers = append(out.Containers, container{field(c.Fields, 0), field(c.Fields, 1), field(c.Fields, 2)})
	}
	for _, p := range st.Of("pending") {
		out.Pending = append(out.Pending, pending{field(p.Fields, 0), field(p.Fields, 1)})
	}
	if len(out.Containers) > 0 {
		if sr, err := s.CLI.Run(r.Context(), []string{"stats", name}, nil); err == nil && sr.Code == 0 {
			for _, x := range sr.Of("stats") {
				f := x.Fields
				out.Stats = append(out.Stats, stat{field(f, 0), field(f, 1), field(f, 2), field(f, 3), field(f, 4), field(f, 5)})
			}
		}
	}
	if v, ok := s.Store.Last(name); ok {
		out.Verify = &v
	}
	writeJSON(w, 200, out)
}

// verify runs `vscbox verify` and keeps the result as the last one. It takes
// the workspace's lock (it is a locking command), so a busy workspace answers
// 423 like any other.
func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var (
		res cli.Result
		err error
	)
	if s.Vault != nil && s.Vault.Unlocked() {
		payload, hasFD, ok := s.tryDecryptWorkspacePayload(w, r.Context(), name, uivault.ScopeSecretsOnly, nil)
		if !ok {
			return
		}
		if hasFD {
			defer clear(payload)
			res, err = s.CLI.RunWithFD(r.Context(), []string{"verify", name}, nil, "--vault-fd", payload)
		} else {
			res, err = s.CLI.Run(r.Context(), []string{"verify", name}, nil)
		}
	} else {
		res, err = s.CLI.Run(r.Context(), []string{"verify", name}, nil)
	}
	if err != nil {
		writeCmdErr(w, res, err)
		return
	}
	// A verify that could not start (no such workspace, busy, not running) is
	// an error; one that ran and found a LEAK is a result.
	checks := res.Of("check")
	if res.Code != 0 && len(checks) == 0 {
		writeCmdErr(w, res, nil)
		return
	}
	v := store.Verify{At: time.Now().UTC(), Code: res.Code, Class: res.Class, Reason: res.Reason}
	for _, c := range checks {
		b, _ := json.Marshal(checkJSON(c))
		v.Checks = append(v.Checks, b)
	}
	_ = s.Store.Put(name, v)
	writeJSON(w, 200, v)
}

func (s *Server) doctor(w http.ResponseWriter, r *http.Request) {
	res, err := s.CLI.Run(r.Context(), []string{"doctor"}, nil)
	if err != nil {
		writeCmdErr(w, res, err)
		return
	}
	type item struct {
		Section string `json:"section"`
		Status  string `json:"status"`
		Name    string `json:"name"`
		Detail  string `json:"detail"`
	}
	type hint struct {
		Name string `json:"name"`
		Text string `json:"text"`
	}
	type vm struct {
		Profile   string `json:"profile"`
		State     string `json:"state"`
		Workspace string `json:"workspace,omitempty"`
		Orphan    bool   `json:"orphan"`
		CPUs      string `json:"cpus,omitempty"`
		Memory    string `json:"memory,omitempty"`
		Disk      string `json:"disk,omitempty"`
	}
	out := struct {
		Items  []item `json:"items"`
		Hints  []hint `json:"hints"`
		VMs    []vm   `json:"vms"`
		Code   int    `json:"code"`
		Reason string `json:"reason,omitempty"`
	}{Items: []item{}, Hints: []hint{}, VMs: []vm{}, Code: res.Code, Reason: res.Reason}
	for _, x := range res.Of("item") {
		f := x.Fields
		out.Items = append(out.Items, item{field(f, 0), field(f, 1), field(f, 2), field(f, 3)})
	}
	for _, x := range res.Of("hint") {
		out.Hints = append(out.Hints, hint{field(x.Fields, 0), field(x.Fields, 1)})
	}
	for _, x := range res.Of("vm") {
		f := x.Fields
		out.VMs = append(out.VMs, vm{field(f, 0), field(f, 1), field(f, 2), field(f, 3) == "true", field(f, 4), field(f, 5), field(f, 6)})
	}
	writeJSON(w, 200, out)
}

// where: `vscbox where [<name>]` — where a workspace's pieces are, on the Mac,
// in the VM and in the box — for the dashboard. Names and paths only: the
// CLI never prints a secret's value, and nothing here could add one.
func (s *Server) where(w http.ResponseWriter, r *http.Request) {
	args := []string{"where"}
	if name := r.PathValue("name"); name != "" {
		args = append(args, name)
	}
	res, err := s.CLI.Run(r.Context(), args, nil)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	type place struct {
		Path   string `json:"path"`
		Kind   string `json:"kind"`
		Role   string `json:"role"`
		Reader string `json:"reader"`
	}
	type secret struct {
		Key  string `json:"key"`
		Mode string `json:"mode"`
	}
	type volume struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}
	type mount struct {
		Service string `json:"service"`
		Type    string `json:"type"`
		Source  string `json:"source"`
		Target  string `json:"target"`
		Mode    string `json:"mode"`
	}
	type share struct {
		Path   string `json:"path"`
		Rating string `json:"rating"`
	}
	type whereVM struct {
		Name    string  `json:"name"`
		Profile string  `json:"profile"`
		Shares  []share `json:"shares"`
	}
	out := struct {
		VM      string    `json:"vm"`
		Profile string    `json:"profile"`
		VMs     []whereVM `json:"vms"`
		Places  []place   `json:"places"`
		Secrets []secret  `json:"secrets"`
		Volumes []volume  `json:"volumes"`
		Mounts  []mount   `json:"mounts"`
		Shares  []share   `json:"shares"`
		Notes   []string  `json:"notes"`
	}{VMs: []whereVM{}, Places: []place{}, Secrets: []secret{}, Volumes: []volume{}, Mounts: []mount{}, Shares: []share{}, Notes: []string{}}
	for _, x := range res.Records {
		f := x.Fields
		switch x.Kind {
		case "vm":
			if out.VM == "" {
				out.VM, out.Profile = field(f, 0), field(f, 1)
			}
			out.VMs = append(out.VMs, whereVM{Name: field(f, 0), Profile: field(f, 1), Shares: []share{}})
		case "place":
			out.Places = append(out.Places, place{field(f, 0), field(f, 1), field(f, 2), field(f, 3)})
		case "secret":
			out.Secrets = append(out.Secrets, secret{field(f, 0), field(f, 1)})
		case "volume":
			out.Volumes = append(out.Volumes, volume{field(f, 0), field(f, 1)})
		case "mount":
			out.Mounts = append(out.Mounts, mount{field(f, 0), field(f, 1), field(f, 2), field(f, 3), field(f, 4)})
		case "share":
			sh := share{field(f, 0), field(f, 1)}
			out.Shares = append(out.Shares, sh)
			if len(out.VMs) > 0 {
				out.VMs[len(out.VMs)-1].Shares = append(out.VMs[len(out.VMs)-1].Shares, sh)
			}
		case "note":
			out.Notes = append(out.Notes, field(f, 0))
		}
	}
	writeJSON(w, 200, out)
}

// ndjson starts a stream: one JSON object per line, flushed as it goes. A
// stream is a fetch body, because EventSource cannot send a bearer token.
func ndjson(w http.ResponseWriter) func(v any) error {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	f, _ := w.(http.Flusher)
	if f != nil {
		f.Flush()
	}
	return func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			return err
		}
		if f != nil {
			f.Flush()
		}
		return nil
	}
}

// logs follows `vscbox logs --porcelain`. The text is the containers': the page
// shows it as text the box wrote, never in the console's own voice.
func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	args := []string{"logs", r.PathValue("name")}
	if svc := r.URL.Query().Get("service"); svc != "" {
		args = append(args, svc)
	}
	send := ndjson(w)
	_ = s.CLI.Stream(r.Context(), args, func(rec cli.Record) error {
		switch rec.Kind {
		case "log":
			return send(map[string]string{"service": field(rec.Fields, 0), "text": field(rec.Fields, 1)})
		case "result":
			return send(map[string]string{"end": field(rec.Fields, 1), "reason": field(rec.Fields, 2)})
		}
		return nil
	})
}

// egress follows the proxy's log: every connection the box asked for.
func (s *Server) egress(w http.ResponseWriter, r *http.Request) {
	send := ndjson(w)
	_ = s.CLI.Stream(r.Context(), []string{"egress", r.PathValue("name")}, func(rec cli.Record) error {
		switch rec.Kind {
		case "egress":
			f := rec.Fields
			return send(map[string]string{"time": field(f, 0), "verdict": field(f, 1), "target": field(f, 2), "reason": field(f, 3)})
		case "result":
			return send(map[string]string{"end": field(rec.Fields, 1), "reason": field(rec.Fields, 2)})
		}
		return nil
	})
}

type pollSnapshot struct {
	wsOK    bool
	ws      []Workspace
	vmsOK   bool
	vms     []VM
	strayOK bool
	stray   []string
}

// events pushes workspaces, VMs, jobs, vault, and approvals whenever they
// change, polled every few seconds so terminal changes appear without a reload.
// Subprocess polling runs in a decoupled background goroutine with per-poll
// timeouts and parallel workspace/VM queries so a slow `colima list` never
// delays immediate `agentCh` approval or vault-lock notifications.
// The server caches nothing that decides anything.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	send := ndjson(w)
	var last, lastVMs, lastVault, lastApprovals []byte
	cachedStray := []string{}
	lastSeq := -1

	pollCtx, stopPoll := context.WithCancel(r.Context())
	pollCh := make(chan pollSnapshot, 1)
	pollDone := make(chan struct{})
	defer func() {
		stopPoll()
		<-pollDone
	}()

	go func() {
		defer close(pollDone)
		tick := time.NewTicker(eventInterval)
		defer tick.Stop()
		var lastPollWS, lastPollHdr []byte
		tickN := 0
		runOne := func() bool {
			cctx, cancel := context.WithTimeout(pollCtx, eventPollTimeout)
			defer cancel()
			type wsRes struct {
				ws  []Workspace
				res cli.Result
				err error
			}
			type vmRes struct {
				vms []VM
				res cli.Result
				err error
			}
			wsCh := make(chan wsRes, 1)
			vmCh := make(chan vmRes, 1)
			go func() {
				ws, res, err := s.listWorkspaces(cctx)
				wsCh <- wsRes{ws, res, err}
			}()
			go func() {
				vms, res, err := s.listVMs(cctx)
				vmCh <- vmRes{vms, res, err}
			}()
			wr := <-wsCh
			vr := <-vmCh
			if pollCtx.Err() != nil {
				return false
			}
			var snap pollSnapshot
			wsChanged := false
			if wr.err == nil && wr.res.Code == 0 {
				snap.wsOK, snap.ws = true, wr.ws
				b, _ := json.Marshal(wr.ws)
				if !bytes.Equal(b, lastPollWS) {
					lastPollWS = b
					wsChanged = true
				}
			}
			if vr.err == nil && vr.res.Code == 0 {
				snap.vmsOK, snap.vms = true, vr.vms
			}
			if s.Vault != nil {
				hdr, _ := json.Marshal(s.Vault.State())
				hdrChanged := !bytes.Equal(hdr, lastPollHdr)
				lastPollHdr = hdr
				if tickN == 0 || wsChanged || hdrChanged || tickN%10 == 0 {
					stray := s.strayPlaintext(cctx)
					if cctx.Err() == nil {
						snap.strayOK, snap.stray = true, stray
					}
				}
			}
			tickN++
			select {
			case pollCh <- snap:
				return true
			case <-pollCtx.Done():
				return false
			}
		}
		if !runOne() {
			return
		}
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-tick.C:
				if !runOne() {
					return
				}
			}
		}
	}()

	pushJobs := func() error {
		if s.Jobs == nil {
			return nil
		}
		if seq := s.Jobs.Seq(); seq != lastSeq {
			lastSeq = seq
			return send(map[string]any{"type": "jobs", "jobs": s.Jobs.List()})
		}
		return nil
	}
	pushVaultAndApprovals := func() error {
		if s.Vault != nil {
			vs := vaultState{State: s.Vault.State(), StrayPlaintext: cachedStray}
			b, _ := json.Marshal(vs)
			if !bytes.Equal(b, lastVault) {
				lastVault = b
				if err := send(map[string]any{"type": "vault", "vault": vs}); err != nil {
					return err
				}
			}
		}
		if s.Agent != nil {
			approvals := s.Agent.List()
			b, _ := json.Marshal(approvals)
			if !bytes.Equal(b, lastApprovals) {
				lastApprovals = b
				if err := send(map[string]any{"type": "approvals", "approvals": approvals}); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for {
		if s.Auth != nil && !s.Auth.Valid(tok) {
			return
		}
		// Subscribe BEFORE reading approvals/vault so any state transition
		// racing with this iteration wakes select immediately.
		var agentCh <-chan struct{}
		if s.Agent != nil {
			agentCh = s.Agent.Changed()
		}
		if err := pushJobs(); err != nil {
			return
		}
		if err := pushVaultAndApprovals(); err != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-agentCh:
			// Immediate wakeup: loop back to push updated vault/approvals with
			// zero subprocesses spawned.
		case snap := <-pollCh:
			if s.Auth != nil && !s.Auth.Valid(tok) {
				return
			}
			if snap.wsOK {
				b, _ := json.Marshal(snap.ws)
				if !bytes.Equal(b, last) {
					last = b
					if send(map[string]any{"type": "workspaces", "workspaces": snap.ws}) != nil {
						return
					}
				}
			}
			if snap.vmsOK {
				b, _ := json.Marshal(snap.vms)
				if !bytes.Equal(b, lastVMs) {
					lastVMs = b
					if send(map[string]any{"type": "vms", "vms": snap.vms}) != nil {
						return
					}
				}
			}
			if snap.strayOK {
				cachedStray = snap.stray
			}
		}
	}
}

var (
	eventInterval    = 3 * time.Second
	eventPollTimeout = 10 * time.Second
)
