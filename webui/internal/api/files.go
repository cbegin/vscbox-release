package api

import (
	"net/http"
	"regexp"
)

// Editors: the Dockerfile, compose.yaml, the services and egress.allow,
// read and written only through `vscbox file`, checked with `vscbox check`,
// and the stanzas switched with `vscbox stanza`. The server builds no path:
// a kind names the file, and vscbox maps it.

func editorRoutes() []Route {
	return []Route{
		{"GET", "/api/v1/workspaces/{name}/files/{kind}", false, (*Server).fileGet},
		{"PUT", "/api/v1/workspaces/{name}/files/{kind}", false, (*Server).filePut},
		{"POST", "/api/v1/workspaces/{name}/files/{kind}/restore", false, (*Server).fileRestore},
		{"DELETE", "/api/v1/workspaces/{name}/files/{kind}", false, (*Server).fileDelete},
		{"POST", "/api/v1/workspaces/{name}/check", false, (*Server).check},
		{"GET", "/api/v1/workspaces/{name}/stanzas", false, (*Server).stanzas},
		{"POST", "/api/v1/workspaces/{name}/stanzas/{id}", false, (*Server).stanza},
		{"GET", "/api/v1/workspaces/{name}/services", false, (*Server).services},
		{"POST", "/api/v1/workspaces/{name}/services", false, (*Server).addService},
	}
}

// A kind is one of four names, or service:<name>; vscbox checks it again.
var validKind = regexp.MustCompile(`^(dockerfile|compose|egress|service:[A-Za-z0-9_-][A-Za-z0-9._-]{0,62})$`)

func kindOf(w http.ResponseWriter, r *http.Request) (string, bool) {
	k := r.PathValue("kind")
	if !validKind.MatchString(k) {
		writeErr(w, http.StatusBadRequest, "usage", "unknown file kind", nil)
		return "", false
	}
	return k, true
}

func (s *Server) fileGet(w http.ResponseWriter, r *http.Request) {
	kind, ok := kindOf(w, r)
	if !ok {
		return
	}
	res, err := s.CLI.Run(r.Context(), []string{"file", r.PathValue("name"), "get", kind}, nil)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	version := ""
	for _, f := range res.Of("file") {
		version = field(f.Fields, 1)
	}
	writeJSON(w, 200, map[string]any{"kind": kind, "version": version, "content": string(res.Content)})
}

var validExpect = regexp.MustCompile(`^(none|[0-9a-f]{64})$`)

// validateExpect rejects malformed --expect version tokens before spawning
// vscbox so values like "--", "--vault-fd", or multiline strings can never
// influence global CLI flag scanning or pollute job/lock metadata.
func validateExpect(w http.ResponseWriter, expect string) bool {
	if expect != "" && !validExpect.MatchString(expect) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid expect version", nil)
		return false
	}
	return true
}

// filePut is a job, like every write. The content travels on stdin; `vscbox
// file put` checks it, compares --expect inside the workspace's lock, keeps
// the version it replaces, and renames the new one into place.
func (s *Server) filePut(w http.ResponseWriter, r *http.Request) {
	kind, ok := kindOf(w, r)
	if !ok {
		return
	}
	var req struct {
		Content string `json:"content"`
		Expect  string `json:"expect"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !validateExpect(w, req.Expect) {
		return
	}
	args := []string{"file", r.PathValue("name"), "put", kind}
	if req.Expect != "" {
		args = append(args, "--expect", req.Expect)
	}
	s.startJob(w, r.PathValue("name"), args, []byte(req.Content))
}

func (s *Server) fileRestore(w http.ResponseWriter, r *http.Request) {
	kind, ok := kindOf(w, r)
	if !ok {
		return
	}
	var req struct {
		Which  string `json:"which"`
		Expect string `json:"expect"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Which != "previous" && req.Which != "template" {
		writeErr(w, http.StatusBadRequest, "usage", "which is previous or template", nil)
		return
	}
	if !validateExpect(w, req.Expect) {
		return
	}
	args := []string{"file", r.PathValue("name"), "restore", kind, req.Which}
	if req.Expect != "" {
		args = append(args, "--expect", req.Expect)
	}
	s.startJob(w, r.PathValue("name"), args, nil)
}

func (s *Server) fileDelete(w http.ResponseWriter, r *http.Request) {
	kind, ok := kindOf(w, r)
	if !ok {
		return
	}
	e := r.URL.Query().Get("expect")
	if !validateExpect(w, e) {
		return
	}
	args := []string{"file", r.PathValue("name"), "delete", kind}
	if e != "" {
		args = append(args, "--expect", e)
	}
	s.startJob(w, r.PathValue("name"), args, nil)
}

// check is `vscbox check`, with proposed content on stdin when given: what
// the editor shows as you type. A read: it takes no lock and writes nothing.
func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind    string  `json:"kind"`
		Content *string `json:"content"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	args := []string{"check", r.PathValue("name")}
	var stdin []byte
	if req.Content != nil {
		if !validKind.MatchString(req.Kind) {
			writeErr(w, http.StatusBadRequest, "usage", "unknown file kind", nil)
			return
		}
		args = append(args, "--file", req.Kind)
		stdin = []byte(*req.Content)
	}
	res, err := s.CLI.Run(r.Context(), args, stdin)
	if err != nil {
		writeCmdErr(w, res, err)
		return
	}
	checks := []Check{}
	for _, c := range res.Of("check") {
		checks = append(checks, checkJSON(c))
	}
	// Refused (3) is an answer here, not an error: the page shows it inline.
	if res.Code != 0 && res.Code != 3 {
		writeCmdErr(w, res, nil)
		return
	}
	writeJSON(w, 200, map[string]any{"code": res.Code, "reason": res.Reason, "checks": checks})
}

func (s *Server) stanzas(w http.ResponseWriter, r *http.Request) {
	res, err := s.CLI.Run(r.Context(), []string{"stanzas", r.PathValue("name")}, nil)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	type stanza struct {
		ID      string `json:"id"`
		State   string `json:"state"`
		Title   string `json:"title"`
		Needs   string `json:"needs,omitempty"`
		Hosts   string `json:"hosts,omitempty"`
		Service string `json:"service,omitempty"`
	}
	out := struct {
		Version string   `json:"version"`
		Stanzas []stanza `json:"stanzas"`
	}{Stanzas: []stanza{}}
	for _, f := range res.Of("file") {
		out.Version = field(f.Fields, 1)
	}
	for _, x := range res.Of("stanza") {
		f := x.Fields
		out.Stanzas = append(out.Stanzas, stanza{field(f, 0), field(f, 1), field(f, 2), field(f, 3), field(f, 4), field(f, 5)})
	}
	writeJSON(w, 200, out)
}

var validStanza = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,40}$`)

func (s *Server) stanza(w http.ResponseWriter, r *http.Request) {
	var req struct {
		On     bool   `json:"on"`
		Expect string `json:"expect"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if !validStanza.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "usage", "unknown stanza", nil)
		return
	}
	if !validateExpect(w, req.Expect) {
		return
	}
	to := "off"
	if req.On {
		to = "on"
	}
	args := []string{"stanza", r.PathValue("name"), to, id}
	if req.Expect != "" {
		args = append(args, "--expect", req.Expect)
	}
	s.startJob(w, r.PathValue("name"), args, nil)
}

func (s *Server) services(w http.ResponseWriter, r *http.Request) {
	res, err := s.CLI.Run(r.Context(), []string{"add", r.PathValue("name")}, nil)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	type tmpl struct {
		Name    string `json:"name"`
		Summary string `json:"summary"`
		Added   bool   `json:"added"`
	}
	out := struct {
		Templates []tmpl   `json:"templates"`
		Services  []string `json:"services"`
	}{Templates: []tmpl{}, Services: []string{}}
	for _, x := range res.Of("template") {
		out.Templates = append(out.Templates, tmpl{field(x.Fields, 0), field(x.Fields, 1), field(x.Fields, 2) == "true"})
	}
	for _, x := range res.Of("service") {
		out.Services = append(out.Services, field(x.Fields, 0))
	}
	writeJSON(w, 200, out)
}

func (s *Server) addService(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Template string `json:"template"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !validStanza.MatchString(req.Template) {
		writeErr(w, http.StatusBadRequest, "usage", "unknown template", nil)
		return
	}
	s.startJob(w, r.PathValue("name"), []string{"add", r.PathValue("name"), req.Template}, nil)
}
