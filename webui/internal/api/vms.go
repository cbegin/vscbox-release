package api

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/webui/internal/auth"
	"github.com/cbegin/vscbox/webui/internal/cli"
	"github.com/cbegin/vscbox/webui/internal/uivault"
)

// Named VMs: CRUD, lifecycle, and per-VM settings backed exclusively by
// `vscbox vm ...`. Host-reaching VM mounts (`VSCBOX_VM_MOUNTS`) and VM
// deletion require a fresh WebAuthn passkey assertion bound to the exact VM
// and change (`vm-set` / `vm-delete`).

func vmRoutes() []Route {
	return []Route{
		{"GET", "/api/v1/vms", false, (*Server).vms},
		{"POST", "/api/v1/vms", false, (*Server).vmCreate},
		{"POST", "/api/v1/vms/{name}/start", false, (*Server).vmStart},
		{"POST", "/api/v1/vms/{name}/stop", false, (*Server).vmStopNamed},
		{"POST", "/api/v1/vms/{name}/restart", false, (*Server).vmRestartNamed},
		{"POST", "/api/v1/vms/{name}/delete", false, (*Server).vmDelete},
		{"GET", "/api/v1/vms/{name}/settings", false, (*Server).vmSettings},
		{"POST", "/api/v1/vms/{name}/settings", false, (*Server).vmSet},
	}
}

// validVMName mirrors internal/vm.ValidName (1-40 ASCII lowercase letters,
// digits, - and _, starting with a letter or digit) so malformed names fail
// with 422 before spawning vscbox.
var validVMName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

func validateVMTarget(w http.ResponseWriter, name string) bool {
	if !validVMName.MatchString(name) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid VM name: use 1-40 lowercase letters, digits, - and _, starting with a letter or digit", nil)
		return false
	}
	return true
}

func validateCreateVMName(w http.ResponseWriter, name string) bool {
	if name == "default" {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "'default' is the built-in VM and cannot be created", nil)
		return false
	}
	if !validVMName.MatchString(name) {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "invalid VM name: use 1-40 lowercase letters, digits, - and _, starting with a letter or digit", nil)
		return false
	}
	if strings.HasPrefix(name, "vscbox-") {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "VM name must not start with 'vscbox-' (vscbox adds that prefix to Colima profiles automatically)", nil)
		return false
	}
	return true
}

func vmDockerContext(profile string) string {
	switch profile {
	case "":
		return ""
	case "default":
		return "colima"
	default:
		return "colima-" + profile
	}
}

// VMShare is one host directory shared into a VM, rated by vscbox.
type VMShare struct {
	Path   string `json:"path"`
	Rating string `json:"rating"`
}

// VM is one `vscbox vm list --porcelain` record with its rated shares.
type VM struct {
	Name       string    `json:"name"`
	Profile    string    `json:"profile"`
	Context    string    `json:"context,omitempty"`
	State      string    `json:"state"`
	CfgCPUs    string    `json:"cfgCpus,omitempty"`
	CfgMemory  string    `json:"cfgMemory,omitempty"`
	CfgDisk    string    `json:"cfgDisk,omitempty"`
	LiveCPUs   string    `json:"liveCpus,omitempty"`
	LiveMemory string    `json:"liveMemory,omitempty"`
	LiveDisk   string    `json:"liveDisk,omitempty"`
	VMType     string    `json:"vmType,omitempty"`
	MountType  string    `json:"mountType,omitempty"`
	Docker     bool      `json:"docker"`
	MountCount int       `json:"mountCount"`
	Workspaces []string  `json:"workspaces"`
	Pending    string    `json:"pending,omitempty"`
	Holder     string    `json:"holder,omitempty"`
	Orphan     bool      `json:"orphan"`
	Detail     string    `json:"detail,omitempty"`
	Shares     []VMShare `json:"shares"`
}

func (s *Server) listVMs(ctx context.Context) ([]VM, cli.Result, error) {
	res, err := s.CLI.Run(ctx, []string{"vm", "list"}, nil)
	out := []VM{}
	if err != nil || res.Code != 0 {
		return out, res, err
	}
	idxByName := map[string]int{}
	for _, r := range res.Of("vm") {
		f := r.Fields
		name := field(f, 0)
		prof := field(f, 1)
		mc, _ := strconv.Atoi(field(f, 12))
		wsList := []string{}
		if csv := field(f, 13); csv != "" {
			for _, w := range strings.Split(csv, ",") {
				if w != "" {
					wsList = append(wsList, w)
				}
			}
		}
		orphan := field(f, 16) == "true"
		detail := field(f, 17)
		ctxName := vmDockerContext(prof)
		if strings.HasPrefix(detail, "external runtime (") {
			ctxName = ""
		}
		v := VM{
			Name:       name,
			Profile:    prof,
			Context:    ctxName,
			State:      field(f, 2),
			CfgCPUs:    field(f, 3),
			CfgMemory:  field(f, 4),
			CfgDisk:    field(f, 5),
			LiveCPUs:   field(f, 6),
			LiveMemory: field(f, 7),
			LiveDisk:   field(f, 8),
			VMType:     field(f, 9),
			MountType:  field(f, 10),
			Docker:     field(f, 11) == "true",
			MountCount: mc,
			Workspaces: wsList,
			Pending:    field(f, 14),
			Holder:     field(f, 15),
			Orphan:     orphan,
			Detail:     detail,
			Shares:     []VMShare{},
		}
		if !orphan {
			idxByName[name] = len(out)
		}
		out = append(out, v)
	}
	for _, r := range res.Of("vm-share") {
		f := r.Fields
		vmName := field(f, 0)
		if idx, ok := idxByName[vmName]; ok {
			out[idx].Shares = append(out[idx].Shares, VMShare{
				Path:   field(f, 1),
				Rating: field(f, 2),
			})
		}
	}
	return out, res, nil
}

func (s *Server) vms(w http.ResponseWriter, r *http.Request) {
	list, res, err := s.listVMs(r.Context())
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) startVMJob(w http.ResponseWriter, vmName string, args []string, stdin []byte) {
	info, err := s.Jobs.StartVM(vmName, args, stdin)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed", "could not start vscbox: "+err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job": info})
}

func (s *Server) startVMJobWithFD(w http.ResponseWriter, vmName string, args []string, stdin []byte, fdFlag string, fdPayload []byte) {
	info, err := s.Jobs.StartVMWithFD(vmName, args, stdin, fdFlag, fdPayload)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "failed", "could not start vscbox: "+err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job": info})
}

// vmCreate runs `vscbox vm create <name> ...`. Host mounts (VSCBOX_VM_MOUNTS)
// are deliberately never accepted here so adding any host path always goes
// through VM Settings with Touch ID step-up.
func (s *Server) vmCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		CPUs      string `json:"cpus"`
		Memory    string `json:"memory"`
		Disk      string `json:"disk"`
		VMType    string `json:"vmType"`
		MountType string `json:"mountType"`
		Docker    bool   `json:"docker"`
		Start     bool   `json:"start"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if !validateCreateVMName(w, req.Name) {
		return
	}
	for _, v := range []string{req.CPUs, req.Memory, req.Disk, req.VMType, req.MountType} {
		if strings.ContainsAny(v, "\n\r") {
			writeErr(w, http.StatusUnprocessableEntity, "refused", "a setting value must be one line", nil)
			return
		}
	}
	args := []string{"vm", "create", req.Name}
	if req.CPUs != "" {
		args = append(args, "--cpus="+req.CPUs)
	}
	if req.Memory != "" {
		args = append(args, "--memory="+req.Memory)
	}
	if req.Disk != "" {
		args = append(args, "--disk="+req.Disk)
	}
	if req.VMType != "" {
		args = append(args, "--vm-type="+req.VMType)
	}
	if req.MountType != "" {
		args = append(args, "--mount-type="+req.MountType)
	}
	if req.Docker {
		args = append(args, "--docker")
	}
	if req.Start {
		args = append(args, "--start")
	}
	s.startVMJob(w, req.Name, args, nil)
}

func (s *Server) vmStart(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !readJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if !validateVMTarget(w, name) {
		return
	}
	s.startVMJob(w, name, []string{"vm", "start", name}, nil)
}

// vmStopNamed stops a VM, downing every workspace running in it first.
// --force is never accepted or passed: non-workspace containers are the
// terminal's to decide about.
func (s *Server) vmStopNamed(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !readJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if !validateVMTarget(w, name) {
		return
	}
	s.startVMJob(w, name, []string{"vm", "stop", name}, nil)
}

func (s *Server) vmRestartNamed(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	if !readJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if !validateVMTarget(w, name) {
		return
	}
	s.runVMRestart(w, r, name, []string{"vm", "restart", name})
}

// runVMRestart decrypts vault bundles ONLY for running workspaces assigned to
// vmName and delivers them over --vault-fd 3 before restarting the VM.
func (s *Server) runVMRestart(w http.ResponseWriter, r *http.Request, vmName string, args []string) {
	if s.Vault != nil {
		ws, res, err := s.listWorkspaces(r.Context())
		if err != nil || res.Code != 0 {
			writeCmdErr(w, res, err)
			return
		}
		var running []string
		for _, item := range ws {
			// Include "refused" workspaces assigned to vmName too: a running box
			// whose compose file is currently refused (or carries a stale Docker
			// override) is still seen by `vscbox vm restart` via `docker ps`.
			if item.VM == vmName && (item.State == "running" || item.State == "refused") && validName.MatchString(item.Name) {
				running = append(running, item.Name)
			}
		}
		if len(running) > 0 {
			if !s.requireVaultInit(w) {
				return
			}
			if !s.Vault.Unlocked() {
				writeErr(w, http.StatusLocked, "locked", "vault is locked — unlock the vault first", nil)
				return
			}
			wsDir, err := s.workspacesDir(r.Context())
			if err != nil {
				vaultDecryptErr(w, err)
				return
			}
			wsDirs := make(map[string]string, len(running))
			for _, name := range running {
				wsDirs[name] = filepath.Join(wsDir, name)
			}
			b, err := s.Vault.DecryptWorkspaces(wsDirs)
			if err != nil {
				vaultDecryptErr(w, err)
				return
			}
			payload, err := uivault.EncodeBundle(b)
			if err != nil {
				writeErr(w, http.StatusBadGateway, "failed", "could not encode vault bundle: "+err.Error(), nil)
				return
			}
			defer clear(payload)
			s.startVMJobWithFD(w, vmName, args, nil, "--vault-fd", payload)
			return
		}
	}
	s.startVMJob(w, vmName, args, nil)
}

// vmDelete runs `vscbox vm delete <name>` (never --force), refusing default
// and requiring both typed confirmation matching <name> and a fresh WebAuthn
// passkey assertion bound to `vm-delete` for this exact VM.
func (s *Server) vmDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm   string          `json:"confirm"`
		TypedName string          `json:"typedName"`
		StepUp    *auth.Assertion `json:"stepUp"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	name := r.PathValue("name")
	if name == "default" {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "cannot delete the built-in default VM (stop it instead)", nil)
		return
	}
	if !validateVMTarget(w, name) {
		return
	}
	if req.Confirm != "" && req.TypedName != "" && req.Confirm != req.TypedName {
		writeErr(w, http.StatusBadRequest, "usage", "confirm and typedName do not match", nil)
		return
	}
	typed := req.Confirm
	if typed == "" {
		typed = req.TypedName
	}
	if typed != name {
		writeErr(w, http.StatusUnprocessableEntity, "cancelled", "type the VM's name to confirm deletion", nil)
		return
	}
	if !s.checkStepUp(w, req.StepUp, auth.Binding("vm-delete", name, "", nil)) {
		return
	}
	s.startVMJob(w, name, []string{"vm", "delete", name}, []byte(typed+"\n"))
}

func (s *Server) vmValues(ctx context.Context, name string) (string, []Value, cli.Result, error) {
	res, err := s.CLI.Run(ctx, []string{"vm", "settings", name}, nil)
	if err != nil || res.Code != 0 {
		return "", nil, res, err
	}
	version := ""
	for _, f := range res.Of("file") {
		version = field(f.Fields, 1)
	}
	out := []Value{}
	for _, v := range res.Of("value") {
		out = append(out, Value{field(v.Fields, 0), field(v.Fields, 1), field(v.Fields, 2)})
	}
	return version, out, res, nil
}

func (s *Server) vmSettings(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validateVMTarget(w, name) {
		return
	}
	version, vals, res, err := s.vmValues(r.Context(), name)
	if err != nil || res.Code != 0 {
		writeCmdErr(w, res, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": version, "values": vals})
}

func (s *Server) vmSet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validateVMTarget(w, name) {
		return
	}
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
	if row.Scope != "vm" {
		writeErr(w, http.StatusUnprocessableEntity, "refused", req.Key+" is not a VM setting", nil)
		return
	}
	if row.UI == "terminal" {
		writeErr(w, http.StatusUnprocessableEntity, "refused", req.Key+" is set from a terminal only", nil)
		return
	}
	if name == "default" && req.Key == "VSCBOX_VM_DOCKER" && req.Value != nil && *req.Value == "true" {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "VSCBOX_VM_DOCKER=true is not permitted on the default VM", nil)
		return
	}
	if req.Value != nil && strings.ContainsAny(*req.Value, "\n\r") {
		writeErr(w, http.StatusUnprocessableEntity, "refused", "a value is one line", nil)
		return
	}
	if !validateExpect(w, req.Expect) {
		return
	}
	repairingDefaultDocker := name == "default" && req.Key == "VSCBOX_VM_DOCKER" && (req.Value == nil || *req.Value == "false")
	ver, vals, res, err := s.vmValues(r.Context(), name)
	if err != nil || res.Code != 0 {
		if !repairingDefaultDocker {
			writeCmdErr(w, res, err)
			return
		}
		ver, vals = "", nil
	}
	if ver != "" && req.Expect != "" && req.Expect != ver {
		writeErr(w, http.StatusConflict, "conflict", "VM "+name+" settings changed since they were read — reload and try again", nil)
		return
	}
	if NeedsStepUp(row, current(vals, req.Key), req.Value) {
		if !s.checkStepUp(w, req.StepUp, auth.Binding("vm-set", name, req.Key, req.Value)) {
			return
		}
	}
	args := []string{"vm", "set", name}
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
	s.startVMJob(w, name, args, nil)
}

func vmSettingSummary(vmName, key string, value *string) (string, error) {
	if key != "VSCBOX_VM_MOUNTS" {
		return "", errors.New("that VM setting needs no passkey confirmation")
	}
	v := ""
	if value != nil {
		v = *value
	}
	return "allow VM " + vmName + " to mount these directories of your Mac, for every workspace in it: " + v, nil
}
