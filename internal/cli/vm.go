package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/lock"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vm"
	"github.com/cbegin/vscbox/internal/ws"
)

// First-class named VM management (`vscbox vm ...`):
//   - list|ls:     list default, registered VMs, and orphan vscbox-* profiles
//   - create:      register a named VM under ~/.vscbox/vms/<name>.conf
//   - start:       boot a VM (default: default) with loopback (+ userns if docker)
//   - stop:        gracefully down running workspaces and stop a VM
//   - restart:     unlock vaults, down workspaces, restart VM, bring workspaces up
//   - delete|rm:   delete an unreferenced named VM (Colima profile first, then conf)
//   - settings:    show scope: vm settings in effect and their sources
//   - set:         atomically update one scope: vm setting in <name>.conf

const vmUsage = "usage: vscbox vm list|create|start|stop|restart|delete|settings|set ..."

// vmIsWorkspace says whether a compose project is a workspace's: it is when a
// workspace folder of that name exists.
func (a *app) vmIsWorkspace(p string) bool {
	return ws.ValidName(p) && !isSymlink(a.wsPath(p)) && isRegular(a.wsPath(p)+"/compose.yaml")
}

// vmWorkspaces is the workspaces among running VM containers, once each.
func (a *app) vmWorkspaces(list []vmContainer) []string {
	var res []string
	seen := map[string]bool{}
	for _, ct := range list {
		if ct.Name == "" || !a.vmIsWorkspace(ct.Project) || seen[ct.Project] {
			continue
		}
		seen[ct.Project] = true
		res = append(res, ct.Project)
	}
	return res
}

// vmOthers describes every non-workspace container in list, for a refusal.
func (a *app) vmOthers(list []vmContainer) []string {
	var res []string
	for _, ct := range list {
		if ct.Name == "" || a.vmIsWorkspace(ct.Project) {
			continue
		}
		if ct.Project == "-" {
			res = append(res, ct.Name)
		} else {
			res = append(res, ct.Name+" (compose project "+ct.Project+")")
		}
	}
	return res
}

// fresh is a, about to load one workspace, with every setting cmdVM loaded
// or defaulted forgotten, keeping only what was set before it ran — the
// environment, which wins over any file as it does for every command.
func (a *app) fresh() *app {
	b := a.copy()
	b.cfg = a.cfg.Fresh()
	return b
}

// vmDownWS runs `compose down` for workspace n's containers inside VM vmName,
// whichever VM n's config names now: on a copy of the app so its config stays
// its own, keeping volumes. A vscbox.conf it cannot read is said and the down
// still runs, on the settings that could be read (vmDownConf).
func (a *app) vmDownWS(n, vmName string) error {
	var failed error
	err := scoped(func() error {
		b, p, err := a.vmDownConf(n, vmName)
		if err != nil {
			return err
		}
		// compose failing is held for after the scope; only a refusal
		// ends it here.
		err = b.compose(p, "down")
		if composeFailed(err) {
			failed = err
			return nil
		}
		return b.stmt(err)
	})
	if err != nil {
		return exitOf(out.Report(err))
	}
	return exitOf(failed)
}

// vmDownConf is what vmDownWS loads before its down, apart so a unit test can
// see it. It loads p/vscbox.conf without resolving VSCBOX_VM (because the
// workspace may now point to another or missing VM while still running in
// vmName), then targets vmName's Docker context directly.
func (a *app) vmDownConf(n, vmName string) (*app, string, error) {
	p := a.wsPath(n)
	b := a.fresh()
	var err error
	withStdout(devnullFile(), func() { b, err = b.loadOver(p+"/vscbox.conf", true) })
	if err != nil {
		return nil, p, err
	}
	return b.inVMContext(vmName), p, nil
}

// colimaHasProfileChecked reports whether `colima list` includes profile along
// with its lowercased status word (running, stopped, broken, ...), failing
// closed if `colima list` fails.
func (a *app) colimaHasProfileChecked(profile string) (bool, string, error) {
	list, err := a.colimaList()
	if err != nil {
		return false, "", out.FailErr("could not list Colima's VMs (colima list failed), so profile " + profile + " cannot be checked.\n" +
			"     Nothing was changed. Run the command again.")
	}
	for _, r := range colimaRows(list) {
		if len(r) > 0 && r[0] == profile {
			return true, ascii.Lower(fieldAt(r, 1)), nil
		}
	}
	return false, "", nil
}

// colimaProfileInfo holds one profile row parsed from `colima list --json`.
type colimaProfileInfo struct {
	Profile string
	Status  string
	CPUs    string
	Memory  string
	Disk    string
}

// colimaListJSON runs `colima list --json` once (never `colima ssh`) and
// parses NDJSON lines, a JSON array, or (as a compatibility fallback for simple
// table stubs) tabular `colima list` rows.
func (a *app) colimaListJSON() (map[string]colimaProfileInfo, error) {
	var b bytes.Buffer
	code := tool.Cmd{Env: a.environ(), Name: "colima", Args: []string{"list", "--json"}, Stdout: &b, Stderr: tool.Devnull()}.Run()
	if code != 0 {
		return nil, out.StatusOf(code)
	}
	text := strings.TrimSpace(b.String())
	res := map[string]colimaProfileInfo{}
	if text == "" {
		return res, nil
	}
	type rawRow struct {
		Name    string `json:"name"`
		Profile string `json:"profile"`
		Status  string `json:"status"`
		CPUs    any    `json:"cpus"`
		Memory  any    `json:"memory"`
		Disk    any    `json:"disk"`
	}
	addRow := func(r rawRow) {
		prof := conf.Or(r.Name, r.Profile)
		if prof == "" {
			return
		}
		res[prof] = colimaProfileInfo{
			Profile: prof,
			Status:  ascii.Lower(strings.TrimSpace(r.Status)),
			CPUs:    formatColimaCount(r.CPUs),
			Memory:  formatColimaSize(r.Memory),
			Disk:    formatColimaSize(r.Disk),
		}
	}
	switch text[0] {
	case '[':
		var arr []rawRow
		if err := json.Unmarshal([]byte(text), &arr); err != nil {
			return nil, err
		}
		for _, r := range arr {
			addRow(r)
		}
	case '{':
		for _, line := range ascii.Lines(text) {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var r rawRow
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				return nil, err
			}
			addRow(r)
		}
	default:
		// Tabular fallback: PROFILE STATUS ARCH CPUS MEMORY DISK ...
		for _, f := range colimaRows(text) {
			if len(f) == 0 {
				continue
			}
			res[f[0]] = colimaProfileInfo{
				Profile: f[0],
				Status:  ascii.Lower(fieldAt(f, 1)),
				CPUs:    fieldAt(f, 3),
				Memory:  fieldAt(f, 4),
				Disk:    fieldAt(f, 5),
			}
		}
	}
	return res, nil
}

func formatColimaCount(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return ""
	}
}

func formatColimaSize(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case float64:
		n := int64(x)
		if n <= 0 {
			return ""
		}
		const gib = int64(1) << 30
		const mib = int64(1) << 20
		if n >= gib && n%gib == 0 {
			return strconv.FormatInt(n/gib, 10) + "GiB"
		}
		if n >= gib {
			return strconv.FormatFloat(float64(n)/float64(gib), 'f', 1, 64) + "GiB"
		}
		if n >= mib && n%mib == 0 {
			return strconv.FormatInt(n/mib, 10) + "MiB"
		}
		if n >= mib {
			return strconv.FormatFloat(float64(n)/float64(mib), 'f', 1, 64) + "MiB"
		}
		return strconv.FormatInt(n, 10) + "B"
	default:
		return ""
	}
}

// sharedVMContextCheck refuses unless the daemon vscbox talks to for the
// default VM is Colima's default profile. A DOCKER_CONTEXT or DOCKER_HOST in
// your environment wins over vscbox's choice, and then the workspaces stopped
// first are in whatever daemon that names, while `colima stop` stops another VM.
func (a *app) sharedVMContextCheck() error {
	oc, hasC := a.cfg.OrigDockerContext.Value, a.cfg.OrigDockerContext.Set
	oh, hasH := a.cfg.OrigDockerHost.Value, a.cfg.OrigDockerHost.Set
	if !hasC && !hasH {
		return nil
	}
	ctx, got, what := "", "", ""
	if oh != "" {
		got = oh
	} else {
		ctx = oc
		if ctx == "" {
			ctx = a.activeContext()
		}
		// The context vscbox picks by itself: nothing to compare.
		if ctx == "colima" {
			return nil
		}
		got, _ = a.outputUnset([]string{"DOCKER_CONTEXT", "DOCKER_HOST"}, "docker", "context", "inspect", ctx, "--format", "{{.Endpoints.docker.Host}}")
	}
	want, _ := a.outputUnset([]string{"DOCKER_CONTEXT", "DOCKER_HOST"}, "docker", "context", "inspect", "colima", "--format", "{{.Endpoints.docker.Host}}")
	if want != "" && want == got {
		return nil
	}
	// Name each variable as it was set, an empty one included.
	if hasH {
		what = "DOCKER_HOST=" + conf.Or(oh, "(empty)")
	}
	if hasC {
		if what != "" {
			what += " and "
		}
		what += "DOCKER_CONTEXT=" + conf.Or(oc, "(empty)")
	}
	if ctx != "" && ctx != oc {
		what += " (so the active context, " + ctx + ")"
	}
	return out.RefusedErr("your environment points vscbox's default VM workspaces at " + what + ",\n" +
		"     which is not Colima's default profile, so the containers vscbox would touch are\n" +
		"     not in the VM that colima manages. Run this without DOCKER_CONTEXT and DOCKER_HOST set.")
}

// cmdVM dispatches `vscbox vm <subcommand> ...`.
func (a *app) cmdVM(args []string) error {
	if len(args) == 0 {
		return out.UsageErr(vmUsage)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list", "ls":
		return a.cmdVMList(rest)
	case "create":
		return a.cmdVMCreate(rest)
	case "start":
		return a.cmdVMStart(rest)
	case "stop":
		return a.cmdVMStopOrRestart("stop", rest)
	case "restart":
		return a.cmdVMStopOrRestart("restart", rest)
	case "delete", "rm":
		return a.cmdVMDelete(rest)
	case "settings":
		return a.cmdVMSettings(rest)
	case "set":
		return a.cmdVMSet(rest)
	default:
		return out.UsageErr(vmUsage)
	}
}

// cmdVMList runs `vscbox vm list` (alias `ls`): lists default, every registered
// VM, and any unregistered/orphan `vscbox-*` Colima profile. Never starts a
// stopped VM and never runs `colima ssh`. Fails closed per item when a VM's
// config fails validation (such as VSCBOX_VM_DOCKER=true on default).
func (a *app) cmdVMList(args []string) error {
	if len(args) > 0 {
		return out.UsageErr("usage: vscbox vm list")
	}
	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	home := a.env.VscboxHome
	colimaMode := a.cfg.Runtime == "colima"

	var names []string
	if colimaMode {
		names, err = vm.ListRegistered(home)
		if err != nil {
			return out.Report(err)
		}
	} else {
		names = []string{vm.DefaultName}
	}

	// Collect assigned workspaces per VM name.
	wsByVM := map[string][]string{}
	if isDirectory(a.cfg.WorkspacesDir) {
		for _, d := range entries(a.cfg.WorkspacesDir, "") {
			if isSymlink(d) || !isDirectory(d) {
				continue
			}
			if !isRegular(d+"/compose.yaml") && !isRegular(d+"/vscbox.conf") {
				continue
			}
			target := a.workspaceConfiguredVM(d)
			wsByVM[target] = append(wsByVM[target], basenameOf(d))
		}
	}

	var colimaProfiles map[string]colimaProfileInfo
	colimaListOK := false
	if colimaMode && a.haveColima() {
		if m, cerr := a.colimaListJSON(); cerr == nil {
			colimaProfiles = m
			colimaListOK = true
		}
	}

	if !out.Porcelain {
		out.Say(padRight("VM", 18) + " " + padRight("STATE", 12) + " " + padRight("SIZE", 16) + " " + padRight("DOCKER", 7) + " WORKSPACES")
	}

	registeredProfiles := map[string]bool{}
	for _, name := range names {
		prof := vm.Profile(name)
		registeredProfiles[prof] = true
		wsNames := wsByVM[name]
		wsCSV := strings.Join(wsNames, ",")
		holder := lock.VMHolderLine(home, vm.ColimaProfileFlag(name), a.environ())

		ci, hasLive := colimaProfiles[prof]
		liveCPUs, liveMem, liveDisk := ci.CPUs, ci.Memory, ci.Disk

		vcfg, rerr := vm.Resolve(a.env, home, name)
		if rerr != nil {
			detail := oneLine(squeezeSpaces(strings.TrimPrefix(out.AsExit(rerr).Reason, "error: ")))
			if out.Porcelain {
				out.Rec("vm", name, prof, "refused", "-", "-", "-", liveCPUs, liveMem, liveDisk, "-", "-", "-", "0", wsCSV, "-", holder, "false", detail)
			} else {
				out.Say(padRight(name, 18) + " " + out.CRed + padRight("refused", 12) + out.CReset + " " + padRight("-", 16) + " " + padRight("-", 7) + " " + conf.Or(strings.Join(wsNames, ", "), "-"))
				out.Say("  " + out.CDim + "└ " + detail + out.CReset)
			}
			continue
		}

		var state, detail string
		if !colimaMode {
			if a.sharedVM().runtimeUp() {
				state = "running"
			} else {
				state = "stopped"
			}
			detail = "external runtime (" + a.cfg.Runtime + ")"
		} else if !a.haveColima() {
			state = "unknown"
			detail = "colima is not installed"
		} else if !colimaListOK {
			state = "unknown"
			detail = "colima list failed"
		} else if hasLive {
			state = conf.Or(ci.Status, "unknown")
		} else {
			state = "not-created"
		}

		pending := ""
		if state == "running" {
			applied, hasApplied, aerr := vm.ReadApplied(home, name)
			if aerr != nil {
				detail = oneLine(squeezeSpaces(strings.TrimPrefix(out.AsExit(aerr).Reason, "error: ")))
				if out.Porcelain {
					out.Rec("vm", name, prof, "refused", vcfg.CPUs, vcfg.Memory, vcfg.Disk, liveCPUs, liveMem, liveDisk, vcfg.VMType, vcfg.MountType, boolStr(vcfg.Docker), "0", wsCSV, "-", holder, "false", detail)
				} else {
					out.Say(padRight(name, 18) + " " + out.CRed + padRight("refused", 12) + out.CReset + " " + padRight("-", 16) + " " + padRight("-", 7) + " " + conf.Or(strings.Join(wsNames, ", "), "-"))
					out.Say("  " + out.CDim + "└ " + detail + out.CReset)
				}
				continue
			}
			if hasApplied {
				pending, _ = vm.PendingClass(vcfg, applied)
			}
		}

		mounts := strings.Fields(vcfg.Mounts)
		mountCount := strconv.Itoa(len(mounts))
		dockerStr := boolStr(vcfg.Docker)
		if out.Porcelain {
			out.Rec("vm", name, prof, state,
				vcfg.CPUs, vcfg.Memory, vcfg.Disk,
				liveCPUs, liveMem, liveDisk,
				vcfg.VMType, vcfg.MountType, dockerStr, mountCount,
				wsCSV, pending, holder, "false", detail)
			for _, m := range mounts {
				out.Rec("vm-share", name, m, a.vmShareStatus(m))
			}
			continue
		}

		scolor := out.CDim
		switch state {
		case "running":
			scolor = out.CGrn
		case "broken", "refused":
			scolor = out.CRed
		}
		sizeCol := vcfg.CPUs + "c/" + vcfg.Memory + "G/" + vcfg.Disk + "G"
		dockerCol := "no"
		if vcfg.Docker {
			dockerCol = "yes"
		}
		wsCol := conf.Or(strings.Join(wsNames, ", "), "-")
		line := padRight(name, 18) + " "
		if len(name) > 18 {
			line = name + "\n" + padRight("", 18) + " "
		}
		out.Say(line + scolor + padRight(state, 12) + out.CReset + " " + padRight(sizeCol, 16) + " " + padRight(dockerCol, 7) + " " + wsCol)
		if pending != "" {
			if pending == "narrows" {
				out.Say("  " + out.CYel + "└ pending restart (narrows — running VM is wider than config): vscbox vm restart " + name + out.CReset)
			} else {
				out.Say("  " + out.CDim + "└ pending restart (" + pending + "): vscbox vm restart " + name + out.CReset)
			}
		}
		if detail != "" {
			out.Say("  " + out.CDim + "└ " + detail + out.CReset)
		}
	}

	// Unregistered / orphan vscbox-* profiles in Colima.
	if colimaListOK {
		var orphans []string
		for prof := range colimaProfiles {
			if strings.HasPrefix(prof, vm.ProfilePrefix) && !registeredProfiles[prof] {
				orphans = append(orphans, prof)
			}
		}
		sort.Strings(orphans)
		for _, prof := range orphans {
			ci := colimaProfiles[prof]
			shortName, ok := vm.NameFromProfile(prof)
			if !ok || shortName == "" {
				shortName = prof
			}
			st := conf.Or(ci.Status, "unknown")
			detail := "unregistered Colima profile (not in " + vm.Dir(home) + ")"
			if out.Porcelain {
				out.Rec("vm", shortName, prof, st, "-", "-", "-", ci.CPUs, ci.Memory, ci.Disk, "-", "-", "-", "0", "-", "-", "-", "true", detail)
			} else {
				sizeCol := "-"
				if ci.CPUs != "" || ci.Memory != "" || ci.Disk != "" {
					sizeCol = conf.Or(ci.CPUs, "?") + "c/" + conf.Or(ci.Memory, "?") + "/" + conf.Or(ci.Disk, "?")
				}
				out.Say(padRight(shortName, 18) + " " + out.CYel + padRight("orphan", 12) + out.CReset + " " + padRight(sizeCol, 16) + " " + padRight("-", 7) + " -")
				out.Say("  " + out.CDim + "└ unregistered Colima profile " + prof + " (" + st + "); inspect or delete: colima delete -f --data -p " + prof + out.CReset)
			}
		}
	}
	return nil
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// cmdVMCreate runs:
// vscbox vm create <name> [--cpus N] [--memory N] [--disk N]
//
//	[--vm-type vz|qemu] [--mount-type virtiofs|sshfs] [--docker] [--start]
func (a *app) cmdVMCreate(args []string) error {
	usage := "usage: vscbox vm create <name> [--cpus N] [--memory N] [--disk N] [--vm-type vz|qemu] [--mount-type virtiofs|sshfs] [--docker] [--start]"
	name := ""
	cpus, mem, disk, vmType, mountType := "", "", "", "", ""
	docker, start := false, false
	takeVal := func(flag string, i *int) (string, error) {
		if *i+1 >= len(args) || args[*i+1] == "" {
			return "", out.UsageErr(flag + " requires a non-empty value\n" + usage)
		}
		*i++
		return args[*i], nil
	}
	takeEq := func(flag, v string) (string, error) {
		if v == "" {
			return "", out.UsageErr(flag + " requires a non-empty value\n" + usage)
		}
		return v, nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--cpus":
			v, err := takeVal("--cpus", &i)
			if err != nil {
				return err
			}
			cpus = v
		case strings.HasPrefix(arg, "--cpus="):
			v, err := takeEq("--cpus", strings.TrimPrefix(arg, "--cpus="))
			if err != nil {
				return err
			}
			cpus = v
		case arg == "--memory":
			v, err := takeVal("--memory", &i)
			if err != nil {
				return err
			}
			mem = v
		case strings.HasPrefix(arg, "--memory="):
			v, err := takeEq("--memory", strings.TrimPrefix(arg, "--memory="))
			if err != nil {
				return err
			}
			mem = v
		case arg == "--disk":
			v, err := takeVal("--disk", &i)
			if err != nil {
				return err
			}
			disk = v
		case strings.HasPrefix(arg, "--disk="):
			v, err := takeEq("--disk", strings.TrimPrefix(arg, "--disk="))
			if err != nil {
				return err
			}
			disk = v
		case arg == "--vm-type":
			v, err := takeVal("--vm-type", &i)
			if err != nil {
				return err
			}
			vmType = v
		case strings.HasPrefix(arg, "--vm-type="):
			v, err := takeEq("--vm-type", strings.TrimPrefix(arg, "--vm-type="))
			if err != nil {
				return err
			}
			vmType = v
		case arg == "--mount-type":
			v, err := takeVal("--mount-type", &i)
			if err != nil {
				return err
			}
			mountType = v
		case strings.HasPrefix(arg, "--mount-type="):
			v, err := takeEq("--mount-type", strings.TrimPrefix(arg, "--mount-type="))
			if err != nil {
				return err
			}
			mountType = v
		case arg == "--docker":
			docker = true
		case arg == "--start":
			start = true
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && name != ""):
			return out.UsageErr("unknown option: " + arg + "\n" + usage)
		default:
			if name != "" {
				return out.UsageErr(usage)
			}
			name = arg
		}
	}
	if name == "" {
		return out.UsageErr(usage)
	}
	if err := vm.ValidateCreateName(name); err != nil {
		return out.Report(err)
	}

	vcfg := vm.DefaultConfig(name)
	if cpus != "" {
		vcfg.CPUs = cpus
	}
	if mem != "" {
		vcfg.Memory = mem
	}
	if disk != "" {
		vcfg.Disk = disk
	}
	if vmType != "" {
		vcfg.VMType = vmType
	}
	if mountType != "" {
		vcfg.MountType = mountType
	}
	if docker {
		vcfg.Docker = true
		vcfg.DockerRaw = "true"
	}
	if err := vm.Validate(vcfg); err != nil {
		return out.Report(err)
	}

	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	if rt := a.cfg.Runtime; rt != "colima" {
		return out.RefusedErr("VSCBOX_RUNTIME=" + rt + ": named VMs require VSCBOX_RUNTIME=colima (under " + rt + ", only the default VM is available)")
	}
	if !a.haveColima() {
		return out.FailErr("colima is not installed. Run: vscbox doctor")
	}

	home := a.env.VscboxHome
	prof := vm.Profile(name)
	if err := a.stmt(a.vmStartLock(vm.ColimaProfileFlag(name))); err != nil {
		return err
	}
	already, err := vm.Exists(home, name)
	if err != nil {
		return out.Report(err)
	}
	if already {
		return out.RefusedErr("VM '" + name + "' already exists (" + vm.ConfPath(home, name) + ")")
	}

	// Colima profile and orphan data-disk collision guard: never silently adopt
	// a pre-existing profile or stale Lima disk.
	hasProf, _, err := a.colimaHasProfileChecked(prof)
	if err != nil {
		return err
	}
	if hasProf {
		return out.RefusedErr("Colima profile " + prof + " already exists on this Mac, so VM '" + name + "' cannot be created.\n" +
			"     It may hold volumes from an earlier workspace or VM. Inspect what is in it:\n" +
			"       colima -p " + prof + " ssh -- docker volume ls\n" +
			"     Then delete it first if it is no longer needed:\n" +
			"       colima delete -f --data -p " + prof)
	}
	if disksDir := a.colimaDisksDir(); disksDir != "" {
		diskPath := disksDir + "/colima-" + prof
		if exists(diskPath) || isSymlink(diskPath) {
			return out.RefusedErr("an orphan Colima data disk for " + prof + " already exists at " + diskPath + ".\n" +
				"     Creating VM '" + name + "' would adopt stale volumes from that disk. Inspect or remove it first:\n" +
				"       colima delete -f --data -p " + prof + "\n" +
				"     (or inspect " + diskPath + " before deleting it)")
		}
	}

	if err := vm.WriteConf(home, name, vm.RenderConf(vcfg), false); err != nil {
		return out.Report(err)
	}

	state := "not-created"
	if start {
		resolved, err := vm.Resolve(a.env, home, name)
		if err != nil {
			return out.Report(err)
		}
		va := a.selectNamedVM(resolved)
		if _, err := va.ensureRuntime(); err != nil {
			return err
		}
		state = "running"
	}

	if out.Porcelain {
		out.Rec("vm", name, prof, state)
		return nil
	}
	if start {
		out.Ok("created and started VM " + name + " (Colima profile " + prof + ", " + vm.ConfPath(home, name) + ")")
	} else {
		out.Ok("created VM " + name + " (" + vm.ConfPath(home, name) + ")")
		out.Say("  assign a workspace:  " + out.CBld + "vscbox new <ws> --vm " + name + out.CReset + "   (boots on first up, or: vscbox vm start " + name + ")")
	}
	return nil
}

// cmdVMStart runs `vscbox vm start [<name>]` (default: `default`).
func (a *app) cmdVMStart(args []string) error {
	usage := "usage: vscbox vm start [<name>]"
	if len(args) > 1 {
		return out.UsageErr(usage)
	}
	name := vm.DefaultName
	if len(args) == 1 {
		if strings.HasPrefix(args[0], "-") {
			return out.UsageErr(usage)
		}
		name = args[0]
	}
	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	if rt := a.cfg.Runtime; rt != "colima" {
		return out.RefusedErr("VSCBOX_RUNTIME=" + rt + ": the VM is yours to manage, not vscbox's")
	}
	if !a.haveColima() {
		return out.FailErr("colima is not installed. Run: vscbox doctor")
	}
	vcfg, err := a.resolveExistingVM(name)
	if err != nil {
		return err
	}
	if name == vm.DefaultName {
		if err := a.sharedVMContextCheck(); err != nil {
			return err
		}
	}
	va := a.selectNamedVM(vcfg)
	if err := va.stmt(va.vmStartLock(va.own.ColimaProfile)); err != nil {
		return err
	}
	if va.runtimeUp() {
		// Already running: idempotently reapply runtime rules without
		// overwriting .applied-<name> so pending-restart warnings stay accurate.
		// Never widen userns=0 on a VM that booted with VSCBOX_VM_DOCKER=false
		// (recorded in .applied-<name>); that requires `vscbox vm restart`.
		va.applyLoopbackBlock()
		va.repairColimaDNS()
		if vcfg.Docker {
			forbids, ferr := va.vmAppliedForbidsDocker(name)
			if ferr != nil {
				return out.Report(ferr)
			}
			if forbids {
				out.Warn("VM " + name + " was started with VSCBOX_VM_DOCKER=false; VSCBOX_VM_DOCKER=true applies after: vscbox vm restart " + name)
			} else {
				va.applyVMUserns()
			}
		}
		if out.Porcelain {
			out.Rec("vm", name, vcfg.Profile, "running")
			return nil
		}
		out.Ok("VM " + name + " is already running")
		return nil
	}
	if _, err := va.ensureRuntime(); err != nil {
		return err
	}
	if out.Porcelain {
		out.Rec("vm", name, vcfg.Profile, "running")
		return nil
	}
	out.Ok("VM " + name + " started")
	return nil
}

// resolveExistingVM calls vm.Resolve and converts vm.ErrNotFound into a clean
// NotFoundErr (exit 6).
func (a *app) resolveExistingVM(name string) (vm.Config, error) {
	vcfg, err := vm.Resolve(a.env, a.env.VscboxHome, name)
	if err != nil {
		if errors.Is(err, vm.ErrNotFound) {
			return vm.Config{}, out.NotFoundErr("no such VM: " + name + "  (try: vscbox vm list)")
		}
		return vm.Config{}, out.Report(err)
	}
	return vcfg, nil
}

// cmdVMStopOrRestart runs `vscbox vm stop|restart [<name>] [--force]`.
func (a *app) cmdVMStopOrRestart(what string, args []string) error {
	usage := "usage: vscbox vm " + what + " [<name>] [--force]"
	name := ""
	force := false
	for _, arg := range args {
		switch {
		case arg == "--force":
			force = true
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr(usage)
		default:
			if name != "" {
				return out.UsageErr(usage)
			}
			name = arg
		}
	}
	if name == "" {
		name = vm.DefaultName
	}

	g, err := a.loadGlobal()
	if err != nil {
		return err
	}
	a = g
	if rt := a.cfg.Runtime; rt != "colima" {
		return out.RefusedErr("VSCBOX_RUNTIME=" + rt + ": the VM is yours to manage, not vscbox's")
	}
	if !a.haveColima() {
		return out.FailErr("colima is not installed. Run: vscbox doctor")
	}
	vcfg, err := a.resolveExistingVM(name)
	if err != nil {
		return err
	}
	if name == vm.DefaultName {
		if err := a.sharedVMContextCheck(); err != nil {
			return err
		}
	}
	va := a.selectNamedVM(vcfg)
	_, state, err := va.colimaHasProfileChecked(vcfg.Profile)
	if err != nil {
		return err
	}
	if what == "stop" && state != "running" {
		s := ""
		if state != "" {
			s = " (colima: " + state + ")"
		}
		if out.Porcelain {
			out.Rec("vm", name, vcfg.Profile, conf.Or(state, "stopped"))
		}
		out.Ok("VM " + name + " is not running" + s)
		return nil
	}

	past := "stopped"
	if what != "stop" {
		past = "restarted"
	}
	var list []vmContainer
	var found, others, stopped, again, moved, dockerSkipped []string
	// wsBlockedByNoDocker reports whether workspace n asks for VSCBOX_DOCKER=true
	// while the VM being restarted no longer permits Docker-in-box.
	wsBlockedByNoDocker := func(n string) bool {
		if vcfg.Docker {
			return false
		}
		if envV, ok := a.env.Lookup("VSCBOX_DOCKER"); ok && envV != "" {
			return envV == "true"
		}
		var v string
		out.Quiet(func() { v = va.confValue(va.wsPath(n)+"/vscbox.conf", "VSCBOX_DOCKER") })
		return v == "true"
	}
	if err := va.stmt(va.vmStartLock(va.own.ColimaProfile)); err != nil {
		return err
	}
	// Lock every workspace assigned to this VM. Only real workspace folders: a
	// link there would put the lock wherever it points (vmIsWorkspace).
	for _, n := range va.vmNeighbours(name, "") {
		if !va.vmIsWorkspace(n) {
			continue
		}
		if err := va.stmt(va.lockWorkspace(va.wsPath(n))); err != nil {
			return err
		}
	}
	if va.runtimeUp() {
		var err error
		list, err = va.vmContainers()
		if err != nil {
			if !force {
				return out.FailErr("could not list the containers in VM " + name + ", so none could be stopped first.\n" +
					"     vscbox vm " + what + " " + name + " --force does it anyway: what runs in it may start again by itself\n" +
					"     when the VM next starts.")
			}
			list = nil
		}
		found = va.vmWorkspaces(list)
		others = va.vmOthers(list)
		// A workspace found running here whose config now names another VM:
		// lock it too, so nothing starts it while the VM goes down — and
		// before the refusal below, so a busy one is reported as busy.
		for _, n := range found {
			if err := va.stmt(va.lockWorkspace(va.wsPath(n))); err != nil {
				return err
			}
		}
	} else if state == "running" && !force {
		return out.FailErr("Colima says VM " + name + " is running, but its Docker daemon does not answer,\n" +
			"     so nothing in it could be stopped first. vscbox vm " + what + " " + name + " --force does it anyway.")
	}
	if len(others) > 0 {
		if !force {
			return out.RefusedErr("VM " + name + " is running containers that are not a workspace's:\n" +
				indentLines(strings.Join(others, "\n"), "       ") + "\n" +
				"     Stopping the VM stops them too, and they may start again by themselves when it next starts.\n" +
				"     Stop them first (" + va.dockerCmd() + " stop <name>), or: vscbox vm " + what + " " + name + " --force")
		}
		out.Warn("--force: these are not a workspace's, and the VM stop kills them: " + strings.Join(others, " "))
	}
	// For `vm restart`, unlock the vault BEFORE stopping any running workspace
	// or the VM so a locked vault (exit 8) or wrong passphrase never leaves
	// boxes stopped. Each restarted workspace's `cmdUp` then reuses the
	// unlocked key/bundle in va.own.Vault without prompting again.
	if what == "restart" && len(found) > 0 {
		assignedList := va.vmNeighbours(name, "")
		var willRestart []string
		for _, n := range found {
			if slices.Contains(assignedList, n) && !wsBlockedByNoDocker(n) {
				willRestart = append(willRestart, n)
			}
		}
		if len(willRestart) > 0 {
			if err := va.vaultMultiBundle(willRestart); err != nil {
				return err
			}
			// Validate every workspace's extracted sub-bundle BEFORE stopping
			// any workspace or restarting the VM so a partial/invalid bundle
			// from --vault-fd or agent.sock never leaves running boxes stopped.
			if va.own.Vault.bundle != nil {
				for _, n := range willRestart {
					p := va.wsPath(n)
					wa, err := va.fresh().loadWorkspace(p)
					if err != nil {
						return err
					}
					sub, err := extractWorkspaceBundle(va.own.Vault.bundle, n)
					if err != nil {
						return err
					}
					preProxies, err := wa.precheckWorkspaceProxySecrets(p, n)
					if err != nil {
						return err
					}
					if err := wa.validateBundleForUp(n, p, sub, false, wa.isDefaultSSHKey(), preProxies); err != nil {
						return err
					}
				}
			}
		}
	}
	if len(found) > 0 {
		s := ""
		for _, n := range found {
			s += n + " "
		}
		out.Say("Stopping the workspaces running in it: " + s)
	}
	assignedNow := va.vmNeighbours(name, "")
	for _, n := range found {
		if va.vmDownWS(n, name) == nil {
			stopped = append(stopped, n)
			// Only workspaces whose config still names this VM (and whose
			// Docker-in-box requirement this VM still permits) are started
			// again; moved boxes need `up --switch-vm`, and Docker-blocked
			// boxes are left stopped with a clear warning after the VM restarts.
			if slices.Contains(assignedNow, n) {
				if what == "restart" && wsBlockedByNoDocker(n) {
					dockerSkipped = append(dockerSkipped, n)
				} else {
					again = append(again, n)
				}
			} else {
				moved = append(moved, n)
			}
		} else if force {
			out.Warn("could not stop " + n + " first; --force: the VM stop kills it, and it may start again by itself")
		} else {
			s := ""
			if len(stopped) > 0 {
				s = " Already stopped: " + strings.Join(stopped, " ") + "."
			}
			return out.FailErr("could not stop " + n + ", so VM " + name + " was not " + past + "." + s + "\n" +
				"     See the output above, or: vscbox vm " + what + " " + name + " --force")
		}
	}
	// Once more, holding every lock: a workspace made after the first look,
	// or a `docker run` of vscbox's that takes no lock, may have started since.
	if !force && va.runtimeUp() {
		cs, err := va.vmContainers()
		if err != nil {
			cs = []vmContainer{{Project: "?", Name: "(could not list them)"}}
		}
		if len(cs) > 0 {
			names := make([]string, 0, len(cs))
			for _, ct := range cs {
				names = append(names, "       "+ct.Name)
			}
			s := ""
			if len(stopped) > 0 {
				s = " Already stopped: " + strings.Join(stopped, " ") + "."
			}
			return out.BusyErr("something started in VM " + name + " while it was being stopped:\n" +
				strings.Join(names, "\n") + "\n" +
				"     The VM was not touched." + s + " Run vscbox vm " + what + " " + name + " again.")
		}
	}

	before := va.activeContext()
	if what == "stop" {
		out.Say("Stopping VM " + name + "...")
		o, err := va.combinedOutput("colima", va.colimaArgs("stop")...)
		if err != nil {
			return out.FailErr("could not stop VM " + name + ":\n" + tool.Trimmed(indentLines(o+"\n", "       ")) + "\n     Stop it by hand with: colima" + va.profileSuffix(" -p ") + " stop")
		}
		va.contextMovedNote(before)
		s := ""
		if len(stopped) > 0 {
			s = "; stopped first: " + strings.Join(stopped, " ")
		}
		if out.Porcelain {
			out.Rec("vm", name, vcfg.Profile, "stopped")
		}
		out.Ok("VM " + name + " stopped" + s + ". vscbox up <name> starts it again.")
		return nil
	}
	out.Say("Restarting VM " + name + " with " + vcfg.CPUs + " CPUs, " + vcfg.Memory + " GB memory, " + vcfg.Disk + " GB disk...")
	stoppedColima := false
	if state == "running" || va.runtimeUp() {
		o, cerr := va.combinedOutput("colima", va.colimaArgs("stop")...)
		if cerr != nil {
			return out.FailErr("could not stop VM " + name + " before restarting it:\n" +
				tool.Trimmed(indentLines(o+"\n", "       ")) + "\n" +
				"     Stop it by hand with: colima" + va.profileSuffix(" -p ") + " stop")
		}
		stoppedColima = true
	}
	// The start lock is already held; ensureRuntime's re-entrancy preserves it
	// across the Colima start and writes .applied-<name>.
	started, err := va.ensureRuntime()
	if err != nil {
		return va.stmt(err)
	}
	if stoppedColima && !started {
		return out.FailErr("VM " + name + " is still answering after 'colima stop', so it was not restarted and its live settings/mounts did not change.\n" +
			"     Stop it by hand with: colima" + va.profileSuffix(" -p ") + " stop")
	}
	va.contextMovedNote(before)
	for _, n := range again {
		if scoped(func() error { return out.Report(va.fresh().cmdUp([]string{n})) }) != nil {
			out.Warn("could not start " + n + " again: vscbox up " + n)
		}
	}
	for _, n := range dockerSkipped {
		out.Warn(n + " has VSCBOX_DOCKER=true, which VM " + name + " no longer permits (VSCBOX_VM_DOCKER=false); it was stopped and not started again.\n" +
			"     Turn Docker off (`vscbox set " + n + " VSCBOX_DOCKER=false && vscbox up " + n + "`) or move " + n + " to a --docker VM.")
	}
	for _, n := range moved {
		out.Warn(n + " was running in VM " + name + ", but its config now targets another VM; it was stopped, not started again.\n" +
			"     vscbox up " + n + " --switch-vm moves it there, deleting what it has in VM " + name + ", its code too.")
	}
	s := ""
	if len(again) > 0 {
		s = "; started again: " + strings.Join(again, " ")
	}
	if out.Porcelain {
		out.Rec("vm", name, vcfg.Profile, "running")
	}
	out.Ok("VM " + name + " restarted" + s)
	return nil
}

// cmdVMDelete runs `vscbox vm delete <name> [--force]`.
func (a *app) cmdVMDelete(args []string) error {
	usage := "usage: vscbox vm delete <name> [--force]"
	name := ""
	force := false
	for _, arg := range args {
		switch {
		case arg == "--force":
			force = true
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr(usage)
		default:
			if name != "" {
				return out.UsageErr(usage)
			}
			name = arg
		}
	}
	if name == "" {
		return out.UsageErr(usage)
	}
	if name == vm.DefaultName {
		return out.RefusedErr("cannot delete the built-in default VM (use 'vscbox vm stop' to stop it)")
	}
	if !vm.ValidName(name) {
		return out.RefusedErr("invalid VM name: '" + name + "' (use " + vm.NameRule + ")")
	}

	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	if rt := a.cfg.Runtime; rt != "colima" {
		return out.RefusedErr("VSCBOX_RUNTIME=" + rt + ": named VMs require VSCBOX_RUNTIME=colima")
	}
	if !a.haveColima() {
		return out.FailErr("colima is not installed. Run: vscbox doctor")
	}

	home := a.env.VscboxHome
	prof := vm.Profile(name)
	// Avoid creating VSCBOX_HOME on disk when the named VM cannot exist.
	if _, serr := os.Lstat(home); os.IsNotExist(serr) {
		return out.NotFoundErr("no such VM: " + name + "  (try: vscbox vm list)")
	}
	if err := a.stmt(a.vmStartLock(vm.ColimaProfileFlag(name))); err != nil {
		return err
	}
	ok, err := vm.Exists(home, name)
	if err != nil {
		return out.Report(err)
	}
	if !ok {
		return out.NotFoundErr("no such VM: " + name + "  (try: vscbox vm list)")
	}

	// Refuse while ANY workspace folder references this VM via VSCBOX_VM or .vm
	// (failing closed if WorkspacesDir or any workspace config/.vm is unreadable).
	refs, rerr := a.vmReferencingWorkspaces(name)
	if rerr != nil {
		return rerr
	}
	if len(refs) > 0 {
		var lines []string
		for _, r := range refs {
			var how []string
			if r.ByConf {
				how = append(how, "VSCBOX_VM="+name)
			}
			if r.ByMark {
				how = append(how, ".vm="+name)
			}
			lines = append(lines, "       "+r.Name+" ("+strings.Join(how, ", ")+")")
		}
		return out.RefusedErr("VM '" + name + "' is still referenced by workspace(s):\n" +
			strings.Join(lines, "\n") + "\n" +
			"     Move each workspace first (`vscbox set <ws> VSCBOX_VM=<other>` then `vscbox up <ws> --switch-vm`)\n" +
			"     or destroy it (`vscbox destroy <ws>`) before deleting VM '" + name + "'.")
	}

	// Check Colima state once (fail closed if colima list fails).
	hasProf, st, err := a.colimaHasProfileChecked(prof)
	if err != nil {
		return err
	}
	va := a.inVMContext(name)
	if hasProf {
		if st == "running" {
			if va.runtimeUp() {
				list, lerr := va.vmContainers()
				if lerr != nil {
					if !force {
						return out.FailErr("could not list the containers in VM " + name + ".\n" +
							"     Run with --force to delete anyway: vscbox vm delete " + name + " --force")
					}
				} else if len(list) > 0 {
					others := va.vmOthers(list)
					if len(others) == 0 {
						// Fallback: show all running containers if vmIsWorkspace matched.
						for _, ct := range list {
							if ct.Name != "" {
								others = append(others, ct.Name)
							}
						}
					}
					if !force {
						return out.RefusedErr("VM " + name + " is running containers:\n" +
							indentLines(strings.Join(others, "\n"), "       ") + "\n" +
							"     Stop them first (" + va.dockerCmd() + " stop <name>), or: vscbox vm delete " + name + " --force")
					}
					out.Warn("--force: deleting VM " + name + " with running containers: " + strings.Join(others, " "))
				}
			} else if !force {
				return out.FailErr("Colima says VM " + name + " is running, but its Docker daemon does not answer.\n" +
					"     Run with --force to delete anyway: vscbox vm delete " + name + " --force")
			}
		} else {
			// Stopped/broken profile: never boot a VM just to delete it.
			out.Warn("VM " + name + " is not running, so its images and volumes were not inspected; anything inside " + prof + " will be deleted with it.")
		}
	}

	out.Say("About to permanently delete VM " + out.CBld + name + out.CReset + ":")
	out.Say("  " + vm.ConfPath(home, name))
	if hasProf {
		out.Say("  Colima profile " + prof + " (with every image, container and volume in it)")
	}
	out.Stdout.WriteString("Type the VM name to confirm: ")
	ans := readAnswer()
	if out.Porcelain {
		// End the prompt line so subsequent porcelain records start at column 0.
		out.Stdout.WriteString("\n")
	}
	if ans != name {
		return out.CancelledErr("Cancelled. Nothing was deleted.")
	}

	// Delete the Colima profile FIRST so a failed delete never leaves an
	// unregistered orphan profile behind.
	if hasProf {
		before := va.activeContext()
		out.Say("Deleting Colima profile " + prof + "...")
		va.colimaQuiet("stop")
		if !va.colimaQuiet("delete", "-f", "--data") {
			return out.FailErr("could not delete Colima profile " + prof + ", so " + vm.ConfPath(home, name) + " was kept.\n" +
				"     Delete it by hand and retry:\n" +
				"       colima delete -f --data -p " + prof)
		}
		va.contextMovedNote(before)
	}
	if err := vm.RemoveFiles(home, name); err != nil {
		return out.Report(err)
	}
	if out.Porcelain {
		out.Rec("vm", name, prof, "deleted")
		return nil
	}
	out.Ok("VM " + name + " deleted")
	return nil
}

// cmdVMSettings runs `vscbox vm settings [<name>]`.
func (a *app) cmdVMSettings(args []string) error {
	usage := "usage: vscbox vm settings [<name>]"
	if len(args) > 1 {
		return out.UsageErr(usage)
	}
	name := vm.DefaultName
	if len(args) == 1 {
		if strings.HasPrefix(args[0], "-") {
			return out.UsageErr(usage)
		}
		name = args[0]
	}
	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	if rt := a.cfg.Runtime; rt != "colima" {
		return out.RefusedErr("VSCBOX_RUNTIME=" + rt + ": VM settings require VSCBOX_RUNTIME=colima")
	}
	home := a.env.VscboxHome
	vcfg, err := vm.ReadRaw(a.env, home, name)
	if err != nil {
		if errors.Is(err, vm.ErrNotFound) {
			return out.NotFoundErr("no such VM: " + name + "  (try: vscbox vm list)")
		}
		return out.Report(err)
	}
	// Refuse VSCBOX_VM_DOCKER=true from env on default, but still display a
	// hand-edited default.conf so the CLI and web console can show and repair it
	// (`vscbox vm set default --unset VSCBOX_VM_DOCKER`).
	if name == vm.DefaultName && vcfg.Sources["VSCBOX_VM_DOCKER"] == "env" && vcfg.Docker {
		return out.RefusedErr(vm.ErrDockerOnDefault.Error() + ".\n" +
			"     Create a named VM for Docker-in-box instead: vscbox vm create <name> --docker")
	}
	if name == vm.DefaultName && vcfg.FileDockerTrue && !out.Porcelain {
		out.Warn(vm.ErrDockerOnDefault.Error() + ". Repair with: vscbox vm set default --unset VSCBOX_VM_DOCKER")
	}
	if out.Porcelain {
		ver, verr := vm.Version(home, name)
		if verr != nil {
			return out.Report(verr)
		}
		out.Rec("file", "conf", ver)
	}
	for _, k := range vm.Keys {
		val := vcfg.Value(k)
		src := vcfg.Sources[k]
		if out.Porcelain {
			out.Rec("value", k, val, src)
		} else {
			if val == "" {
				val = "(empty)"
			}
			out.Say(padRight(k, 28) + " " + padRight(src, 10) + " " + val)
		}
	}
	return nil
}

// cmdVMSet runs:
// vscbox vm set <name> KEY=VALUE [--expect <version>]
// vscbox vm set <name> --unset KEY [--expect <version>]
func (a *app) cmdVMSet(args []string) error {
	usage := "usage: vscbox vm set <name> KEY=VALUE [--expect <version>]\n" +
		"       vscbox vm set <name> --unset KEY [--expect <version>]"
	name, kv, unset, expect := "", "", false, ""
	for len(args) > 0 {
		arg := args[0]
		switch {
		case arg == "--expect":
			if len(args) < 2 {
				return out.UsageErr(usage)
			}
			expect = args[1]
			args = args[1:]
		case arg == "--unset":
			if len(args) < 2 {
				return out.UsageErr(usage)
			}
			unset, kv = true, args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && name != ""):
			return out.UsageErr("unknown option: " + arg + "\n" + usage)
		default:
			switch {
			case name == "":
				name = arg
			case kv == "":
				kv = arg
			default:
				return out.UsageErr(usage)
			}
		}
		args = args[1:]
	}
	if name == "" || kv == "" {
		return out.UsageErr(usage)
	}
	key, val := kv, ""
	if !unset {
		i := strings.IndexByte(kv, '=')
		if i < 0 {
			return out.UsageErr(usage)
		}
		key, val = kv[:i], kv[i+1:]
	}
	if !vm.ValidName(name) {
		return out.RefusedErr("invalid VM name: '" + name + "' (use " + vm.NameRule + ")")
	}
	if !validConfigKey(key) {
		return out.RefusedErr(key + " is not a setting vscbox knows (vscbox settings lists them)")
	}
	row, ok := conf.SchemaRow(key)
	if !ok {
		return out.RefusedErr(key + " is not a setting vscbox knows (vscbox settings lists them)")
	}
	if row.Scope != "vm" {
		if row.Scope == "global" {
			return out.RefusedErr(key + " is a global setting, not a VM setting. Use: vscbox set --global " + key + "=...")
		}
		return out.RefusedErr(key + " is a workspace setting, not a VM setting. Use: vscbox set <workspace> " + key + "=...")
	}

	// Unconditionally refuse VSCBOX_VM_DOCKER=true on default (value or env,
	// while still permitting --unset or =false to repair a hand-edited file).
	repairingDefaultDocker := name == vm.DefaultName && key == "VSCBOX_VM_DOCKER" && (unset || val == "false")
	if name == vm.DefaultName && !unset && key == "VSCBOX_VM_DOCKER" && val == "true" {
		return out.RefusedErr(vm.ErrDockerOnDefault.Error() + ".\n" +
			"     Create a named VM for Docker-in-box instead: vscbox vm create <name> --docker")
	}
	if name == vm.DefaultName && !repairingDefaultDocker && a.env.Get("VSCBOX_VM_DOCKER") == "true" {
		return out.RefusedErr(vm.ErrDockerOnDefault.Error() + ".\n" +
			"     Create a named VM for Docker-in-box instead: vscbox vm create <name> --docker")
	}

	if !unset {
		if err := a.settingValueCheck(key, val, ""); err != nil {
			return err
		}
	}

	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	if rt := a.cfg.Runtime; rt != "colima" {
		return out.RefusedErr("VSCBOX_RUNTIME=" + rt + ": VM settings require VSCBOX_RUNTIME=colima")
	}

	home := a.env.VscboxHome
	if name != vm.DefaultName {
		if _, serr := os.Lstat(home); os.IsNotExist(serr) {
			return out.NotFoundErr("no such VM: " + name + "  (try: vscbox vm list)")
		}
	}
	if err := a.stmt(a.vmStartLock(vm.ColimaProfileFlag(name))); err != nil {
		return err
	}
	existsVM, err := vm.Exists(home, name)
	if err != nil {
		return out.Report(err)
	}
	if !existsVM {
		return out.NotFoundErr("no such VM: " + name + "  (try: vscbox vm list)")
	}
	// Refuse any non-repair edit on default if default.conf already carries
	// hand-edited VSCBOX_VM_DOCKER=true (while still letting --unset / =false
	// repair the file).
	if name == vm.DefaultName && !repairingDefaultDocker {
		rawCfg, rerr := vm.ReadRaw(a.env, home, name)
		if rerr != nil {
			return out.Report(rerr)
		}
		if rawCfg.Docker || rawCfg.FileDockerTrue {
			return out.RefusedErr(vm.ErrDockerOnDefault.Error() + ".\n" +
				"     Repair default.conf first (`vscbox vm set default --unset VSCBOX_VM_DOCKER`),\n" +
				"     or create a named VM for Docker-in-box: vscbox vm create <name> --docker")
		}
	}
	if expect != "" {
		got, err := vm.Version(home, name)
		if err != nil {
			return out.Report(err)
		}
		if got != expect {
			f := vm.ConfPath(home, name)
			return out.ConflictErr(f + " changed since it was read (it is now at version " + got + ", not " + expect + ").\n" +
				"     Nothing was written. Read it again, and make the change against what is there now.")
		}
	}

	raw, _, err := vm.ReadConfBytes(home, name)
	if err != nil {
		return out.Report(err)
	}
	updated := confWriteBytes(raw, key, val, !unset)
	if err := vm.WriteConf(home, name, updated, true); err != nil {
		return out.Report(err)
	}
	if out.Porcelain {
		ver, _ := vm.Version(home, name)
		out.Rec("file", "conf", ver)
		return nil
	}
	f := vm.ConfPath(home, name)
	if unset {
		out.Ok("unset " + key + " in " + f)
	} else {
		out.Ok(key + "=" + val + " in " + f)
	}
	out.Say("It applies from the next:  " + out.CBld + "vscbox vm restart " + name + out.CReset)
	return nil
}
