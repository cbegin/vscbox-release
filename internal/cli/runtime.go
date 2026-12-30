package cli

import (
	"archive/tar"
	"bytes"
	_ "embed"
	"errors"
	"net/netip"
	"os"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vm"
	"github.com/cbegin/vscbox/internal/ws"
)

// The container runtime: Colima's VMs, the docker CLI's contexts, and what
// vscbox changes in a VM.

// VMHostLoopback is the VM's gateway, which forwards to the
// Mac's loopback, and the host aliases that resolve to it. Blocking this one
// address covers host.docker.internal and host.lima.internal too.
const VMHostLoopback = "192.168.5.2"

// VMUsernsSysctl is Ubuntu 24.04, which Colima's VM runs,
// blocks unprivileged user namespaces with an AppArmor restriction, and
// rootlesskit cannot create its namespace without it.
const VMUsernsSysctl = "kernel.apparmor_restrict_unprivileged_userns"

// VMDockerSock is the VM's socket, named only so the checks
// can refuse it by name. vscbox renders no bind of this, ever.
const VMDockerSock = "/var/run/docker.sock"

// colimaDNSRepairScript is run via `colima ssh -- sudo sh -s` to repair stale
// dnsmasq listen-address entries left by upstream abiosoft/colima#1667.
//
//go:embed colima-dns-repair.sh
var colimaDNSRepairScript string

// colimaArgs is colima's argv for args: the default VM, or the one named
// after the workspace (selectVM's profile).
func (a *app) colimaArgs(args ...string) []string {
	if p := a.own.ColimaProfile; p != "" {
		return append([]string{"-p", p}, args...)
	}
	return args
}

// colimaQuiet is whether colima with args succeeded, its output discarded.
func (a *app) colimaQuiet(args ...string) bool { return a.quiet("colima", a.colimaArgs(args...)...) }

// profileSuffix is prefix and the Colima profile, or "" when none is set.
func (a *app) profileSuffix(prefix string) string {
	if p := a.own.ColimaProfile; p != "" {
		return prefix + p
	}
	return ""
}

func (a *app) haveColima() bool { _, ok := a.lookPath("colima"); return ok }
func (a *app) haveDocker() bool { _, ok := a.lookPath("docker"); return ok }

// requireRuntime is the docker CLI, and a runtime that is
// up, Colima started if it is the runtime and is not.
func (a *app) requireRuntime() error {
	_, err := a.ensureRuntime()
	return err
}

// ensureRuntime ensures the selected runtime is up and reports whether it
// started a stopped Colima VM during this call.
func (a *app) ensureRuntime() (bool, error) {
	if !a.haveDocker() {
		return false, out.FailErr("docker CLI not found. Run: vscbox doctor")
	}
	if a.runtimeUp() {
		return false, nil
	}
	if a.cfg.Runtime != "colima" || !a.haveColima() {
		return false, out.FailErr("no container runtime is running. Run: vscbox doctor")
	}
	vcfg := a.own.VM
	if vcfg.Name == "" {
		var err error
		vcfg, err = vm.Resolve(a.env, a.env.VscboxHome, vm.DefaultName)
		if err != nil {
			return false, out.Report(err)
		}
	}
	if p := a.own.ColimaProfile; p != "" {
		out.Say("Starting VM " + vcfg.Name + " (Colima profile " + p + "). The first start takes a minute.")
	} else {
		out.Say("Container runtime is not running. Starting Colima...")
	}
	// The VM only shares what its VSCBOX_VM_MOUNTS gives it. Colima's own
	// default is your whole home directory, read-write. --ssh-config=false:
	// colima would otherwise write an entry for the VM into your Mac's
	// ~/.ssh/config. --activate=false: it would otherwise make its VM the
	// docker CLI's active context, a setting on disk that repoints every
	// `docker` you type.
	args := []string{
		"--cpu", vcfg.CPUs,
		"--memory", vcfg.Memory,
		"--disk", vcfg.Disk,
		"--vm-type=" + vcfg.VMType,
		"--mount-type=" + vcfg.MountType, "--ssh-config=false", "--activate=false",
	}
	// `--mount none` is not the same as passing no --mount at all: without
	// it Colima falls back to its own default, which is your home directory.
	shares := strings.TrimRight(vcfg.Mounts, "\n")
	if shares == "" {
		args = append(args, "--mount", "none")
	} else {
		for _, m := range strings.Fields(shares) {
			if !isDirectory(m) {
				if err := a.makeDirs(m, currentUmask()); err != nil {
					return false, err
				}
			}
			args = append(args, "--mount", m+":w")
		}
	}
	// Two `up`s on different workspaces can both find the VM stopped.
	// Re-entrant (refcounted): outer commands (vm start/restart/create) keep
	// their lock when this inner acquire/release pair finishes.
	if err := a.vmStartLock(a.own.ColimaProfile); err != nil {
		return false, err
	}
	rc := (tool.Cmd{Env: a.environ(), Name: "colima", Args: a.colimaArgs(append([]string{"start"}, args...)...)}).Run()
	a.vmStartRelease(a.own.ColimaProfile)
	if rc != 0 {
		return false, out.FailErr("could not start Colima" + a.profileSuffix(" profile "))
	}
	// Record the settings this VM actually booted with (.applied-<name>) ONLY
	// when colima start ran, never when the VM was already running.
	if err := a.stmt(vm.WriteApplied(a.env.VscboxHome, vcfg)); err != nil {
		return true, err
	}
	// The rule first, whatever this command goes on to do: a box that was
	// running when the VM last stopped is started again by its restart
	// policy as the daemon comes up, before any `up`.
	a.applyLoopbackBlock()
	a.repairColimaDNS()
	if vcfg.Docker {
		a.applyVMUserns()
	}
	return true, nil
}

// applyLoopbackBlock drops container traffic to the
// Mac's loopback in the VM's DOCKER-USER chain. DOCKER-USER
// sits in the kernel's FORWARD path, so it catches every container but not
// the VM's own OUTPUT. The rule does not survive a VM restart, so `up`
// re-applies it; -C makes that idempotent. This changes the VM, not the Mac.
func (a *app) applyLoopbackBlock() {
	if a.cfg.Runtime != "colima" || !a.haveColima() {
		return
	}
	if a.colimaQuiet("ssh", "--", "sudo", "iptables", "-C", "DOCKER-USER", "-d", VMHostLoopback, "-j", "DROP") {
		return
	}
	if !a.colimaQuiet("ssh", "--", "sudo", "iptables", "-I", "DOCKER-USER", "-d", VMHostLoopback, "-j", "DROP") {
		out.Warn("could not block the Mac's loopback in the VM — 'vscbox verify' will flag it.\n" +
			"     Apply it by hand with: colima" + a.profileSuffix(" -p ") + " ssh -- sudo iptables -I DOCKER-USER -d " + VMHostLoopback + " -j DROP")
	}
}

// loopbackBlockPresent is the DOCKER-USER drop rule
// is in place in the VM. Used by verify.
func (a *app) loopbackBlockPresent() bool {
	return a.colimaQuiet("ssh", "--", "sudo", "iptables", "-C", "DOCKER-USER", "-d", VMHostLoopback, "-j", "DROP")
}

// parseIPv4Field validates a single IPv4 literal returned from inside the VM so
// untrusted VM output can never reach terminal warnings or porcelain records.
func parseIPv4Field(s string) (string, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() {
		return "", false
	}
	return addr.String(), true
}

// repairColimaDNS works around upstream Colima bug abiosoft/colima#1667:
// Colima writes /etc/dnsmasq.d/01-colima.conf and /etc/resolv.conf once when a
// VM profile is first created, binding dnsmasq to eth0's initial IPv4 address.
// When a later DHCP lease (common when running multiple Colima VMs) assigns
// eth0 a different IP, dnsmasq fails to start and all DNS in the VM breaks.
//
// No-op when VSCBOX_RUNTIME != colima, when colima is absent, or when the VM's
// dnsmasq listen-address is already valid (including once upstream fixes the
// bug). Safe to remove once upstream Colima refreshes 01-colima.conf on IP
// changes.
func (a *app) repairColimaDNS() {
	if a.cfg.Runtime != "colima" || !a.haveColima() {
		return
	}
	var stdout bytes.Buffer
	rc := (tool.Cmd{
		Env:    a.environ(),
		Name:   "colima",
		Args:   a.colimaArgs("ssh", "--", "sudo", "sh", "-s"),
		Stdin:  strings.NewReader(colimaDNSRepairScript),
		Stdout: &stdout,
		Stderr: tool.Devnull(),
	}).Run()
	if rc != 0 {
		out.Warn("could not check or repair Colima DNS in VM " + a.vmName() + " (upstream abiosoft/colima#1667) — if DNS fails inside the box, inspect it with:\n" +
			"     colima" + a.profileSuffix(" -p ") + " ssh -- sudo systemctl status dnsmasq")
		return
	}
	fields := strings.Fields(firstLine(strings.TrimSpace(tool.Trimmed(stdout.String()))))
	switch {
	case len(fields) == 3 && fields[0] == "repaired":
		if oldIP, ok1 := parseIPv4Field(fields[1]); ok1 {
			if curIP, ok2 := parseIPv4Field(fields[2]); ok2 {
				out.Warn("repaired stale Colima DNS in VM " + a.vmName() + " (" + oldIP + " -> " + curIP + "; workaround for upstream abiosoft/colima#1667)")
			}
		}
	case len(fields) == 2 && fields[0] == "restarted":
		if curIP, ok := parseIPv4Field(fields[1]); ok {
			out.Warn("restarted failed Colima dnsmasq in VM " + a.vmName() + " (" + curIP + "; workaround for upstream abiosoft/colima#1667)")
		}
	}
}

// usernsValue is the VM's VMUsernsSysctl value, only its 0s and 1s kept.
func (a *app) usernsValue() string {
	s, _ := a.output("colima", a.colimaArgs("ssh", "--", "sysctl", "-n", VMUsernsSysctl)...)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '0' || s[i] == '1' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// applyVMUserns permits unprivileged user namespaces in this named --docker VM.
// A real weakening of the VM, which is why default never allows it and every
// named VM opts in explicitly via VSCBOX_VM_DOCKER=true. Idempotent, and
// applied when a --docker VM starts (or on `up` if manually started externally)
// because a sysctl set this way does not survive a VM restart.
func (a *app) applyVMUserns() {
	if a.cfg.Runtime != "colima" || !a.haveColima() {
		return
	}
	if a.usernsValue() == "0" {
		return
	}
	if !a.colimaQuiet("ssh", "--", "sudo", "sysctl", "-w", VMUsernsSysctl+"=0") {
		out.Warn("could not permit unprivileged user namespaces in the VM, so the box's own Docker\n" +
			"     daemon will not start. Apply it by hand with:\n" +
			"       colima" + a.profileSuffix(" -p ") + " ssh -- sudo sysctl -w " + VMUsernsSysctl + "=0")
	}
}

// vmUsernsPermitted says whether the VM permits unprivileged user
// namespaces, for verify.
func (a *app) vmUsernsPermitted() bool { return a.usernsValue() == "0" }

// activeContext is the docker CLI's persistent active context, a setting on
// disk. docker is asked without the DOCKER_CONTEXT and DOCKER_HOST vscbox
// gives its programs (outputUnset), which would otherwise be what is
// reported back.
func (a *app) activeContext() string {
	s, _ := a.outputUnset([]string{"DOCKER_CONTEXT", "DOCKER_HOST"}, "docker", "context", "show")
	return s
}

// contextMovedNote is a note when Colima rewrote the active
// context whenever any VM started or stopped; --activate=false covers vscbox's
// starts but not a stop, so the stops look. Nothing is written: this restores
// no setting and prints only when it changed.
func (a *app) contextMovedNote(before string) {
	if before == "" {
		return
	}
	after := a.activeContext()
	if after == "" || after == before {
		return
	}
	out.Warn("Colima moved your docker CLI's active context from '" + before + "' to '" + after + "'.")
	out.Warn("That is a setting on disk, so it affects every terminal, not just this one.")
	out.Warn("vscbox is unaffected (it names its own context). To put yours back:")
	out.Warn("  docker context use " + before)
}

// boxNetworkStale is the workspace's box network
// exists with the other setting from the one this `up` wants. Compose
// recreates such a network itself, but reattaches the containers it does not
// also recreate WITHOUT their service name, so `up` stops the workspace first.
func (a *app) boxNetworkStale(name string) bool {
	want := "true"
	if a.cfg.Egress == "open" {
		want = "false"
	}
	got, err := a.output("docker", "network", "inspect", "-f", "{{.Internal}}", name+"_default")
	if err != nil {
		return false
	}
	return got != want
}

// cleanupOtherVM stops a workspace's containers in the VM it no longer runs
// in: one whose config changed VM with no move recorded (no --switch-vm) may
// still have containers running in another VM, holding the port this one
// publishes, so `up` stops them, keeping volumes (destroy's removal is
// findLeftovers and purgeLeftovers, switchvm.go). When .vm is present, only
// that previous VM is checked; when .vm is absent, every other running
// registered VM is scanned. Nothing in it ends the command: a down that fails
// or is refused is said, and up goes on.
func (a *app) cleanupOtherVM(p, name string) {
	if a.cfg.Runtime != "colima" || !a.haveColima() {
		return
	}
	target := a.vmName()
	var others []string
	if last := ws.MarkerRead(p); last != "" {
		if last != target {
			others = []string{last}
		}
	} else {
		reg, _ := vm.ListRegistered(a.env.VscboxHome)
		for _, n := range reg {
			if n != target {
				others = append(others, n)
			}
		}
	}
	for _, other := range others {
		scoped(func() error {
			b := a.inVMContext(other)
			if !b.runtimeUp() {
				return nil // that VM is not running: nothing to do
			}
			if ids, _ := b.composeOut(p, "ps", "-aq"); ids == "" {
				return nil
			}
			// Output discarded; a failure or even a refusal is said and ends
			// nothing.
			quiet := func(args ...string) {
				out.Report(b.composeTo(p, tool.Devnull(), tool.Devnull(), args...))
			}
			out.Say(name + " has containers in VM " + other + "; stopping them...")
			quiet("down")
			out.Warn("their volumes stay in VM " + other + " — the editor state (extensions, logins) AND the\n" +
				"     code volume. Nothing moves between VMs: this workspace starts empty here.")
			return nil
		})
	}
}

// vmMarkerWrite records which VM the code volume is in now.
func (a *app) vmMarkerWrite(p string) error {
	return writeNew(p+"/.vm", strings.NewReader(a.vmName()+"\n"))
}

// deliverKey puts the key in the ssh-keys volume for box-init to install with
// the right owner and mode. `compose create` makes the volumes and containers
// without starting anything, so the copy lands in a volume compose itself
// created. For the vaulted default key, the private key and public key are
// streamed via an in-memory tar archive (`docker cp - <cid>:/target`) so the
// private key never touches disk on the Mac. No-op without a key.
func (a *app) deliverKey(p, name string) error {
	if !a.sshKeyEnabled() {
		return nil
	}
	k := a.cfg.SSHKey
	vaulted := a.isDefaultSSHKey()
	var gitKeyBytes, pubBytes []byte
	if vaulted {
		if a.own.VaultBundle == nil || a.own.VaultBundle.GitKey == "" {
			hasKey, herr := a.hasVaultedGitKey()
			if herr != nil {
				return herr
			}
			if !hasKey {
				return nil
			}
			return out.FailErr("git key is sealed in the vault but was not unlocked for delivery")
		}
		gitKeyBytes = []byte(a.own.VaultBundle.GitKey)
		defer clear(gitKeyBytes)
		var err error
		pubBytes, err = os.ReadFile(k + ".pub")
		if err != nil {
			sayFileErr("read", k+".pub", err)
			return exitOf(out.StatusErr(1))
		}
	} else if !isRegular(k) {
		return nil
	}
	// `compose create` creates editor and egress containers too, so it must
	// receive the per-run secret environment variables (just like `compose up`).
	if err := a.composeWithSecrets(p, "create", "--quiet-pull"); composeFailed(err) {
		return out.FailErr("could not create " + name + "'s containers — see the output above.")
	} else if err := a.stmt(err); err != nil {
		return err
	}
	// A failed compose ends the command.
	ids, err := a.composeOutOrEnd(p, "ps", "-aq", "box-init")
	if err != nil {
		return err
	}
	cid := firstLine(ids)
	if cid == "" {
		return out.FailErr(name + " has a git key but no box-init container to deliver it through.\n" +
			"     That is a bug in vscbox. Report it with the output of: vscbox verify " + name)
	}
	if vaulted {
		var buf bytes.Buffer
		buf.Grow(len(gitKeyBytes) + len(pubBytes) + 2048)
		tw := tar.NewWriter(&buf)
		for _, entry := range []struct {
			name string
			mode int64
			data []byte
		}{
			{"id", 0o600, gitKeyBytes},
			{"id.pub", 0o644, pubBytes},
		} {
			if err := tw.WriteHeader(&tar.Header{
				Name:     entry.name,
				Mode:     entry.mode,
				Size:     int64(len(entry.data)),
				Typeflag: tar.TypeReg,
			}); err != nil {
				clear(buf.Bytes())
				return out.FailErr("could not pack git key archive: " + err.Error())
			}
			if _, err := tw.Write(entry.data); err != nil {
				clear(buf.Bytes())
				return out.FailErr("could not pack git key archive: " + err.Error())
			}
		}
		if err := tw.Close(); err != nil {
			clear(buf.Bytes())
			return out.FailErr("could not finish git key archive: " + err.Error())
		}
		defer clear(buf.Bytes())
		if (tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"cp", "-", cid + ":" + KeyVolumeMount}, Stdin: bytes.NewReader(buf.Bytes()), Stdout: tool.Devnull()}).Run() != 0 {
			return out.FailErr("could not copy the git key into " + name + " — see the output above.")
		}
		return nil
	}
	ok := tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"cp", k, cid + ":" + KeyVolumeMount + "/id"}, Stdout: tool.Devnull()}.Run() == 0 &&
		tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"cp", k + ".pub", cid + ":" + KeyVolumeMount + "/id.pub"}, Stdout: tool.Devnull()}.Run() == 0
	if !ok {
		return out.FailErr("could not copy the git key into " + name + " — see the output above.")
	}
	return nil
}

// firstLine is the first line of s, without its newline.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// workspaceConfiguredVM returns the VM name a workspace folder's vscbox.conf
// selects, defaulting to "default" when unset.
func (a *app) workspaceConfiguredVM(wsDirPath string) string {
	v := a.confValue(wsDirPath+"/vscbox.conf", "VSCBOX_VM")
	if v == "" {
		return vm.DefaultName
	}
	return v
}

// vmNeighbours returns the OTHER valid workspaces assigned to vmName — what a
// container escape from excludeWS reaches. Pass excludeWS="" to list all
// workspaces assigned to vmName.
func (a *app) vmNeighbours(vmName, excludeWS string) []string {
	dir := a.cfg.WorkspacesDir
	if !isDirectory(dir) {
		return nil
	}
	var res []string
	for _, d := range entries(dir, "") {
		if isSymlink(d) || !isRegular(d+"/compose.yaml") {
			continue
		}
		n := basenameOf(d)
		if n == excludeWS {
			continue
		}
		if a.workspaceConfiguredVM(d) != vmName {
			continue
		}
		res = append(res, n)
	}
	return res
}

// vmNeighboursWithDocker returns the subset of vmNeighbours(vmName, excludeWS)
// whose vscbox.conf sets VSCBOX_DOCKER=true.
func (a *app) vmNeighboursWithDocker(vmName, excludeWS string) []string {
	var res []string
	for _, n := range a.vmNeighbours(vmName, excludeWS) {
		if a.confValue(a.wsPath(n)+"/vscbox.conf", "VSCBOX_DOCKER") == "true" {
			res = append(res, n)
		}
	}
	return res
}

// vmAppliedForbidsDocker reports whether .applied-<vmName> exists and records
// that the running VM was started with VSCBOX_VM_DOCKER != "true". When true,
// neither `vm start` nor `up` may live-widen userns=0 without a `vm restart`,
// because doing so would desynchronize .applied-<vmName> from live sysctl state.
func (a *app) vmAppliedForbidsDocker(vmName string) (bool, error) {
	applied, hasApplied, err := vm.ReadApplied(a.env.VscboxHome, vmName)
	if err != nil {
		return false, err
	}
	return hasApplied && applied["VSCBOX_VM_DOCKER"] != "true", nil
}

// vmRef describes a workspace referencing a VM via VSCBOX_VM and/or .vm.
type vmRef struct {
	Name   string
	ByConf bool
	ByMark bool
}

// vmReferencingWorkspaces scans EVERY real folder in WorkspacesDir holding
// compose.yaml, vscbox.conf, OR .vm and returns all workspaces that select
// vmName in vscbox.conf OR record vmName in .vm. Fails closed on any
// unreadable WorkspacesDir, workspace folder, vscbox.conf, or .vm (or symlink
// config/marker) so `vm delete` can never delete a referenced VM blindly.
func (a *app) vmReferencingWorkspaces(vmName string) ([]vmRef, error) {
	dir := a.cfg.WorkspacesDir
	if dir != "/" {
		dir = strings.TrimRight(dir, "/")
	}
	root, err := paths.OpenDirNoFollow(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		if errors.Is(err, paths.ErrSymlink) {
			return nil, out.RefusedErr("workspaces directory " + dir + " is a symlink; refusing to inspect it")
		}
		if errors.Is(err, syscall.ENOTDIR) {
			return nil, out.RefusedErr("workspaces directory " + dir + " is not a directory")
		}
		return nil, out.FailErr("cannot inspect workspaces directory " + dir + ": " + out.ErrText(err))
	}
	defer root.Close()
	df, err := root.Open(".")
	if err != nil {
		return nil, out.FailErr("cannot read workspaces directory " + dir + ": " + out.ErrText(err))
	}
	defer df.Close()
	ents, err := df.ReadDir(-1)
	if err != nil {
		return nil, out.FailErr("cannot read workspaces directory " + dir + ": " + out.ErrText(err))
	}
	lstatExists := func(path string) (os.FileInfo, bool, error) {
		st, lerr := os.Lstat(path)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil, false, nil
			}
			return nil, false, out.FailErr("cannot inspect " + path + ": " + out.ErrText(lerr))
		}
		return st, true, nil
	}
	var refs []vmRef
	for _, e := range ents {
		d := dir + "/" + e.Name()
		est, err := os.Lstat(d)
		if err != nil {
			return nil, out.FailErr("cannot inspect " + d + ": " + out.ErrText(err))
		}
		if est.Mode()&os.ModeSymlink != 0 || !est.IsDir() {
			continue
		}
		_, hasCompose, err := lstatExists(d + "/compose.yaml")
		if err != nil {
			return nil, err
		}
		confSt, hasConf, err := lstatExists(d + "/vscbox.conf")
		if err != nil {
			return nil, err
		}
		_, hasMark, err := lstatExists(d + "/.vm")
		if err != nil {
			return nil, err
		}
		if !hasCompose && !hasConf && !hasMark {
			continue
		}
		byConf := false
		if hasConf {
			if confSt.Mode()&os.ModeSymlink != 0 {
				return nil, out.RefusedErr(d + "/vscbox.conf is a symlink; refusing to inspect it")
			}
			if !confSt.Mode().IsRegular() {
				return nil, out.RefusedErr(d + "/vscbox.conf is not a regular file")
			}
			sel, perr := conf.FileValue(d+"/vscbox.conf", "VSCBOX_VM", a.env.Home)
			if perr != nil {
				return nil, out.FailErr("cannot read " + d + "/vscbox.conf: " + out.ErrText(perr))
			}
			if sel == "" {
				sel = vm.DefaultName
			}
			byConf = sel == vmName
		} else if hasCompose {
			byConf = vm.DefaultName == vmName
		}
		mark, merr := ws.MarkerReadChecked(d)
		if merr != nil {
			return nil, merr
		}
		byMark := mark == vmName
		if byConf || byMark {
			refs = append(refs, vmRef{Name: e.Name(), ByConf: byConf, ByMark: byMark})
		}
	}
	return refs, nil
}

// vmContainer is one running container reported by docker ps in a VM, with
// both fields sanitized to safe name characters (Project is "-" when not part
// of a compose project; Name is "?" if empty).
type vmContainer struct {
	Project, Name string
}

// vmContainers is the active VM's running containers, and status 1 when
// docker ps fails, whatever its own.
func (a *app) vmContainers() ([]vmContainer, error) {
	ps, err := a.outputErr("docker", "ps", "--format", `{{.Label "com.docker.compose.project"}}{{"\t"}}{{.Names}}`)
	if err != nil {
		return nil, out.StatusErr(1)
	}
	// Both fields come from the VM, where root can set them to anything, so
	// each is cut to the characters a name can have before anything prints or
	// compares it. The last tab-separated field is the name; everything before
	// its tab is the project.
	var res []vmContainer
	for _, rec := range ascii.Lines(ps) {
		if rec == "" {
			continue
		}
		f := strings.Split(rec, "\t")
		c, p := f[len(f)-1], ""
		if len(f) > 1 {
			p = rec[:len(rec)-len(c)-1]
		}
		p, c = nameChars(p), nameChars(c)
		if p == "" {
			p = "-"
		}
		if c == "" {
			c = "?"
		}
		res = append(res, vmContainer{Project: p, Name: c})
	}
	return res, nil
}

// nameChars is gsub(/[^A-Za-z0-9._-]/, "?", s): every other byte a ?.
func nameChars(s string) string {
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			b[i] = '?'
		}
	}
	return string(b)
}
