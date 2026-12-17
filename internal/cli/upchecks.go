package cli

import (
	"os"
	"strings"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/validate"
	"github.com/cbegin/vscbox/internal/vm"
	"github.com/cbegin/vscbox/internal/ws"
)

// The checks `up` makes before the runtime that `vscbox check` makes too, as
// functions of their own so that there is one copy of each.

// WorkMount is where the code volume is mounted in the box.
const WorkMount = "/workspace"

// bindAddressCheck is VSCBOX_BIND_ADDRESS, as `up` takes
// it.
func (a *app) bindAddressCheck() error {
	switch a := a.cfg.BindAddress; a {
	case "127.0.0.1", "localhost", "[::1]":
	case "::1":
		return out.RefusedErr("VSCBOX_BIND_ADDRESS: write IPv6 addresses in brackets, e.g. [::1]")
	default:
		out.Warn("VSCBOX_BIND_ADDRESS=" + a + " publishes this editor beyond your Mac.")
	}
	return nil
}

// vmSwitchCheck refuses a move between VMs: a volume belongs to one VM, so a
// workspace that changes VSCBOX_VM would come up on an empty /workspace with
// its code still in the VM it left. Refuse rather than start: the code is not
// on your Mac, so nothing here could put it back. Moving it across is
// deliberately not offered — `git push` from the box it is still in is simpler
// and is what you want anyway.
func (a *app) vmSwitchCheck(name, p string, switchVM bool) error {
	last := ws.MarkerRead(p)
	target := a.vmName()
	if last != "" && last != target && !switchVM {
		// The switch deletes what it leaves (switchAway), so this says so
		// before anything else does.
		return out.RefusedErr(name + " is set to run in VM " + target + ", but last ran in VM " + last + ", where its code and its\n" +
			"     other volumes are. Moving it DELETES them there, and it starts empty in VM " + target + ".\n" +
			"     To keep your code, get it out first: set VSCBOX_VM=" + last + " back in\n" +
			"     " + p + "/vscbox.conf (or: vscbox set " + name + " VSCBOX_VM=" + last + "), then either:\n" +
			"       push it:  vscbox up " + name + "   and, in the box, git push\n" +
			"       copy it:  vscbox cp " + name + ":" + WorkMount + " ~/Desktop/" + name + ".tar\n" +
			"     Then change VSCBOX_VM again, and move it, typing its name to confirm:  vscbox up " + name + " --switch-vm")
	}
	return nil
}

// insideVMMounts is whether a host path is under one of the target VM's
// VSCBOX_VM_MOUNTS.
func (a *app) insideVMMounts(p string) bool {
	for _, m := range strings.Fields(a.own.VM.Mounts) {
		if st, err := os.Stat(m); err == nil && st.IsDir() && paths.Within(p, m) {
			return true
		}
	}
	return false
}

// beforeColon is m up to its first colon (all of m when none).
func beforeColon(m string) string {
	if i := strings.IndexByte(m, ':'); i >= 0 {
		return m[:i]
	}
	return m
}

// extraMountsSharedCheck refuses an extra mount the target VM does not share:
// Docker inside the VM can only bind-mount what the VM shares. A source
// outside that list would not fail: the VM creates an empty directory at that
// path and the container mounts that. Every VM's share list comes solely from
// its own VSCBOX_VM_MOUNTS (default empty = share nothing), so this check runs
// uniformly for every Colima VM.
func (a *app) extraMountsSharedCheck(name string) error {
	if a.cfg.Runtime != "colima" || a.cfg.ExtraMounts == "" {
		return nil
	}
	vmName := a.vmName()
	for _, m := range strings.Fields(a.cfg.ExtraMounts) {
		src := beforeColon(m)
		if !a.insideVMMounts(src) {
			return out.RefusedErr(src + " is outside what VM " + vmName + " shares (VSCBOX_VM_MOUNTS=" + conf.Or(a.own.VM.Mounts, "empty: VM "+vmName+" shares nothing") + ").\n" +
				"     The container would see an empty directory there. Add its directory to\n" +
				"     VM " + vmName + " (" + vm.ConfPath(a.env.VscboxHome, vmName) + "):\n" +
				"       vscbox vm set " + vmName + " VSCBOX_VM_MOUNTS=<dir>\n" +
				"       vscbox vm restart " + vmName + "\n" +
				"     (or create a separate VM for this workspace so other VMs never see it: vscbox vm create <vm>)")
		}
	}
	return nil
}

// extraMountsCheck is every extra mount, as `up` judges
// it.
func (a *app) extraMountsCheck(name string) error {
	for _, m := range strings.Fields(a.cfg.ExtraMounts) {
		if err := validate.SafeMount(a.macPlaces(true), beforeColon(m)); err != nil {
			return err
		}
	}
	return a.extraMountsSharedCheck(name)
}

// extraPortsCheck is the VSCBOX_EXTRA_PORTS refusal `up` and check's config step
// make: `*[!0-9:]*|*:*:*|:*|*:`.
func (a *app) extraPortsCheck() error {
	for _, pp := range strings.Fields(a.cfg.ExtraPorts) {
		if badPortEntry(pp) {
			return out.RefusedErr("VSCBOX_EXTRA_PORTS entries must be a port or host:container, got: " + pp)
		}
	}
	return nil
}

func badPortEntry(pp string) bool {
	return strings.Trim(pp, "0123456789:") != "" || strings.Count(pp, ":") >= 2 ||
		strings.HasPrefix(pp, ":") || strings.HasSuffix(pp, ":")
}

// portCheck is up's VSCBOX_PORT refusals: set, and a number.
func (a *app) portCheck(p string) error {
	port := a.cfg.Port
	if port == "" {
		return out.RefusedErr("VSCBOX_PORT is not set in " + p + "/vscbox.conf — add one, e.g. VSCBOX_PORT=" + a.cfg.PortBase)
	}
	if strings.Trim(port, "0123456789") != "" {
		return out.RefusedErr("VSCBOX_PORT must be a number (got: '" + port + "')")
	}
	return nil
}

// dockerEnabled is true when this workspace actually gets a daemon:
// VSCBOX_DOCKER=true, Colima runtime, a non-default VM, and that VM opts in
// via VSCBOX_VM_DOCKER=true.
func (a *app) dockerEnabled() bool {
	return conf.Or(a.cfg.Docker, "false") == "true" && a.cfg.Runtime == "colima" && !a.isDefaultVM() && a.own.VM.Docker
}

// dockerGateCheck is why this workspace asked for Docker and did not get it,
// so that asking and silently not receiving is impossible.
func (a *app) dockerGateCheck(name, p string) error {
	if conf.Or(a.cfg.Docker, "false") != "true" {
		return nil
	}
	if rt := a.cfg.Runtime; rt != "colima" {
		return out.RefusedErr(name + " asks for Docker in the box (VSCBOX_DOCKER=true), but VSCBOX_RUNTIME=" + rt + ".\n" +
			"     vscbox sets this up only for a Colima VM it manages itself, because it has to permit\n" +
			"     unprivileged user namespaces in that VM. A runtime you manage is yours to configure.")
	}
	if a.isDefaultVM() {
		return out.RefusedErr(name + " asks for Docker in the box (VSCBOX_DOCKER=true), but runs in the default VM.\n" +
			"     Such a box runs with its confinement reduced, and it needs unprivileged user namespaces\n" +
			"     permitted in the VM — never enabled on the default VM.\n" +
			"     Create a named VM with Docker enabled and move this workspace to it:\n" +
			"       vscbox vm create <vm> --docker\n" +
			"       vscbox set " + name + " VSCBOX_VM=<vm>\n" +
			"     and read README.md, \"Docker inside the box\" before you do.")
	}
	if !a.own.VM.Docker {
		vmName := a.vmName()
		return out.RefusedErr(name + " asks for Docker in the box (VSCBOX_DOCKER=true), but VM '" + vmName + "' does not allow it (VSCBOX_VM_DOCKER=false).\n" +
			"     Docker in a box needs unprivileged user namespaces permitted in VM " + vmName + ", which affects\n" +
			"     every workspace sharing that VM. Opt VM " + vmName + " in explicitly:\n" +
			"       vscbox vm set " + vmName + " VSCBOX_VM_DOCKER=true\n" +
			"       vscbox vm restart " + vmName + "\n" +
			"     and read README.md, \"Docker inside the box\" before you do.")
	}
	return nil
}

// sshKeyEnabled says whether a git key is configured (VSCBOX_SSH_KEY set
// and not "none").
func (a *app) sshKeyEnabled() bool {
	k := a.cfg.SSHKey
	return k != "none" && k != ""
}
