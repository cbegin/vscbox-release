package cli

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/vm"
	"github.com/cbegin/vscbox/internal/ws"
)

// Moving a workspace between VMs deletes what it had in the VM it leaves
// (otherwise a later destroy would miss it). A volume
// belongs to one VM, so a workspace's volumes are only ever in the VM it is
// set to run in. Because VMs are first-class and independent of workspaces,
// moving or destroying a workspace never deletes any VM — only the workspace's
// own containers, volumes, networks, and image inside the old VM.
//
// What is this workspace's is chosen by compose's own labels, never by a name
// prefix (a workspace name may hold `_`, so `a`'s service volume `b_work` is
// named like `a_b`'s code volume): the project label, AND a volume key (a
// service name for containers, a network key for networks) that this
// workspace declares or vscbox makes for every workspace. A compose project
// of your own that shares the name is left alone unless it uses the same
// keys, which compose would share with the workspace anyway. Every listing
// that fails stops the command before anything is deleted: a check that did
// not run must not pass.

// keys is what this workspace's compose model declares, with vscbox's own.
// ok is false when the model could not be read: then it holds vscbox's own
// alone, and a user-declared volume would be missed.
type keys struct {
	vols, svcs, nets map[string]bool
	ok               bool
}

// ownKeys reads them from compose's model of the workspace's files.
func (a *app) ownKeys(p string) keys {
	k := keys{vols: map[string]bool{}, svcs: map[string]bool{}, nets: map[string]bool{}}
	for _, v := range []string{"work", "home", "ssh-keys", "trust", "docker-lib"} {
		k.vols[v] = true
	}
	for _, s := range []string{"editor", "egress", "ingress", "box-init"} {
		k.svcs[s] = true
	}
	for _, n := range []string{"default", "outside"} {
		k.nets[n] = true
	}
	text, err := a.composeRawOut(p, "config", "--format", "json", "--no-consistency", "--no-env-resolution")
	if err != nil {
		return k
	}
	var m struct {
		Services map[string]json.RawMessage `json:"services"`
		Volumes  map[string]json.RawMessage `json:"volumes"`
		Networks map[string]json.RawMessage `json:"networks"`
	}
	if json.Unmarshal([]byte(text), &m) != nil {
		return k
	}
	for x := range m.Volumes {
		k.vols[x] = true
	}
	for x := range m.Services {
		k.svcs[x] = true
	}
	for x := range m.Networks {
		k.nets[x] = true
	}
	k.ok = true
	return k
}

// mustKeys is ownKeys for a command that deletes or refuses on what it finds:
// a model it cannot read stops it, before anything changed.
func (a *app) mustKeys(p, name string) (keys, error) {
	k := a.ownKeys(p)
	if !k.ok {
		return k, out.FailErr("could not read compose's model of " + name + "'s files, so its own volumes cannot all be\n" +
			"     found. Nothing was changed. `vscbox check " + name + "` says what is wrong with them.")
	}
	return k, nil
}

// owned is what one listing found of this workspace's.
type owned struct {
	vols, ctrIDs, ctrNames, nets []string
}

func (o owned) empty() bool { return len(o.vols) == 0 && len(o.ctrIDs) == 0 && len(o.nets) == 0 }

// projectLabel is the filter for everything compose made for one project.
func projectLabel(name string) string { return "label=com.docker.compose.project=" + name }

// lines is a command's output, one entry per non-empty line.
func lines(s string) []string {
	var r []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			r = append(r, l)
		}
	}
	return r
}

// keyed is the first field of each `<value> TAB <key>` line whose key is in
// want.
func keyed(text string, want map[string]bool) []string {
	var r []string
	for _, l := range lines(text) {
		if f := strings.Split(l, "\t"); len(f) >= 2 && want[f[len(f)-1]] {
			r = append(r, f[0])
		}
	}
	return r
}

// listOwned lists this workspace's volumes, containers and networks in the
// daemon the current context names. ok is false when a listing failed.
func (a *app) listOwned(name string, k keys) (owned, bool) {
	var o owned
	v, err := a.output("docker", "volume", "ls", "--filter", projectLabel(name), "--format", `{{.Name}}	{{.Label "com.docker.compose.volume"}}`)
	if err != nil {
		return o, false
	}
	o.vols = keyed(v, k.vols)
	c, err := a.output("docker", "ps", "-a", "--filter", projectLabel(name), "--format", `{{.ID}}	{{.Names}}	{{.Label "com.docker.compose.service"}}`)
	if err != nil {
		return o, false
	}
	for _, l := range lines(c) {
		if f := strings.SplitN(l, "\t", 3); len(f) == 3 && k.svcs[f[2]] {
			o.ctrIDs = append(o.ctrIDs, f[0])
			o.ctrNames = append(o.ctrNames, f[1])
		}
	}
	n, err := a.output("docker", "network", "ls", "--filter", projectLabel(name), "--format", `{{.Name}}	{{.Label "com.docker.compose.network"}}`)
	if err != nil {
		return o, false
	}
	o.nets = keyed(n, k.nets)
	return o, true
}

// mustList is listOwned, dying when a listing fails, before anything changed.
func (a *app) mustList(name string, k keys) (owned, error) {
	o, ok := a.listOwned(name, k)
	if !ok {
		return o, out.FailErr("could not list " + name + "'s volumes, containers and networks in " + a.dockerCmd() + " (docker failed).\n" +
			"     Nothing was changed. Run the command again.")
	}
	return o, nil
}

// removeOwned deletes what o lists, and the workspace's image, then lists
// again: it says, and fails, if anything of it is still there.
func (a *app) removeOwned(name string, o owned, k keys, where string) error {
	if len(o.ctrIDs) > 0 {
		a.quiet("docker", append([]string{"rm", "-f"}, o.ctrIDs...)...)
	}
	if len(o.vols) > 0 {
		a.quiet("docker", append([]string{"volume", "rm"}, o.vols...)...)
	}
	if len(o.nets) > 0 {
		a.quiet("docker", append([]string{"network", "rm"}, o.nets...)...)
	}
	a.quiet("docker", "image", "rm", "-f", "vscbox-"+name+":local")
	left, ok := a.listOwned(name, k)
	switch {
	case !ok:
		return out.FailErr("deleted " + name + "'s volumes and containers in " + where + ", but could not list them again to\n" +
			"     check none is left (docker failed). Look, and remove any by hand:\n" +
			"       " + a.dockerCmd() + " volume ls --filter " + projectLabel(name))
	case len(left.vols) > 0:
		return out.FailErr("could not delete " + name + "'s volumes in " + where + ". Remove them by hand:\n" +
			"       " + a.dockerCmd() + " volume rm " + strings.Join(left.vols, " "))
	// A container left behind keeps running with the workspace's old
	// environment, and a network left behind is one more thing claimed for
	// a name the caller is about to record as gone: each fails the same way
	// a volume does, before the move or the destroy is recorded.
	case len(left.ctrIDs) > 0:
		return out.FailErr("could not delete " + name + "'s containers in " + where + " (" + strings.Join(left.ctrNames, " ") + "). Remove them by hand:\n" +
			"       " + a.dockerCmd() + " rm -f " + strings.Join(left.ctrIDs, " "))
	case len(left.nets) > 0:
		return out.FailErr("could not delete " + name + "'s networks in " + where + ". Remove them by hand:\n" +
			"       " + a.dockerCmd() + " network rm " + strings.Join(left.nets, " "))
	}
	return nil
}

// describe is the lines saying what o holds, each with the given indent.
func describe(o owned, indent string) {
	if len(o.vols) > 0 {
		out.Say(indent + "volumes:    " + strings.Join(o.vols, " "))
	}
	if len(o.ctrNames) > 0 {
		out.Say(indent + "containers: " + strings.Join(o.ctrNames, " "))
	}
	if len(o.nets) > 0 {
		out.Say(indent + "networks:   " + strings.Join(o.nets, " "))
	}
}

// dockerCmd is how to reach, from a terminal, the daemon the current
// selection names: for the commands vscbox prints for you to run.
func (a *app) dockerCmd() string {
	if c := a.dockerContext.Value; c != "" {
		return "docker --context " + shQuote(c)
	}
	if h := a.dockerHost.Value; h != "" {
		return "DOCKER_HOST=" + shQuote(h) + " docker"
	}
	return "docker"
}

// shQuote is a word for a shell: as it is when it is plainly safe, else in
// single quotes.
func shQuote(s string) string {
	if s != "" && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@%+=:,./_-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// inVM runs f with VM vmName selected on a copy of a, starting vmName if start
// is true and it is stopped. When start is true and vmName is registered, its
// real config is resolved so Colima boots with its configured resources/mounts.
func (a *app) inVM(vmName string, start bool, f func(b *app) error) error {
	return scoped(func() error {
		b := a.inVMContext(vmName)
		if vcfg, err := vm.Resolve(a.env, a.env.VscboxHome, vmName); err == nil {
			b = a.selectNamedVM(vcfg)
		} else if start && !b.runtimeUp() {
			if errors.Is(err, vm.ErrNotFound) {
				return out.FailErr("VM '" + vmName + "' is stopped and has no config in " + vm.Dir(a.env.VscboxHome) + ", so its leftovers cannot be inspected.\n" +
					"     Start or inspect Colima profile " + vm.Profile(vmName) + " by hand, or remove stale volumes before moving.")
			}
			return out.Report(err)
		}
		if start {
			if err := b.stmt(b.requireRuntime()); err != nil {
				return err
			}
		}
		return f(b)
	})
}

// confirmMove asks for the name, after saying what goes; a mismatch is
// "cancelled", with nothing changed.
func confirmMove(name string) error {
	out.Warn("Your code there is in that volume and NOWHERE ELSE. To keep it, cancel and get it out")
	out.Warn("first (vscbox up " + name + " explains how).")
	out.Stdout.WriteString("Type the workspace name to confirm: ")
	// The name is compared here, whoever typed it: the console sends what its
	// user typed, after a passkey step-up, and lets this decide.
	if readAnswer() != name {
		return out.CancelledErr("Cancelled. Nothing was deleted, and " + name + " was not started.")
	}
	return nil
}

// emptyVMLeftNote tells the user when a move stopped after starting the target
// VM, so it is not left running in the background unmentioned.
func emptyVMLeftNote(wsName, targetVM string, checkedEmpty bool) {
	if checkedEmpty {
		out.Warn("VM " + targetVM + " was left running, empty.")
	} else {
		out.Warn("VM " + targetVM + " was started and left running.")
	}
	out.Warn("Fix what stopped the move and retry:  vscbox up " + wsName + " --switch-vm")
	out.Warn("Or stop that VM instead:              vscbox vm stop " + targetVM)
}

// targetEmpty: the VM it moves into must hold nothing of this workspace
// already. Volumes there are an older copy or an earlier workspace's of the
// same name, and compose would start on them, not empty. Refused before
// anything is deleted: what is in them may be worth keeping. After the name
// is typed, so a cancelled move starts no VM.
func (a *app) targetEmpty(name string, k keys) error {
	started, err := a.ensureRuntime()
	if err := a.stmt(err); err != nil {
		return err
	}
	// A listing that fails ends the command, a note said first.
	o, err := a.mustList(name, k)
	if err != nil {
		if started {
			emptyVMLeftNote(name, a.vmName(), false)
		}
		return err
	}
	if len(o.vols) == 0 {
		return nil
	}
	rm := ""
	if len(o.ctrNames) > 0 {
		rm = "       " + a.dockerCmd() + " rm -f " + strings.Join(o.ctrNames, " ") + "\n"
	}
	return out.RefusedErr(name + " already has volumes in VM " + a.vmName() + ": " + strings.Join(o.vols, " ") + "\n" +
		"     They are left from an earlier time it ran there, or from an earlier workspace of this\n" +
		"     name, and it would start on them, not empty. Nothing was deleted. Either\n" +
		"       keep what is in them:  vscbox cp " + name + ":" + WorkMount + " ~/Desktop/" + name + "-older.tar\n" +
		"     and then, or instead, delete them:\n" +
		rm +
		"       " + a.dockerCmd() + " volume rm " + strings.Join(o.vols, " ") + "\n" +
		"     then run the move again:  vscbox up " + name + " --switch-vm")
}

// switchAway is `up --switch-vm` when the workspace last ran in another VM
// `from`. Uniform across any pair of VMs (A -> B): checks `colima list` first
// (failing closed on error), starts A if its profile exists and is stopped,
// lists owned resources in A, prompts typed <ws>, checks targetEmpty on B,
// deletes owned resources and image in A (never deleting VM A itself), and
// records B in .vm. Runs once every check has passed, so a refused config
// deletes nothing.
func (a *app) switchAway(p, name, from string) error {
	if a.cfg.Runtime != "colima" || !a.haveColima() {
		return nil
	}
	k, err := a.mustKeys(p, name)
	if err != nil {
		return err
	}
	targetVM := a.vmName()
	targetEmpty := func() error {
		return scoped(func() error { return a.targetEmpty(name, k) })
	}

	fromProf := vm.Profile(from)
	hasFrom, _, err := a.colimaHasProfileChecked(fromProf)
	if err != nil {
		return err
	}
	if !hasFrom {
		out.Say("No Colima profile " + fromProf + " is listed, so nothing of " + name + " exists in VM " + from + ".")
		if err := targetEmpty(); err != nil {
			return err
		}
		return a.stmt(a.vmMarkerWrite(p))
	}

	// Start VM `from` if it is stopped: what is in a stopped VM cannot be
	// deleted, and the move must not leave it behind silently.
	var o owned
	if err := a.inVM(from, true, func(b *app) error {
		var err error
		o, err = b.mustList(name, k)
		return err
	}); err != nil {
		return err
	}
	if o.empty() {
		out.Say("Nothing of " + name + " is left in VM " + from + ": nothing to delete there.")
		if err := targetEmpty(); err != nil {
			return err
		}
		// Its image, named for it alone, goes all the same.
		_ = a.inVM(from, false, func(b *app) error {
			b.quiet("docker", "image", "rm", "-f", "vscbox-"+name+":local")
			return nil
		})
	} else {
		out.Say("Moving " + name + " out of VM " + from + " deletes what it has there:")
		describe(o, "  ")
		out.Say("  and its image")
		if err := confirmMove(name); err != nil {
			return err
		}
		if err := targetEmpty(); err != nil {
			return err
		}
		if err := a.inVM(from, false, func(b *app) error {
			out.Say("Deleting them...")
			return b.removeOwned(name, o, k, "VM "+from)
		}); err != nil {
			emptyVMLeftNote(name, targetVM, true)
			return err
		}
		out.Ok("deleted what " + name + " had in VM " + from + "; it starts empty in VM " + targetVM)
	}
	// Nothing of it is left in the previous VM now, wherever this start ends.
	return a.stmt(a.vmMarkerWrite(p))
}

// leftovers is what destroy found of the workspace in the VM recorded in .vm
// when .vm differs from its configured VM, before asking for its name.
type leftovers struct {
	otherVM      string // VM recorded in .vm (when != configured VM)
	owned        owned  // its volumes, containers and networks in otherVM
	otherStopped bool   // otherVM is not running: not looked in
	k            keys   // the keys they were chosen by
}

// findLeftovers inspects the VM recorded in .vm when it differs from skipVM
// (the workspace's configured VM, or "" if the configured VM is missing),
// listing what it finds so the name is asked for with all of it in view.
// Never starts a stopped VM and never deletes any VM.
func (a *app) findLeftovers(p, name, skipVM string) (leftovers, error) {
	var l leftovers
	if a.cfg.Runtime != "colima" || !a.haveColima() {
		return l, nil
	}
	last := ws.MarkerRead(p)
	if last == "" || last == skipVM {
		return l, nil
	}
	l.otherVM = last
	hint := ""
	if err := a.inVM(last, false, func(b *app) error {
		if !b.runtimeUp() {
			l.otherStopped = true
			hint = b.dockerCmd()
			return nil
		}
		l.k = b.ownKeys(p)
		var err error
		l.owned, err = b.mustList(name, l.k)
		return err
	}); err != nil {
		return l, err
	}
	if !l.owned.empty() {
		out.Say("  what it left in VM " + last + ":")
		describe(l.owned, "    ")
	}
	if l.otherStopped {
		out.Warn("VM " + last + " is not running, so anything " + name + " left there was not looked for. When")
		out.Warn("it runs, look with:  " + hint + " volume ls --filter " + projectLabel(name))
	} else if !l.k.ok {
		out.Warn("compose could not read " + name + "'s files, so only vscbox's own volumes were looked for")
		out.Warn("in VM " + last + "; one declared in services/ may be left there.")
	}
	return l, nil
}

// purgeLeftovers deletes what findLeftovers listed, after the name was typed
// and before anything else of the workspace goes, so a failure here stops
// destroy with the workspace still in place. Never deletes the VM itself.
func (a *app) purgeLeftovers(name string, l leftovers) error {
	if l.otherVM == "" || l.owned.empty() {
		return nil
	}
	return a.inVM(l.otherVM, false, func(b *app) error {
		out.Say("Removing what " + name + " left in VM " + l.otherVM + "...")
		return b.removeOwned(name, l.owned, l.k, "VM "+l.otherVM)
	})
}

// nameReuseGuard refuses a workspace that has no record of where it ran
// (no .vm) while volumes of its keys, labelled with its name, are already in
// the VM it is about to start in: compose would hand them to it, with
// whatever code and in-box logins they hold. Called once that VM is running,
// before compose makes anything. Only this VM matters: volumes in another VM
// are never used.
func (a *app) nameReuseGuard(name, p string) error {
	k, err := a.mustKeys(p, name)
	if err != nil {
		return err
	}
	o, err := a.mustList(name, k)
	if err != nil {
		return err
	}
	if len(o.vols) == 0 {
		return nil
	}
	return out.RefusedErr("volumes compose labels as " + name + "'s are already in VM " + a.vmName() + ": " + strings.Join(o.vols, " ") + "\n" +
		"     They may be an earlier workspace's of this name, or a compose project of your own\n" +
		"     called " + name + "; this workspace would take them over. Simplest: create it under another\n" +
		"     name. If nothing in them is wanted, delete them:\n" +
		"       " + a.dockerCmd() + " volume rm " + strings.Join(o.vols, " ") + "\n" +
		"     If they are " + name + "'s own, from before vscbox recorded which VM it ran in:\n" +
		"       printf '" + a.vmName() + "\\n' > " + shQuote(p+"/.vm"))
}
