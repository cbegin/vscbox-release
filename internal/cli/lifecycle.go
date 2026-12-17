package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"time"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/fsafe"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vm"
)

// cmdDown runs vscbox down <name> [--stop-vm].
func (a *app) cmdDown(args []string) error {
	name, stopVM := "", false
	for _, arg := range args {
		switch {
		case arg == "--stop-vm":
			stopVM = true
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (usage: vscbox down <name> [--stop-vm])")
		default:
			if name != "" {
				return out.UsageErr("usage: vscbox down <name> [--stop-vm]")
			}
			name = arg
		}
	}
	if name == "" {
		return out.UsageErr("usage: vscbox down <name> [--stop-vm]")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	var runtimeWasUp bool
	if err := scoped(func() error {
		if err := a.stmt(a.lockWorkspace(p)); err != nil {
			return err
		}
		var lerr error
		if a, lerr = a.loadWorkspace(p); lerr != nil {
			return lerr
		}
		// Checked even when nothing will run: a tampered compose model is
		// refused by every command, `down` included. Stale
		// vscbox-rendered Docker overrides are tolerated on `down` so narrowing
		// VSCBOX_VM_DOCKER=true -> false never deadlocks teardown.
		if err := a.stmt(a.composeCheckDown(p)); err != nil {
			return err
		}
		// Never start a runtime in order to stop something: that would boot the VM
		// just to shut it down.
		if !a.runtimeUp() {
			out.Ok(name + " is not running (its runtime is not up)")
			return nil
		}
		runtimeWasUp = true
		if err := a.composeOrEnd(p, "down"); err != nil {
			return err
		}
		out.Ok(name + " stopped")
		return nil
	}); err != nil {
		return err
	}
	if !runtimeWasUp {
		return nil
	}
	colima := a.cfg.Runtime == "colima" && a.haveColima()
	if !colima {
		return nil
	}
	vmName := a.vmName()
	if !stopVM {
		var left []vmContainer
		var lerr error
		out.Quiet(func() { left, lerr = a.vmContainers() })
		if lerr == nil && len(left) == 0 {
			stopCmd := "vscbox vm stop"
			if !a.isDefaultVM() {
				stopCmd = "vscbox vm stop " + vmName
			}
			out.Say("Nothing else is running in VM " + vmName + ". To free its memory: " + stopCmd)
		}
		return nil
	}
	// --stop-vm: acquire VMStartLock BEFORE locking every workspace assigned to
	// this VM (canonical VM-before-workspace lock order, matching `vm stop`), so
	// we cannot stop the VM out from under a neighbour workspace mid-build.
	if a.isDefaultVM() {
		if err := a.sharedVMContextCheck(); err != nil {
			return err
		}
	}
	if err := a.stmt(a.vmStartLock(a.own.ColimaProfile)); err != nil {
		return err
	}
	defer a.vmStartRelease(a.own.ColimaProfile)
	return scoped(func() error {
		for _, n := range a.vmNeighbours(vmName, "") {
			if !a.vmIsWorkspace(n) {
				continue
			}
			if err := a.stmt(a.lockWorkspace(a.wsPath(n))); err != nil {
				return err
			}
		}
		left, lerr := a.vmContainers()
		if lerr != nil {
			out.Warn("could not list remaining containers in VM " + vmName + ", so it was left running.")
			return nil
		}
		if len(left) > 0 {
			running := make([]string, 0, len(left))
			for _, ct := range left {
				if ct.Name != "" {
					running = append(running, ct.Name)
				}
			}
			out.Warn("VM " + vmName + " still has running containers (" + strings.Join(running, ", ") + "), so it was left running.")
			return nil
		}
		out.Say("Stopping VM " + vmName + " (Colima profile " + a.own.VM.Profile + ")...")
		before := a.activeContext()
		if !a.colimaQuiet("stop") {
			out.Warn("could not stop VM " + vmName + ". Stop it by hand with: colima" + a.profileSuffix(" -p ") + " stop")
		} else {
			out.Ok("VM " + vmName + " stopped")
		}
		a.contextMovedNote(before)
		return nil
	})
}

// cmdRestart runs vscbox restart <name>. The existing container
// restarted; if there isn't one, this is just a start.
func (a *app) cmdRestart(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox restart <name>")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	if err := a.stmt(a.requireRuntime()); err != nil {
		return err
	}
	if ids, _ := a.composeOut(p, "ps", "-q"); ids != "" {
		if err := a.composeOrEnd(p, "restart"); err != nil {
			return err
		}
		out.Ok(name + " restarted")
		return nil
	}
	b := a.copy()
	b.own.UpCmd = "restart"
	return b.cmdUp([]string{name})
}

// readAnswer is one line of stdin, backslashes kept and blanks at its ends
// trimmed, and "" at EOF.
func readAnswer() string {
	var b []byte
	one := make([]byte, 1)
	// Up to the first NUL (readLine): a typed name with a NUL in it is not
	// the name.
	cut := false
	for {
		n, err := os.Stdin.Read(one)
		if n == 0 || err != nil {
			return "" // EOF: read fails, and `|| a=""` empties what it read
		}
		if one[0] == '\n' {
			break
		}
		if one[0] == 0 {
			cut = true
		} else if !cut {
			b = append(b, one[0])
		}
	}
	return strings.Trim(string(b), " \t\n")
}

// cmdReset runs vscbox reset <name> [--hard].
//
// Two very different intents share this word, so they are separate
// operations: reset throws the container away and rebuilds it from the
// image, KEEPING extensions, settings and credentials — the everyday repair;
// reset --hard also wipes those volumes. The default keeps state on purpose:
// a reset that silently logs you out of every CLI tool is a reset nobody
// runs, and this is the cheapest containment response the tool has.
func (a *app) cmdReset(args []string) error {
	name, hard := "", false
	for _, arg := range args {
		switch {
		case arg == "--hard":
			hard = true
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (usage: vscbox reset <name> [--hard])")
		default:
			name = arg
		}
	}
	if name == "" {
		return out.UsageErr("usage: vscbox reset <name> [--hard]")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	if err := a.stmt(a.requireRuntime()); err != nil {
		return err
	}
	if hard {
		out.Warn("--hard also deletes extensions, editor settings, and any credentials")
		out.Warn("stored inside the container (gh tokens, agent logins, ssh known_hosts).")
		out.Say(out.CBld + "Your code is NOT touched" + out.CReset + " — the " + name + "_work volume is kept.")
		out.Say("Extensions and tools in image/Dockerfile come back automatically; anything")
		out.Say("installed by hand does not.")
		// EOF is "no", said as a cancellation: ending with a bare exit 1
		// would read as a failure rather than a refusal.
		out.Stdout.WriteString("Continue? [y/N] ")
		switch readAnswer() {
		case "y", "Y", "yes":
		default:
			return out.CancelledErr("Cancelled. Nothing was changed.")
		}
		// Validate proxy bindings/allowlist and unlock + validate bundle BEFORE
		// stopping or wiping volumes so a bad secrets.bindings, locked vault
		// (exit 8), wrong passphrase, or partial/invalid bundle leaves the
		// running workspace and its volumes untouched.
		preProxies, err := a.precheckWorkspaceProxySecrets(p, name)
		if err != nil {
			return err
		}
		b, err := a.vaultBundleFor(name, p, "reset", "full", nil, a.isDefaultSSHKey())
		if err != nil {
			return err
		}
		if err := a.validateBundleForUp(name, p, b, false, a.isDefaultSSHKey(), preProxies); err != nil {
			return err
		}
		// NOT `down -v`, which would take every volume of the project, the
		// code with it. The state volumes go by name; the code volume is not
		// on the list, and `vscbox destroy` remains the only thing that
		// removes it.
		if err := a.composeOrEnd(p, "down"); err != nil {
			return err
		}
		for _, v := range []string{"home", "ssh-keys", "trust"} {
			a.quiet("docker", "volume", "rm", name+"_"+v)
		}
		out.Ok(name + " wiped to a clean editor (your code volume kept)")
	} else {
		// Validate proxy bindings/allowlist and unlock + validate bundle BEFORE
		// stopping the container so a bad secrets.bindings, locked vault
		// (exit 8), or partial/invalid bundle leaves the box running.
		preProxies, err := a.precheckWorkspaceProxySecrets(p, name)
		if err != nil {
			return err
		}
		b, err := a.vaultBundleFor(name, p, "reset", "full", nil, a.isDefaultSSHKey())
		if err != nil {
			return err
		}
		if err := a.validateBundleForUp(name, p, b, false, a.isDefaultSSHKey(), preProxies); err != nil {
			return err
		}
		if err := a.composeOrEnd(p, "down"); err != nil {
			return err
		}
		out.Ok(name + " container removed (extensions, settings and credentials kept)")
	}
	// A reset is when people expect the base image to move: --pull
	// re-fetches whatever VSCBOX_BASE_IMAGE names before rebuilding. --hard
	// also throws the layer cache away.
	a = a.copy()
	a.own.BuildOpts = []string{"--pull"}
	if hard {
		a.own.BuildOpts = []string{"--pull", "--no-cache"}
	}
	return a.cmdUp([]string{name})
}

// cmdDestroy runs vscbox destroy <name>.
func (a *app) cmdDestroy(args []string) error {
	usage := "usage: vscbox destroy <name>"
	name := ""
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "--") || (strings.HasPrefix(arg, "-") && name != ""):
			return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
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
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	b, err := a.loadOver(p+"/vscbox.conf", false)
	if err != nil {
		return err
	}
	configuredVM := conf.Or(b.cfg.VM, vm.DefaultName)
	vmMissing := false
	if vm.ValidName(configuredVM) {
		existsVM, eerr := vm.Exists(b.env.VscboxHome, configuredVM)
		if eerr != nil {
			return out.Report(eerr)
		}
		if !existsVM {
			// Allow destroying a workspace whose VSCBOX_VM names a missing VM so
			// a user is never stranded with an undeletable folder.
			vmMissing = true
			out.Warn("VM '" + configuredVM + "' does not exist; skipping container/volume lookup in it.")
			a = b
		}
	}
	if !vmMissing {
		loaded, lerr := b.selectVM(name)
		if lerr != nil {
			return lerr
		}
		a = loaded
	}
	out.Say("About to permanently delete:")
	out.Say("  " + p)
	out.Say("  " + name + "_work   (your code)")
	// And what it left in the VM recorded in .vm when different, listed before
	// the name is asked for. Never deletes any VM.
	skipVM := configuredVM
	if vmMissing {
		skipVM = ""
	}
	left, err := a.findLeftovers(p, name, skipVM)
	if err != nil {
		return err
	}
	// The code is in a volume, so there is no copy of it on your Mac to fall
	// back on. Say that plainly, and say what to run first.
	out.Warn("Your code is in that volume and NOWHERE ELSE — not on your Mac, not in a backup.")
	out.Warn("To keep it, cancel and run first:")
	out.Warn("  git push   (from the box's terminal)   or   vscbox cp " + name + ":" + WorkMount + " ~/Desktop/" + name + ".tar")
	out.Stdout.WriteString("Type the workspace name to confirm: ")
	// The name is compared here, whoever typed it: the web console sends
	// what its user typed and lets this decide. A mismatch, or EOF, is exit
	// 7 — "not deleted".
	if readAnswer() != name {
		return out.CancelledErr("Cancelled. Nothing was deleted.")
	}
	// That goes first: if it fails, destroy stops with the workspace still
	// in place.
	if err := a.purgeLeftovers(name, left); err != nil {
		return err
	}
	// VMs are first-class and independent of workspaces: destroy removes only
	// this workspace's containers, volumes, networks and image — never any VM.
	if !vmMissing {
		dcmd := a.dockerCmd()
		if a.runtimeUp() {
			// A workspace whose compose files are refused must still be
			// deletable: a refusal or a failure ends only the down, as a
			// warning here.
			if scoped(func() error {
				return a.composeTo(p, tool.Devnull(), tool.Devnull(), "down", "-v")
			}) != nil {
				out.Warn("its compose files were refused or failed (vscbox up " + name + " shows why), so the")
				out.Warn("container and volumes were NOT removed. Later, run:")
				out.Warn("  " + dcmd + " rm -f vscbox-" + name + "; " + dcmd + " volume rm " + name + "_work " + name + "_home " + name + "_ssh-keys " + name + "_trust")
			}
			a.quiet("docker", "image", "rm", "-f", "vscbox-"+name+":local")
		} else {
			out.Warn("container runtime for VM " + configuredVM + " is not running: the container, its volumes and its")
			out.Warn("image (" + name + "_work, " + name + "_home, " + name + "_ssh-keys, " + name + "_trust, vscbox-" + name + ":local) were NOT removed. Later, run:")
			out.Warn("  " + dcmd + " rm -f vscbox-" + name + "; " + dcmd + " volume rm " + name + "_work " + name + "_home " + name + "_ssh-keys " + name + "_trust; " + dcmd + " image rm vscbox-" + name + ":local")
		}
	}
	if err := exitOf(removeTrees(p)); err != nil {
		return err
	}
	out.Ok(name + " destroyed")
	if !vmMissing && !a.isDefaultVM() && a.cfg.Runtime == "colima" {
		if refs, rerr := a.vmReferencingWorkspaces(configuredVM); rerr == nil && len(refs) == 0 {
			out.Say("No other workspace uses VM " + configuredVM + ". To delete it too: vscbox vm delete " + configuredVM)
		}
	}
	return nil
}

// cpImage is an image with tar and the coder user. The
// workspace's own if it has been built; otherwise the base it is built from.
func (a *app) cpImage(name string) string {
	if a.quiet("docker", "image", "inspect", "vscbox-"+name+":local") {
		return "vscbox-" + name + ":local"
	}
	if b := a.cfg.BaseImage; a.quiet("docker", "image", "inspect", b) {
		return b
	}
	return ""
}

// cpRun is cmdCp once the runtime is there: the copy itself, through a
// throwaway container that mounts the volume. It runs as uid 1000, so what
// arrives is owned by `coder`; --network none, because it only moves bytes.
func (a *app) cpRun(name, dir, rel, host, dest, sdir, sbase string) error {
	if err := a.stmt(a.requireRuntime()); err != nil {
		return err
	}
	vol := name + "_work"
	if !a.quiet("docker", "volume", "inspect", vol) {
		return out.FailErr(name + " has no code volume yet — it is created by the first start. Run: vscbox up " + name)
	}
	img := a.cpImage(name)
	if img == "" {
		return out.FailErr("no image for " + name + " on this machine yet. Run: vscbox up " + name)
	}
	if dir == "out" {
		// Read-only: a copy out has no business writing to the volume.
		// --entrypoint: the image is the editor's, and code-server's
		// entrypoint would take these as ITS arguments.
		target := dest
		if dest == "-" {
			target = "/dev/stdout"
		}
		fh := redirectCp(target)
		// A file that could not be opened is a failed copy (redirectCp said
		// why), and no program is run.
		cerr := out.StatusErr(1)
		if fh != nil {
			cerr = out.StatusOf(tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"run", "--rm", "--pull", "never", "--network", "none", "-u", "1000:1000",
				"-v", vol + ":" + WorkMount + ":ro", "--entrypoint", "tar", img, "cf", "-", "-C", WorkMount, rel}, Stdout: fh}.Run())
			if fh != os.Stdout {
				fh.Close()
			}
		}
		if cerr != nil {
			if dest != "-" {
				removeFiles(dest)
			}
			return out.FailErr("could not read " + name + ":" + WorkMount + "/" + rel + " — is there anything there?")
		}
		if dest == "-" {
			out.Warn("This is what the box wrote. Anything that reads it once unpacked — a git hook, direnv, make, your editor — runs with your privileges.")
			return nil
		}
		out.Ok("wrote " + dest)
		out.Say("  " + out.CDim + "unpack it with" + out.CReset + "  tar xf " + dest)
		out.Say("")
		out.Warn("This is what the box wrote, now on your Mac. Anything that reads it — a git hook,")
		out.Warn("direnv, make, your editor — runs with your privileges. Unpack it somewhere you meant to.")
		return nil
	}
	// tar rather than `docker cp`: as uid 1000 the extracted files belong to
	// coder. The archive is written in Go (fsafe.Archive): no AppleDouble
	// `._name` entries and no xattrs, which GNU tar in the container would
	// unpack or warn about, and each problem said as it happens.
	err := feed(func(w io.Writer) error {
		// The archive's problems are said as they happen (out.Diag).
		if fsafe.Archive(w, sdir, sbase, out.Diag) != nil {
			return out.StatusErr(1)
		}
		return nil
	},
		tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"run", "--rm", "-i", "--pull", "never", "--network", "none", "-u", "1000:1000",
			"-v", vol + ":" + WorkMount, "--entrypoint", "sh", img, "-c", `mkdir -p "$0" && tar xf - -C "$0"`, WorkMount + "/" + rel}},
	)
	if err != nil {
		return out.FailErr("could not copy " + host + " into " + name)
	}
	disp := WorkMount
	if rel != "." {
		disp = WorkMount + "/" + rel
	}
	out.Ok("copied " + sbase + " into " + name + " at " + disp)
	out.Say("Restart the editor to be sure it sees it:  " + out.CBld + "vscbox restart " + name + out.CReset)
	return nil
}

// redirectCp is the file cp's docker run writes to, opened before the
// program runs: one that cannot be opened is its diagnostic, nil, and no
// program run.
func redirectCp(f string) *os.File {
	if f == "/dev/stdout" {
		return os.Stdout
	}
	fh, err := os.OpenFile(f, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		sayFileErr("write", f, err)
		return nil
	}
	return fh
}

// cmdExport runs vscbox export <name> [dest] — sugar for the whole
// workspace, which is the case people actually want.
func (a *app) cmdExport(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox export <name> [file.tar]")
	}
	dest := ""
	if len(args) > 1 {
		dest = args[1]
	}
	if dest == "" {
		dest = name + "-workspace-" + time.Now().Format("20060102") + ".tar" // today's date, YYYYMMDD
	}
	return a.cmdCp([]string{name + ":" + WorkMount, dest})
}

// cmdEdit runs vscbox edit <name> [dockerfile|conf]. The Dockerfile
// is the one file that decides what is installed, so editing it deserves a
// command. It opens in your terminal editor — never via `open`, which would
// hand the file to Launch Services and whatever app claims it.
func (a *app) cmdEdit(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox edit <name> [dockerfile|conf]")
	}
	what := "dockerfile"
	if len(args) > 1 && args[1] != "" {
		what = args[1]
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	var f string
	switch what {
	case "dockerfile", "image":
		if err := a.ensureDockerfile(p, name); err != nil {
			return err
		}
		f = p + "/image/Dockerfile"
	case "conf", "config":
		f = p + "/vscbox.conf"
	default:
		return out.UsageErr("unknown file '" + what + "' — choose dockerfile or conf")
	}
	if !isRegular(f) {
		return out.NotFoundErr("missing: " + f)
	}
	// Split on whitespace so VISUAL/EDITOR may carry flags, e.g. "code --wait";
	// fall back to vi when both are unset or whitespace-only.
	words := strings.Fields(a.env.Get("VISUAL"))
	if len(words) == 0 {
		words = strings.Fields(a.env.Get("EDITOR"))
	}
	if len(words) == 0 {
		words = []string{"vi"}
	}
	before, err := a.digestOf(f)
	if err != nil {
		return err
	}
	words = append(words, f)
	if err := exitOf(out.StatusOf(tool.Cmd{Env: a.environ(), Name: words[0], Args: words[1:]}.Run())); err != nil {
		return err
	}
	after, err := a.digestOf(f)
	if err != nil {
		return err
	}
	if before == after {
		out.Say("No change to " + f + ".")
		return nil
	}
	out.Ok(f + " changed")
	if what == "conf" || what == "config" {
		out.Say("Apply it with:  " + out.CBld + "vscbox up " + name + out.CReset)
	} else {
		out.Say("Apply it with:  " + out.CBld + "vscbox up " + name + out.CReset + "   " + out.CDim + "(rebuilds the image; unchanged layers come from cache)" + out.CReset)
	}
	return nil
}

// digestOf is the SHA-256 of f's bytes, in hex, which `edit` compares
// before and after the editor to say whether the file changed. Opened
// through a link, as isRegular checked it (ws.FileVersion would not follow
// one). A file that cannot be opened or read is said, and ends the command.
func (a *app) digestOf(f string) (string, error) {
	fh, err := os.Open(f)
	if err != nil {
		out.DiagErr(&out.FileErr{Op: "read", Path: f, Err: err})
		return "", exitOf(out.StatusErr(1))
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		out.DiagErr(&out.FileErr{Op: "read", Path: f, Err: err})
		return "", exitOf(out.StatusErr(1))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// cmdShell runs vscbox shell <name>, a shell in the editor.
func (a *app) cmdShell(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox shell <name>")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	if err := a.stmt(a.requireRuntime()); err != nil {
		return err
	}
	return a.composeOrEnd(p, "exec", "editor", "bash")
}

// cmdOpen runs vscbox open <name>, the editor in your browser.
func (a *app) cmdOpen(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox open <name>")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	url, err := a.urlFor()
	if err != nil {
		return err
	}
	return exitOf(out.StatusOf(tool.Cmd{Env: a.environ(), Name: "open", Args: []string{url}}.Run()))
}
