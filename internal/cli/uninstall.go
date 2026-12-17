package cli

import (
	"os"
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/tool"
)

// readRaw is a line of stdin, blanks at its ends trimmed, and whether a
// newline ended it (at EOF, false, and what was read is kept).
func readRaw() (string, bool) {
	var b []byte
	one := make([]byte, 1)
	ok := false
	// Up to the first NUL, as readLine keeps it.
	cut := false
	for {
		n, err := os.Stdin.Read(one)
		if n == 0 || err != nil {
			break
		}
		if one[0] == '\n' {
			ok = true
			break
		}
		if one[0] == 0 {
			cut = true
		} else if !cut {
			b = append(b, one[0])
		}
	}
	return strings.Trim(string(b), " \t\n"), ok
}

// confirm is confirm <prompt>: true for yes. Always asks; a non-terminal is
// "no".
func confirm(prompt string) bool {
	if !stdinTerminal() {
		out.Say(prompt + " [y/N] (stdin is not a terminal: assuming no)")
		return false
	}
	out.Stdout.WriteString(prompt + " [y/N] ")
	r, _ := readRaw()
	switch r {
	case "y", "Y", "yes", "YES":
		return true
	}
	return false
}

// homeWithin is the uninstaller's walk: true if the physical path real is d,
// the home directory, or one of d's ancestors. Fails closed (returns true) if
// either path cannot be resolved to an absolute path.
func homeWithin(real, d string) bool {
	if real == "" || !strings.HasPrefix(real, "/") || d == "" || !strings.HasPrefix(d, "/") {
		return true
	}
	for {
		if paths.Same(real, d) {
			return true
		}
		if d == "/" {
			return false
		}
		parent := paths.Dirname(d)
		if parent == d {
			return true
		}
		d = parent
	}
}

// cmdUninstall runs vscbox uninstall [--yes] [--all]
// [--dry-run]. It lives in the installed copy so the checkout you installed
// from is not needed, and removes what install.sh added, asking separately
// about each destructive step. Workspaces — the only thing that cannot be
// recreated — are never removed without a typed confirmation, and --yes does
// not change that.
func (a *app) cmdUninstall(args []string) error {
	assumeYes, deep, dry := false, false, false
	for _, arg := range args {
		switch arg {
		case "-y", "--yes":
			assumeYes = true
		case "--all":
			deep = true
		case "-n", "--dry-run":
			dry = true
		default:
			return out.UsageErr("unknown option: " + arg + "   (usage: vscbox uninstall [--yes] [--all] [--dry-run])")
		}
	}
	ask := func(p string) bool { return assumeYes || confirm(p) }

	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	// A directory that cannot be entered ends the command.
	cd := func(d string) (string, error) {
		r, err := paths.Cd(d)
		return r, a.stmt(err)
	}
	// Run compose on an already-loaded workspace app copy, its output discarded,
	// as a yes-or-no so a refused workspace never stops the uninstall.
	quietComposeApp := func(b *app, dd string, args ...string) bool {
		return scoped(func() error {
			var err error
			out.Quiet(func() {
				withStdout(devnullFile(), func() {
					err = b.compose(dd, args...)
				})
			})
			return err
		}) == nil
	}
	home := a.env.VscboxHome
	// Belt and braces before any rm -rf: the install directory must be a
	// real directory that neither is nor contains your home.
	if !isDirectory(home) {
		return out.NotFoundErr("nothing installed at " + home)
	}
	real, err := cd(home)
	if err != nil {
		return err
	}
	hreal, err := cd(a.env.Home)
	if err != nil {
		return err
	}
	if homeWithin(real, hreal) {
		return out.RefusedErr("refusing: " + home + " is your home directory or contains it")
	}

	// Count workspaces and capture every workspace->VM mapping BEFORE removing
	// ~/.vscbox (which deletes ~/.vscbox/vms/), so stopping workspaces and
	// deleting their volumes under DELETE still target each workspace's VM.
	wsDir := a.cfg.WorkspacesDir
	count, deletable := 0, true
	var wsPaths []string
	wsApps := map[string]*app{}
	if isDirectory(wsDir) {
		for _, d := range entries(wsDir, "") {
			if !isRegular(d + "/compose.yaml") {
				continue
			}
			count++
			wsPaths = append(wsPaths, d)
			var b *app
			out.Quiet(func() {
				withStdout(devnullFile(), func() {
					var lerr error
					if b, lerr = a.fresh().loadWorkspaceAnyway(d); lerr != nil {
						b, _ = a.fresh().loadOver(d+"/vscbox.conf", true)
						if b != nil {
							b = b.inVMContext(a.workspaceConfiguredVM(d))
						}
					}
				})
			})
			if b == nil {
				b = a.inVMContext(a.workspaceConfiguredVM(d))
			}
			wsApps[d] = b
		}
		wreal, err := cd(wsDir)
		if err != nil {
			return err
		}
		hreal, err := cd(a.env.Home)
		if err != nil {
			return err
		}
		if homeWithin(wreal, hreal) {
			deletable = false
		}
	}
	b, r, d, y := out.CBld, out.CReset, out.CDim, out.CYel
	out.Say(b + "VSCBox uninstaller" + r)
	out.Say("")
	out.Say("Will remove:")
	out.Say("  - the vscbox command and its templates in " + home + " (bin/, templates/, etc/)")
	out.Say("  - the containers of any running workspaces (their Docker volumes are kept")
	out.Say("    unless you delete the workspaces below)")
	out.Say("  - the rest of " + home + " — your config, VM definitions (vms/), vault and the git key (asked separately)")
	if deep {
		out.Say("  - the Colima VMs and Homebrew packages, go included (each asked separately)")
	} else {
		out.Say("")
		out.Say(d + "Not touched (re-run with --all to be asked about these):" + r)
		out.Say(d + "  - the Colima VMs, colima/docker/docker-compose/go packages" + r)
	}
	out.Say("")
	out.Say(y + "Never removed without you typing a confirmation:" + r)
	out.Say("  " + b + wsDir + r + "  (" + strconv.Itoa(count) + " workspace(s), including your code)")
	out.Say("")
	out.Say(d + "Remove " + home + "/bin from your shell profile's PATH yourself afterwards." + r)

	if dry {
		out.Say("")
		out.Say(y + "dry run — stopping here." + r)
		return nil
	}
	if !assumeYes && !stdinTerminal() {
		return out.RefusedErr("stdin is not a terminal, so I cannot ask. Re-run with --yes. Nothing was changed.")
	}
	if !ask("\nProceed?") {
		out.Say("Cancelled. Nothing was changed.")
		return nil
	}

	// Containers first: removing the command while workspaces are up would
	// leave them running with no convenient way to stop them. Check each
	// workspace's own VM daemon rather than gating on default's daemon alone.
	if count > 0 {
		printedStopHeader := false
		for _, dd := range wsPaths {
			wb := wsApps[dd]
			if !wb.runtimeUp() {
				continue
			}
			if !printedStopHeader {
				out.Say("")
				out.Say(b + "==>" + r + " stopping running workspaces")
				printedStopHeader = true
			}
			n := paths.Basename(dd)
			if quietComposeApp(wb, dd, "down") {
				out.Ok("stopped " + n)
			} else {
				out.Warn("could not stop " + n + " (vscbox down " + n + " shows why)")
			}
		}
	}

	out.Say("")
	out.Say(b + "==>" + r + " removing the vscbox command")
	// docs: older installs copied the repository's docs/ directory; keep
	// removing it here so uninstalling a pre-change install leaves no debris.
	for _, sub := range []string{"bin", "templates", "etc", "docs"} {
		if err := exitOf(removeTrees(home + "/" + sub)); err != nil {
			return err
		}
	}
	if err := exitOf(removeFiles(home+"/README.md", home+"/LICENSE")); err != nil {
		return err
	}
	out.Ok("removed the app from " + home)

	// Config and the git key are asked about separately: a tuned config is
	// worth keeping across a reinstall, and the key may be registered
	// somewhere.
	out.Say("")
	out.Say(b + "==>" + r + " configuration, VMs, vault and git key")
	if ask("Remove the rest of " + home + " (vscbox.conf, vms/, vault/ and keys/)?") {
		if err := exitOf(removeTrees(home)); err != nil {
			return err
		}
		out.Ok("removed " + home)
	} else {
		out.Ok("kept " + home + " (config, VM definitions, vault and key; the app directories are gone)")
	}

	if deep {
		// Deleting the VM destroys every container image and volume on this
		// machine, including ones belonging to projects unrelated to VSCBox.
		out.Say("")
		out.Say(b + "==>" + r + " Colima VM")
		if a.haveColima() {
			if confirm("Delete the Colima VM? (destroys ALL container images and volumes on this Mac, not just VSCBox's)") {
				a.quiet("colima", "stop")
				if a.quiet("colima", "delete", "-f", "--data") {
					out.Ok("Colima VM deleted")
				}
			} else {
				out.Ok("Colima VM kept")
			}
			// Named vscbox-* Colima profiles are vscbox's own, so offer to
			// delete them alongside the workspaces.
			list, _ := a.colimaList()
			var profs []string
			for _, f := range colimaRows(list) {
				if len(f) > 0 && strings.HasPrefix(f[0], "vscbox-") {
					profs = append(profs, f[0])
				}
			}
			for _, prof := range profs {
				if confirm("Delete " + prof + ", VSCBox VM '" + strings.TrimPrefix(prof, "vscbox-") + "'? (its images and volumes go with it)") {
					a.quiet("colima", "stop", "-p", prof)
					if a.quiet("colima", "delete", "-f", "--data", "-p", prof) {
						out.Ok(prof + " deleted")
					} else {
						out.Warn("could not delete " + prof)
					}
				} else {
					out.Ok(prof + " kept")
				}
			}
		} else {
			out.Ok("colima not installed")
		}
		// colima, docker and docker-compose are general-purpose tools you
		// may well use outside VSCBox, which is why this is opt-in and
		// asked separately.
		out.Say("")
		out.Say(b + "==>" + r + " Homebrew packages")
		if _, ok := a.lookPath("brew"); ok {
			if confirm("Uninstall colima, docker and docker-compose via Homebrew?") {
				if (tool.Cmd{Env: a.environ(), Name: "brew", Args: []string{"uninstall", "colima", "docker", "docker-compose"}}).Run() == 0 {
					out.Ok("packages uninstalled")
				} else {
					out.Warn("brew uninstall colima docker docker-compose failed (check brew output above)")
				}
				link := a.env.Home + "/.docker/cli-plugins/docker-compose"
				if isSymlink(link) {
					if err := exitOf(removeFiles(link)); err != nil {
						return err
					}
					out.Ok("removed ~/.docker/cli-plugins/docker-compose link")
				}
			} else {
				out.Ok("packages kept")
			}
			// Go, asked on its own: install.sh installs it to build vscbox and
			// the web console, but it is a general-purpose toolchain; offer
			// removal only when Homebrew actually owns it.
			if a.quiet("brew", "list", "go") {
				if confirm("Uninstall go via Homebrew? (it built vscbox and the web console; you may use it for other things)") {
					if (tool.Cmd{Env: a.environ(), Name: "brew", Args: []string{"uninstall", "go"}}).Run() == 0 {
						out.Ok("go uninstalled")
					} else {
						out.Warn("brew uninstall go failed (check brew output above)")
					}
				} else {
					out.Ok("go kept")
				}
			}
		} else {
			out.Ok("brew not installed")
		}
	}

	// Your code — deliberately last, outside the numbered flow, immune to
	// --yes.
	if count > 0 {
		out.Say("")
		out.Say(b + "==>" + r + " workspaces")
		out.Say(y + wsDir + " contains " + strconv.Itoa(count) + " workspace(s) and any code you put in them." + r)
		out.Say("Leave them and they keep working if you reinstall.")
		out.Say("")
		switch {
		case !deletable:
			out.Warn(wsDir + " is your home directory or contains it. Refusing to offer deletion;")
			out.Warn("remove individual workspace folders by hand if you want them gone.")
		case !stdinTerminal():
			out.Ok("kept " + wsDir + " (deletion needs a typed confirmation on a terminal)")
		default:
			out.Stdout.WriteString("To delete them, type " + b + "DELETE" + r + " (anything else keeps them): ")
			c, ok := readRaw()
			if !ok {
				// EOF: exit 1.
				return exitOf(out.StatusErr(1))
			}
			if c == "DELETE" {
				// Volumes too: a deleted workspace's editor state and copied
				// git key should not linger in its VM. Use the VM contexts
				// captured before ~/.vscbox/vms/ was removed.
				anyStopped := false
				for _, dd := range wsPaths {
					wb := wsApps[dd]
					if wb.runtimeUp() {
						quietComposeApp(wb, dd, "down", "-v")
					} else {
						anyStopped = true
					}
				}
				if anyStopped {
					out.Warn("container runtime not running for one or more VMs: Docker volumes (<name>_home, <name>_ssh-keys, <name>_trust) may have been left behind.")
				}
				if err := exitOf(removeTrees(wsDir)); err != nil {
					return err
				}
				out.Ok("removed " + wsDir)
			} else {
				out.Ok("kept " + wsDir)
			}
		}
	}

	out.Say("")
	out.Ok("Uninstalled.")
	return nil
}
