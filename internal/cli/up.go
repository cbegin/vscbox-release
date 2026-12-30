package cli

import (
	"bufio"
	"os"
	"slices"
	"strings"

	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/secrets"
	"github.com/cbegin/vscbox/internal/validate"
	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/internal/ws"
)

// cmdUp runs vscbox up <name> [--switch-vm].
//
// Everything up judges is judged before it writes anything or touches the
// runtime; then the files compose reads are rendered and checked, the
// runtime is started, the image built and the box started.
func (a *app) cmdUp(args []string) error {
	name, switchVM := "", false
	for _, arg := range args {
		switch {
		case arg == "--switch-vm":
			switchVM = true
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (usage: vscbox up <name> [--switch-vm])")
		default:
			if name != "" {
				return out.UsageErr("usage: vscbox up <name> [--switch-vm]")
			}
			name = arg
		}
	}
	if name == "" {
		return out.UsageErr("usage: vscbox up <name> [--switch-vm]")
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

	// The compose invariants (/workspace is the work volume) are judged where
	// a start is at stake, so for every compose call this command makes.
	a = a.copy()
	a.own.ComposeInvariants = true
	defer func() { a.own.ComposeSecretEnv = nil }()
	// Validate the configuration BEFORE touching the vault or the runtime, so a
	// dangerous mount or bad setting is reported as a config error rather than
	// hidden behind a passphrase prompt or "docker not running". `vscbox check`
	// runs these same functions.
	for _, m := range strings.Fields(a.cfg.ExtraMounts) {
		if err := a.stmt(validate.SafeMount(a.macPlaces(false), beforeColon(m))); err != nil {
			return err
		}
	}
	if err := a.stmt(a.vmSwitchCheck(name, p, switchVM)); err != nil {
		return err
	}
	// Extra published ports: dev servers you want to reach from your Mac's
	// browser, and any tool that needs a callback to land inside the container.
	if err := a.stmt(a.extraPortsCheck()); err != nil {
		return err
	}
	if err := a.stmt(a.bindAddressCheck()); err != nil {
		return err
	}
	// Every workspace gets its own port at creation; silently sharing the base
	// port would make the second one fail to start with a confusing bind error.
	if err := a.stmt(a.portCheck(p)); err != nil {
		return err
	}
	if err := a.stmt(a.validateEgress()); err != nil {
		return err
	}
	// A private IP literal the global exemption no longer covers is left out
	// of the proxy's list, not refused, so that this up can recreate the
	// proxy without it (egress.entryState). Said here, once, before anything
	// starts.
	if a.cfg.Egress != "open" {
		egress.WarnLeftOut(p, a.egressSettings())
	}
	// Before the runtime like everything else here: a workspace that asks for
	// Docker and cannot have it is told which of the four conditions is
	// missing, rather than starting quietly without a daemon and failing in a
	// test run.
	if err := a.stmt(a.dockerGateCheck(name, p)); err != nil {
		return err
	}

	if err := a.stmt(a.extraMountsSharedCheck(name)); err != nil {
		return err
	}

	if a.sshKeyEnabled() {
		if err := a.stmt(validate.SafeKey(a.macPlaces(false), a.cfg.SSHKey)); err != nil {
			return err
		}
	}

	// Check symlinks and stray plaintext secret files BEFORE unlocking or
	// touching the runtime. Once a vault exists, plaintext .secrets, .password,
	// .egress-ca.pem and default git key are refused until migrated.
	hasVault, err := a.vaultExists()
	if err != nil {
		return err
	}
	if a.usesExternalSecretsFile() {
		sf := a.cfg.SecretsFile
		if err := a.stmt(validate.SecretsFile(sf)); err != nil {
			return err
		}
		if !isRegular(sf) {
			return out.RefusedErr("secrets file not found: " + sf)
		}
		if !privateMode(sf) {
			out.Warn(sf + " is readable by others — chmod 600 it.")
		}
		if err := a.stmt(secrets.EnvOK(p, sf)); err != nil {
			return err
		}
		if isSymlink(vault.WorkspaceStorePath(p)) {
			return out.RefusedErr(vault.WorkspaceStorePath(p) + " is a symlink; refusing to read through it")
		}
		// Still refuse symlinks or stray plaintext .password / .egress-ca.pem.
		for _, pf := range []struct{ path, msg string }{
			{p + "/.password", " is a symlink; refusing to read or write through it"},
			{p + "/.egress-ca.pem", " is a symlink. It holds the workspace CA's private key, so it must be the file itself."},
		} {
			if isSymlink(pf.path) {
				return out.RefusedErr(pf.path + pf.msg)
			}
			if hasVault && exists(pf.path) {
				return a.refuseStrayPlaintext(p, name)
			}
		}
	} else {
		if hasVault {
			if err := a.refuseStrayPlaintext(p, name); err != nil {
				return err
			}
		} else {
			// Pre-migration: still refuse symlinks before auto-init.
			if _, err := checkWorkspacePlaintext(p); err != nil {
				return err
			}
			if isRegular(p + "/.secrets") {
				if err := a.stmt(validate.SecretsFile(p + "/.secrets")); err != nil {
					return err
				}
				if err := a.stmt(secrets.EnvOK(p, "")); err != nil {
					return err
				}
			}
		}
		if hasVault {
			if err := a.stmt(a.workspaceVaultEnvOK(p, name)); err != nil {
				return err
			}
		}
	}
	if hasVault && a.isDefaultSSHKey() {
		k := a.cfg.SSHKey
		if isSymlink(k) {
			return out.RefusedErr(k + " is a symlink; refusing to read or write through it")
		}
		if isRegular(k) {
			return out.RefusedErr("plaintext git key found at " + k + " while the vault is active.\n" +
				"     Migrate it with:  vscbox vault migrate")
		}
	}

	// The compose file is the user's to edit, so it is checked, not rewritten
	// — and checked here, before .env is regenerated, so a stale file is
	// reported while the workspace is still in a state its other commands can
	// work with.
	if !hasBuildSection(p + "/compose.yaml") {
		return out.RefusedErr(p + "/compose.yaml has no build section, so image/Dockerfile would never be used.\n" +
			"     Copy the current template over it (if you never edited it):\n" +
			"       cp " + a.env.VscboxLib + "/templates/compose.yaml " + p + "/compose.yaml\n" +
			"     or add its image: and build: lines to yours, then run: vscbox up " + name)
	}
	if err := a.stmt(a.ensureDockerfile(p, name)); err != nil {
		return err
	}

	open := a.cfg.Egress == "open"
	if !open {
		if err := a.stmt(a.ensureEgressAllow(p, name)); err != nil {
			return err
		}
	}

	// Validate proxy bindings & allowlist BEFORE unlocking the vault so a bad
	// secrets.bindings, disallowed host or open-egress proxy secret refuses
	// with exit 3 before any passphrase prompt. Stderr is buffered here and
	// flushed only on error so warnings are printed once by renderOverride.
	preProxies, err := a.precheckWorkspaceProxySecrets(p, name)
	if err != nil {
		return err
	}

	// Unlock the vault now (or initialize + migrate automatically on first use).
	// `vscbox allow` on a running box without proxy secrets needs no unlock.
	if a.own.EgressOnly {
		if len(preProxies) > 0 {
			b, err := a.vaultBundleFor(name, p, "allow", "egress", nil, false)
			if err != nil {
				return err
			}
			if a.own.Vault.bundle != nil {
				if err := a.validateBundleForUp(name, p, b, true, false, preProxies); err != nil {
					return err
				}
			}
			a.own.VaultBundle = b
		}
	} else {
		upCmd := "up"
		if a.own.UpCmd != "" {
			upCmd = a.own.UpCmd
		} else if a.env.Cmdline == "restart" || strings.HasPrefix(a.env.Cmdline, "restart ") {
			upCmd = "restart"
		}
		b, err := a.vaultBundleFor(name, p, upCmd, "full", nil, a.isDefaultSSHKey())
		if err != nil {
			return err
		}
		if a.own.Vault.bundle != nil {
			if err := a.validateBundleForUp(name, p, b, false, a.isDefaultSSHKey(), preProxies); err != nil {
				return err
			}
		}
		a.own.VaultBundle = b
		if a.sshKeyEnabled() {
			_, newGitKey, err := a.ensureSSHKey()
			if err != nil {
				if err := a.stmt(err); err != nil {
					return err
				}
			}
			if len(newGitKey) > 0 {
				gk := string(newGitKey)
				a.own.VaultBundle.GitKey = gk
				if a.own.Vault.bundle != nil && a.own.Vault.bundle.GitKey == "" {
					a.own.Vault.bundle.GitKey = gk
				}
				clear(newGitKey)
			}
			if !isRegular(a.cfg.SSHKey + ".pub") {
				return out.RefusedErr("no public key next to " + a.cfg.SSHKey + " (expected " + a.cfg.SSHKey + ".pub)")
			}
		}
		if a.own.VaultBundle.Password != "" {
			if !alnum(a.own.VaultBundle.Password) {
				return out.RefusedErr(vault.WorkspaceStorePath(p) + " does not hold a valid vscbox password (letters and digits, one line).\n" +
					"     Replace it with: vscbox password " + name + " --new")
			}
			a.own.Password = a.own.VaultBundle.Password
		} else {
			pub, err := a.vaultPublicKey()
			if err != nil {
				return err
			}
			sf, err := a.ensureWorkspaceStore(p, name, pub)
			if err != nil {
				return err
			}
			if _, has := sf.Get(vault.KindPassword, vault.PasswordCurrent); has {
				return out.RefusedErr("vault bundle is missing password for workspace " + name)
			}
			pw, err := genPassword()
			if err != nil {
				return err
			}
			rec, err := pub.Seal(name, vault.KindPassword, vault.PasswordCurrent, []byte(pw), vault.RecordMeta{})
			if err != nil {
				return out.FailErr("could not seal password: " + err.Error())
			}
			sf.Set(rec)
			if err := vault.SaveStore(vault.WorkspaceStorePath(p), sf); err != nil {
				return out.FailErr("could not write " + vault.WorkspaceStorePath(p) + ": " + err.Error())
			}
			a.own.Password = pw
			a.own.VaultBundle.Password = pw
		}
	}

	if open {
		out.Warn("VSCBOX_EGRESS=open: " + name + "'s box can connect to any host on the internet, and")
		out.Warn("anything it can read, it can send there. vscbox verify reports it.")
	}
	// On every start, the way VSCBOX_EGRESS=open warns. This is the largest
	// single concession vscbox makes, and the one a user is most likely to
	// have turned on once and forgotten.
	if a.dockerEnabled() {
		out.Warn("VSCBOX_DOCKER=true: " + name + " runs its own Docker daemon, which needs this box to run")
		out.Warn("without seccomp, AppArmor, the masked-path protections or no-new-privileges, and needs")
		out.Warn("unprivileged user namespaces permitted in VM " + a.vmName() + ". It keeps its capabilities,")
		out.Warn("so an escape is still an escape — but an easier one than from an ordinary box. The VM's")
		out.Warn("own socket is NOT handed over, so the allowlist still governs what that daemon starts.")
		out.Warn("vscbox verify reports each of these. See README.md, \"Docker inside the box\".")
	}

	if err := a.stmt(a.renderEnv(p, name)); err != nil {
		return err
	}
	if err := a.stmt(a.renderOverride(p, false)); err != nil {
		return err
	}
	// What compose would read and run on your Mac, checked on the files just
	// rendered and before the runtime is touched. Every compose call below
	// checks again (see compose).
	if err := a.stmt(a.composeCheck(p)); err != nil {
		return err
	}
	// And that the layout keeps the box in: no service with a route out
	// around the proxy. Here rather than in every compose call: unlike what
	// the check above guards against, a routed network is no danger to
	// `down`.
	if !open {
		if err := a.stmt(a.networkCheck(p)); err != nil {
			return err
		}
	}

	// Before moving or deleting volumes from the previous VM: if Docker-in-box
	// is requested and the target VM is already running with
	// VSCBOX_VM_DOCKER=false recorded in .applied-<name>, refuse now rather
	// than deleting the previous VM's volumes via --switch-vm first.
	if a.dockerEnabled() {
		forbids, err := a.vmAppliedForbidsDocker(a.vmName())
		if err != nil {
			return out.Report(err)
		}
		if forbids && a.runtimeUp() {
			retryCmd := "vscbox up " + name
			if switchVM {
				retryCmd += " --switch-vm"
			}
			return out.RefusedErr("VM " + a.vmName() + " is already running with VSCBOX_VM_DOCKER=false.\n" +
				"     Enabling Docker-in-box requires restarting the VM so its applied state stays accurate:\n" +
				"       vscbox vm restart " + a.vmName() + "\n" +
				"     Then run: " + retryCmd)
		}
	}

	// Before this workspace's own runtime: a copy of it still running in the
	// VM it left would hold the port this one is about to publish. Moving
	// with --switch-vm deletes everything it had there; a
	// workspace with no record of a move only has its containers stopped.
	if last := ws.MarkerRead(p); switchVM && last != "" && last != a.vmName() {
		if err := a.switchAway(p, name, last); err != nil {
			return err
		}
	} else {
		a.cleanupOtherVM(p, name)
	}

	started, err := a.ensureRuntime()
	if err := a.stmt(err); err != nil {
		return err
	}

	// A workspace that has never recorded where it ran must not take over
	// volumes an earlier one of the same name left.
	// Not on `vscbox allow`'s path, which only recreates the proxy of a box
	// that is already running.
	if ws.MarkerRead(p) == "" && !a.own.EgressOnly {
		if err := a.nameReuseGuard(name, p); err != nil {
			return err
		}
	}

	// Block the path from containers to the Mac's loopback.
	// Applied on every up because it does not survive a VM restart.
	a.applyLoopbackBlock()
	if !started {
		a.repairColimaDNS()
	}

	// The box's own daemon needs unprivileged user namespaces, which Ubuntu
	// 24.04 denies by default. Never live-widen userns=0 on a running VM that
	// booted with VSCBOX_VM_DOCKER=false (.applied-<name>): require a VM
	// restart so .applied-<name> never desynchronizes from live sysctl state.
	if a.dockerEnabled() {
		forbids, err := a.vmAppliedForbidsDocker(a.vmName())
		if err != nil {
			return out.Report(err)
		}
		if forbids {
			return out.RefusedErr("VM " + a.vmName() + " is already running with VSCBOX_VM_DOCKER=false.\n" +
				"     Enabling Docker-in-box requires restarting the VM so its applied state stays accurate:\n" +
				"       vscbox vm restart " + a.vmName() + "\n" +
				"     Then run: vscbox up " + name)
		}
		a.applyVMUserns()
	}

	// `vscbox allow` on a running workspace: the new allowlist reaches the
	// proxy by recreating that one container. The editor is left alone.
	if a.own.EgressOnly {
		var uerr error
		if len(a.own.ComposeSecretEnv) > 0 {
			uerr = a.composeWithSecrets(p, "up", "-d", "--no-deps", "egress")
		} else {
			uerr = a.compose(p, "up", "-d", "--no-deps", "egress")
		}
		if composeFailed(uerr) {
			return out.FailErr("could not restart the egress proxy for " + name + " — see the output above. Run: vscbox up " + name)
		} else if err := a.stmt(uerr); err != nil {
			return err
		}
		if err := a.stmt(a.appliedEgressUpdate(p)); err != nil {
			return err
		}
		out.Ok("the egress proxy for " + name + " has the new allowlist")
		return nil
	}

	if !open && !a.quiet("docker", "image", "inspect", EgressImage) {
		out.Say("Pulling the egress proxy image (first time only, about 100 MB): " + EgressImage[:strings.IndexByte(EgressImage, '@')])
	}

	// The image is built on every start. With nothing changed this is a
	// cache check that takes a second or two; the point is that
	// image/Dockerfile is the only source of truth for what is installed.
	// BuildOpts is set by `reset`.
	out.Say("Building the image for " + name + "...")
	buildArgs := make([]string, 0, 2+len(a.own.BuildOpts))
	buildArgs = append(buildArgs, "build")
	buildArgs = append(buildArgs, a.own.BuildOpts...)
	buildArgs = append(buildArgs, "editor")
	if err := a.compose(p, buildArgs...); composeFailed(err) {
		return out.FailErr("the image build failed for " + name + " — see the output above.\n" +
			"     Fix " + p + "/image/Dockerfile (vscbox edit " + name + ") and run: vscbox up " + name)
	} else if err := a.stmt(err); err != nil {
		return err
	}

	if a.boxNetworkStale(name) {
		out.Say("The box network changes (VSCBOX_EGRESS=" + a.cfg.Egress + "), so " + name + " is stopped and recreated whole. Volumes are kept.")
		// --remove-orphans: going to open, the proxy and ingress are no
		// longer in the model, and would otherwise keep the network.
		if err := a.compose(p, "down", "--remove-orphans"); composeFailed(err) {
			return out.FailErr("stopping " + name + " failed — see the output above.")
		} else if err := a.stmt(err); err != nil {
			return err
		}
		if open {
			a.quiet("docker", "network", "rm", name+"_outside")
		}
	}
	// Which VM this workspace's volumes are in, recorded before compose
	// makes any: otherwise a start that fails half way leaves volumes the
	// name guard would then take for someone else's.
	if err := a.stmt(a.vmMarkerWrite(p)); err != nil {
		return err
	}
	// The git key goes into the ssh-keys volume before anything starts, so
	// the one-shot box-init finds it there and no host path ever carries it.
	if err := a.stmt(a.deliverKey(p, name)); err != nil {
		return err
	}

	out.Say("Starting " + name + "...")
	// --remove-orphans: a service whose file was deleted from services/ goes.
	if err := a.composeWithSecrets(p, "up", "-d", "--quiet-pull", "--remove-orphans"); composeFailed(err) {
		return out.FailErr("starting " + name + " failed — see the output above.")
	} else if err := a.stmt(err); err != nil {
		return err
	}
	// Record the password the running editor was started with in .vault so
	// `vscbox password` still returns it after `password --new` until the next
	// `up`, without keeping a plaintext copy in .env.
	if a.own.Password != "" && (a.own.VaultBundle == nil || a.own.VaultBundle.AppliedPassword != a.own.Password) {
		pub, err := a.vaultPublicKey()
		if err != nil {
			return err
		}
		sf, err := a.ensureWorkspaceStore(p, name, pub)
		if err != nil {
			return err
		}
		rec, err := pub.Seal(name, vault.KindPassword, vault.PasswordApplied, []byte(a.own.Password), vault.RecordMeta{})
		if err != nil {
			return out.FailErr("could not record applied password: " + err.Error())
		}
		sf.Set(rec)
		if err := vault.SaveStore(vault.WorkspaceStorePath(p), sf); err != nil {
			return out.FailErr("could not update " + vault.WorkspaceStorePath(p) + ": " + err.Error())
		}
	}
	// What it started from, so status can say when what is saved has moved
	// on.
	if err := a.stmt(a.appliedWrite(p)); err != nil {
		return err
	}

	url, err := a.urlFor()
	if err != nil {
		return err
	}
	// up ends by printing the editor's URL and opens no browser: `vscbox open
	// <name>` and the console's Open button open it.
	return a.upSummary(p, name, url)
}

// colimaHasProfile reports whether `colima list` includes a row for profile.
func (a *app) colimaHasProfile(profile string) bool {
	list, _ := a.colimaList()
	for _, f := range colimaRows(list) {
		if len(f) > 0 && f[0] == profile {
			return true
		}
	}
	return false
}

// urlFor is the editor's URL.
func (a *app) urlFor() (string, error) {
	if a.cfg.Port == "" {
		return "", out.RefusedErr("VSCBOX_PORT is not set in this workspace's vscbox.conf")
	}
	return "http://" + a.cfg.BindAddress + ":" + a.cfg.Port + "/", nil
}

// upSummary is what `up` says once the box is
// running. Never the password itself: this output lands in terminal
// scrollback, in logs a script keeps, and in every console job's saved
// output. It names the command that copies it instead.
func (a *app) upSummary(p, name, url string) error {
	d, r := out.CDim, out.CReset
	out.Ok(name + " is up")
	out.Say("")
	out.Say("  " + out.CBld + url + r)
	out.Say("  " + d + "password" + r + "  vscbox password " + name + " --copy   " + d + "(puts it on the clipboard; without --copy, prints it)" + r)
	if a.cfg.Egress == "open" {
		out.Say("  " + d + "egress" + r + "    " + out.CYel + "open" + r + " — any host")
	} else {
		out.Say("  " + d + "egress" + r + "    only egress.allow   " + d + "(vscbox egress " + name + " shows what was refused)" + r)
	}
	if a.dockerEnabled() {
		out.Say("  " + d + "docker" + r + "    " + out.CYel + "its own daemon, in the box" + r + "   " + d + "(rootless; published ports are on the box's own localhost)" + r)
	}
	if err := a.secretsSummary(p); err != nil {
		return err
	}
	vmName := a.vmName()
	vmDesc := "Colima profile " + a.own.VM.Profile + ", " + a.own.VM.CPUs + " CPUs, " + a.own.VM.Memory + " GB"
	if a.cfg.Runtime != "colima" {
		vmDesc = "runtime " + a.cfg.Runtime
	}
	nb := a.vmNeighbours(vmName, name)
	dnb := a.vmNeighboursWithDocker(vmName, name)
	if len(nb) > 0 {
		// Named here, not only in verify: sharing a VM is the trust-zone
		// exposure `up` leaves in place, and it grows quietly as workspaces
		// are added.
		out.Say("  " + d + "vm" + r + "        " + vmName + " — shared with " + out.CYel + strings.Join(nb, " ") + r + "   " + d + "(" + vmDesc + "; an escape from one reaches the others)" + r)
		if a.own.VM.Docker {
			if len(dnb) > 0 {
				out.Say("            " + out.CYel + "Docker-capable VM (userns permitted); Docker-in-box neighbours: " + strings.Join(dnb, " ") + r)
			} else {
				out.Say("            " + out.CYel + "Docker-capable VM (VSCBOX_VM_DOCKER=true, unprivileged userns permitted)" + r)
			}
		}
	} else {
		if a.own.VM.Docker {
			out.Say("  " + d + "vm" + r + "        " + vmName + "   " + d + "(" + vmDesc + "; " + r + out.CYel + "Docker-capable" + r + d + ", no other workspaces)" + r)
		} else {
			out.Say("  " + d + "vm" + r + "        " + vmName + "   " + d + "(" + vmDesc + ")" + r)
		}
	}
	out.Say("")
	return nil
}

// secretsSummary is which secrets reach the box how,
// names only, for the lines `up` prints at the end.
func (a *app) secretsSummary(p string) error {
	uk, err := a.workspaceSecretKeys(p, paths.Basename(p))
	if err := a.stmt(err); err != nil {
		return err
	}
	if len(uk) == 0 {
		return nil
	}
	bound, err := a.boundKeys(p)
	if err := a.stmt(err); err != nil {
		return err
	}
	envs, prox, label := "", "", "secrets"
	for _, k := range uk {
		if slices.Contains(bound, k) {
			prox += " " + k
		} else {
			envs += " " + k
		}
	}
	d, r := out.CDim, out.CReset
	if prox != "" {
		out.Say("  " + d + label + r + "   proxy:" + prox + "  " + d + "(the box holds placeholders)" + r)
		label = "       "
	}
	if envs != "" {
		out.Say("  " + d + label + r + "   env:" + envs + "  " + d + "(real values in the box)" + r)
	}
	return nil
}

func isRegular(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }
func isSymlink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}
func isDirectory(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }
func exists(p string) bool      { _, err := os.Stat(p); return err == nil }

// privateMode is whether f gives no permission to group or others, and has
// neither setgid nor sticky set.
func privateMode(f string) bool {
	st, err := os.Stat(f)
	if err != nil {
		return false
	}
	m := st.Mode()
	return m.Perm()&0o077 == 0 && m&os.ModeSetgid == 0 && m&os.ModeSticky == 0
}

// hasBuildSection is whether a line of the file, after leading spaces,
// starts with build:. A file that cannot be read is said, and is false.
func hasBuildSection(f string) bool {
	fh, err := os.Open(f)
	if err != nil {
		sayFileErr("read", f, err)
		return false
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64*1024), 1<<30)
	for sc.Scan() {
		if strings.HasPrefix(strings.TrimLeft(sc.Text(), " "), "build:") {
			return true
		}
	}
	return false
}
