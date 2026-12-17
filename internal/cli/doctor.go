package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/internal/vm"
)

// EgressImage is the egress proxy's image, pinned by digest.
const EgressImage = "mitmproxy/mitmproxy:12.3.1@sha256:2711066c855659b5af8b1dbb84494ed3eff69b42ece439c60b4fe09a2db829d4"

// ditem is ditem: one line of doctor's report, or an item record and a hint
// record per hint.
func ditem(sec, st, nm, dt string, hints ...string) {
	if out.Porcelain {
		out.Rec("item", sec, st, nm, dt)
		for _, h := range hints {
			out.Rec("hint", nm, h)
		}
		return
	}
	c := ""
	switch st {
	case "ok":
		c = out.CGrn
	case "warn":
		c = out.CYel
	case "bad":
		c = out.CRed
	}
	// A long name gets its own line, so the detail column stays aligned.
	if len(nm) > 22 {
		io.WriteString(out.Stdout, "  "+c+nm+out.CReset+"\n  "+padRight("", 22)+" "+dt+"\n")
	} else {
		io.WriteString(out.Stdout, "  "+c+padRight(nm, 22)+out.CReset+" "+dt+"\n")
	}
	for _, h := range hints {
		io.WriteString(out.Stdout, "  "+padRight("", 22)+" "+h+"\n")
	}
}

// dheading is dheading: a section's heading, in a terminal only.
func dheading(s string) {
	if !out.Porcelain {
		out.Say("")
		out.Say(s)
	}
}

// doctorFilevault is whether the Mac's startup disk is
// encrypted at rest, from `fdesetup status`, which needs no root. Reported,
// not counted as a problem, and never changed from here. A missing or
// failing fdesetup is an empty answer, reported as unknown.
func (a *app) doctorFilevault() {
	st, _ := a.output("fdesetup", "status")
	switch {
	case strings.Contains(st, "Encryption in progress"):
		ditem("host", "warn", "FileVault", "turning on — until it finishes, not all of your workspaces and the VM's disk is encrypted")
	case strings.Contains(st, "Decryption in progress"):
		ditem("host", "warn", "FileVault", "turning off — your workspaces and the VM's disk are being decrypted")
	case strings.HasPrefix(st, "FileVault is On."):
		ditem("host", "ok", "FileVault", "on — your workspaces, secrets and the VM's disk are encrypted at rest")
	case strings.HasPrefix(st, "FileVault is Off"):
		ditem("host", "warn", "FileVault", "off — your workspaces, secrets and the code on the VM's disk are not encrypted at rest",
			"turn it on in System Settings > Privacy & Security > FileVault")
	default:
		ditem("host", "info", "FileVault", "unknown (fdesetup gave no answer vscbox knows)")
	}
}

// loosePaths returns every path under root (or root itself when maxdepth0 is
// true), excluding root/image/*, that another account on this Mac can read or
// write, relative to root ("." for root itself), sorted bytewise. Symlinks are
// skipped because their own mode means nothing.
func loosePaths(root string, maxdepth0 bool) []string {
	var res []string
	prefix := root + "/"
	if strings.HasSuffix(root, "/") {
		prefix = root
	}
	for _, l := range findLoose(root, maxdepth0) {
		switch {
		case l == root:
			res = append(res, ".")
		case strings.HasPrefix(l, prefix):
			res = append(res, l[len(prefix):])
		}
	}
	sort.Strings(res)
	return res
}

// doctorModes names every workspace folder, and every file in
// one, that is not yours alone, with the chmod that fixes it. Loose modes are
// reported as warnings; tampered console paths (symlinked or wrong-type ui/ or
// ui/agent.sock) are reported as bad and counted in the returned problem count.
func (a *app) doctorModes() int {
	any := false
	problems := 0
	// One item per workspace, named for it, so the console can put each fix
	// under the line it fixes (hints are matched to items by name).
	item := func(nm, folder string, ls []string) {
		n := len(ls)
		show := ls
		if len(show) > 6 {
			show = show[:6]
		}
		var sh []string
		for _, l := range show {
			if l == "." {
				l = "the folder itself"
			}
			sh = append(sh, l)
		}
		shown := strings.Join(sh, ", ")
		if n > 6 {
			shown += " and " + strconv.Itoa(n-6) + " more"
		}
		fix := ""
		for _, l := range ls {
			fix += " " + shellQuote(l)
		}
		ditem("config", "warn", nm, folder+": other accounts on this Mac can read or write "+shown,
			"make it yours alone:  cd "+shellQuote(folder)+" && chmod go-rwx"+fix)
		any = true
	}
	dir := a.cfg.WorkspacesDir
	if isDirectory(dir) && !isSymlink(dir) {
		if loose := loosePaths(dir, true); len(loose) > 0 {
			item("modes, workspaces folder", dir, loose)
		}
		for _, d := range entries(dir, "") {
			if !isDirectory(d) || isSymlink(d) {
				continue
			}
			if !isRegular(d+"/compose.yaml") && !isRegular(d+"/vscbox.conf") {
				continue
			}
			nm := basenameOf(d)
			if loose := loosePaths(d, false); len(loose) > 0 {
				item("modes, "+nm, d, loose)
			}
		}
	}
	// The global config, vault directory/files, console directory/socket, and
	// git key, not the rest of ~/.vscbox: bin/ and the templates are the
	// installed program, and readable on purpose.
	home := a.env.VscboxHome
	if hst, herr := os.Lstat(home); herr == nil && (hst.Mode()&os.ModeSymlink != 0 || !hst.IsDir()) {
		ditem("config", "bad", "vscbox home", home+" is not a regular directory (symlink or wrong file type)")
		any = true
		problems++
	} else if isDirectory(home) && !isSymlink(home) {
		loose := loosePaths(home, true)
		for _, d := range []string{a.globalConf(), a.cfg.SSHKey, vault.Dir(home), vault.HeaderPath(home), vault.GitKeyStorePath(home)} {
			if (!isRegular(d) && !isDirectory(d)) || isSymlink(d) {
				continue
			}
			if !strings.HasPrefix(d, home+"/") {
				continue
			}
			if l := loosePaths(d, true); len(l) > 0 {
				loose = append(loose, d[len(home)+1:])
			}
		}
		// Check the console dir (0700) and agent.sock (0600) explicitly:
		// agent.sock is a Unix socket (skipped by isRegular/isDirectory), any
		// group/other or special mode bit exposes or weakens the socket path,
		// and a symlink or wrong file type is reported as bad.
		uiDir := filepath.Join(home, "ui")
		if st, err := os.Lstat(uiDir); err == nil {
			if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				ditem("config", "bad", "console dir", uiDir+" is not a regular directory (symlink or wrong file type)")
				any = true
				problems++
			} else if st.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
				loose = append(loose, "ui")
			}
		}
		sock := a.agentSocketPath()
		if st, err := os.Lstat(sock); err == nil {
			if st.Mode()&os.ModeSymlink != 0 || st.Mode()&os.ModeSocket == 0 {
				ditem("config", "bad", "console agent socket", sock+" is not a Unix socket (symlink or wrong file type)")
				any = true
				problems++
			} else if st.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
				loose = append(loose, "ui/agent.sock")
			}
		}
		// Check ~/.vscbox/vms/ (0700), *.conf (0600), .applied-* (0600), and
		// .history/ (0700 dir, 0600 files), flagging symlinks or wrong file
		// types as bad.
		vmsDir := vm.Dir(home)
		if st, err := os.Lstat(vmsDir); err == nil {
			if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				ditem("config", "bad", "vms dir", vmsDir+" is not a regular directory (symlink or wrong file type)")
				any = true
				problems++
			} else {
				if st.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
					loose = append(loose, "vms")
				}
				if ents, rerr := os.ReadDir(vmsDir); rerr == nil {
					for _, e := range ents {
						en := e.Name()
						ep := filepath.Join(vmsDir, en)
						est, serr := os.Lstat(ep)
						if serr != nil {
							continue
						}
						switch {
						case en == ".history":
							if est.Mode()&os.ModeSymlink != 0 || !est.IsDir() {
								ditem("config", "bad", "vms history dir", ep+" is not a regular directory (symlink or wrong file type)")
								any = true
								problems++
							} else {
								if est.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
									loose = append(loose, "vms/.history")
								}
								if hents, herr := os.ReadDir(ep); herr == nil {
									for _, he := range hents {
										hep := filepath.Join(ep, he.Name())
										hst, hserr := os.Lstat(hep)
										if hserr != nil {
											continue
										}
										if hst.Mode()&os.ModeSymlink != 0 || !hst.Mode().IsRegular() {
											ditem("config", "bad", "vms history file", hep+" is not a regular file (symlink or wrong file type)")
											any = true
											problems++
										} else if hst.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
											loose = append(loose, "vms/.history/"+he.Name())
										}
									}
								}
							}
						case strings.HasSuffix(en, ".conf") || strings.HasPrefix(en, ".applied-"):
							if est.Mode()&os.ModeSymlink != 0 || !est.Mode().IsRegular() {
								ditem("config", "bad", "vm file, "+en, ep+" is not a regular file (symlink or wrong file type)")
								any = true
								problems++
							} else if est.Mode()&(0o077|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
								loose = append(loose, "vms/"+en)
							}
						}
					}
				}
			}
		}
		if len(loose) > 0 {
			item("modes, vscbox home", home, loose)
		}
	}
	if !any {
		ditem("config", "ok", "file modes", "your workspaces and config are yours alone")
	}
	return problems
}

// orphanVM is a Colima vscbox-* profile not registered under ~/.vscbox/vms/.
type orphanVM struct{ Profile, Why string }

// colimaList is `colima list`'s output, its stderr discarded, and its
// status as an error.
func (a *app) colimaList() (string, error) {
	var b bytes.Buffer
	code := tool.Cmd{Env: a.environ(), Name: "colima", Args: []string{"list"}, Stdout: &b, Stderr: tool.Devnull()}.Run()
	return b.String(), out.StatusOf(code)
}

// orphansOf reads `colima list` output for each profile below the header line
// whose name starts with vscbox- and has no registered
// <VSCBOX_HOME>/vms/<name>.conf. Profiles named `vscbox-default`, `vscbox-`,
// or an invalid VM name are always treated as unregistered orphans.
func (a *app) orphansOf(list string) []orphanVM {
	var b []orphanVM
	home := a.env.VscboxHome
	for i, l := range ascii.Lines(list) {
		f := strings.Fields(l)
		if i == 0 || len(f) == 0 || !strings.HasPrefix(f[0], vm.ProfilePrefix) {
			continue
		}
		prof := f[0]
		name := strings.TrimPrefix(prof, vm.ProfilePrefix)
		if name == "" || name == vm.DefaultName || !vm.ValidName(name) {
			b = append(b, orphanVM{prof, "unregistered Colima profile (not a valid named VM in " + vm.Dir(home) + ")"})
			continue
		}
		ok, err := vm.Exists(home, name)
		if err != nil {
			continue
		}
		if !ok {
			b = append(b, orphanVM{prof, "no VM called " + name + " in " + vm.Dir(home)})
		}
	}
	return b
}

// doctorVMs validates default and every registered VM config (failing closed
// per item, e.g. VSCBOX_VM_DOCKER=true on default via file or env).
func (a *app) doctorVMs() int {
	problems := 0
	home := a.env.VscboxHome
	names, err := vm.ListRegistered(home)
	if err != nil {
		ditem("config", "bad", "VM registry", oneLine(squeezeSpaces(strings.TrimPrefix(out.AsExit(err).Reason, "error: "))))
		problems++
	} else {
		for _, name := range names {
			if _, rerr := vm.Resolve(a.env, home, name); rerr != nil {
				ditem("config", "bad", "VM config, "+name, oneLine(squeezeSpaces(strings.TrimPrefix(out.AsExit(rerr).Reason, "error: "))))
				problems++
			}
		}
	}
	return problems
}

// uiDoctor checks that the web console, if it is listening, listens on
// IPv6 loopback only; and its passkey file must be yours alone. The number
// of problems it found.
func (a *app) uiDoctor() int {
	problems := 0
	c := a.env.VscboxHome + "/ui/credentials"
	if _, ok := a.lookPath("lsof"); ok {
		// `|| true`: lsof exits 1 when it finds nothing, which is the usual
		// answer.
		var lo bytes.Buffer
		tool.Cmd{Env: a.environ(), Name: "lsof", Args: []string{"-nP", "-a", "-c", "vscbox-ui", "-iTCP", "-sTCP:LISTEN", "-F", "n"}, Stdout: &lo, Stderr: tool.Devnull()}.Run()
		var socks []string
		for _, l := range ascii.Lines(lo.String()) {
			if strings.HasPrefix(l, "n") && len(l) > 1 {
				socks = append(socks, l[1:])
			}
		}
		// Each once, in byte order (the locale decision).
		sort.Strings(socks)
		socks = slices.Compact(socks)
		if len(socks) == 0 {
			ditem("runtime", "info", "web console", "not running (vscbox ui starts it)")
		} else {
			bad := ""
			for _, s := range socks {
				if !strings.HasPrefix(s, "[::1]:") {
					bad += " " + s
				}
			}
			if bad != "" {
				ditem("runtime", "bad", "web console", "listening on"+bad+" — it must listen on [::1] only, out of the VM's forward to 127.0.0.1",
					"stop it (ctrl-C in its terminal) and start it again with: vscbox ui")
				problems++
			} else {
				ditem("runtime", "ok", "web console", "running on "+strings.Join(socks, " ")+" (IPv6 loopback only)")
			}
		}
	}
	if exists(c) {
		// The file itself, not a link or a folder, mode 600 and no other
		// bits (what `ls -l` shows as -rw-------). A path that cannot be
		// checked is said.
		ok := false
		if st, err := os.Lstat(c); err != nil {
			sayFileErr("check", c, err)
		} else {
			ok = st.Mode().IsRegular() && st.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0o600
		}
		if !ok {
			ditem("config", "bad", "console passkeys", c+" is not mode 600: chmod 600 "+c)
			problems++
		}
	}
	return problems
}

// doctorVault reports vault initialization, strict permissions on vault/ and
// vault.json, and any stray plaintext secret files left behind.
func (a *app) doctorVault() int {
	problems := 0
	home := a.env.VscboxHome
	ok, err := a.vaultExists()
	if err != nil {
		ditem("config", "bad", "vault", err.Error())
		return 1
	}
	if !ok {
		ditem("config", "warn", "vault", "not initialized (run: vscbox vault init)")
	} else {
		vf, err := a.vaultLoadHeader()
		if err != nil {
			ditem("config", "bad", "vault", err.Error())
			problems++
		} else {
			ditem("config", "ok", "vault", "initialized ("+strconv.Itoa(vf.KDF.Iterations)+" PBKDF2-SHA256 iterations)")
		}
		vd := vault.Dir(home)
		if st, err := os.Lstat(vd); err == nil {
			if !st.IsDir() || st.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o700 {
				ditem("config", "bad", "vault dir", vd+" is not mode 700: chmod 700 "+vd)
				problems++
			}
		}
		for _, chk := range []struct{ label, path string }{
			{"vault header", vault.HeaderPath(home)},
			{"vault git key", vault.GitKeyStorePath(home)},
		} {
			if !exists(chk.path) && !isSymlink(chk.path) {
				continue
			}
			if st, err := os.Lstat(chk.path); err != nil {
				sayFileErr("check", chk.path, err)
				problems++
			} else if !st.Mode().IsRegular() || st.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600 {
				ditem("config", "bad", chk.label, chk.path+" is not mode 600: chmod 600 "+chk.path)
				problems++
			}
		}
	}
	if stray := a.strayPlaintextFiles(); len(stray) > 0 {
		var shown []string
		for _, s := range stray {
			shown = append(shown, a.tildeHome(s))
		}
		if ok {
			ditem("config", "warn", "plaintext secrets", strconv.Itoa(len(stray))+" file(s) left behind: "+strings.Join(shown, ", "),
				"migrate them into the vault: vscbox vault migrate")
		} else {
			ditem("config", "warn", "plaintext secrets", strconv.Itoa(len(stray))+" unencrypted file(s): "+strings.Join(shown, ", "),
				"initialize the vault to encrypt and migrate them: vscbox vault init")
		}
	}
	return problems
}

// cmdDoctor runs vscbox doctor — the Mac, the prerequisites, the
// runtime and the configuration, and whether vscbox is ready.
func (a *app) cmdDoctor() error {
	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	a = a.sharedVM()
	problems := 0
	if !out.Porcelain {
		out.Say(out.CBld + "VSCBox " + a.env.Version + out.CReset)
	}
	dheading("Host")
	// sw_vers's answer, or 'not macOS' after whatever it printed when it
	// fails.
	var sv bytes.Buffer
	if (tool.Cmd{Env: a.environ(), Name: "sw_vers", Args: []string{"-productVersion"}, Stdout: &sv, Stderr: tool.Devnull()}).Run() != 0 {
		sv.WriteString("not macOS\n")
	}
	// A program's output: its trailing newline is not part of the value.
	ditem("host", "info", "macOS", tool.Trimmed(sv.String()))
	// The machine's hardware name (uname -m), from hw.machine.
	arch, _ := syscall.Sysctl("hw.machine")
	ditem("host", "info", "arch", arch)
	a.doctorFilevault()
	lib := a.env.VscboxLib
	ditem("host", "info", "installed at", lib)
	// Which vscbox this is, as a record too, so the console shows it.
	ditem("host", "info", "vscbox", Version)
	if slices.Contains(filepath.SplitList(a.env.Path), lib+"/bin") {
		ditem("host", "info", "on PATH", "yes")
	} else {
		ditem("host", "warn", "on PATH", "no — add to your shell profile:  export PATH=\""+lib+"/bin:$PATH\"")
	}
	dheading("Prerequisites")
	// Colima is only a prerequisite when it is the runtime vscbox drives.
	// VSCBOX_RUNTIME=docker means you run Docker Desktop, Podman, OrbStack or
	// similar yourself.
	need := []string{"docker"}
	if a.cfg.Runtime == "colima" {
		need = []string{"colima", "docker"}
	}
	for _, t := range need {
		if p, ok := a.lookPath(t); ok {
			ditem("prereq", "ok", t, p)
		} else {
			ditem("prereq", "bad", t, "missing — brew install "+t)
			problems++
		}
	}
	if a.cfg.Runtime != "colima" {
		ditem("prereq", "info", "runtime", a.cfg.Runtime+" (managed by you; colima not required)")
	}
	if a.quiet("docker", "compose", "version") {
		v, _ := a.output("docker", "compose", "version", "--short")
		ditem("prereq", "ok", "docker compose", v)
	} else {
		ditem("prereq", "bad", "docker compose", "missing — brew install docker-compose")
		problems++
	}
	// Without it compose falls back to the classic builder and warns on every
	// build. Builds still work, so this is reported rather than counted.
	if a.quiet("docker", "buildx", "version") {
		var b bytes.Buffer
		tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"buildx", "version"}, Stdout: &b, Stderr: tool.Devnull()}.Run()
		v := ""
		if rs := ascii.Lines(b.String()); len(rs) > 0 {
			if f := strings.Fields(rs[0]); len(f) > 1 {
				v = f[1]
			}
		}
		ditem("prereq", "ok", "docker buildx", v)
	} else {
		ditem("prereq", "warn", "docker buildx", "missing — builds use the classic builder and compose warns each time",
			"(brew install docker-buildx, then follow its caveats to link the plugin)")
	}
	dheading("Runtime")
	var orph []orphanVM
	var orphanDisks []orphanDisk
	if _, ok := a.lookPath("colima"); ok && a.cfg.Runtime == "colima" {
		// One line per Colima VM vscbox may use: default, plus any named
		// vscbox-* profile (`vscbox vm list` shows which workspaces use each).
		list, listErr := a.colimaList()
		if listErr == nil {
			orph = a.orphansOf(list)
		}
		orphanDisks = a.orphanColimaDisks(list, listErr)
		type vmRow struct{ prof, st, cpus, mem, disk string }
		var rows []vmRow
		for i, l := range ascii.Lines(list) {
			f := strings.Fields(l)
			if i == 0 || len(f) == 0 || !(f[0] == "default" || strings.HasPrefix(f[0], "vscbox-")) {
				continue
			}
			for len(f) < 6 {
				f = append(f, "")
			}
			rows = append(rows, vmRow{f[0], f[1], f[3], f[4], f[5]})
		}
		for _, r := range rows {
			prof, st, cpus, mem, disk := r.prof, r.st, r.cpus, r.mem, r.disk
			if prof == "" {
				continue
			}
			w := "-"
			lst := strings.ToLower(st)
			detail := lst + " (" + cpus + " CPUs, " + mem + " memory, " + disk + " disk)"
			if prof == "default" {
				ditem("runtime", "info", "VM, default", detail)
			} else {
				ditem("runtime", "info", "VM, "+prof, detail)
				if n, ok := vm.NameFromProfile(prof); ok {
					w = n
				} else {
					w = prof
				}
			}
			if out.Porcelain {
				orphan := "false"
				if slices.ContainsFunc(orph, func(o orphanVM) bool { return o.Profile == prof }) {
					orphan = "true"
				}
				out.Rec("vm", prof, lst, w, orphan, cpus, mem, disk)
			}
		}
	}
	// A VM nothing claims keeps a whole image store alive. Never deleted from
	// here: the VM may hold the only copy of a workspace's code.
	for _, o := range orph {
		ditem("runtime", "warn", "VM, unused", o.Profile+" — "+o.Why,
			"check what is in it:  colima -p "+o.Profile+" ssh -- docker volume ls",
			"then delete it:       colima delete -f --data -p "+o.Profile)
	}
	for _, d := range orphanDisks {
		ditem("runtime", "warn", "VM disk, unused", d.prof+" — "+d.size+" left behind after the VM was deleted",
			"delete it:  colima delete -f --data -p "+d.prof)
	}
	problems += a.uiDoctor()
	if a.runtimeUp() {
		ditem("runtime", "ok", "container runtime", "running")
		img := EgressImage[:strings.IndexByte(EgressImage, '@')]
		if a.quiet("docker", "image", "inspect", EgressImage) {
			ditem("runtime", "ok", "egress proxy image", img+" (pinned by digest)")
		} else {
			ditem("runtime", "info", "egress proxy image", "not pulled yet — the first vscbox up pulls "+img+" (about 100 MB)")
		}
	} else {
		ditem("runtime", "warn", "container runtime", "not running — vscbox will start it on demand")
	}
	dheading("Configuration")
	g := a.globalConf()
	if isRegular(g) {
		ditem("config", "info", "global config", g)
	} else {
		ditem("config", "info", "global config", g+" (not present, using defaults)")
	}
	ditem("config", "info", "workspaces", a.cfg.WorkspacesDir)
	problems += a.doctorModes()
	problems += a.doctorVMs()
	problems += a.doctorVault()
	if a.cfg.Egress == "open" {
		ditem("config", "warn", "egress", "open by default (VSCBOX_EGRESS=open): boxes connect to any host")
	} else {
		priv := ""
		if v := a.cfg.EgressAllowPrivate; v != "" {
			priv = "; private ranges allowed: " + v
		}
		ditem("config", "info", "egress", "allowlist by default (each workspace's egress.allow)"+priv)
	}
	hasVaultKey, _ := a.hasVaultedGitKey()
	switch {
	case !a.sshKeyEnabled():
		ditem("config", "info", "ssh key", "disabled")
	case a.isDefaultSSHKey() && hasVaultKey:
		ditem("config", "info", "ssh key", vault.GitKeyStorePath(a.env.VscboxHome)+" (sealed in vault)")
	case isRegular(a.cfg.SSHKey):
		ditem("config", "info", "ssh key", a.cfg.SSHKey)
	default:
		ditem("config", "info", "ssh key", "not created yet (vscbox key)")
	}
	if !out.Porcelain {
		out.Say("")
	}
	if problems > 0 {
		return out.FailErr(strconv.Itoa(problems) + " prerequisite(s) missing. Run ./install.sh, or install them yourself.")
	}
	if !out.Porcelain {
		out.Ok("Ready.")
	}
	return nil
}

// orphanDisk is a Colima/Lima data disk left behind after its VM was deleted.
type orphanDisk struct {
	prof string
	size string
}

// colimaDisksDir returns the directory where Lima stores Colima's data disks,
// respecting LIMA_HOME and COLIMA_HOME when set.
func (a *app) colimaDisksDir() string {
	if lh := a.env.Get("LIMA_HOME"); lh != "" {
		return lh + "/_disks"
	}
	if ch := a.env.Get("COLIMA_HOME"); ch != "" {
		return ch + "/_lima/_disks"
	}
	if h := a.env.Home; h != "" {
		return h + "/.colima/_lima/_disks"
	}
	return ""
}

// orphanColimaDisks reports colima-vscbox-* data disks whose profile is absent
// from a successful `colima list`. When colima list fails, it returns nil so
// live disks are never flagged as orphans.
func (a *app) orphanColimaDisks(list string, listErr error) []orphanDisk {
	if listErr != nil {
		return nil
	}
	dir := a.colimaDisksDir()
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	known := map[string]bool{}
	for i, l := range ascii.Lines(list) {
		f := strings.Fields(l)
		if i == 0 || len(f) == 0 {
			continue
		}
		known[f[0]] = true
	}
	var res []orphanDisk
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "colima-vscbox-") {
			continue
		}
		prof := strings.TrimPrefix(name, "colima-")
		if known[prof] {
			continue
		}
		b, trunc := dirBytes(dir + "/" + name)
		sz := formatDiskSize(b)
		if trunc {
			sz += "+"
		}
		res = append(res, orphanDisk{
			prof: prof,
			size: sz,
		})
	}
	return res
}

const (
	maxDiskWalkDepth   = 8
	maxDiskWalkEntries = 4096
)

// dirBytes sums allocated disk bytes (falling back to apparent size) under
// root without following symlinks, bounded in depth and entry count so a deep
// or unusually large directory never stalls `vscbox doctor`.
func dirBytes(root string) (int64, bool) {
	var total int64
	seen := 0
	truncated := false
	var walk func(p string, depth int)
	walk = func(p string, depth int) {
		if seen >= maxDiskWalkEntries {
			truncated = true
			return
		}
		seen++
		st, err := os.Lstat(p)
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return
		}
		if !st.IsDir() {
			if raw, ok := st.Sys().(*syscall.Stat_t); ok && raw.Blocks > 0 {
				total += raw.Blocks * 512
			} else {
				total += st.Size()
			}
			return
		}
		if depth >= maxDiskWalkDepth {
			truncated = true
			return
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return
		}
		for _, e := range entries {
			walk(p+"/"+e.Name(), depth+1)
			if truncated {
				return
			}
		}
	}
	walk(root, 0)
	return total, truncated
}

func formatDiskSize(b int64) string {
	switch {
	case b >= 1<<30:
		return strconv.FormatFloat(float64(b)/float64(1<<30), 'f', 1, 64) + " GiB"
	case b >= 1<<20:
		return strconv.FormatFloat(float64(b)/float64(1<<20), 'f', 1, 64) + " MiB"
	case b >= 1<<10:
		return strconv.FormatFloat(float64(b)/float64(1<<10), 'f', 1, 64) + " KiB"
	default:
		return strconv.FormatInt(b, 10) + " B"
	}
}

// findLoose walks root (or root itself when maxdepth0 is true), skipping
// symlinks and anything under root/image/, and returns every path that group
// or others can read or write.
func findLoose(root string, maxdepth0 bool) []string {
	var res []string
	prune := root + "/image/"
	if strings.HasSuffix(root, "/") {
		prune = root + "image/"
	}
	var walk func(p string)
	walk = func(p string) {
		if !maxdepth0 && strings.HasPrefix(p, prune) {
			return
		}
		st, err := os.Lstat(p)
		if err != nil {
			return
		}
		if st.Mode()&os.ModeSymlink == 0 && st.Mode().Perm()&0o066 != 0 {
			res = append(res, p)
		}
		if maxdepth0 || !st.IsDir() {
			return
		}
		f, err := os.Open(p)
		if err != nil {
			return
		}
		names, _ := f.Readdirnames(-1)
		f.Close()
		sep := "/"
		if strings.HasSuffix(p, "/") {
			sep = ""
		}
		for _, n := range names {
			walk(p + sep + n)
		}
	}
	walk(root)
	return res
}
