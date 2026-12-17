package cli

import (
	"slices"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/secrets"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/internal/vm"
)

// tildeHome replaces a literal $HOME prefix with ~. An empty HOME changes
// nothing.
func (a *app) tildeHome(p string) string {
	h := a.env.Home
	if h == "" {
		return p
	}
	if p == h || strings.HasPrefix(p, h+"/") {
		return "~" + p[len(h):]
	}
	return p
}

// wherePlace is one path and who reads it, only if it exists.
func (a *app) wherePlace(p, role, reader string) {
	if !exists(p) && !isSymlink(p) {
		return
	}
	kind := "file"
	if isDirectory(p) {
		kind = "dir"
	}
	if out.Porcelain {
		out.Rec("place", p, kind, role, reader)
	} else {
		out.Say("  " + padRight(reader, 8) + " " + padRight(a.tildeHome(p), 40) + " " + role)
	}
}

// vmShareStatus is how verify rates a path the VM shares.
//
//	home       it is your home directory or contains it
//	workspace  it contains the workspaces directory, so it exposes every
//	           workspace's compose.yaml, vscbox.conf, image/ and .secrets
//	unknown    no such path on this Mac, so what it exposes cannot be told
//	ok         anything else
func (a *app) vmShareStatus(p string) string {
	switch {
	case !exists(p):
		return "unknown"
	case paths.Within(a.env.Home, p):
		return "home"
	case paths.Within(a.cfg.WorkspacesDir, p):
		return "workspace"
	}
	return "ok"
}

// whereShares is each path the VM shares, rated. The list is
// split on whitespace.
func (a *app) whereShares(list string) {
	for _, p := range strings.Fields(list) {
		if out.Porcelain {
			out.Rec("share", p, a.vmShareStatus(p))
		} else {
			out.Say("  " + padRight(a.tildeHome(p), 44) + " " + a.vmShareStatus(p))
		}
	}
	if list == "" && !out.Porcelain {
		out.Say("  nothing: the VM sees no path on your Mac")
	}
}

// vmMounts is the host directories the active VM shares, from its own
// VSCBOX_VM_MOUNTS setting.
func (a *app) vmMounts() string {
	return strings.TrimRight(a.own.VM.Mounts, "\n")
}

// boundKeys returns the keys secrets.bindings binds. A refusal is said and
// ends the caller; a file that cannot be read (a Status, said already) is no
// bindings, and ends nothing.
func (a *app) boundKeys(p string) ([]string, error) {
	bs, err := secrets.Bindings(p)
	if err != nil && !out.IsStatus(err) {
		return nil, out.AsExit(out.Report(err))
	}
	return bindingKeys(bs), nil
}

// bindingKeys is the KEY of each binding, in order.
func bindingKeys(bs []secrets.Binding) []string {
	var ks []string
	for _, b := range bs {
		ks = append(ks, b.Key)
	}
	return ks
}

// uniqueKeys is the keys the secrets file sets, each once, or the file's
// refusal, which the caller takes through a.stmt.
func uniqueKeys(sf string) ([]string, error) {
	keys, err := secrets.Keys(sf)
	if err != nil {
		return nil, err
	}
	var ks []string
	seen := map[string]bool{}
	for _, k := range keys {
		if !seen[k] {
			seen[k] = true
			ks = append(ks, k)
		}
	}
	return ks, nil
}

// cmdWhere runs vscbox where [<name>] — where a workspace's pieces
// are: the files on your Mac and what reads each, the Docker volumes in its
// VM, what every container mounts, and what of the Mac the VM itself can
// see. Without a name: the app, the global config and the registered VMs. A
// read: no lock, no runtime, no VM started.
//
// The mounts are compose's own model, read after the compose-model check.
func (a *app) cmdWhere(args []string) error {
	if len(args) > 1 {
		return out.UsageErr("usage: vscbox where [<name>]")
	}
	name := ""
	if len(args) == 1 {
		name = args[0]
	}
	if name == "" {
		a, err := a.loadGlobal()
		if err != nil {
			return err
		}
		if !out.Porcelain {
			out.Say(out.CBld + "On your Mac" + out.CReset)
		}
		home := a.env.VscboxHome
		a.wherePlace(home, "the app: the command, templates and docs", "mac")
		a.wherePlace(a.globalConf(), "the global config", "mac")
		a.wherePlace(vm.Dir(home), "named VM configs (one file per VM)", "mac")
		a.wherePlace(vault.Dir(home), "the secrets vault (passphrase-encrypted)", "mac")
		a.wherePlace(vault.GitKeyStorePath(home), "the git key, sealed in the vault and streamed into each box at up", "copy")
		a.wherePlace(a.cfg.SSHKey, "the git key, copied into each box's ssh-keys volume at up", "copy")
		a.wherePlace(home+"/ui", "the web console's passkeys, approval socket, and last verify results", "mac")
		a.wherePlace(a.cfg.WorkspacesDir, "one folder per workspace: settings, never code", "mac")
		if a.cfg.Runtime != "colima" {
			if out.Porcelain {
				out.Rec("vm", vm.DefaultName, "external")
				out.Rec("note", "VSCBOX_RUNTIME="+a.cfg.Runtime+": managed outside vscbox, so what it shares of your Mac is unknown")
			} else {
				out.Say("")
				out.Say(out.CBld + "What the runtime sees of your Mac" + out.CReset + " " + out.CDim + "(external runtime: " + a.cfg.Runtime + ")" + out.CReset)
				out.Say("  unknown: VSCBOX_RUNTIME=" + a.cfg.Runtime + " is managed outside vscbox, so vscbox cannot see what it shares")
			}
			return nil
		}
		vmNames, err := vm.ListRegistered(home)
		if err != nil {
			return out.Report(err)
		}
		for _, vn := range vmNames {
			prof := vm.Profile(vn)
			vcfg, rerr := vm.Resolve(a.env, home, vn)
			if out.Porcelain {
				out.Rec("vm", vn, prof)
			} else {
				out.Say("")
				out.Say(out.CBld + "What VM " + vn + " sees of your Mac" + out.CReset + " " + out.CDim + "(Colima profile " + prof + ")" + out.CReset)
			}
			if rerr != nil {
				msg := oneLine(squeezeSpaces(strings.TrimPrefix(out.AsExit(rerr).Reason, "error: ")))
				if out.Porcelain {
					out.Rec("note", "VM "+vn+": "+msg)
				} else {
					out.Say("  refused: " + msg)
				}
				continue
			}
			a.whereShares(vcfg.Mounts)
		}
		return nil
	}
	p, err := a.requireWSDir(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	vmName := a.vmName()
	prof := a.own.VM.Profile
	if out.Porcelain {
		if a.cfg.Runtime == "colima" {
			out.Rec("vm", vmName, prof)
		} else {
			out.Rec("vm", vmName, "external")
		}
	} else {
		if a.cfg.Runtime == "colima" {
			out.Say(out.CBld + name + out.CReset + " runs in VM " + out.CBld + vmName + out.CReset + " (Colima profile " + prof + ")")
		} else {
			out.Say(out.CBld + name + out.CReset + " runs on external runtime (" + a.cfg.Runtime + ")")
		}
		out.Say("")
		out.Say(out.CBld + "On your Mac" + out.CReset)
	}
	// What each file is for, and who reads it: vscbox alone (mac), docker
	// compose on the Mac, which turns it into container settings in the VM
	// (compose), the image builder in the VM (build), or a copy into a volume
	// (copy). None of it is shared with a VM.
	a.wherePlace(p, "the workspace folder", "mac")
	a.wherePlace(p+"/vscbox.conf", "this workspace's settings", "mac")
	a.wherePlace(p+"/compose.yaml", "the box's containers", "compose")
	a.wherePlace(p+"/compose.override.yaml", "generated at up: key, ports, secrets, the egress proxy", "compose")
	for _, f := range entries(p+"/services", ".yaml") {
		a.wherePlace(f, "a service beside the editor", "compose")
	}
	a.wherePlace(p+"/image", "the image's build context, the Dockerfile in it", "build")
	a.wherePlace(p+"/egress.allow", "the hosts the box may reach, handed to the egress proxy at up", "compose")
	sf := a.secretsFileFor(p)
	a.wherePlace(vault.WorkspaceStorePath(p), "sealed secrets, password and egress CA (decrypted into compose env at up)", "mac")
	a.wherePlace(sf, "secret values, read into the containers' environment at up", "compose")
	a.wherePlace(p+"/secrets.bindings", "which secrets the proxy injects, and where (no values)", "compose")
	a.wherePlace(p+"/.egress-ca.pem", "the egress CA: its certificate to the box, its key to the proxy", "compose")
	a.wherePlace(p+"/.password", "the editor's password", "compose")
	a.wherePlace(p+"/.env", "generated at up from vscbox.conf, for compose", "compose")
	if a.sshKeyEnabled() {
		if a.isDefaultSSHKey() {
			a.wherePlace(vault.GitKeyStorePath(a.env.VscboxHome), "the git key, sealed in the vault and streamed into the ssh-keys volume at up", "copy")
		}
		a.wherePlace(a.cfg.SSHKey, "the git key, copied into the ssh-keys volume at up", "copy")
	}
	a.wherePlace(p+"/.applied", "what the running box was started from (no values)", "mac")
	a.wherePlace(p+"/.vm", "which VM it last ran in", "mac")
	a.wherePlace(p+"/.history", "each file's previous version", "mac")
	a.wherePlace(p+"/.lock", "held by the command running on it now", "mac")
	a.wherePlace(vm.ConfPath(a.env.VscboxHome, vmName), "VM "+vmName+"'s settings", "mac")
	// Names and modes only: a value never leaves the file.
	ks, err := a.workspaceSecretKeys(p, name)
	if err := a.stmt(err); err != nil {
		return err
	}
	if len(ks) > 0 || isRegular(sf) || isRegular(vault.WorkspaceStorePath(p)) {
		bound, err := a.boundKeys(p)
		if err != nil {
			return err
		}
		if len(ks) > 0 {
			if !out.Porcelain {
				out.Say("")
				out.Say(out.CBld + "Secrets" + out.CReset + " (names only)")
			}
			for _, k := range ks {
				mode := "env"
				if slices.Contains(bound, k) {
					mode = "proxy"
				}
				if out.Porcelain {
					out.Rec("secret", k, mode)
				} else {
					out.Say("  " + padRight(k, 30) + " " + mode)
				}
			}
		}
	}
	if a.cfg.Runtime == "colima" {
		if !out.Porcelain {
			out.Say("")
			out.Say(out.CBld + "What the VM sees of your Mac" + out.CReset)
		}
		a.whereShares(a.vmMounts())
	} else {
		if out.Porcelain {
			out.Rec("note", "VSCBOX_RUNTIME="+a.cfg.Runtime+": managed outside vscbox, so what it shares of your Mac is unknown")
		} else {
			out.Say("")
			out.Say(out.CBld + "What the runtime sees of your Mac" + out.CReset)
			out.Say("  unknown: VSCBOX_RUNTIME=" + a.cfg.Runtime + " is managed outside vscbox, so vscbox cannot see what it shares")
		}
	}
	if !isRegular(p + "/compose.yaml") {
		if out.Porcelain {
			out.Rec("note", "no compose.yaml, so what the containers mount is unknown")
		}
		return nil
	}
	if !isRegular(p + "/compose.override.yaml") {
		if out.Porcelain {
			out.Rec("note", "not started yet: vscbox's own containers and volumes appear after the first up")
		} else {
			out.Say("")
			out.Say("Not started yet: vscbox's own containers and volumes appear after the first up.")
		}
	}
	// The model, after the check: a workspace compose refuses gets a note,
	// not its mounts. Values are in this output (compose inlines .secrets),
	// so only the volumes sections are read from it, and nothing else is
	// printed.
	//
	// stderr discarded: a refusal is the check's code, and ends nothing;
	// otherwise the status is compose's.
	var model string
	var cerr error
	out.Quiet(func() {
		w, done := pipeBuf()
		cerr = a.composeTo(p, w, nil, "config")
		// A program's output: its trailing newline is not part of the value.
		model = tool.Trimmed(done())
	})
	if cerr != nil {
		if out.Porcelain {
			out.Rec("note", "vscbox refuses this workspace's compose files, so what the containers mount is not shown (vscbox check "+name+" says why)")
		} else {
			out.Say("")
			out.Say("vscbox refuses this workspace's compose files: vscbox check " + name + " says why.")
		}
		return nil
	}
	if !out.Porcelain {
		out.Say("")
		out.Say(out.CBld + "In the VM, and in the box" + out.CReset)
	}
	for _, e := range whereMounts(model + "\n") {
		switch e.Kind {
		case "volume":
			vKey, vName := conf.Or(e.SvcOrVol, "-"), conf.Or(e.TypeOrName, "-")
			if out.Porcelain {
				out.Rec("volume", vKey, vName)
			} else {
				out.Say("  volume " + padRight(vKey, 20) + " " + vName)
			}
		case "mount":
			svc, typ := conf.Or(e.SvcOrVol, "-"), conf.Or(e.TypeOrName, "-")
			src, tgt, mode := conf.Or(e.Source, "-"), conf.Or(e.Target, "-"), conf.Or(e.Mode, "-")
			if out.Porcelain {
				out.Rec("mount", svc, typ, src, tgt, mode)
			} else {
				out.Say("  " + padRight(svc, 10) + " " + padRight(typ, 6) + " " + padRight(src, 40) + " -> " + tgt + " (" + mode + ")")
			}
		}
	}
	return nil
}

// whereEntry is one volume or container mount extracted from compose's
// canonical model for `vscbox where`.
type whereEntry struct {
	Kind, SvcOrVol, TypeOrName, Source, Target, Mode string
}

// whereMounts is where's reading of the model: the volumes and what each
// container mounts, from compose's canonical form, read as composeFacts
// reads it.
func whereMounts(in string) []whereEntry {
	var res []whereEntry
	var top, vol, svc, skey, typ, src, tgt string
	ro := false
	flush := func() {
		if typ != "" {
			s, r := src, "rw"
			if s == "" {
				s = "-"
			}
			if ro {
				r = "ro"
			}
			res = append(res, whereEntry{
				Kind: "mount", SvcOrVol: svc, TypeOrName: typ,
				Source: s, Target: tgt, Mode: r,
			})
		}
		typ = ""
	}
	// tmpfs: is a key of its own, beside volumes:, and the egress and
	// ingress sidecars use it; reading volumes: alone would leave them out.
	// Memory, not disk, but still a mount the box has.
	// A path may carry options after a colon (/tmp:size=64m); the target is
	// before it.
	tmpfs := func(t string) {
		if i := strings.IndexByte(t, ':'); i >= 0 {
			t = t[:i]
		}
		res = append(res, whereEntry{
			Kind: "mount", SvcOrVol: svc, TypeOrName: "tmpfs",
			Source: "-", Target: t, Mode: "rw",
		})
	}
	for _, rec := range ascii.Lines(in) {
		ind, rest := leadSpaces(rec)
		if rest == "" {
			continue
		}
		item := false
		if strings.HasPrefix(rest, "- ") {
			item, rest = true, rest[2:]
		}
		k, v := "", ""
		if i := strings.Index(rest, ": "); i >= 0 {
			k, v = rest[:i], composeFactsUnq(rest[i+2:])
		} else if strings.HasSuffix(rest, ":") {
			k = rest[:len(rest)-1]
		}
		switch {
		case ind == 0:
			flush()
			top = k
		case top == "volumes" && ind == 2:
			vol = k
		case top == "volumes" && ind == 4 && k == "name":
			res = append(res, whereEntry{Kind: "volume", SvcOrVol: vol, TypeOrName: v})
		case top != "services":
		case ind == 2:
			flush()
			svc, skey = k, ""
		case ind == 4:
			flush()
			skey = k
			if k == "tmpfs" && v != "" {
				tmpfs(v)
			}
		case skey == "tmpfs" && ind == 6 && item:
			tmpfs(rest)
		case skey == "volumes" && ind == 6 && item:
			flush()
			if k == "type" {
				typ, src, tgt, ro = v, "", "", false
			}
		case skey == "volumes" && ind == 8 && k == "source":
			src = v
		case skey == "volumes" && ind == 8 && k == "target":
			tgt = v
		case skey == "volumes" && ind == 8 && k == "read_only":
			ro = v == "true"
		}
	}
	flush()
	return res
}
