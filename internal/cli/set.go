package cli

import (
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/validate"
	"github.com/cbegin/vscbox/internal/vm"
	"github.com/cbegin/vscbox/internal/ws"
)

// settingValueCheck refuses a value of the wrong type,
// before anything is written. The rules are the ones loadWorkspace,
// selectVM, egress.Validate and up apply, so a value set here is one they
// accept.
func (a *app) settingValueCheck(key, v, p string) error {
	row, _ := conf.SchemaRow(key)
	typ := row.Type
	if strings.ContainsAny(v, "\n\r") {
		return out.RefusedErr(key + ": a value is one line")
	}
	if (strings.HasPrefix(v, " ") || strings.HasSuffix(v, " ")) && typ == "text" {
		return out.RefusedErr(key + ": no leading or trailing spaces (they would be dropped when it is read)")
	}
	if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		return out.RefusedErr(key + ": no surrounding quotes (they would be dropped when it is read)")
	}
	digits := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	switch {
	case typ == "port":
		bad := "must be a port number from 1024 to 65535 (got: '" + v + "')"
		if !digits(v) {
			return out.RefusedErr(key + " " + bad)
		}
		n, _ := strconv.Atoi(v)
		if len(v) > 5 || n < 1024 || n > 65535 {
			return out.RefusedErr(key + " " + bad)
		}
	case typ == "bool":
		if v != "true" && v != "false" {
			return out.RefusedErr(key + " must be true or false (got: '" + v + "')")
		}
	case strings.HasPrefix(typ, "enum:"):
		vals := strings.TrimPrefix(typ, "enum:")
		if !strings.Contains(","+vals+",", ","+v+",") {
			return out.RefusedErr(key + " must be one of: " + strings.ReplaceAll(vals, ",", ", ") + " (got: '" + v + "')")
		}
	case typ == "address":
		switch {
		case v == "localhost":
		case len(v) >= 2 && v[0] == '[' && v[len(v)-1] == ']':
			if strings.Trim(v[1:], "0123456789abcdefABCDEF:]") != "" {
				return out.RefusedErr(key + ": '" + v + "' is not an IPv6 address")
			}
		case strings.Contains(v, ":"):
			return out.RefusedErr(key + ": write IPv6 addresses in brackets, e.g. [::1]")
		default:
			if _, ok := egress.IP4Int(v); !ok {
				return out.RefusedErr(key + ": '" + v + "' is not an IPv4 address")
			}
		}
	case typ == "cidrs":
		// Judged as the allowlist mode would judge it; a refusal ends set.
		if err := egress.Validate("allowlist", v); err != nil {
			return out.AsExit(out.Report(err))
		}
	case typ == "ports":
		for _, e := range strings.Fields(v) {
			if badPortEntry(e) {
				return out.RefusedErr(key + " entries must be a port or host:container, got: " + e)
			}
		}
	case typ == "mounts":
		for _, e := range strings.Fields(v) {
			// /*:/*|/*:/*:ro|/*:/*:rw — the first takes in the others.
			if !strings.HasPrefix(e, "/") || !strings.Contains(e[1:], ":/") {
				return out.RefusedErr(key + " entries are host:container[:ro], both absolute (got: " + e + ")")
			}
			if err := a.stmt(validate.SafeMount(a.macPlaces(false), beforeColon(e))); err != nil {
				return err
			}
		}
	case typ == "paths":
		for _, e := range strings.Fields(v) {
			if !strings.HasPrefix(e, "/") {
				return out.RefusedErr(key + " entries must be absolute paths (got: " + e + ")")
			}
			if strings.ContainsAny(e, "\"'$`") {
				return out.RefusedErr(key + ": '" + e + "' contains a quote or shell character")
			}
		}
	case typ == "keypath":
		if v != "none" {
			if err := a.stmt(validate.SafeKey(a.macPlaces(false), v)); err != nil {
				return err
			}
		}
	case typ == "path":
		if v != "" && !strings.HasPrefix(v, "/") {
			return out.RefusedErr(key + " must be an absolute path (got: '" + v + "')")
		}
		if strings.ContainsAny(v, "\"'$`") {
			return out.RefusedErr(key + ": '" + v + "' contains a quote or shell character")
		}
	case typ == "image":
		if v == "" || strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/:@-") != "" {
			return out.RefusedErr(key + ": '" + v + "' is not an image reference")
		}
	case typ == "timezone":
		if v == "" || strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+/-") != "" {
			return out.RefusedErr(key + ": '" + v + "' is not a timezone name (e.g. Europe/Oslo)")
		}
	case typ == "vm":
		if !vm.ValidName(v) {
			return out.RefusedErr("invalid VM name in " + key + ": '" + v + "' (use " + vm.NameRule + ")")
		}
	case typ == "size":
		if !ws.SizeNumber(v) || strings.Count(v, ".") >= 2 {
			return out.RefusedErr(key + " must be a number (got: '" + v + "')")
		}
	}
	return nil
}

// confWrite is the file, with KEY set (or removed), everything
// else as it was. The first active KEY= line is replaced and any later ones
// dropped (loading reads the first); a new key goes after its commented
// example if the file has one, so it lands under its own documentation, and
// at the end otherwise. Every line is written with a newline. KEY and the
// value are written literally, never escape-processed, so embedded escapes
// cannot split one setting into two.
func confWrite(f, key, val string, set bool) string {
	var data []byte
	if isRegular(f) {
		data, _ = os.ReadFile(f)
	}
	return confWriteBytes(data, key, val, set)
}

func confWriteBytes(data []byte, key, val string, set bool) string {
	k, v := key, val
	var lines []string
	if s := string(data); s != "" {
		lines = strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	}
	act, ex := -1, -1
	drop := map[int]bool{}
	for i, l := range lines {
		if strings.HasPrefix(l, k+"=") {
			if act < 0 {
				act = i
			} else {
				drop[i] = true
			}
		}
		if strings.HasPrefix(l, "#"+k+"=") {
			ex = i
		}
	}
	var b strings.Builder
	for i, l := range lines {
		if drop[i] {
			continue
		}
		if i == act {
			if set {
				b.WriteString(k + "=" + v + "\n")
			}
			continue
		}
		b.WriteString(l + "\n")
		if act < 0 && i == ex && set {
			b.WriteString(k + "=" + v + "\n")
		}
	}
	if act < 0 && ex < 0 && set {
		b.WriteString(k + "=" + v + "\n")
	}
	return b.String()
}

// writeNew is a new file only you can read, never through a
// symlink — removed first, then created with O_EXCL|O_NOFOLLOW inside a
// dirfd-pinned parent directory.
func writeNew(f string, r io.Reader) error {
	parent := paths.Dirname(f)
	dir, err := paths.OpenDirNoFollow(parent)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return out.RefusedErr(parent + " is a symlink; refusing to write through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return out.RefusedErr(parent + " changed while opening; refusing to write through it")
		}
		return out.FailErr("could not write " + f + ": " + out.ErrText(err))
	}
	defer dir.Close()
	return writeNewIn(dir, parent, paths.Basename(f), r)
}

// writeAtomic replaces f by renaming a new file over it inside
// a dirfd-pinned parent directory, so a command reading it at that moment sees
// the old file or the new one — never a missing one, and never through a
// symlink at either the parent folder or f itself. pastStale is
// writeAtomicIn's.
func writeAtomic(f, content string, pastStale bool) error {
	parent := paths.Dirname(f)
	dir, err := paths.OpenDirNoFollow(parent)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return out.RefusedErr(parent + " is a symlink; refusing to write through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return out.RefusedErr(parent + " changed while opening; refusing to write through it")
		}
		return out.FailErr("could not write " + f + ": " + out.ErrText(err))
	}
	defer dir.Close()
	return writeAtomicIn(dir, parent, paths.Basename(f), content, pastStale)
}

// expectVersion refuses, as a conflict, a write made
// against a version the file no longer has.
func (a *app) expectVersion(f, want string) error {
	if want == "" {
		return nil
	}
	got, err := ws.FileVersion(f)
	if err != nil {
		return err
	}
	if got != want {
		return out.ConflictErr(f + " changed since it was read (it is now at version " + got + ", not " + want + ").\n" +
			"     Nothing was written. Read it again, and make the change against what is there now.")
	}
	return nil
}

func validConfigKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// cmdSet runs vscbox set <name|--global> KEY=VALUE | --unset KEY
// [--expect <version>] — one setting, checked, the file's comments kept.
func (a *app) cmdSet(args []string) error {
	usage := "usage: vscbox set <name|--global> KEY=VALUE [--expect <version>]\n" +
		"       vscbox set <name|--global> --unset KEY [--expect <version>]"
	target, kv, unset, expect := "", "", false, ""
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
		case arg == "--global":
			if target != "" {
				return out.UsageErr(usage)
			}
			target = "--global"
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "\n" + usage)
		default:
			switch {
			case target == "":
				target = arg
			case kv == "":
				kv = arg
			default:
				return out.UsageErr(usage)
			}
		}
		args = args[1:]
	}
	if target == "" || kv == "" {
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
	if !validConfigKey(key) {
		return out.RefusedErr(key + " is not a setting vscbox knows (vscbox settings lists them)")
	}
	row, ok := conf.SchemaRow(key)
	if !ok {
		return out.RefusedErr(key + " is not a setting vscbox knows (vscbox settings lists them)")
	}
	if row.Scope == "vm" {
		return out.RefusedErr(key + " is a VM setting stored in ~/.vscbox/vms/<vm>.conf, not in vscbox.conf.\n" +
			"     Use: vscbox vm set <vm> " + key + "=...   (for the default VM: vscbox vm set default " + key + "=...)")
	}
	var p, f, h, name string
	if target == "--global" {
		if row.Scope == "workspace" {
			switch key {
			case "VSCBOX_DOCKER":
				return out.RefusedErr(key + " is set in a workspace's own vscbox.conf, not globally: it reduces one box's confinement, so that workspace has to elect it")
			case "VSCBOX_VM":
				return out.RefusedErr(key + " is set per workspace in its own vscbox.conf, not globally: each workspace chooses which VM it runs in. Use: vscbox set <workspace> " + key + "=<vm>")
			default:
				return out.RefusedErr(key + " is set per workspace in its own vscbox.conf, not globally. Use: vscbox set <workspace> " + key + "=...")
			}
		}
		f, h = a.globalConf(), a.env.VscboxHome
	} else {
		var err error
		if p, err = a.requireWSDir(target); err != nil {
			return err
		}
		name, f, h = target, p+"/vscbox.conf", p
		if row.Scope == "global" {
			return out.RefusedErr(key + " is read only from the global config: it applies across all workspaces or names a file on your Mac. Use: vscbox set --global " + key + "=...")
		}
	}
	if isSymlink(f) {
		return out.RefusedErr(f + " is a symlink. vscbox writes the file itself, never through a link.")
	}
	if unset {
		if row.Required == "true" {
			return out.RefusedErr(key + " cannot be unset: without it the editor has no address. Set another value instead.")
		}
	} else {
		if err := a.settingValueCheck(key, val, p); err != nil {
			return err
		}
		if key == "VSCBOX_VM" && val != vm.DefaultName {
			rt := a.cfg.Value("", "VSCBOX_RUNTIME", a.cfg.Source("", "VSCBOX_RUNTIME"))
			if rt != "colima" {
				return out.RefusedErr("VSCBOX_VM=" + val + " requires VSCBOX_RUNTIME=colima (under VSCBOX_RUNTIME=" + rt + ", only the default VM is available)")
			}
		}
		if key == "VSCBOX_PORT" {
			// Two workspaces on one port: whichever starts second fails to
			// start, with a bind error that does not say why.
			for _, d := range entries(paths.Dirname(p), "") {
				if paths.Same(d, p) || !isRegular(d+"/vscbox.conf") {
					continue
				}
				if a.confValue(d+"/vscbox.conf", "VSCBOX_PORT") == val {
					return out.RefusedErr("port " + val + " is already " + paths.Basename(d) + "'s. Each workspace needs its own.")
				}
			}
			if val == conf.Or(a.env.Get("VSCBOX_UI_PORT"), "7300") {
				out.Warn("port " + val + " is the web console's default (vscbox ui); whichever starts second will fail")
			}
		}
	}
	// When assigning VSCBOX_VM, acquire the target VM's lock BEFORE the
	// workspace lock (matching vm stop/restart's lock order) and hold it across
	// checking VM existence and writing vscbox.conf so `vm delete` cannot race.
	if key == "VSCBOX_VM" && !unset {
		if val != vm.DefaultName {
			if _, serr := os.Lstat(a.env.VscboxHome); os.IsNotExist(serr) {
				return out.RefusedErr("unknown VM '" + val + "' (available VMs: " + vm.DefaultName + "; create one with: vscbox vm create " + val + ")")
			}
		}
		if err := a.stmt(a.vmStartLock(vm.ColimaProfileFlag(val))); err != nil {
			return err
		}
		okVM, err := vm.Exists(a.env.VscboxHome, val)
		if err != nil {
			return out.Report(err)
		}
		if !okVM {
			avail, _ := vm.ListRegistered(a.env.VscboxHome)
			if len(avail) == 0 {
				avail = []string{vm.DefaultName}
			}
			return out.RefusedErr("unknown VM '" + val + "' (available VMs: " + strings.Join(avail, ", ") + "; create one with: vscbox vm create " + val + ")")
		}
	}
	if p != "" {
		if err := a.stmt(a.lockWorkspace(p)); err != nil {
			return err
		}
	}
	if err := a.expectVersion(f, expect); err != nil {
		return err
	}
	if h := a.env.VscboxHome; target == "--global" && !isDirectory(h) {
		um := syscall.Umask(0) // read it: Umask only reads by setting
		syscall.Umask(um)
		if err := a.makeDirs(h, um); err != nil {
			return err
		}
		if err := os.Chmod(h, 0o700); err != nil {
			sayFileErr("set the mode of", h, err)
			return out.CodeErr(1)
		}
	}
	confDir, err := paths.OpenDirNoFollow(h)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return out.RefusedErr(h + " is a symlink; refusing to write through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return out.RefusedErr(h + " changed while opening; refusing to write through it")
		}
		return out.FailErr("could not open " + h + ": " + out.ErrText(err))
	}
	defer confDir.Close()
	base := paths.Basename(f)
	if err := a.stmt(a.historyKeepIn(h, "conf", confDir, base, f)); err != nil {
		return err
	}
	if err := a.stmt(writeAtomicIn(confDir, h, base, confWrite(f, key, val, !unset), false)); err != nil {
		return err
	}
	if out.Porcelain {
		// A version that cannot be read is "", and ends nothing.
		v, _ := ws.FileVersion(f)
		out.Rec("file", "conf", v)
		return nil
	}
	if unset {
		out.Ok("unset " + key + " in " + f)
	} else {
		out.Ok(key + "=" + val + " in " + f)
	}
	n := ""
	if name != "" {
		n = " " + out.CBld + name + out.CReset
	}
	out.Say("It applies from the next:  " + out.CBld + "vscbox up" + out.CReset + n)
	return nil
}
