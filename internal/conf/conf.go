// Package conf reads vscbox's settings: the process environment (Env), the
// config-file grammar, the layers and their precedence, the defaults, the
// resolved settings (Config), and the settings schema.
//
// Precedence, highest first:
//  1. environment variables
//  2. <workspace>/vscbox.conf
//  3. ~/.vscbox/vscbox.conf
//  4. built-in defaults
//
// Config files are PARSED, not sourced. A config file cannot execute anything —
// which matters for a tool whose whole premise is not trusting files.
package conf

import (
	"bytes"
	"os"
	"strings"

	"github.com/cbegin/vscbox/internal/out"
)

// Settings that belong to where workspaces live, which runtime is driven,
// private egress ranges, and which file on your Mac is read into a box. A
// workspace's vscbox.conf is meant to be shareable, so it must not be able to
// switch the VM checks off (VSCBOX_RUNTIME), name a file for compose to read
// on your Mac and pass into the box (VSCBOX_SECRETS_FILE — a workspace's own
// secrets are its .vault), move workspaces (VSCBOX_WORKSPACES_DIR), or open
// the egress proxy onto private addresses (VSCBOX_EGRESS_ALLOW_PRIVATE — your
// local network and the VM's neighbours). These come from the environment or
// the global config only.
var GlobalOnlyKeys = []string{
	"VSCBOX_WORKSPACES_DIR", "VSCBOX_RUNTIME", "VSCBOX_SECRETS_FILE",
	"VSCBOX_EGRESS_ALLOW_PRIVATE", "VSCBOX_PORT_BASE",
}

// VMOnlyKeys are settings owned by a named VM (~/.vscbox/vms/<name>.conf).
// Neither a workspace's vscbox.conf nor the global ~/.vscbox/vscbox.conf may
// set them: a workspace cannot resize or widen any VM, and global VM keys
// belong in ~/.vscbox/vms/default.conf.
var VMOnlyKeys = []string{
	"VSCBOX_VM_CPUS", "VSCBOX_VM_MEMORY", "VSCBOX_VM_DISK",
	"VSCBOX_VM_TYPE", "VSCBOX_MOUNT_TYPE", "VSCBOX_VM_MOUNTS",
	"VSCBOX_VM_DOCKER",
}

// The mirror of GlobalOnlyKeys: settings each workspace sets FOR ITSELF,
// read only from the workspace's own vscbox.conf, never from the global file.
//
// Without this, a global VSCBOX_DOCKER=true would turn Docker-in-box on for
// every workspace in a Docker-capable VM, and a global VSCBOX_VM= or
// VSCBOX_PORT= would steer every workspace at once.
var WorkspaceOnlyKeys = []string{"VSCBOX_DOCKER", "VSCBOX_VM", "VSCBOX_PORT"}

func in(list []string, k string) bool {
	for _, x := range list {
		if x == k {
			return true
		}
	}
	return false
}

// IsGlobalOnly says whether a workspace's file may not set k.
func IsGlobalOnly(k string) bool { return in(GlobalOnlyKeys, k) }

// IsVMOnly says whether k belongs exclusively to ~/.vscbox/vms/<name>.conf.
func IsVMOnly(k string) bool { return in(VMOnlyKeys, k) }

// EnvOnlyKeys are names vscbox reads that say where its config is and which
// Docker it talks to. Only the environment sets them: were a config file able
// to, a workspace's own vscbox.conf could name the file read as the global
// config (and so set every global-only setting) or point the default VM's
// docker context elsewhere. A file that sets one is told it was ignored.
var EnvOnlyKeys = []string{"VSCBOX_CONFIG", "VSCBOX_HOME", "VSCBOX_ORIG_CONTEXT", "VSCBOX_ORIG_HOST"}

// IsSetting says whether a config file may set k at all: only the settings in
// the schema. Any other VSCBOX_ line is read and used for nothing, so a file
// still naming a setting that went keeps working; one of EnvOnlyKeys is
// also warned about.
func IsSetting(k string) bool { _, ok := SchemaRow(k); return ok }

// IsWorkspaceOnly says whether only a workspace's own file may set k.
func IsWorkspaceOnly(k string) bool { return in(WorkspaceOnlyKeys, k) }

// Or is a, or b when a is "".
func Or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Mode is what LoadInto reads from a file.
type Mode struct {
	// Workspace: the file is a workspace's own config; GlobalOnlyKeys in it
	// are ignored, with a warning.
	Workspace bool
	// Only: read just this key, with no scope rules (ConfValue's reading).
	Only string
}

// Line is one setting as the grammar reads it.
type Line struct{ Key, Val string }

// Parse is a config file read line by line, with no layering: the KEY=VALUE
// lines loading would consider, in order, a leading ~ or $HOME made home. No
// regular file there is no lines and no error; one that cannot be read is an
// error.
func Parse(file, home string) (lines []Line, err error) {
	st, err := os.Stat(file)
	if err != nil || !st.Mode().IsRegular() {
		return nil, nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for _, raw := range splitLines(data) {
		if l, ok := ParseLine(raw, home); ok {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

// ReadFailed is a config file that could not be read: its diagnostic, said
// now, and a failed command's error (out.StatusErr, status 1), which ends the
// command unless the caller chose to go on past it (Config.Report's
// pastUnreadable).
func ReadFailed(file string, err error) error {
	out.DiagErr(&out.FileErr{Op: "read", Path: file, Err: err})
	return out.StatusErr(1)
}

// Lines is a config file's bytes split into lines; see splitLines.
func Lines(data []byte) []string { return splitLines(data) }

// splitLines splits at newlines, keeps a last line without one unless it is
// empty, and cuts each line at its first NUL: what follows a NUL on a line
// is never part of a setting.
func splitLines(data []byte) []string {
	var lines []string
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		var l []byte
		if i < 0 {
			l, data = data, nil
		} else {
			l, data = data[:i], data[i+1:]
		}
		if j := bytes.IndexByte(l, 0); j >= 0 {
			l = l[:j]
		}
		if i < 0 && len(l) == 0 {
			break
		}
		lines = append(lines, string(l))
	}
	return lines
}

// ParseLine is the reading of one config line: whether it is a setting, and
// its key and value. home is $HOME, for the one expansion a value gets.
func ParseLine(line, home string) (Line, bool) {
	if line == "" || line[0] == '#' {
		return Line{}, false
	}
	if !strings.HasPrefix(line, "VSCBOX_") || !strings.Contains(line, "=") {
		return Line{}, false
	}
	i := strings.IndexByte(line, '=')
	key, val := line[:i], line[i+1:]
	// Strip trailing whitespace and one pair of surrounding quotes. Nothing
	// after the value is treated as a comment: "# ..." on a value line is part
	// of the value.
	val = strings.TrimRight(val, " \t\n\v\f\r")
	if len(val) >= 2 && (val[0] == '"' && val[len(val)-1] == '"' || val[0] == '\'' && val[len(val)-1] == '\'') {
		val = val[1 : len(val)-1]
	}
	// The only expansion performed: a leading ~/ or $HOME/ becomes your home
	// directory. It is a string replacement, not shell evaluation, so nothing
	// else in a value — $(...), backticks, other variables — is ever expanded.
	switch {
	case val == "~" || val == "$HOME" || val == "${HOME}":
		val = home
	case strings.HasPrefix(val, "~/"):
		val = home + "/" + val[2:]
	case strings.HasPrefix(val, "$HOME/"):
		val = home + "/" + val[6:]
	case strings.HasPrefix(val, "${HOME}/"):
		val = home + "/" + val[8:]
	}
	// Reject anything that isn't a plain key.
	for j := 0; j < len(key); j++ {
		c := key[j]
		if !(c >= 'A' && c <= 'Z' || c == '_' || c >= '0' && c <= '9') {
			return Line{}, false
		}
	}
	return Line{key, val}, true
}

// LoadInto is set every KEY=VALUE in file whose variable is not
// already set to something in ns, the first non-empty value winning.
//   - a full read of the global file (the zero Mode) refuses the
//     workspace-only keys, with a warning, so one box's reduced confinement
//     cannot be turned on for every workspace at once;
//   - Mode{Workspace: true} ignores global-only and VM-only keys
//     with a warning (VM settings live in ~/.vscbox/vms/<name>.conf);
//   - Mode{Only: k} reads k alone, with no scope rule.
//
// Each warning goes to warn as it is met. A file that cannot be read sets
// nothing and is the error, for the caller to report (ReadFailed).
//
// The warning names the global config as ns has it at that line: a
// workspace's file may set VSCBOX_CONFIG on a line above (a config file can
// set any VSCBOX_* variable the environment left empty: see Config), and the
// warning has always followed it.
func LoadInto(ns Namespace, file string, m Mode, warn func(string)) error {
	lines, err := Parse(file, get(ns, "HOME"))
	if err != nil {
		return err
	}
	for _, l := range lines {
		if !IsSetting(l.Key) {
			if m.Only == "" && in(EnvOnlyKeys, l.Key) {
				warn("ignoring " + l.Key + " in " + file + ": it is read only from the environment")
			}
			continue
		}
		switch {
		case m.Workspace:
			if IsVMOnly(l.Key) {
				warn("ignoring " + l.Key + " in " + file + ": VM settings belong in ~/.vscbox/vms/<vm>.conf (use: vscbox vm set <vm> " + l.Key + "=VALUE)")
				continue
			}
			if IsGlobalOnly(l.Key) {
				warn("ignoring " + l.Key + " in " + file + ": workspace-location, runtime, egress-private and secrets-file settings are read only from " + GlobalConfOf(ns) + " or the environment")
				continue
			}
		case m.Only == "":
			if IsVMOnly(l.Key) {
				warn("ignoring " + l.Key + " in " + file + ": VM settings belong in ~/.vscbox/vms/<vm>.conf (use: vscbox vm set <vm> " + l.Key + "=VALUE)")
				continue
			}
			if IsWorkspaceOnly(l.Key) {
				switch l.Key {
				case "VSCBOX_DOCKER":
					warn("ignoring " + l.Key + " in " + file + ": it reduces one box's confinement, so it is read only from that workspace's own vscbox.conf")
				case "VSCBOX_VM":
					warn("ignoring " + l.Key + " in " + file + ": each workspace chooses its own VM in its own vscbox.conf")
				default:
					warn("ignoring " + l.Key + " in " + file + ": each workspace sets its own " + l.Key + " in its own vscbox.conf")
				}
				continue
			}
		case l.Key != m.Only:
			continue
		}
		if !NonEmpty(ns, l.Key) {
			ns.Set(l.Key, l.Val)
		}
	}
	return nil
}

// FileValue is one value of file as LoadInto would read it, with no scope
// rule and without setting anything: the first non-empty one, else "".
func FileValue(file, key, home string) (string, error) {
	lines, err := Parse(file, home)
	if err != nil {
		return "", err
	}
	v := ""
	if !IsSetting(key) {
		return "", nil
	}
	for _, l := range lines {
		if l.Key == key && strings.TrimRight(v, "\n") == "" {
			v = l.Val
		}
	}
	return strings.TrimRight(v, "\n"), nil
}

// ConfValue is one value as LoadInto would read it, without
// setting anything. For the settings a workspace may give only its own VM.
// A file it cannot read is its diagnostic and "", and the caller goes on.
// home is $HOME, for the value's expansion.
func ConfValue(home, file, key string) string {
	v, err := FileValue(file, key, home)
	if err != nil {
		out.DiagErr(&out.FileErr{Op: "read", Path: file, Err: err})
	}
	return v
}

// Defaults is every setting's built-in default, in the order SetDefaultsIn
// gives them, for the HOME and VSCBOX_HOME in v.
func Defaults(v Vars) [][2]string {
	home := get(v, "HOME")
	return [][2]string{
		{"VSCBOX_WORKSPACES_DIR", home + "/vscboxes"},
		{"VSCBOX_BASE_IMAGE", "codercom/code-server:latest"},
		{"VSCBOX_BIND_ADDRESS", "127.0.0.1"},
		{"VSCBOX_PORT_BASE", "8443"},
		{"VSCBOX_RUNTIME", "colima"},
		{"VSCBOX_VM_CPUS", "4"},
		{"VSCBOX_VM_MEMORY", "8"},
		{"VSCBOX_VM_DISK", "60"},
		{"VSCBOX_VM_TYPE", "vz"},
		{"VSCBOX_MOUNT_TYPE", "virtiofs"},
		// Empty by default: the git key is streamed into the box via `docker
		// cp`, so a VM needs no host directory shares. Setting it shares
		// host paths again.
		{"VSCBOX_VM_MOUNTS", ""},
		{"VSCBOX_VM_DOCKER", "false"},
		{"VSCBOX_EXTRA_MOUNTS", ""},
		{"VSCBOX_SSH_KEY", get(v, "VSCBOX_HOME") + "/keys/id_ed25519"},
		{"VSCBOX_SECRETS_FILE", ""},
		{"VSCBOX_EXTRA_PORTS", ""},
		{"VSCBOX_GIT_USER_NAME", ""},
		{"VSCBOX_GIT_USER_EMAIL", ""},
		{"VSCBOX_TIMEZONE", "UTC"},
		{"VSCBOX_EGRESS", "allowlist"},
		{"VSCBOX_EGRESS_ALLOW_PRIVATE", ""},
		// default: the built-in VM. Any other name must be registered under
		// ~/.vscbox/vms/<name>.conf via `vscbox vm create`.
		{"VSCBOX_VM", "default"},
		// Docker inside the box. Requires a non-default
		// VM with VSCBOX_VM_DOCKER=true, and is workspace-only so each box
		// elects its own reduced confinement.
		{"VSCBOX_DOCKER", "false"},
	}
}

// SetDefaultsIn is every setting not set to something gets its
// default. "Something" is a value that is not "": unlike
// LoadInto's, a value of only newlines keeps it from its default.
func SetDefaultsIn(ns Namespace) {
	for _, d := range Defaults(ns) {
		if get(ns, d[0]) == "" {
			ns.Set(d[0], d[1])
		}
	}
}

// DefaultOf is the default key gets when nothing sets it: "" for a key
// with none.
func DefaultOf(v Vars, key string) string {
	for _, d := range Defaults(without{v, key}) {
		if d[0] == key {
			return d[1]
		}
	}
	return ""
}
