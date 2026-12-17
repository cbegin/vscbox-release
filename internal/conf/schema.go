package conf

import (
	_ "embed"
	"strings"
)

// The settings schema: every setting, once, as data.
// `vscbox settings` prints it; the console generates its forms, risk classes
// and the pinned Touch ID list from it, so a new setting reaches the console by
// being added here.
//
// KEY|scope|type|default|risk|narrowing values|ui|required|help
//
//	scope     where `vscbox set` / `vscbox vm set` writes it: workspace, global,
//	          both, or vm (stored in ~/.vscbox/vms/<name>.conf). It can be
//	          narrower than what LoadInto accepts.
//	type      port, bool, enum:a,b, vm, address, cidrs, ports, mounts, paths,
//	          keypath, image, timezone, text, size, path
//	risk      neutral, widens (the box), or reaches-mac (a path or interface
//	          of your Mac within a box's reach). reaches-mac is a FIXED list,
//	          pinned by a test: every entry is a Touch ID prompt in the
//	          console, and rarity is the whole defence against a prompt people
//	          approve without reading.
//	narrowing the values that narrow, for which no confirmation is needed
//	ui        edit, or terminal for the install-time settings the console
//	          shows read-only
//
//go:embed schema.txt
var schemaText string

// Setting is one schema row.
type Setting struct {
	Key, Scope, Type, Default, Risk, Narrowing, UI, Required, Help string
	// Fields is the row's nine fields, in the order the file has them.
	Fields []string
}

// Schema is every row, in order.
func Schema() []Setting {
	var rows []Setting
	for _, line := range strings.Split(strings.TrimRight(schemaText, "\n"), "\n") {
		f := strings.Split(line, "|")
		for len(f) < 9 {
			f = append(f, "")
		}
		rows = append(rows, Setting{f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f})
	}
	return rows
}

// SchemaRow is that key's row, and whether there is one.
func SchemaRow(key string) (Setting, bool) {
	for _, s := range Schema() {
		if s.Key == key {
			return s, true
		}
	}
	return Setting{}, false
}

// SourceOf is where the value in effect comes from — env,
// workspace, global or default — following the same layers and scope rules as
// loading a workspace. Read from the files, never by loading them, so a config
// with a bad value is still reported rather than refused: this is how it gets
// fixed. ws is "" for none.
//
// "env" is v's: a variable set to something in v. Called on a namespace a
// workspace was loaded into (applied.go, after `up` loaded it), every setting
// loading gave a value reads as "env", and its value is the loaded one.
func SourceOf(v Vars, ws, key string) string {
	if NonEmpty(v, key) {
		return "env"
	}
	home, global := get(v, "HOME"), GlobalConfOf(v)
	row, _ := SchemaRow(key)
	scope := row.Scope
	if scope == "vm" {
		return "default"
	}
	if ws != "" {
		if ConfValue(home, ws+"/vscbox.conf", key) != "" {
			switch scope {
			case "workspace", "both":
				return "workspace"
			}
		}
	}
	// A workspace-only key is ignored in the global file (LoadInto warns).
	if scope != "workspace" && ConfValue(home, global, key) != "" {
		return "global"
	}
	return "default"
}

// ValueOf is the value from that source, as a command
// substitution has it (no trailing newlines).
func ValueOf(v Vars, ws, key, source string) string {
	var s string
	switch source {
	case "env":
		s = get(v, key)
	case "workspace":
		s = ConfValue(get(v, "HOME"), ws+"/vscbox.conf", key)
	case "global":
		s = ConfValue(get(v, "HOME"), GlobalConfOf(v), key)
	case "default":
		s = DefaultOf(v, key)
	}
	return strings.TrimRight(s, "\n")
}
