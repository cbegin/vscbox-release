package cli

import (
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/ws"
)

// cmdSettings runs vscbox settings [<name> | --global]. With no
// argument, the schema; otherwise each setting's value in effect and where it
// came from, read from the files rather than by loading them, so that a
// workspace (or a global config) up would refuse can still be read and fixed.
func (a *app) cmdSettings(args []string) error {
	if len(args) > 1 {
		return out.UsageErr("usage: vscbox settings [<name> | --global]")
	}
	target := ""
	if len(args) == 1 {
		target = args[0]
	}
	if target == "" {
		if out.Porcelain {
			for _, s := range conf.Schema() {
				// KEY scope type default risk narrowing ui help required: the
				// file's order with the last two swapped, and an empty field as
				// "-" before the record is read back so consecutive empty
				// fields never collapse and shift later columns.
				f := []string{s.Key, s.Scope, s.Type, s.Default, s.Risk, s.Narrowing, s.UI, s.Help, s.Required}
				for i := range f {
					if f[i] == "" {
						f[i] = "-"
					}
				}
				out.Rec("setting", f...)
			}
			return nil
		}
		out.Say(padRight("SETTING", 28) + " " + padRight("SCOPE", 10) + " " + padRight("RISK", 12) + " " + "HELP")
		for _, s := range conf.Schema() {
			suffix := ""
			if s.UI == "terminal" {
				suffix = " (terminal only)"
			}
			out.Say(padRight(s.Key, 28) + " " + padRight(s.Scope, 10) + " " + padRight(s.Risk, 12) + " " + s.Help + suffix)
		}
		return nil
	}
	dir, file := "", ""
	if target == "--global" {
		file = a.globalConf()
	} else {
		var err error
		if dir, err = a.requireWSDir(target); err != nil {
			return err
		}
		file = dir + "/vscbox.conf"
	}
	if out.Porcelain {
		// A version that cannot be read is "", and ends nothing.
		v, _ := ws.FileVersion(file)
		out.Rec("file", "conf", v)
	}
	for _, s := range conf.Schema() {
		// VM-scoped settings live in ~/.vscbox/vms/<name>.conf (vscbox vm settings <name>).
		if s.Scope == "vm" {
			continue
		}
		// The global form lists what the global file can hold.
		if dir == "" && s.Scope == "workspace" {
			continue
		}
		src := a.cfg.Source(dir, s.Key)
		val := a.cfg.Value(dir, s.Key, src)
		if out.Porcelain {
			out.Rec("value", s.Key, val, src)
		} else {
			if val == "" {
				val = "(empty)"
			}
			out.Say(padRight(s.Key, 28) + " " + padRight(src, 10) + " " + val)
		}
	}
	return nil
}

// padRight is s padded with spaces to n bytes (bytes, not characters: the
// tables were laid out that way).
func padRight(s string, n int) string {
	for len(s) < n {
		s += " "
	}
	return s
}
