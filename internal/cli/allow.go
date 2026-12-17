package cli

import (
	"strings"
	"time"

	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/out"
)

// cmdAllow runs vscbox allow <name> <host[:port]>... — let the box
// reach another host. The entries are checked first, and the file is
// rewritten whole, never through a symlink. Removing a host is deleting its
// line, then `vscbox up`.
//
// On a running workspace the new list is handed to the proxy at once: up's
// egress-only restart recreates that one container.
func (a *app) cmdAllow(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" || len(args) < 2 {
		return out.UsageErr("usage: vscbox allow <name> <host[:port]>...   (e.g. vscbox allow " + name + " pkg.example.com)")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	if err := a.stmt(a.validateEgress()); err != nil {
		return err
	}
	f := p + "/egress.allow"
	if err := a.stmt(a.ensureEgressAllow(p, name)); err != nil {
		return err
	}
	have, err := egress.Read(f, a.cfg.EgressAllowPrivate)
	if err := a.stmt(err); err != nil {
		return err
	}
	haveSet := setOf(have)
	newl, added := "", ""
	for _, e := range args[1:] {
		entry, why, ok := egress.AllowEntryFor(e, a.cfg.EgressAllowPrivate)
		if !ok {
			return out.RefusedErr("'" + e + "': " + why)
		}
		if haveSet[entry] {
			out.Say(entry + " is already in " + f)
			continue
		}
		day := time.Now().Format("2006-01-02")
		newl += entry + "  # vscbox allow, " + day + "\n"
		haveSet[entry] = true
		added += " " + entry
	}
	if newl == "" {
		return nil
	}
	// The file as it is, a newline if its last line has none, then the new
	// entries, written to a new file that replaces it.
	content, rerr := readText(f)
	if t := lastByte(content); t != "" && t != "\n" && t != "\x00" {
		content += "\n"
	}
	content += newl
	// A failed write ends the command first; then a failed read of f.
	werr := writeNew(f+".new", strings.NewReader(content))
	switch {
	case werr != nil:
		return out.AsExit(out.Report(werr))
	case rerr != nil:
		return exitOf(rerr)
	}
	if err := a.rename(f+".new", f); err != nil {
		return err
	}
	out.Ok("added to " + f + ":" + added)
	if a.cfg.Egress == "open" {
		out.Warn(name + " has VSCBOX_EGRESS=open, so the allowlist is not in force.")
		return nil
	}
	if a.runtimeUp() {
		if ids, _ := a.composeOut(p, "ps", "-q", "egress"); ids != "" {
			b := a.copy()
			b.own.EgressOnly = true
			return b.cmdUp([]string{name})
		}
	}
	// cmdUp says what the list leaves out when it recreates the proxy; with
	// no proxy running, say it here.
	egress.WarnLeftOut(p, a.egressSettings())
	out.Say("It applies from the next:  " + out.CBld + "vscbox up " + name + out.CReset)
	return nil
}

// lastByte is the last byte of s, "" for none.
func lastByte(s string) string {
	if s == "" {
		return ""
	}
	return s[len(s)-1:]
}
