package cli

import (
	"os"
	"strings"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
)

// baseNoSuffix is p's last component, the suffix taken off unless it is all
// there is.
func baseNoSuffix(p, suffix string) string {
	b := paths.Basename(p)
	if b != suffix && strings.HasSuffix(b, suffix) {
		return strings.TrimSuffix(b, suffix)
	}
	return b
}

// serviceWord is a service name add accepts: not empty, and only
// A-Za-z0-9, _ and -.
func serviceWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// cmdAdd runs vscbox add <name> [service] — the service templates, or
// one copied into the workspace's services/. Ported whole: nothing here
// reaches the runtime.
func (a *app) cmdAdd(args []string) error {
	name, svc := "", ""
	if len(args) > 0 {
		name = args[0]
	}
	if len(args) > 1 {
		svc = args[1]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox add <name> [service]")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	tdir := a.env.VscboxLib + "/templates/services"
	if svc == "" && out.Porcelain {
		for _, t := range entries(tdir, ".yaml") {
			added := "false"
			if isRegular(p + "/services/" + paths.Basename(t)) {
				added = "true"
			}
			out.Rec("template", baseNoSuffix(t, ".yaml"), prefixedLines("# summary:", "", t), added)
		}
		// Every file in services/, template or not: what compose will merge in.
		for _, f := range entries(p+"/services", ".yaml") {
			if !isRegular(f) {
				continue
			}
			out.Rec("service", baseNoSuffix(f, ".yaml"))
		}
		return nil
	}
	if svc == "" {
		out.Say("Services you can add to " + out.CBld + name + out.CReset + ":")
		for _, t := range entries(tdir, ".yaml") {
			out.Say("  " + padRight(baseNoSuffix(t, ".yaml"), 14) + " " + prefixedLines("# summary:", "", t))
		}
		out.Say("")
		have := entries(p+"/services", ".yaml")
		// Every name is there (a link counts, dangling or not), and a folder
		// among them can be listed.
		if len(have) > 0 && allReadable(have) {
			out.Say("Already in this workspace (" + p + "/services):")
			for _, f := range have {
				out.Say("  " + baseNoSuffix(f, ".yaml"))
			}
		} else {
			out.Say(out.CDim + "None added yet." + out.CReset)
		}
		out.Say("")
		out.Say("Add one:     vscbox add " + name + " <service>")
		out.Say("Remove one:  delete its file in " + p + "/services, then vscbox up " + name)
		return nil
	}
	if !serviceWord(svc) {
		return out.RefusedErr("invalid service name: '" + svc + "'")
	}
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	t := tdir + "/" + svc + ".yaml"
	if !isRegular(t) {
		return out.NotFoundErr("no template named '" + svc + "' — run: vscbox add " + name + "   to see what is available")
	}
	f := p + "/services/" + svc + ".yaml"
	// Neither the folder nor the file may be a link: a services/ linked to
	// another folder, or a dangling services/<svc>.yaml, would have the
	// template written wherever the link led. The same refusals `file
	// put` makes.
	if err := fileKindDirOK(p, "service:"+svc); err != nil {
		return err
	}
	svcDir, svcDirPath, _, err := openFileKindDir(p, "service:"+svc, true)
	if err != nil {
		return err
	}
	defer svcDir.Close()
	base := svc + ".yaml"
	if st, err := svcDir.Lstat(base); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return out.RefusedErr(f + " is a symlink. vscbox writes the file itself, never through a link.")
		}
		return out.RefusedErr(f + " already exists — edit it, or delete it and add again")
	}
	// writeNew, not cp: a new file, mode 600, refusing anything that
	// appeared at the file's own name in between, a link included.
	in, err := openInput(t)
	if err != nil {
		return err
	}
	err = writeNewIn(svcDir, svcDirPath, base, in)
	in.Close()
	if err != nil {
		return err
	}
	out.Ok("added " + svc + " to " + name + ": " + f)
	out.Say("  " + prefixedLines("# connect:", "connect:  ", f))
	out.Say("")
	out.Say("Apply it with:  " + out.CBld + "vscbox up " + name + out.CReset)
	// Name the client stanza by its id, read from this workspace's own
	// Dockerfile, rather than guessing it from the service: they differ
	// (postgres is psql, mongo is mongosh), a server like elasticsearch has
	// none, and an older or missing Dockerfile may not carry one.
	df := p + "/image/Dockerfile"
	// First stanza that names the service.
	for _, st := range dockerfileList(df) {
		if st.Svc != svc {
			continue
		}
		if st.State == "on" {
			out.Say(out.CDim + "Its client is in the image: the " + st.ID + " stanza is on." + out.CReset)
		} else {
			out.Say(out.CDim + "Its client is the " + st.ID + " stanza:  vscbox stanza " + name + " on " + st.ID + out.CReset)
		}
		break
	}
	return nil
}

// beforeTab is s up to its first tab (all of s when none).
func beforeTab(s string) string {
	if i := strings.IndexByte(s, '\t'); i >= 0 {
		return s[:i]
	}
	return s
}
