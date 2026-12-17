package cli

import (
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/lock"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/ws"
)

// runtimeUp is whether docker answers (`docker info` succeeds).
func (a *app) runtimeUp() bool { return a.quiet("docker", "info") }

// basenameOf returns the final path component literally.
func basenameOf(p string) string {
	return paths.Basename(p)
}

// confPort returns the value on the first VSCBOX_PORT= line of f (up to any
// second '='), or "" if f cannot be read or sets no port.
func confPort(f string) string {
	data, err := os.ReadFile(f)
	if err != nil {
		return ""
	}
	for _, l := range ascii.Lines(string(data)) {
		if strings.HasPrefix(l, "VSCBOX_PORT=") {
			return strings.SplitN(l, "=", 3)[1]
		}
	}
	return ""
}

// cmdList runs vscbox list: every workspace, with its state. A read: it never
// starts a VM.
//
// Each workspace whose config loads is given the compose-model check before
// its containers are asked for, so one compose refuses is listed as refused
// rather than as stopped.
func (a *app) cmdList() error {
	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	a = a.sharedVM()
	dir := a.cfg.WorkspacesDir
	if !isDirectory(dir) {
		if !out.Porcelain {
			out.Say("No workspaces yet. Create one: vscbox new myproject")
		}
		return nil
	}
	any := false
	if !out.Porcelain {
		out.Say(padRight("WORKSPACE", 20) + " " + padRight("STATE", 9) + " " + padRight("VM", 11) + " URL")
	}
	for _, d := range entries(dir, "") {
		// A workspace never vanishes from the list. A
		// folder holding either of its files is one, and one that no command
		// can act on is listed as broken with what is wrong, rather than
		// skipped — which is what a folder missing its compose.yaml used to
		// be, so it looked deleted.
		if !isDirectory(d) {
			continue
		}
		if !isRegular(d+"/compose.yaml") && !isRegular(d+"/vscbox.conf") {
			continue
		}
		any = true
		name := basenameOf(d)
		port := confPort(d + "/vscbox.conf")
		if port == "" {
			port = "?"
		}
		vmName := a.workspaceConfiguredVM(d)
		eg, docker, nsec, detail := a.cfg.Egress, "false", "0", ""
		url := "http://" + a.cfg.BindAddress + ":" + port + "/"
		var state string
		switch {
		case isSymlink(d):
			state, detail = "broken", "it is a symlink, and vscbox acts only on real folders in "+dir
		case !ws.ValidName(name):
			state, detail = "broken", "'"+name+"' is not a workspace name vscbox accepts ("+ws.NameRule+")"
		case !isRegular(d + "/compose.yaml"):
			state, detail = "broken", "it has no compose.yaml (the template is "+a.env.VscboxLib+"/templates/compose.yaml)"
		default:
			info := a.listInfo(d, port, url)
			state, eg, docker, nsec, url, detail = info.state, info.egress, info.docker, info.nsec, info.url, info.detail
			if info.vm != "" {
				vmName = info.vm
			}
			if state == "" {
				state = "stopped"
			}
		}
		if out.Porcelain {
			// The last field: the command holding the workspace, if one is
			// running.
			out.Rec("workspace", name, state, vmName, url, eg, docker, detail, nsec, lock.HolderLine(d, a.environ()))
			continue
		}
		scolor := out.CDim
		switch state {
		case "running":
			scolor = out.CGrn
		case "refused", "broken":
			scolor = out.CRed
		default:
			state = "stopped"
		}
		// Colour codes are zero-width but printf counts them, so pad
		// separately. A name too long for the column gets its own line, so
		// the rest stays aligned (the same treatment as doctor's VM line).
		line := padRight(name, 20) + " "
		if len(name) > 20 {
			line = name + "\n" + padRight("", 20) + " "
		}
		io.WriteString(out.Stdout, line+scolor+padRight(state, 9)+out.CReset+" "+padRight(oneLine(vmName), 11)+" "+oneLine(url)+"\n")
		switch state {
		case "refused":
			if strings.HasPrefix(detail, "refusing to run docker compose") {
				out.Say("  " + out.CDim + "└ vscbox refuses to run compose for this one: vscbox verify " + name + " says why" + out.CReset)
			} else {
				out.Say("  " + out.CDim + "└ " + detail + out.CReset)
			}
		case "broken":
			out.Say("  " + out.CDim + "└ " + detail + out.CReset)
		}
	}
	if !any && !out.Porcelain {
		out.Say("(none)")
	}
	return nil
}

// oneLine replaces tabs and line breaks with spaces so a malformed config
// value (such as VSCBOX_BIND_ADDRESS) cannot break the human-readable table.
func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(s)
}

// wsListInfo holds the structured fields listInfo gathers for one workspace,
// so tabs or newlines in VSCBOX_BIND_ADDRESS or error text never shift or
// truncate fields.
type wsListInfo struct {
	state, vm, egress, docker, nsec, url, detail string
}

// listInfo is list's reading of one workspace whose folder is sound: its
// config loaded as if nothing were set but the environment (it may run in a
// VM of its own), out of porcelain mode, with its stderr discarded. A config
// loadWorkspace refuses is the `refused` line, with the reason as it would
// have been printed, its lines joined.
//
// Each workspace may run in a VM of its own, so its state is read on a copy
// of the app that loads its config — which points the docker CLI at that VM
// — and leaves the caller's alone. One that errors is listed with its
// problem, and the rest are unaffected.
//
// The defaults have already put VSCBOX_VM=default in the caller's settings,
// and loading leaves a setting that is already set alone, so a workspace's own
// VSCBOX_VM=<named> would be ignored here: those
// settings are unset first, so the file decides. The rest keep the global
// config's values.
func (a *app) listInfo(d, port, url string) wsListInfo {
	por := out.Porcelain
	defer func() { out.Porcelain = por }()
	// A refusal or an exit ends only this workspace's reading, with nothing
	// gathered.
	var res wsListInfo
	out.Quiet(func() {
		out.Porcelain = false
		res, _ = a.listInfoOf(d, port, url)
	})
	return res
}

// listInfoOf is listInfo's reading, its stderr discarded already; a refusal
// or an exit inside it is the error. A vscbox.conf it cannot read is said
// and the record filled from the settings that could be read
// (loadWorkspaceAnyway), rather than left blank.
func (a *app) listInfoOf(d, port, url string) (wsListInfo, error) {
	unset := []string{"VSCBOX_VM", "VSCBOX_EGRESS", "VSCBOX_BIND_ADDRESS", "VSCBOX_DOCKER"}
	// The load's messages, on one line, spaces squeezed: captured, since
	// they are list's reason field.
	text, lerr := stderrOf(func() error { _, err := a.loadWorkspaceAnyway(d, unset...); return err })
	// One record field: NULs dropped.
	errText := tool.Trimmed(squeezeSpaces(strings.ReplaceAll(text, "\n", " ")))
	if lerr != nil {
		eg := conf.Or(a.confValue(d+"/vscbox.conf", "VSCBOX_EGRESS"), "-")
		return wsListInfo{
			state:  "refused",
			egress: eg,
			docker: "false",
			nsec:   "0",
			url:    url,
			detail: strings.TrimPrefix(errText, "error: "),
		}, nil
	}
	var b *app
	var err error
	withStdout(devnullFile(), func() { b, err = a.loadWorkspaceAnyway(d, unset...) })
	if err := a.stmt(err); err != nil {
		return wsListInfo{}, err
	}
	u := "http://" + b.cfg.BindAddress + ":" + port + "/"
	dk := "false"
	if b.dockerEnabled() {
		dk = "true"
	}
	// How many secrets the workspace has (works locked).
	ks, err := b.workspaceSecretKeys(d, basenameOf(d))
	if err := a.stmt(err); err != nil {
		return wsListInfo{}, err
	}
	ns := strconv.Itoa(len(ks))
	// Captured: the check's messages are list's reason field.
	ct, cerr := stderrOf(func() error { return b.composeCheck(d) })
	// One record field: NULs dropped.
	ce := tool.Trimmed(squeezeSpaces(strings.ReplaceAll(ct, "\n", " ")))
	eg := b.cfg.Egress
	if cerr != nil {
		return wsListInfo{
			state:  "refused",
			vm:     b.vmName(),
			egress: eg,
			docker: dk,
			nsec:   ns,
			url:    u,
			detail: strings.TrimPrefix(ce, "error: "),
		}, nil
	}
	st := "stopped"
	if b.runtimeUp() {
		if ids, _ := b.composeOut(d, "ps", "-q"); ids != "" {
			st = "running"
		}
	}
	return wsListInfo{
		state:  st,
		vm:     b.vmName(),
		egress: eg,
		docker: dk,
		nsec:   ns,
		url:    u,
	}, nil
}
