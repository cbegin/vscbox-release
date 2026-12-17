package cli

import (
	"bytes"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/ws"
)

// beforeStanzaToggleRead is a test seam invoked right before cmdStanza opens
// image/Dockerfile for toggling, after historyKeepIn has run.
var beforeStanzaToggleRead func(imgDir *os.Root, f string)

// cmdStanza runs vscbox stanza <name> on|off <id> [--expect
// <version>] — one stanza of image/Dockerfile switched, the file otherwise as
// it was. Ported whole.
func (a *app) cmdStanza(args []string) error {
	usage := "usage: vscbox stanza <name> on|off <stanza> [--expect <version>]"
	name, to, id, expect := "", "", "", ""
	for len(args) > 0 {
		arg := args[0]
		switch {
		case arg == "--expect":
			if len(args) < 2 {
				return out.UsageErr(usage)
			}
			expect = args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
		default:
			switch {
			case name == "":
				name = arg
			case to == "":
				to = arg
			case id == "":
				id = arg
			default:
				return out.UsageErr(usage)
			}
		}
		args = args[1:]
	}
	if id == "" {
		return out.UsageErr(usage)
	}
	if to != "on" && to != "off" {
		return out.UsageErr(usage)
	}
	p, err := a.requireWSDir(name)
	if err != nil {
		return err
	}
	f := p + "/image/Dockerfile"
	list, err := stanzaList(p)
	if err != nil {
		return err
	}
	// Match stanza IDs as literal strings so "01" never matches "1".
	st, found := firstStanza(list, id)
	if !found {
		return out.NotFoundErr("no stanza '" + id + "' in " + f + " (vscbox stanzas " + name + " lists them)")
	}
	state := st.State
	switch state {
	case "mixed":
		return out.RefusedErr("the '" + id + "' stanza is partly commented out — it was edited by hand, so vscbox\n" +
			"     will not guess which half you meant. Finish it in the editor (vscbox edit " + name + ").")
	case "empty":
		return out.RefusedErr("the '" + id + "' stanza has no instructions to switch")
	}
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	if err := a.expectVersion(f, expect); err != nil {
		return err
	}
	if state != to {
		imgDir, imgDirPath, ok, err := openFileKindDir(p, "dockerfile", false)
		if err != nil {
			return err
		}
		if !ok {
			return out.NotFoundErr(f + " does not exist (vscbox up " + name + " writes the default)")
		}
		defer imgDir.Close()
		if err := a.stmt(a.historyKeepIn(p, "dockerfile", imgDir, "Dockerfile", f)); err != nil {
			return err
		}
		if beforeStanzaToggleRead != nil {
			beforeStanzaToggleRead(imgDir, f)
		}
		in, err := imgDir.OpenFile("Dockerfile", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			sayFileErr("read", f, err)
			return out.CodeErr(1)
		}
		data, rerr := io.ReadAll(in)
		cerr := in.Close()
		if rerr != nil || cerr != nil {
			if rerr == nil {
				rerr = cerr
			}
			sayFileErr("read", f, rerr)
			return out.CodeErr(1)
		}
		if bytes.IndexByte(data, 0) >= 0 {
			return out.RefusedErr(f + " contains a NUL byte")
		}
		toggled := stanzaToggle(data, id, to)
		if err := a.stmt(writeAtomicIn(imgDir, imgDirPath, "Dockerfile", toggled, false)); err != nil {
			return err
		}
	}
	// What it needs, and what needs it. Warned rather than refused: the build
	// says so plainly if a dependency is missing, and the order you switch
	// stanzas in should not matter.
	if list, err = stanzaList(p); err != nil {
		return err
	}
	if to == "on" {
		for _, need := range strings.Fields(strings.ReplaceAll(st.Needs, ",", " ")) {
			if need == "-" {
				continue
			}
			ns := stanzaState(list, need)
			if ns != "on" {
				if ns == "" {
					ns = "not in this Dockerfile"
				}
				out.Warn("'" + id + "' needs '" + need + "', which is " + ns + ": vscbox stanza " + name + " on " + need)
			}
		}
	} else {
		// Warn about any stanza that is still on and lists id in its
		// comma-separated needs field. Literal matching rather than a
		// regular expression, so ids containing regex metacharacters match
		// only themselves.
		for _, other := range list {
			if other.State == "on" && strings.Contains(","+other.Needs+",", ","+id+",") {
				out.Warn("'" + other.ID + "' needs '" + id + "', and is still on")
			}
		}
	}
	if out.Porcelain {
		v, _ := ws.FileVersion(f)
		out.Rec("file", "dockerfile", v)
		return nil
	}
	out.Ok(id + " is " + to + " in " + f)
	out.Say("Apply it with:  " + out.CBld + "vscbox up " + name + out.CReset + "   " + out.CDim + "(rebuilds the image; unchanged layers come from cache)" + out.CReset)
	return nil
}
