package cli

import (
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
)

// UIPortDefault is the port vscbox ui listens on by default.
const UIPortDefault = "7300"

// cmdUI runs vscbox ui [--port N] [--enrol]. It runs the web console
// (vscbox-ui), built from webui/ by install.sh into the same bin/ as vscbox.
// It is exec'd in the foreground with the path of bin/vscbox in this install,
// so the console runs only the vscbox next to it and nothing else.
//
// It opens no browser: the console prints its own address once it is
// listening ("Open http://localhost:…/").
func (a *app) cmdUI(args []string) error {
	usage := "usage: vscbox ui [--port N] [--enrol]"
	port, enrol := UIPortDefault, false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--port":
			if i+1 >= len(args) {
				return out.UsageErr(usage)
			}
			port = args[i+1]
			i++
		case "--enrol", "--enroll":
			enrol = true
		default:
			return out.UsageErr("unknown option: " + args[i] + "  (" + usage + ")")
		}
	}
	// Above the privileged ports and below macOS's ephemeral range, so an
	// outgoing connection never happens to hold it.
	if port == "" || strings.Trim(port, "0123456789") != "" {
		return out.RefusedErr("--port must be a number from 1024 to 49151 (got: '" + port + "')")
	}
	if n, err := strconv.ParseInt(port, 10, 64); len(port) > 5 || err != nil || n < 1024 || n > 49151 {
		return out.RefusedErr("--port must be from 1024 to 49151 (got: " + port + ")")
	}
	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	lib, home := a.env.VscboxLib, a.env.VscboxHome
	ui := lib + "/bin/vscbox-ui"
	// A directory passes an execute-bit test, and exec then fails with
	// errno 0 ("Undefined error: 0" on macOS), so it is refused here, as
	// not installed, before the exec.
	why := "is missing"
	if st, err := os.Stat(ui); err == nil && st.IsDir() {
		why = "is a directory, not the console"
	} else if err == nil && syscall.Access(ui, 1) == nil {
		why = ""
	}
	if why != "" {
		return out.NotFoundErr("the web console is not installed: " + ui + " " + why + ".\n" +
			"     It is built from source by install.sh, which needs Go (brew install go).\n" +
			"     Re-run ./install.sh from your vscbox checkout.")
	}
	argv := []string{ui, "--port", port, "--vscbox", lib + "/bin/vscbox", "--vscbox-home", home}
	if enrol {
		argv = append(argv, "--enrol")
	}
	// The console replaces this process: no exit hook runs.
	err = syscall.Exec(ui, argv, a.environ())
	// An exec that fails (a file with no #! line, the wrong architecture):
	// exit 126 (program found but not runnable), with the reason.
	out.Diag("cannot run the web console (" + ui + "): " + out.ErrText(err))
	return out.CodeErr(126)
}
