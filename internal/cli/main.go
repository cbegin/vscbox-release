// Package cli is vscbox's command line: how argv becomes a command, the
// porcelain wrapper around every command, and the commands themselves. Its
// output, exit codes, porcelain records, files written, and child-process
// invocations form the CLI contract.
package cli

import (
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/secrets"
)

// Version is VSCBOX_VERSION.
const Version = "1.0.1"

//go:embed help.txt
var helpText string

// Main runs vscbox with argv (args[0] is the program) and returns the exit
// code.
func Main(args []string) int {
	// --passphrase-fd N and --vault-fd N are accepted anywhere in argv (before
	// or after the command name); --porcelain is accepted anywhere after the
	// command name. All are removed before the command sees its arguments.
	var positional []string
	passFD, vaultFD := -1, -1
	var flagErr error
	parseFD := func(flag, val string) (int, error) {
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n == 1 || n == 2 || n > 1024 {
			return -1, out.NewErr(out.Usage, flag+" must be a file descriptor number (0 or 3-1024), got: "+val)
		}
		return n, nil
	}
	raw := []string{}
	if len(args) > 1 {
		raw = args[1:]
	}
	// Stop stripping global flags once `--` is seen (or once inside `shell` /
	// `exec`) so flags meant for a command run inside a box (e.g.
	// `gpg --passphrase-fd 2`) are never consumed by vscbox.
	for i := 0; i < len(raw); i++ {
		arg := raw[i]
		if arg == "--" {
			positional = append(positional, raw[i:]...)
			break
		}
		if len(positional) > 0 && (positional[0] == "shell" || positional[0] == "exec") {
			positional = append(positional, raw[i:]...)
			break
		}
		switch {
		case arg == "--passphrase-fd":
			if i+1 >= len(raw) {
				flagErr = out.NewErr(out.Usage, "--passphrase-fd requires a file descriptor number")
			} else {
				i++
				if n, err := parseFD("--passphrase-fd", raw[i]); err != nil {
					flagErr = err
				} else {
					passFD = n
				}
			}
		case strings.HasPrefix(arg, "--passphrase-fd="):
			if n, err := parseFD("--passphrase-fd", strings.TrimPrefix(arg, "--passphrase-fd=")); err != nil {
				flagErr = err
			} else {
				passFD = n
			}
		case arg == "--vault-fd":
			if i+1 >= len(raw) {
				flagErr = out.NewErr(out.Usage, "--vault-fd requires a file descriptor number")
			} else {
				i++
				if n, err := parseFD("--vault-fd", raw[i]); err != nil {
					flagErr = err
				} else {
					vaultFD = n
				}
			}
		case strings.HasPrefix(arg, "--vault-fd="):
			if n, err := parseFD("--vault-fd", strings.TrimPrefix(arg, "--vault-fd=")); err != nil {
				flagErr = err
			} else {
				vaultFD = n
			}
		default:
			positional = append(positional, arg)
		}
	}
	cmd := "help"
	rest := []string{}
	if len(positional) > 0 {
		if positional[0] != "" {
			cmd = positional[0]
		}
		rest = positional[1:]
	}
	var argv []string
	for i, arg := range rest {
		if arg == "--" {
			argv = append(argv, rest[i:]...)
			break
		}
		if arg == "--porcelain" {
			out.Porcelain = true
		} else {
			argv = append(argv, arg)
		}
	}
	if flagErr == nil && passFD >= 0 && vaultFD >= 0 {
		flagErr = out.NewErr(out.Usage, "cannot combine --passphrase-fd and --vault-fd")
	}
	// Mark inherited secret FDs close-on-exec immediately so no child process
	// (docker, colima, pbcopy, open, etc.) can ever inherit an open passphrase
	// or decrypted vault bundle fd.
	if passFD >= 3 {
		syscall.CloseOnExec(passFD)
	}
	if vaultFD >= 3 {
		syscall.CloseOnExec(vaultFD)
	}
	// What a workspace lock records as its holder. Secrets never travel in argv.
	cmdline := canonicalCmd(cmd)
	if len(argv) > 0 {
		cmdline += " " + strings.Join(argv, " ")
	}
	// The environment, read once, with what vscbox fixes before any file is
	// read (conf.NewEnv): VSCBOX_HOME, VSCBOX_LIB, and how the docker CLI was
	// pointed when vscbox started (VSCBOX_ORIG_CONTEXT/HOST). A workspace with
	// a named VM is reached by its own context, and the setting is put back
	// for one that uses VM default, so a single command can touch both
	// (vscbox list).
	env := conf.NewEnv(os.Environ(), libDir(), Version, cmdline)
	out.InitColour(env.Get("NO_COLOR"))
	a := newApp(env)
	a.own.Vault.passphraseFD = passFD
	a.own.Vault.vaultFD = vaultFD
	out.OnExit(a.own.Vault.Close)

	stopSignals := handleSignals()
	defer stopSignals()
	if out.Porcelain {
		if flagErr != nil {
			fmt.Fprintf(os.Stdout, "porcelain\t1\t%s\n", canonicalCmd(cmd))
			e := out.AsExit(flagErr)
			fmt.Fprintf(os.Stdout, "result\t%d\t%s\t%s\n", e.Code, out.CodeClass(e.Code), out.Pfield(e.Reason))
			return e.Code
		}
		return porcelainMain(a, cmd, argv)
	}
	if flagErr != nil {
		code, _ := run(func() error { return flagErr })
		return code
	}
	code, _ := run(func() error { return dispatch(a, cmd, argv) })
	return code
}

// run calls f, the command, and ends as it ends: its error said once if it was
// not yet, then the exit hooks run, whatever way f ended. It returns the exit
// code, and the reason the porcelain result record gives: the error's own, what
// the refusal behind it said.
func run(f func() error) (code int, reason string) {
	defer out.RunExitHooks()
	e := out.AsExit(out.Report(f()))
	if e == nil {
		return 0, ""
	}
	return e.Code, e.Reason
}

// libDir is VSCBOX_LIB: where this install lives, the directory above the
// binary's own, every symlink on the way resolved. Templates sit next to bin/.
func libDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Dir(filepath.Dir(exe))
}

func dispatch(a *app, cmd string, args []string) error {
	switch cmd {
	case "settings":
		return a.cmdSettings(args)
	case "up", "start":
		return a.cmdUp(args)
	case "new":
		return a.cmdNew(args)
	case "check":
		return a.cmdCheck(args)
	case "set":
		return a.cmdSet(args)
	case "cp":
		return a.cmdCp(args)
	case "list", "ls":
		return a.cmdList()
	case "status", "ps":
		return a.cmdStatus(args)
	case "where":
		return a.cmdWhere(args)
	case "stanzas":
		return a.cmdStanzas(args)
	case "stanza":
		return a.cmdStanza(args)
	case "file":
		return a.cmdFile(args)
	case "add":
		return a.cmdAdd(args)
	case "allow":
		return a.cmdAllow(args)
	case "secret", "secrets":
		return a.cmdSecret(args)
	case "stats":
		return a.cmdStats(args)
	case "logs":
		return a.cmdLogs(args)
	case "egress":
		return a.cmdEgress(args)
	case "password", "passwd":
		return a.cmdPassword(args)
	case "pubkey":
		return a.cmdPubkey(args)
	case "key":
		return a.cmdKey()
	case "doctor":
		return a.cmdDoctor()
	case "verify":
		return a.cmdVerify(args)
	case "version", "--version", "-v":
		out.Sayf("vscbox %s", Version)
	case "help", "--help", "-h":
		io.WriteString(out.Stdout, helpText)
	case "down", "stop":
		return a.cmdDown(args)
	case "restart":
		return a.cmdRestart(args)
	case "reset":
		return a.cmdReset(args)
	case "destroy", "rm":
		return a.cmdDestroy(args)
	case "export":
		return a.cmdExport(args)
	case "edit":
		return a.cmdEdit(args)
	case "shell", "exec":
		return a.cmdShell(args)
	case "open":
		return a.cmdOpen(args)
	case "vm":
		return a.cmdVM(args)
	case "vault":
		return a.cmdVault(args)
	case "ui":
		return a.cmdUI(args)
	case "uninstall":
		return a.cmdUninstall(args)
	default:
		// A credential is set by `vscbox secret`, not by a command of its own.
		// Said from the table rather than per vendor, so an alias added later
		// is covered.
		if _, ok := secrets.CredentialAlias(cmd); ok {
			return out.UsageErr("'" + cmd + "' names a credential, not a command.  Try:  vscbox secret <name> " + cmd)
		}
		return out.UsageErr("unknown command: " + cmd + "  (try: vscbox help)")
	}
	return nil
}

// canonicalCmd is the name a command goes by in a porcelain
// header, whichever alias was typed.
func canonicalCmd(c string) string {
	switch c {
	case "start":
		return "up"
	case "stop":
		return "down"
	case "rm":
		return "destroy"
	case "ls":
		return "list"
	case "ps":
		return "status"
	case "exec":
		return "shell"
	case "passwd":
		return "password"
	case "secrets":
		return "secret"
	}
	return c
}

// porcelainMain runs one command with its output as
// records, then the `result` record, always last. stderr is joined to stdout
// and both are read by the filter, so nothing reaches stderr and a reader
// never merges two streams. `file get` alone runs unfiltered, because its
// content is length-prefixed bytes rather than lines.
func porcelainMain(a *app, cmd string, args []string) int {
	switch cmd {
	case "shell", "exec", "edit", "uninstall", "ui", "help", "--help", "-h":
		fmt.Fprintf(os.Stdout, "porcelain\t1\t%s\n", canonicalCmd(cmd))
		fmt.Fprintf(os.Stdout, "result\t2\tusage\t%s\n", cmd+" is interactive and has no porcelain form")
		return 2
	}
	out.ClearColour()
	b := *a
	b.own.NoColor = true
	a = &b
	out.Nonce = out.NewNonce()
	fmt.Fprintf(os.Stdout, "porcelain\t1\t%s\n", canonicalCmd(cmd))
	var rc int
	var reason string
	if cmd == "file" && len(args) > 1 && args[0] != "" && args[1] == "get" {
		nonce := out.Nonce
		out.Nonce = ""
		devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		out.Stderr = devnull
		rc, reason = run(func() error { return dispatch(a, cmd, args) })
		out.Stderr = os.Stderr
		devnull.Close()
		out.Nonce = nonce
	} else {
		finish := out.StartFilter()
		rc, reason = run(func() error { return dispatch(a, cmd, args) })
		finish()
	}
	fmt.Fprintf(os.Stdout, "result\t%d\t%s\t%s\n", rc, out.CodeClass(rc), out.Pfield(reason))
	return rc
}
