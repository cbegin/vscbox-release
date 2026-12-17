package cli

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/internal/vm"
	"github.com/cbegin/vscbox/internal/ws"
)

// freePort is the first port from
// VSCBOX_PORT_BASE up that nothing on this Mac listens on and no other
// workspace's vscbox.conf claims.
func (a *app) freePort() (string, error) {
	base := a.cfg.PortBase
	if base == "" || strings.Trim(base, "0123456789") != "" {
		return "", out.RefusedErr("VSCBOX_PORT_BASE must be a port number from 1024 to 65535 (got: '" + base + "')")
	}
	n, err := strconv.ParseInt(base, 10, 64)
	if err != nil || n < 1024 || n > 65535 {
		return "", out.RefusedErr("VSCBOX_PORT_BASE must be a port number from 1024 to 65535 (got: '" + base + "')")
	}
	confs := workspaceConfs(a.cfg.WorkspacesDir)
	for ; n <= 65535; n++ {
		p := strconv.FormatInt(n, 10)
		if !listening(p) && !confClaims(confs, "VSCBOX_PORT="+p) {
			return p, nil
		}
	}
	return "", out.FailErr("no free port found above " + base)
}

// workspaceConfs returns the existing vscbox.conf files inside immediate
// subdirectories of dir, or nil when there are none.
func workspaceConfs(dir string) []string {
	var res []string
	for _, d := range entries(dir, "") {
		if _, err := os.Lstat(d + "/vscbox.conf"); err == nil {
			res = append(res, d+"/vscbox.conf")
		}
	}
	return res
}

// genPassword is 16 random bytes (crypto/rand) as lower-case hex.
func genPassword() (string, error) {
	s, err := genPasswordRaw()
	return strings.TrimSuffix(s, "\n"), err
}

// genPasswordRaw is genPassword with its newline, as .password holds it.
func genPasswordRaw() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", out.FailErr("could not read random bytes: " + err.Error())
	}
	return hex.EncodeToString(b) + "\n", nil
}

// withStdout is f with its stdout sent to w.
func withStdout(w *os.File, f func()) {
	so := out.Stdout
	out.Stdout = w
	defer func() { out.Stdout = so }()
	f()
}

// devnullFile is /dev/null opened for writing.
func devnullFile() *os.File { return tool.Devnull() }

// redirect is f opened for writing, created at 0666 less the umask and
// truncated, following a symlink. A file that cannot be opened is its
// diagnostic and the end of the command (the error).
func (a *app) redirect(f string) (*os.File, error) {
	fh, err := os.OpenFile(f, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		sayFileErr("write", f, err)
		return nil, exitOf(out.StatusErr(1))
	}
	return fh, nil
}

// writeRedirect writes s to f, opened by redirect.
func (a *app) writeRedirect(f, s string) error {
	fh, err := a.redirect(f)
	if fh != nil {
		io.WriteString(fh, s)
		fh.Close()
	}
	return err
}

// openInput is f opened as a program's stdin: a file that cannot be opened
// is its diagnostic and status 1 (the error), and the program does not run.
func openInput(f string) (*os.File, error) {
	fh, err := os.Open(f)
	if err != nil {
		sayFileErr("read", f, err)
		return nil, out.CodeErr(1)
	}
	return fh, nil
}

// ensureDockerfile is the default image/Dockerfile, for a
// workspace that has none.
func (a *app) ensureDockerfile(p, name string) error {
	if isSymlink(p + "/image") {
		return out.RefusedErr(p + "/image is a symlink. It is the build context: everything in it is\n" +
			"     sent to the builder, so it must be a real folder in the workspace.")
	}
	if isRegular(p + "/image/Dockerfile") {
		return nil
	}
	imgDir, imgDirPath, _, err := openFileKindDir(p, "dockerfile", true)
	if err != nil {
		return err
	}
	defer imgDir.Close()
	in, err := openInput(a.env.VscboxLib + "/templates/Dockerfile")
	if err != nil {
		return err
	}
	if err := writeNewIn(imgDir, imgDirPath, "Dockerfile", in); err != nil {
		in.Close()
		return err
	}
	in.Close()
	out.Ok("wrote the default " + p + "/image/Dockerfile (vscbox edit " + name + " to change it)")
	return nil
}

// ensureEgressAllow is the default egress.allow, for a
// workspace that has none.
func (a *app) ensureEgressAllow(p, name string) error {
	f := p + "/egress.allow"
	if isSymlink(f) {
		return out.RefusedErr(f + " is a symlink. vscbox reads it on your Mac and passes it to the proxy,\n" +
			"     so it must be the file itself, in the workspace folder.")
	}
	if isRegular(f) {
		return nil
	}
	in, err := openInput(a.env.VscboxLib + "/templates/egress.allow")
	if err != nil {
		return err
	}
	if err := writeNew(f, in); err != nil {
		in.Close()
		return err
	}
	in.Close()
	out.Ok("wrote the default " + f + " — the hosts this workspace's box may reach (vscbox allow " + name + " <host> adds one)")
	return nil
}

const secretsExample = `# Secrets for this workspace. Copy to ` + "`.secrets`" + ` (gitignored, chmod 600) —
# or let ` + "`vscbox secret <name> KEY`" + ` write it for you, so the value never
# touches your shell history. Changes apply on the next ` + "`vscbox up`" + `.
#
# Each secret reaches the box one of two ways (` + "`vscbox secret <name>`" + ` lists
# which):
#   env    as an environment variable holding the real value. Any tool can
#          use it, and anything in the box can read it.
#   proxy  as a placeholder; the egress proxy adds the real value to requests
#          for the hosts it is bound to (secrets.bindings), and nothing in the
#          box ever holds it. For HTTPS APIs that take a token in a header.
# The Claude and GitHub tokens below default to proxy; others to env.
#
# Claude Code: mint a token on your Mac with ` + "`claude setup-token`" + ` and store it
# with ` + "`vscbox secret <name> claude`" + `. Inference-only scope, one-year lifetime,
# revocable at claude.ai > Settings > Claude Code.
#CLAUDE_CODE_OAUTH_TOKEN=
#
# A Console API key works too (pay-per-use, spend limit, revocable in the
# Console). It takes precedence over the token above if both are set.
#ANTHROPIC_API_KEY=
#
# Read-only tokens for private package registries are the other usual case.
# Publish tokens are not — publishing belongs in CI, not on a dev machine.
#NPM_TOKEN=
#PIP_INDEX_URL=
`

// cmdNew runs vscbox new <name> [--vm <vm>] — a workspace folder, its files
// written from the templates, a port of its own and a password.
// Nothing here reaches the runtime.
func (a *app) cmdNew(args []string) error {
	usage := "usage: vscbox new <name> [--vm <vm>]"
	name, vmName := "", ""
	vmFlagSet := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--vm":
			if i+1 >= len(args) || args[i+1] == "" {
				return out.UsageErr("--vm requires a non-empty VM name\n" + usage)
			}
			i++
			vmName = args[i]
			vmFlagSet = true
		case strings.HasPrefix(arg, "--vm="):
			vmName = strings.TrimPrefix(arg, "--vm=")
			if vmName == "" {
				return out.UsageErr("--vm requires a non-empty VM name\n" + usage)
			}
			vmFlagSet = true
		case strings.HasPrefix(arg, "--"):
			return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
		default:
			if name != "" {
				if strings.HasPrefix(arg, "-") {
					return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
				}
				return out.UsageErr(usage)
			}
			name = arg
		}
	}
	if name == "" {
		return out.UsageErr(usage)
	}
	if !ws.ValidName(name) {
		return out.RefusedErr("invalid workspace name: '" + name + "' (use " + ws.NameRule + ")")
	}
	if !vmFlagSet && vmName == "" {
		vmName = vm.DefaultName
	}
	if !vm.ValidName(vmName) {
		return out.RefusedErr("invalid VM name: '" + vmName + "' (use " + vm.NameRule + ")")
	}
	a, err := a.loadGlobal()
	if err != nil {
		return err
	}
	if vmName != vm.DefaultName && a.cfg.Runtime != "colima" {
		return out.RefusedErr("VSCBOX_VM=" + vmName + " requires VSCBOX_RUNTIME=colima (under VSCBOX_RUNTIME=" + a.cfg.Runtime + ", only the default VM is available)")
	}
	// Avoid creating VSCBOX_HOME on disk when a non-default VM cannot exist.
	if vmName != vm.DefaultName {
		if _, serr := os.Lstat(a.env.VscboxHome); os.IsNotExist(serr) {
			return out.RefusedErr("unknown VM '" + vmName + "' (available VMs: " + vm.DefaultName + "; create one with: vscbox vm create " + vmName + ")")
		}
	}
	// Hold the target VM's lock across validating it exists and writing the
	// workspace's vscbox.conf so `vscbox vm delete <vm>` cannot race assignment.
	if err := a.stmt(a.vmStartLock(vm.ColimaProfileFlag(vmName))); err != nil {
		return err
	}
	okVM, err := vm.Exists(a.env.VscboxHome, vmName)
	if err != nil {
		return out.Report(err)
	}
	if !okVM {
		avail, _ := vm.ListRegistered(a.env.VscboxHome)
		if len(avail) == 0 {
			avail = []string{vm.DefaultName}
		}
		return out.RefusedErr("unknown VM '" + vmName + "' (available VMs: " + strings.Join(avail, ", ") + "; create one with: vscbox vm create " + vmName + ")")
	}
	p := a.wsPath(name)
	if exists(p) || isSymlink(p) {
		return out.RefusedErr("workspace already exists: " + p)
	}
	port, err := a.freePort()
	if err != nil {
		return err
	}
	// If the vault already exists, load its public key now (works locked) so an
	// invalid or symlinked vault header is refused before creating the folder.
	// If no vault exists yet, the password is generated and sealed on first up.
	var vaultPub *vault.PublicKey
	if hasVault, err := a.vaultExists(); err != nil {
		return err
	} else if hasVault {
		if vaultPub, err = a.vaultPublicKey(); err != nil {
			return err
		}
	}
	var pass string
	if vaultPub != nil {
		pass, err = genPassword()
		if err != nil {
			return err
		}
	}

	// Only the workspace folder is created. The code lives in a Docker volume
	// that the first `vscbox up` makes, so there is nothing to create on your
	// Mac and nothing here for a host-side tool to walk into.
	// mkdir without -p is the claim: of two `new`s racing for one name, one
	// makes the folder and the other is refused.
	if err := a.makePrivateDirs(a.cfg.WorkspacesDir); err != nil {
		return err
	}
	if makePrivateDir(p, false, true) != nil {
		return out.RefusedErr("workspace already exists: " + p)
	}
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	// Every file in the folder is yours alone, mode 600, like the ones
	// writeNew makes: the rest of this command runs under the umask that
	// gives it.
	syscall.Umask(077)
	lib := a.env.VscboxLib
	if err := copyFile(lib+"/templates/compose.yaml", p+"/compose.yaml"); err != nil {
		return exitOf(err)
	}
	fh, err := a.redirect(p + "/vscbox.conf")
	if err != nil {
		return err
	}
	if fh != nil {
		// The template with @NAME@, @PORT@ and @VM@ filled in; a template that
		// cannot be read is said.
		// Written, then the end: the template's failure is held until
		// the file is.
		t, rerr := readTemplate(lib + "/templates/vscbox.conf")
		rendered := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(t, "@NAME@", name), "@PORT@", port), "@VM@", vmName)
		if !strings.Contains(t, "@VM@") {
			rendered = confWriteBytes([]byte(rendered), "VSCBOX_VM", vmName, true)
		}
		io.WriteString(fh, rendered)
		fh.Close()
		if rerr != nil {
			return exitOf(rerr)
		}
	}
	// The image definition gets its own directory so that it is the whole
	// build context: nothing else in the workspace can reach the builder.
	withStdout(devnullFile(), func() { err = a.ensureDockerfile(p, name) })
	if err := a.stmt(err); err != nil {
		return err
	}
	// Where the box may connect. Outside work/, like the Dockerfile, so the
	// box cannot widen its own allowlist.
	withStdout(devnullFile(), func() { err = a.ensureEgressAllow(p, name) })
	if err := a.stmt(err); err != nil {
		return err
	}
	// .vault holds the workspace's encrypted secrets, password and egress CA;
	// legacy plaintext names stay gitignored too. .vm is which VM this
	// workspace last ran in; .lock, .history and .applied are vscbox's own
	// bookkeeping.
	if err := a.writeRedirect(p+"/.gitignore", ".env\n.vault\n.password\n.secrets\n.egress-ca.pem\ncompose.override.yaml\n.vm\n.lock/\n.history/\n.applied\n"); err != nil {
		return err
	}
	if err := a.writeRedirect(p+"/.secrets.example", secretsExample); err != nil {
		return err
	}
	if vaultPub != nil {
		sf := vault.NewStore(vaultPub.VaultID(), name)
		rec, err := vaultPub.Seal(name, vault.KindPassword, vault.PasswordCurrent, []byte(pass), vault.RecordMeta{})
		if err != nil {
			return out.FailErr("could not seal password: " + err.Error())
		}
		sf.Set(rec)
		if err := vault.SaveStore(vault.WorkspaceStorePath(p), sf); err != nil {
			return out.FailErr("could not write " + vault.WorkspaceStorePath(p) + ": " + err.Error())
		}
	}

	d, r, b := out.CDim, out.CReset, out.CBld
	out.Ok("Created workspace " + b + name + r)
	out.Say("")
	out.Say("  " + d + "location" + r + "  " + p)
	out.Say("  " + d + "code" + r + "      in a Docker volume at " + WorkMount + " in the box   " + d + "(no path on your Mac)" + r)
	out.Say("  " + d + "vm" + r + "        " + vmName)
	out.Say("  " + d + "port" + r + "      " + port)
	out.Say("  " + d + "settings" + r + "  " + p + "/vscbox.conf")
	out.Say("  " + d + "image" + r + "     " + p + "/image/Dockerfile   " + d + "(vscbox edit " + name + ")" + r)
	out.Say("  " + d + "egress" + r + "    " + p + "/egress.allow   " + d + "(the hosts the box may reach; vscbox allow " + name + " <host>)" + r)
	out.Say("")
	out.Say("Next:  " + b + "vscbox up " + name + r + "   " + d + "(the first start builds the image; later ones reuse it)" + r)
	out.Say("")
	out.Say("Then get your code in, from the box's own terminal:")
	out.Say("  " + b + "git clone git@github.com:you/project.git ." + r + "   " + d + "(vscbox pubkey " + name + " is the key to register)" + r)
	out.Say("or copy a project in from your Mac:")
	out.Say("  " + b + "vscbox cp ~/src/project " + name + ":" + WorkMount + "/" + r)
	out.Say(d + "Your code is in the box, not on your Mac: push it, or vscbox cp it out." + r)
	return nil
}
