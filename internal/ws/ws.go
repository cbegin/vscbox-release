// Package ws finds a workspace: its name's rule, its folder, and the
// refusals made before anything in it is read (Require, RequireDir).
package ws

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/vm"
)

// NameRule is what a name may be. The name becomes an image tag
// (vscbox-<name>:local), a compose project name and a container name. Image
// repositories must be lowercase and a compose project must start with a
// letter or digit, so the rule is the intersection.
const NameRule = "lowercase letters, digits, - and _, starting with a letter or digit"

// ValidName is whether name is a workspace name, by the ASCII rule in every
// locale: a range matched by a locale's collation would also accept uppercase
// and accented letters under en_US.UTF-8.
func ValidName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	c := name[0]
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// Path is where a workspace of that name lives, in the workspaces
// directory dir.
func Path(dir, name string) string { return dir + "/" + name }

func isLink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}
func isDir(p string) bool  { st, err := os.Stat(p); return err == nil && st.IsDir() }
func isFile(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }

func refuseName(name string) error {
	return out.RefusedErr("invalid workspace name: '" + name + "' (use " + NameRule + ")")
}

// The workspaces directory is shared with the VM, so a link here could have
// been put there from inside it, and would point every command, and every
// file vscbox writes, at a folder elsewhere on your Mac.
func refuseLink(p, dir string) error {
	return out.RefusedErr(p + " is a symlink. vscbox only acts on real folders in " + dir + ":\n" +
		"     a link there can be made from inside the VM, and would point vscbox at another\n" +
		"     folder on your Mac. Move the folder itself there instead.")
}

// Require is the folder of an existing workspace, or the error
// that refuses it.
//
// dir is where workspaces live, asked for only once the name is valid (it
// reads the global config, which can print); its error ends the lookup. Only
// the environment or the global config can say where workspaces live — a
// workspace cannot relocate itself — and nothing the lookup reads reaches
// the caller.
func Require(name string, dir func() (string, error)) (string, error) {
	if !ValidName(name) {
		return "", refuseName(name)
	}
	d, err := dir()
	if err != nil {
		return "", err
	}
	p := Path(d, name)
	if isLink(p) {
		return "", refuseLink(p, d)
	}
	if !isDir(p) {
		return "", out.NotFoundErr("no such workspace: " + name + "  (try: vscbox list)")
	}
	if !isFile(p + "/compose.yaml") {
		return "", out.RefusedErr(name + " is not a vscbox workspace (no compose.yaml).\n" +
			"     vscbox list shows it as broken. Put the template back with:\n" +
			"       vscbox file " + name + " restore compose template")
	}
	return p, nil
}

// RequireDir is the workspace folder, for the commands that
// repair one — settings, stanzas, file and check. The same refusals as
// Require, but a folder missing its compose.yaml is still accepted: `vscbox
// list` shows it as broken, and these commands are how it is fixed, so they
// must not be refused by the very problem they fix. It
// must still hold a vscbox.conf or a compose.yaml, so that an arbitrary folder
// someone made in the workspaces directory is not taken for a workspace.
func RequireDir(name string, dir func() (string, error)) (string, error) {
	if !ValidName(name) {
		return "", refuseName(name)
	}
	d, err := dir()
	if err != nil {
		return "", err
	}
	p := Path(d, name)
	if isLink(p) {
		return "", refuseLink(p, d)
	}
	if !isDir(p) {
		return "", out.NotFoundErr("no such workspace: " + name + "  (try: vscbox list)")
	}
	if !isFile(p+"/compose.yaml") && !isFile(p+"/vscbox.conf") {
		return "", out.NotFoundErr("no such workspace: " + name + "  (" + p + " holds neither compose.yaml nor vscbox.conf)")
	}
	return p, nil
}

// FileVersion is the version the console holds a file at — the SHA-256 of
// its bytes as lower-case hex, or `none` for a file that does not exist; the
// error of exit 1 when the file cannot be read, its diagnostic said. A
// symlink has no version: vscbox never reads through one here.
func FileVersion(p string) (string, error) {
	if isLink(p) {
		return "symlink", nil
	}
	if !isFile(p) {
		return "none", nil
	}
	f, err := os.Open(p)
	if err != nil {
		// The caller decides whether this ends the command.
		out.DiagErr(&out.FileErr{Op: "read", Path: p, Err: err})
		return "", out.CodeErr(1)
	}
	defer f.Close()
	// A read that fails part-way is a failure too, its diagnostic said.
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		out.DiagErr(&out.FileErr{Op: "read", Path: p, Err: err})
		return "", out.CodeErr(1)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Basename is the workspace's name, from its folder.
func Basename(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// VMSettings is what choosing a workspace's VM reads of its loaded settings.
type VMSettings struct {
	VM, Runtime                       string // VSCBOX_VM, VSCBOX_RUNTIME
	VscboxHome                        string // VSCBOX_HOME, for <home>/vms/<name>.conf
	Env                               conf.Vars
	OrigDockerContext, OrigDockerHost conf.Var
}

// SettingsOf is the VMSettings a loaded configuration gives.
func SettingsOf(c *conf.Config) VMSettings {
	return VMSettings{
		VM:                c.VM,
		Runtime:           c.Runtime,
		VscboxHome:        c.Get("VSCBOX_HOME"),
		Env:               c.Env(),
		OrigDockerContext: c.OrigDockerContext,
		OrigDockerHost:    c.OrigDockerHost,
	}
}

// Target is the VM a workspace runs in, and how the docker CLI reaches it:
// ResolveVM's answer, as a value.
type Target struct {
	Workspace string // workspace name it was chosen for
	VM        vm.Config
	// Profile is the Colima -p flag value: "" for default, "vscbox-<name>" for
	// a named VM.
	Profile string
	// DockerContext and DockerHost are what DOCKER_CONTEXT and DOCKER_HOST
	// are for the docker CLI: exported when Set, unset when not.
	DockerContext, DockerHost conf.Var
}

// ResolveVM resolves which named VM workspace name runs in, loads its
// ~/.vscbox/vms/<vm>.conf (with env precedence), validates it, and selects the
// Docker CLI context. Unknown VM names, symlinks, and VSCBOX_VM_DOCKER=true on
// default are refused before anything touches the runtime.
func ResolveVM(name string, s VMSettings) (Target, error) {
	vmName := conf.Or(s.VM, vm.DefaultName)
	if !vm.ValidName(vmName) {
		return Target{}, out.RefusedErr("invalid VM name in VSCBOX_VM: '" + vmName + "' (use " + vm.NameRule + ")")
	}
	if s.Runtime != "colima" && vmName != vm.DefaultName {
		return Target{}, out.RefusedErr("VSCBOX_VM=" + vmName + " requires VSCBOX_RUNTIME=colima (under VSCBOX_RUNTIME=" + s.Runtime + ", only the default VM is available)")
	}
	vcfg, err := vm.Resolve(s.Env, s.VscboxHome, vmName)
	if err != nil {
		if errors.Is(err, vm.ErrNotFound) {
			avail, _ := vm.ListRegistered(s.VscboxHome)
			if len(avail) == 0 {
				avail = []string{vm.DefaultName}
			}
			return Target{}, out.RefusedErr("unknown VM '" + vmName + "' in VSCBOX_VM (available VMs: " + strings.Join(avail, ", ") + "; create one with: vscbox vm create " + vmName + ")")
		}
		return Target{}, out.Report(err)
	}
	t := Target{
		Workspace: name,
		VM:        vcfg,
		Profile:   vm.ColimaProfileFlag(vcfg.Name),
	}
	t.DockerContext, t.DockerHost = VMContext(vcfg.Name, s.OrigDockerContext, s.OrigDockerHost, s.Runtime)
	return t, nil
}

// VMContext returns DOCKER_CONTEXT and DOCKER_HOST for the named VM.
// Named non-default VMs under Colima always use context "colima-vscbox-<name>"
// with DOCKER_HOST unset; default uses SharedContext.
func VMContext(vmName string, origC, origH conf.Var, runtime string) (ctx, host conf.Var) {
	if vmName != "" && vmName != vm.DefaultName && runtime == "colima" {
		return conf.Var{Value: vm.DockerContext(vmName), Set: true}, conf.Var{}
	}
	return SharedContext(origC, origH, runtime)
}

// SharedContext is DOCKER_CONTEXT and DOCKER_HOST for
// the default VM, named rather than assumed. The docker CLI's active context is
// the user's, and Colima moves it; what you set yourself still wins — origC
// and origH are VSCBOX_ORIG_CONTEXT and VSCBOX_ORIG_HOST.
func SharedContext(origC, origH conf.Var, runtime string) (ctx, host conf.Var) {
	switch {
	case origC.Set || origH.Set:
		return origC, origH
	case runtime == "colima":
		return conf.Var{Value: "colima", Set: true}, conf.Var{}
	}
	return conf.Var{}, conf.Var{}
}

// SizeNumber is whether v is digits and dots, not empty and not starting or
// ending with a dot. 1.2.3 passes (colima judges it).
func SizeNumber(v string) bool {
	if v == "" || v[0] == '.' || v[len(v)-1] == '.' {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !(v[i] >= '0' && v[i] <= '9' || v[i] == '.') {
			return false
		}
	}
	return true
}

// MarkerRead is which VM a workspace last started in, from its .vm file:
// a valid VM name ("default", "work", ...), or "" for absent, a link, or garbage.
func MarkerRead(p string) string {
	v, err := MarkerReadChecked(p)
	if err != nil {
		return ""
	}
	if vm.ValidName(v) {
		return v
	}
	return ""
}

// MarkerReadChecked reads p/.vm, returning ("", nil) only when the file does
// not exist. Symlinks, non-regular files, and read errors fail closed with an
// error so safety-critical checks (`vm delete`) never mistake an unreadable
// marker for an absent one.
func MarkerReadChecked(p string) (string, error) {
	f := p + "/.vm"
	st, err := os.Lstat(f)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", out.FailErr("cannot inspect " + f + ": " + out.ErrText(err))
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return "", out.RefusedErr(f + " is a symlink; refusing to read it")
	}
	if !st.Mode().IsRegular() {
		return "", out.RefusedErr(f + " is not a regular file")
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return "", out.FailErr("cannot read " + f + ": " + out.ErrText(err))
	}
	return strings.TrimRight(string(b), "\n"), nil
}
