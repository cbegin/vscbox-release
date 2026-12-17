package cli

import (
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/lock"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/secrets"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/validate"
	"github.com/cbegin/vscbox/internal/vault"
	"github.com/cbegin/vscbox/internal/vm"
	"github.com/cbegin/vscbox/internal/ws"
)

// app is one run of vscbox as a value: the environment it started in, the
// settings in effect, the VM and docker context it talks to, and the few
// variables it assigns for itself along the way. Every command and every
// helper that reads a setting or runs a program is given one.
//
// An app is changed only by the command that owns it, by assigning a new one
// to its own variable (a = a.loadWorkspace(p)); a helper that needs a changed
// copy for the length of one call makes it (b := *a) and leaves the caller's
// alone, so nothing a helper changes for itself reaches its caller.
//
// Its methods return errors (out.ExitError), and so do the commands. A
// caller that goes on past a failure says so at the call
// (loadWorkspaceAnyway, macPlaces, renderOverride, checkAll, writeAtomic):
// the app carries no such choice, so none reaches a helper it was not meant
// for.
type app struct {
	env *conf.Env
	// cfg is the settings in effect: conf.Start(env) until a command loads
	// the global config or a workspace's.
	cfg *conf.Config
	// dockerContext and dockerHost are DOCKER_CONTEXT and DOCKER_HOST as
	// every program vscbox runs is given them: the environment's at start,
	// then the VM's a command selects (ws.Target), exported when Set and
	// absent when not.
	dockerContext, dockerHost conf.Var
	// own is what vscbox assigns for itself.
	own assigned
}

// assigned is what vscbox sets for itself as it runs, for its own reading:
// choices one command makes for the helpers it calls. They are not
// variables: nothing the caller's environment holds is read for them
// (`CHECK_EGRESS_FILE=/x vscbox up` is not a way to hand up a file), and no
// program vscbox runs is given them (environ).
type assigned struct {
	// selectVM / selectNamedVM's choice: the resolved VM config and its
	// Colima -p flag value ("" for default, "vscbox-<name>" for named VMs).
	VM            vm.Config
	ColimaProfile string
	BuildOpts     []string // reset's --pull / --no-cache for up's build
	UpCmd         string   // overriding command name for console approval (e.g. "restart")
	EgressOnly    bool     // allow's up: the proxy alone
	Password      string   // the editor's, for .env
	NoColor       bool     // porcelain mode: programs get NO_COLOR=1
	// What `check --file` and `file put` propose, and how the compose
	// model is checked without writing up's files.
	CheckWS, CheckName, CheckDockerfile, CheckComposeName, CheckEgressFile string
	CheckService, CheckServiceName                                         string
	ComposeOverrideName, ComposeEnvName                                    string
	ComposeBaseOnly, ComposeInvariants, CheckOnly                          bool
	// Vault session shared across a.copy()/a.fresh() within one invocation,
	// plus per-workspace decrypted values and per-run compose secret env vars
	// (passed only to compose create/up, never to compose config/down/logs).
	Vault              *vaultSession
	VaultBundle        *vault.Bundle
	ComposeSecretEnv   []string
	ComposePassSecrets bool
}

// exitOf is a failed operation's error (out.StatusErr: a helper that could
// not read, write or run, its diagnostic said) as the end of the command:
// its code and reason, Printed, but no longer a Status. The Status bit means
// "compose failed" to composeFailed and "no bindings" to a bindings reader,
// so it must not travel past the helper's caller, where one of those could
// take a helper's failure for its own. nil for nil.
func exitOf(err error) error {
	if err == nil {
		return nil
	}
	e := out.AsExit(err)
	return &out.ExitError{Code: e.Code, Reason: e.Reason, Printed: true}
}

// stmt is what err does to a function that called f for its effect: it
// ends it, its message said now rather than when the command ends, so that
// it comes out in its place among the function's other output. nil for nil.
func (a *app) stmt(err error) error {
	if err == nil {
		return nil
	}
	return out.AsExit(out.Report(err))
}

// copy is a's own copy, for a caller to change.
func (a *app) copy() *app { b := *a; return &b }

// newApp is a run that has read nothing yet: the environment it started in.
func newApp(env *conf.Env) *app {
	return &app{
		env:           env,
		cfg:           conf.Start(env),
		dockerContext: env.Var("DOCKER_CONTEXT"),
		dockerHost:    env.Var("DOCKER_HOST"),
		own:           assigned{Vault: newVaultSession()},
	}
}

// ------------------------------------------------- what a program is given --

// childStrip is the caller's variables no program vscbox runs is given.
//
// VSCBOX_PASSWORD keeps the editor's password out of every child's
// environment: no program reads it there, and process environments are
// visible to anything inspecting the process.
// COLIMA_PROFILE: vscbox names the VM to colima with -p alone (colimaArgs,
// where no -p is VM default), so the caller's must not choose another.
var childStrip = []string{"VSCBOX_PASSWORD", "COLIMA_PROFILE"}

// environ is the environment a program vscbox runs is given: the caller's,
// as vscbox was started with it, less childStrip, with the docker context
// and host of the VM vscbox selected (exported when Set, absent when not:
// docker and the stubs read them), and NO_COLOR=1 in porcelain mode, where
// colour codes would corrupt the records. Sorted by name.
//
// Programs get the caller's VSCBOX_* as given, not the values vscbox fixed
// or loaded: none of them reads one (the console is given its home by
// --vscbox-home), so there is nothing to keep in step.
func (a *app) environ() []string {
	res := []string{}
	for _, kv := range a.env.Environ() {
		k := kv[:strings.IndexByte(kv, '=')]
		if k == "DOCKER_CONTEXT" || k == "DOCKER_HOST" || k == "NO_COLOR" && a.own.NoColor || slices.Contains(childStrip, k) || strings.HasPrefix(k, "VSCBOX_VAULT_") {
			continue
		}
		res = append(res, kv)
	}
	if a.dockerContext.Set {
		res = append(res, "DOCKER_CONTEXT="+a.dockerContext.Value)
	}
	if a.dockerHost.Set {
		res = append(res, "DOCKER_HOST="+a.dockerHost.Value)
	}
	if a.own.NoColor {
		res = append(res, "NO_COLOR=1")
	}
	key := func(kv string) string { return kv[:strings.IndexByte(kv, '=')] }
	sort.SliceStable(res, func(i, j int) bool { return key(res[i]) < key(res[j]) })
	return res
}

// quiet, output and outputErr are tool's, in the run's environment.
func (a *app) quiet(name string, args ...string) bool { return tool.Quiet(a.environ(), name, args...) }
func (a *app) output(name string, args ...string) (string, error) {
	return tool.Output(a.environ(), name, args...)
}
func (a *app) outputErr(name string, args ...string) (string, error) {
	return tool.OutputErr(a.environ(), name, args...)
}

// lookPath is where the program is on the PATH programs are given, and
// whether it is there at all, runnable or not: a docker that is there but
// cannot be run is run anyway, so that it fails with 126 and says why,
// rather than being reported as missing (haveDocker, doctor's list).
func (a *app) lookPath(name string) (string, bool) {
	p, err := tool.Find(a.env.Path, name)
	return p, err == nil || errors.Is(err, tool.ErrNotExecutable)
}

// ---------------------------------------------------------------- settings --

// globalConf is the global config file: ${VSCBOX_CONFIG:-$VSCBOX_HOME/vscbox.conf}.
func (a *app) globalConf() string { return conf.GlobalConfOf(a.cfg) }

// loadGlobal is a with the global config and the defaults loaded over what
// is loaded already, warnings said as loading met them.
func (a *app) loadGlobal() (*app, error) { return a.loadOver("", false) }

// loadOver is a with cfg loaded over again: wsConf ("" for none), the global
// file and the defaults, each warning said; a file that cannot be read is
// its diagnostic and the end of the command, unless pastUnreadable, when the
// rest are said and loaded (conf.Config.Report). The caller chooses, at each
// call.
func (a *app) loadOver(wsConf string, pastUnreadable bool, unset ...string) (*app, error) {
	c := a.cfg.LoadOver(wsConf, unset...)
	if err := c.Report(out.Warn, pastUnreadable); err != nil {
		return nil, err
	}
	b := *a
	b.cfg = c
	return &b, nil
}

// confValue is conf.ConfValue, with HOME.
func (a *app) confValue(file, key string) string { return conf.ConfValue(a.env.Home, file, key) }

// -------------------------------------------------------------- workspaces --

// workspacesDir is where workspaces live, for a lookup by name: it can only
// come from the environment or the global config — a workspace cannot
// relocate itself — so just that key, read on a copy of the settings that
// nothing else sees. A global config that cannot be read is its diagnostic,
// and the lookup goes on without it.
func (a *app) workspacesDir() (string, error) {
	ns := a.cfg.Clone()
	file := conf.GlobalConfOf(ns)
	if err := conf.LoadInto(ns, file, conf.Mode{Only: "VSCBOX_WORKSPACES_DIR"}, out.Warn); err != nil {
		conf.ReadFailed(file, err)
	}
	if ns.Get("VSCBOX_WORKSPACES_DIR") == "" {
		ns.Set("VSCBOX_WORKSPACES_DIR", a.env.Home+"/vscboxes")
	}
	return ns.Get("VSCBOX_WORKSPACES_DIR"), nil
}

// wsPath is where workspace name lives, in the loaded workspaces directory.
func (a *app) wsPath(name string) string { return ws.Path(a.cfg.WorkspacesDir, name) }

// requireWS and requireWSDir are ws.Require and ws.RequireDir in the loaded
// workspaces directory. Their errors are refusals, said already.
func (a *app) requireWS(name string) (string, error) { return ws.Require(name, a.workspacesDir) }
func (a *app) requireWSDir(name string) (string, error) {
	return ws.RequireDir(name, a.workspacesDir)
}

// loadWorkspace is the layered config for one workspace — its
// own vscbox.conf, then the global one, then the defaults — and, last, the VM
// it runs in, which decides where its code lives, which Colima profile and
// docker context everything after it uses, and how big that VM may be.
// unset are forgotten first, so the files decide them (list's reading).
// A file that cannot be read ends it (loadWorkspaceAnyway goes on).
func (a *app) loadWorkspace(p string, unset ...string) (*app, error) {
	return a.loadWorkspaceOver(p, false, unset...)
}

// loadWorkspaceAnyway is loadWorkspace for a caller that must still act on
// a workspace whose files cannot all be read: each one that cannot is said,
// and the rest load, so check judges, list reports, and a down still runs,
// on the settings that could be read. A refusal still ends it.
func (a *app) loadWorkspaceAnyway(p string, unset ...string) (*app, error) {
	return a.loadWorkspaceOver(p, true, unset...)
}

func (a *app) loadWorkspaceOver(p string, pastUnreadable bool, unset ...string) (*app, error) {
	b, err := a.loadOver(p+"/vscbox.conf", pastUnreadable, unset...)
	if err != nil {
		return nil, err
	}
	return b.selectVM(ws.Basename(p))
}

// selectVM is a with ws.ResolveVM's Target: the resolved VM config, the Colima
// profile flag, and DOCKER_CONTEXT/DOCKER_HOST.
//
// A refusal leaves the caller's app as it was.
func (a *app) selectVM(name string) (*app, error) {
	t, err := ws.ResolveVM(name, ws.SettingsOf(a.cfg))
	if err != nil {
		return nil, err
	}
	b := *a
	b.own.VM = t.VM
	b.own.ColimaProfile = t.Profile
	b.dockerContext, b.dockerHost = t.DockerContext, t.DockerHost
	return &b, nil
}

// selectNamedVM returns a copy of a targeting the already-resolved VM vcfg.
func (a *app) selectNamedVM(vcfg vm.Config) *app {
	b := *a
	b.own.VM = vcfg
	b.own.ColimaProfile = vm.ColimaProfileFlag(vcfg.Name)
	b.dockerContext, b.dockerHost = ws.VMContext(vcfg.Name, a.cfg.OrigDockerContext, a.cfg.OrigDockerHost, a.cfg.Runtime)
	return &b
}

// inVMContext returns a copy of a pointing its Colima profile and Docker
// context at vmName without resolving vmName's config file (used when talking
// to a daemon to stop or clean up leftovers).
func (a *app) inVMContext(vmName string) *app {
	if vmName == "" {
		vmName = vm.DefaultName
	}
	b := *a
	b.own.ColimaProfile = vm.ColimaProfileFlag(vmName)
	b.dockerContext, b.dockerHost = ws.VMContext(vmName, a.cfg.OrigDockerContext, a.cfg.OrigDockerHost, a.cfg.Runtime)
	return &b
}

// sharedVM is a targeting the built-in default VM context.
func (a *app) sharedVM() *app {
	return a.inVMContext(vm.DefaultName)
}

// inContext is a with DOCKER_CONTEXT exported as ctx and DOCKER_HOST unset:
// another VM's daemon, for the calls made on the copy.
func (a *app) inContext(ctx string) *app {
	b := *a
	b.dockerContext, b.dockerHost = conf.Var{Value: ctx, Set: true}, conf.Var{}
	return &b
}

// vmName is the active VM name ("default" when none was selected yet).
func (a *app) vmName() string {
	if a.own.VM.Name != "" {
		return a.own.VM.Name
	}
	return vm.DefaultName
}

// isDefaultVM reports whether the active VM is the built-in default VM.
func (a *app) isDefaultVM() bool { return a.vmName() == vm.DefaultName }

// ------------------------------------------------- egress, secrets, checks --

// egressSettings is what reading an allowlist takes: the loaded
// VSCBOX_EGRESS_ALLOW_PRIVATE, VSCBOX_LIB, and the files `check --file`
// proposes.
func (a *app) egressSettings() egress.Settings {
	return egress.Settings{
		AllowPrivate: a.cfg.EgressAllowPrivate, Lib: a.env.VscboxLib,
		EgressFile: a.own.CheckEgressFile, Dockerfile: a.own.CheckDockerfile,
	}
}

// validateEgress is egress.Validate on the loaded settings.
func (a *app) validateEgress() error { return egress.Validate(a.cfg.Egress, a.cfg.EgressAllowPrivate) }

// secretsSettings is what reading proxy secrets takes.
func (a *app) secretsSettings() secrets.Settings {
	return secrets.Settings{SecretsFile: a.cfg.SecretsFile, Egress: a.cfg.Egress, Allow: a.egressSettings()}
}

// usesExternalSecretsFile reports whether the user explicitly configured
// VSCBOX_SECRETS_FILE (global config or environment) rather than using the
// workspace's own .vault.
func (a *app) usesExternalSecretsFile() bool { return a.cfg.SecretsFile != "" }

// secretsFileFor is secrets.FileFor on the loaded VSCBOX_SECRETS_FILE.
func (a *app) secretsFileFor(p string) string { return secrets.FileFor(p, a.cfg.SecretsFile) }

// macPlaces is where on your Mac the mount and key refusals look, for a
// check made here. With pastUnenterable (check's steps, which report every
// problem) it goes on past a directory it cannot enter
// (validate.Mac.PastUnenterable).
func (a *app) macPlaces(pastUnenterable bool) validate.Mac {
	return validate.Mac{Home: a.env.Home, VscboxHome: a.env.VscboxHome, PastUnenterable: pastUnenterable}
}

// open is VSCBOX_EGRESS=open.
func (a *app) open() bool { return a.cfg.Egress == "open" }

// ------------------------------------------------------------------ locks --

// holder is who this run's locks record.
func (a *app) holder() lock.Holder { return lock.Holder{Cmdline: a.env.Cmdline, Env: a.environ()} }

// lockWorkspace holds the workspace's lock for the rest of the command, or of
// the scope it runs in (scoped), whichever ends first.
func (a *app) lockWorkspace(p string) error {
	if err := lock.Workspace(p, a.holder()); err != nil {
		return err
	}
	if a.own.Vault != nil {
		a.own.Vault.markLocked(p)
	}
	return nil
}

// vmStartLock and vmStartRelease wrap lock's refcounted VM lock helpers in
// VSCBOX_HOME.
func (a *app) vmStartLock(profile string) error {
	return lock.VMStart(a.env.VscboxHome, profile, a.holder())
}
func (a *app) vmStartRelease(profile string) { lock.VMStartRelease(a.env.VscboxHome, profile) }

// scoped runs f as a part of the command that cleans up after itself: the
// exit hooks f registers (a lock it takes) run when it ends, not at the
// command's end, and the porcelain switch it may flip is put back. Its error
// is f's, for the caller to treat as f's status.
func scoped(f func() error) error {
	por := out.Porcelain
	defer func() { out.Porcelain = por }()
	defer out.Scope()()
	return f()
}
