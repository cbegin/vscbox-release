package conf

import (
	"sort"
	"strings"
)

// Var is one variable of an environment: its value, and whether it is set at
// all. A variable set to "" is not an unset one: DOCKER_HOST= is a choice.
type Var struct {
	Value string
	Set   bool
}

// Env is the process environment, read once at startup and read-only after:
// the variables vscbox was started with, and the few it fixes before any
// config file is read, so that no file can set them.
//
// It is a Vars: the namespace a configuration is loaded on top of (Load).
type Env struct {
	// Home is $HOME.
	Home string
	// VscboxHome is ${VSCBOX_HOME:-$HOME/.vscbox}: one self-contained
	// dotfolder, like ~/.ssh.
	VscboxHome string
	// VscboxLib is where this install lives: templates sit next to bin/.
	VscboxLib string
	// VscboxConfig is VSCBOX_CONFIG, which only the environment sets.
	VscboxConfig Var
	// OrigDockerContext and OrigDockerHost are how the docker CLI was
	// pointed when vscbox started (VSCBOX_ORIG_CONTEXT/HOST): DOCKER_CONTEXT
	// and DOCKER_HOST where set, else whatever VSCBOX_ORIG_* the environment
	// itself held, which nothing clears. No config file sets them.
	OrigDockerContext, OrigDockerHost Var

	NoColor string // $NO_COLOR
	TmpDir  string // $TMPDIR
	Path    string // $PATH
	// Cmdline is what a workspace lock records as its holder: the canonical
	// command and its arguments, never a secret.
	Cmdline string
	// Version is vscbox's own (VSCBOX_VERSION).
	Version string

	vars map[string]string
	// caller is the variables as the caller gave them, apart from vars:
	// the names fixed at start overwrite those, and a program vscbox runs
	// is given the caller's (Environ).
	caller []string
}

// NewEnv is the environment vscbox starts in: environ as the process got it,
// the first of a repeated name winning (one value per name), and then the
// variables vscbox fixes at start — VSCBOX_VERSION, VSCBOX_HOME,
// VSCBOX_LIB, VSCBOX_ORIG_CONTEXT and VSCBOX_ORIG_HOST where DOCKER_CONTEXT
// and DOCKER_HOST are set, and VSCBOX_CMDLINE. Those are vscbox's reading
// alone: the programs it runs are given the caller's values (Environ), since
// none of them reads a VSCBOX_* name.
func NewEnv(environ []string, lib, version, cmdline string) *Env {
	e := &Env{vars: map[string]string{}}
	for _, kv := range environ {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		if _, ok := e.vars[kv[:i]]; ok {
			continue
		}
		e.vars[kv[:i]] = kv[i+1:]
		e.caller = append(e.caller, kv)
	}
	// By name, not by K=V: "A1=" sorts before "A=" as text.
	key := func(kv string) string { return kv[:strings.IndexByte(kv, '=')] }
	sort.Slice(e.caller, func(i, j int) bool { return key(e.caller[i]) < key(e.caller[j]) })
	e.vars["VSCBOX_VERSION"] = version
	e.vars["VSCBOX_HOME"] = VscboxHomeOf(e)
	e.vars["VSCBOX_LIB"] = lib
	if v, ok := e.vars["DOCKER_CONTEXT"]; ok {
		e.vars["VSCBOX_ORIG_CONTEXT"] = v
	}
	if v, ok := e.vars["DOCKER_HOST"]; ok {
		e.vars["VSCBOX_ORIG_HOST"] = v
	}
	e.vars["VSCBOX_CMDLINE"] = cmdline

	e.Home = e.vars["HOME"]
	e.VscboxHome = e.vars["VSCBOX_HOME"]
	e.VscboxLib = lib
	e.VscboxConfig = e.Var("VSCBOX_CONFIG")
	e.OrigDockerContext = e.Var("VSCBOX_ORIG_CONTEXT")
	e.OrigDockerHost = e.Var("VSCBOX_ORIG_HOST")
	e.NoColor = e.vars["NO_COLOR"]
	e.TmpDir = e.vars["TMPDIR"]
	e.Path = e.vars["PATH"]
	e.Cmdline = cmdline
	e.Version = version
	return e
}

// Lookup is the variable's value at start, and whether it is set.
func (e *Env) Lookup(k string) (string, bool) { v, ok := e.vars[k]; return v, ok }

// Get is the variable's value at start, "" when unset.
func (e *Env) Get(k string) string { return e.vars[k] }

// Var is the variable at start, as a Var.
func (e *Env) Var(k string) Var { v, ok := e.vars[k]; return Var{v, ok} }

// GlobalConf is the global config file before any file is read.
func (e *Env) GlobalConf() string { return GlobalConfOf(e) }

// Environ is the caller's environment as vscbox was given it: one value per
// name (the first of a repeated one), sorted by name. What a program vscbox
// runs starts from (cli's environ), before vscbox takes out and adds its own.
func (e *Env) Environ() []string { return append([]string{}, e.caller...) }
