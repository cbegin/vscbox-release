package conf

import "strings"

// Config is the settings in effect: loaded from the environment, a
// workspace's vscbox.conf (or none), the global config and the defaults, in
// that precedence, without changing anything else in the process (Load).
//
// The settings are kept as the strings they were given as. Each is checked
// where it is used, by a refusal that quotes the value as written
// (`VSCBOX_EGRESS must be allowlist or open (got: 'x')`), so parsing them here
// would only have to keep the original beside the parsed value.
//
// It is a Namespace, and keeps the whole namespace loading produced, not only
// the schema's settings: the environment's variables, with the settings the
// files and defaults filled in. A file sets only schema settings (LoadInto);
// VSCBOX_CONFIG, VSCBOX_HOME and VSCBOX_ORIG_* are the environment's alone.
//
// A Config is not changed once loaded: LoadOver and With return a new one.
type Config struct {
	env   *Env
	vars  map[string]string
	notes []note

	// WorkspaceConf is the workspace file loaded, "" for none.
	WorkspaceConf string
	// GlobalConf is the global config file once loading is done:
	// ${VSCBOX_CONFIG:-$VSCBOX_HOME/vscbox.conf}, where a workspace's file
	// may have set VSCBOX_CONFIG. The file read as the global one is this.
	GlobalConf string

	// The settings of schema.txt, by key.
	Port               string // VSCBOX_PORT
	PortBase           string // VSCBOX_PORT_BASE
	BindAddress        string // VSCBOX_BIND_ADDRESS
	Egress             string // VSCBOX_EGRESS
	EgressAllowPrivate string // VSCBOX_EGRESS_ALLOW_PRIVATE
	ExtraPorts         string // VSCBOX_EXTRA_PORTS
	ExtraMounts        string // VSCBOX_EXTRA_MOUNTS
	VMMounts           string // VSCBOX_VM_MOUNTS
	SSHKey             string // VSCBOX_SSH_KEY
	VM                 string // VSCBOX_VM
	Docker             string // VSCBOX_DOCKER
	BaseImage          string // VSCBOX_BASE_IMAGE
	Timezone           string // VSCBOX_TIMEZONE
	GitUserName        string // VSCBOX_GIT_USER_NAME
	GitUserEmail       string // VSCBOX_GIT_USER_EMAIL
	VMCPUs             string // VSCBOX_VM_CPUS
	VMMemory           string // VSCBOX_VM_MEMORY
	VMDisk             string // VSCBOX_VM_DISK
	VMType             string // VSCBOX_VM_TYPE
	MountType          string // VSCBOX_MOUNT_TYPE
	VMDocker           string // VSCBOX_VM_DOCKER
	SecretsFile        string // VSCBOX_SECRETS_FILE
	Runtime            string // VSCBOX_RUNTIME
	WorkspacesDir      string // VSCBOX_WORKSPACES_DIR

	// OrigDockerContext and OrigDockerHost are Env's: no file sets them.
	OrigDockerContext, OrigDockerHost Var
}

// note is one thing loading met, in order: a warning, or a file it could not
// read.
type note struct {
	warning string
	file    string
	err     error
}

// Start is the configuration before any file is read: the environment
// alone, with no defaults. What `settings` reads, and what every command
// starts from.
func Start(env *Env) *Config {
	c := &Config{env: env, vars: make(map[string]string, len(env.vars))}
	for k, v := range env.vars {
		c.vars[k] = v
	}
	c.fill()
	return c
}

// Load is a workspace's settings, without side effects: wsConf
// (a workspace's vscbox.conf, read with the workspace rules; "" for none),
// then the global config, then the defaults, over env. Nothing is printed and
// nothing is set; Report says what loading had to say. The VM a workspace
// runs in is ws.ResolveVM's, from the result.
func Load(env *Env, wsConf string) *Config { return Start(env).LoadOver(wsConf) }

// LoadOver is Load on top of c rather than on the bare environment (with wsConf
// "", the global file and the defaults alone): a setting c already has a value
// for keeps it, as a value from the environment would. unset are taken out of c
// first, so the files decide them. What a program vscbox runs is given does
// not change: that is the caller's environment (Env.Environ).
//
// c is not changed. Notes are this load's own.
func (c *Config) LoadOver(wsConf string, unset ...string) *Config {
	n := c.Clone()
	n.notes = nil
	n.WorkspaceConf = wsConf
	for _, k := range unset {
		delete(n.vars, k)
	}
	if wsConf != "" {
		n.layer(wsConf, Mode{Workspace: true})
	}
	n.layer(GlobalConfOf(n), Mode{})
	SetDefaultsIn(n)
	n.fill()
	return n
}

// Clone is a copy of c that can be changed (Set, LoadInto) without changing
// c.
func (c *Config) Clone() *Config {
	n := *c
	n.vars = make(map[string]string, len(c.vars))
	for k, v := range c.vars {
		n.vars[k] = v
	}
	n.notes = append([]note(nil), c.notes...)
	return &n
}

// Fresh is c with every VSCBOX_* variable the environment did
// not set unset, so what loading and the defaults gave the rest is forgotten
// and the next load decides it. A variable the environment set keeps the
// value it has now — an empty one a file has since filled included, as the
// shell kept it.
func (c *Config) Fresh() *Config {
	n := c.Clone()
	for k := range n.vars {
		if _, ok := c.env.vars[k]; !ok && strings.HasPrefix(k, "VSCBOX_") {
			delete(n.vars, k)
		}
	}
	n.fill()
	return n
}

// With is c with k assigned v, for vscbox's own reading: a program vscbox
// runs is given the caller's environment, not c.
func (c *Config) With(k, v string) *Config {
	n := c.Clone()
	n.vars[k] = v
	n.fill()
	return n
}

func (c *Config) layer(file string, m Mode) {
	if err := LoadInto(c, file, m, func(w string) { c.notes = append(c.notes, note{warning: w}) }); err != nil {
		c.notes = append(c.notes, note{file: file, err: err})
	}
}

func (c *Config) fill() {
	c.GlobalConf = GlobalConfOf(c)
	for _, f := range []struct {
		p *string
		k string
	}{
		{&c.Port, "VSCBOX_PORT"}, {&c.PortBase, "VSCBOX_PORT_BASE"}, {&c.BindAddress, "VSCBOX_BIND_ADDRESS"},
		{&c.Egress, "VSCBOX_EGRESS"}, {&c.EgressAllowPrivate, "VSCBOX_EGRESS_ALLOW_PRIVATE"},
		{&c.ExtraPorts, "VSCBOX_EXTRA_PORTS"}, {&c.ExtraMounts, "VSCBOX_EXTRA_MOUNTS"},
		{&c.VMMounts, "VSCBOX_VM_MOUNTS"}, {&c.SSHKey, "VSCBOX_SSH_KEY"}, {&c.VM, "VSCBOX_VM"},
		{&c.Docker, "VSCBOX_DOCKER"}, {&c.BaseImage, "VSCBOX_BASE_IMAGE"}, {&c.Timezone, "VSCBOX_TIMEZONE"},
		{&c.GitUserName, "VSCBOX_GIT_USER_NAME"}, {&c.GitUserEmail, "VSCBOX_GIT_USER_EMAIL"},
		{&c.VMCPUs, "VSCBOX_VM_CPUS"}, {&c.VMMemory, "VSCBOX_VM_MEMORY"}, {&c.VMDisk, "VSCBOX_VM_DISK"},
		{&c.VMType, "VSCBOX_VM_TYPE"}, {&c.MountType, "VSCBOX_MOUNT_TYPE"}, {&c.VMDocker, "VSCBOX_VM_DOCKER"},
		{&c.SecretsFile, "VSCBOX_SECRETS_FILE"}, {&c.Runtime, "VSCBOX_RUNTIME"},
		{&c.WorkspacesDir, "VSCBOX_WORKSPACES_DIR"},
	} {
		*f.p = c.vars[f.k]
	}
	c.OrigDockerContext = c.Var("VSCBOX_ORIG_CONTEXT")
	c.OrigDockerHost = c.Var("VSCBOX_ORIG_HOST")
}

// Env is the environment c was loaded over.
func (c *Config) Env() *Env { return c.env }

// Lookup is the variable as loading left it, and whether it is set.
func (c *Config) Lookup(k string) (string, bool) { v, ok := c.vars[k]; return v, ok }

// Get is the variable as loading left it, "" when unset.
func (c *Config) Get(k string) string { return c.vars[k] }

// Var is the variable as loading left it, as a Var.
func (c *Config) Var(k string) Var { v, ok := c.vars[k]; return Var{v, ok} }

// Set is part of Namespace, for loading, and for a Clone a caller owns. A
// loaded Config shared with others is never Set.
func (c *Config) Set(k, v string) { c.vars[k] = v }

// Report says what loading met, in the order it met it: each warning, and
// for a file that could not be read its diagnostic (ReadFailed). A failed
// read ends the command: Report stops there, says nothing after it, and
// returns the error. With pastUnreadable (the caller's choice, at its call),
// Report says the rest too and returns nil.
func (c *Config) Report(warn func(string), pastUnreadable bool) error {
	for _, n := range c.notes {
		if n.err != nil {
			if err := ReadFailed(n.file, n.err); !pastUnreadable {
				return err
			}
			continue
		}
		warn(n.warning)
	}
	return nil
}

// Source is, on c, where key's value comes from, for the
// workspace in ws ("" for none). See SourceOf.
func (c *Config) Source(ws, key string) string { return SourceOf(c, ws, key) }

// Value is, on c, key's value from that source. See ValueOf.
func (c *Config) Value(ws, key, source string) string { return ValueOf(c, ws, key, source) }
