package cli

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/tool"
)

// What docker compose does on the Mac, and the check vscbox makes before every
// compose command it runs.
//
// The docker client runs on your Mac. Some of what a compose file names, it
// reads here and sends to the daemon in the VM: a build context is packed up
// and shipped, and so are build secrets, additional contexts, env_file and
// label_file contents. Some of it it runs here: a provider: service is a
// program on your PATH. So before any compose command, vscbox reads the
// resolved model (`docker compose config`) and refuses it unless every service
// uses only settings known to read nothing on your Mac, plus exactly two that
// do: the editor's build context (image/) and the secrets file vscbox itself
// passes to the editor. A service's own build context must be
// services/<service>/.
//
// This is an allowlist on purpose. Compose keeps adding settings that read
// host files or run host programs, and a list of what to refuse fails open on
// the first one nobody listed. A setting compose adds later is refused until
// someone checks it and adds it here.
//
// The list is also where the container's own confinement is decided. A
// setting that gives a container a capability, a device node, a namespace of
// the VM's or another runtime is not a Mac read at all — it is a way from
// inside the box to root on the VM, reaching every other workspace in that VM.

// EgressPort is the proxy's port.
const EgressPort = "3128"

// Sidecars is vscbox's own services, which are not the box's.
var Sidecars = []string{"egress", "ingress", "box-init"}

// The lists. They were space-separated strings once, some words three
// spaces apart, and a key was looked up as " key " in " list ", so the
// empty key was found where two spaces met: an empty service key was not
// refused, and an environment entry with an empty name reached compose.
var (
	composeSafeKeys      = strings.Fields("annotations attach blkio_config cap_drop command container_name cpu_count cpu_percent cpu_period cpu_quota cpu_rt_period cpu_rt_runtime cpu_shares cpus cpuset depends_on dns dns_opt dns_search domainname entrypoint environment expose extra_hosts healthcheck hostname image init isolation labels links logging mac_address mem_limit mem_reservation mem_swappiness memswap_limit network_mode networks oom_kill_disable oom_score_adj pids_limit platform ports post_start pre_stop profiles pull_policy read_only restart scale security_opt shm_size stdin_open stop_grace_period stop_signal storage_opt sysctls tmpfs tty ulimits user volumes working_dir")
	composeSafeBuildKeys = strings.Fields("context dockerfile dockerfile_inline args target labels tags platforms pull no_cache shm_size extra_hosts network isolation ulimits privileged entitlements cache_from")
	// What docker compose gets to see of your environment. Compose
	// substitutes ${VAR} in compose files and in .env, and passes a bare
	// `- VAR` under environment: straight through, all from its own
	// environment. So only what the docker CLI needs to find its config, its
	// context and its daemon gets through. SSH_AUTH_SOCK is deliberately not
	// on the list.
	composeEnvKeep = strings.Fields("PATH HOME TMPDIR USER LOGNAME LANG LC_ALL LC_CTYPE TERM NO_COLOR DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_CERT_PATH DOCKER_TLS_VERIFY DOCKER_API_VERSION DOCKER_DEFAULT_PLATFORM DOCKER_BUILDKIT BUILDKIT_PROGRESS BUILDX_BUILDER")
)

// withStreams runs f with out.Stdout and out.Stderr pointed at so and se (nil
// leaves one as it is).
func withStreams(so, se *os.File, f func()) {
	o, e := out.Stdout, out.Stderr
	if so != nil {
		out.Stdout = so
	}
	if se != nil {
		out.Stderr = se
	}
	defer func() { out.Stdout, out.Stderr = o, e }()
	f()
}

// composeFiles is the files compose loads for a workspace, relative to it.
// The base file, the generated override if there is one (not with base), and
// every file in services/. `vscbox check` substitutes files it was handed for
// the ones on disk. A services/ file name it cannot pass on is refused (the
// error).
func (a *app) composeFiles(p string, base bool) ([]string, error) {
	first := a.own.CheckComposeName
	if first == "" {
		first = "compose.yaml"
	}
	ovr := a.own.ComposeOverrideName
	if ovr == "" {
		ovr = "compose.override.yaml"
	}
	// sidecarRefs's reading: vscbox's own render, alone. A package variable,
	// not a shell one, so no caller's environment can turn it on.
	if composeOverrideOnly {
		return []string{ovr}, nil
	}
	list := []string{first}
	if !base && isRegular(p+"/"+ovr) {
		list = append(list, ovr)
	}
	// serviceEditorRefs's reading: compose.yaml plus compose.override.yaml,
	// without any services/ files.
	if composeWithoutServices {
		return list, nil
	}
	for _, f := range entries(p+"/services", ".yaml") {
		if !isRegular(f) {
			continue
		}
		b := basenameOf(f)
		if strings.Trim(b, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != "" {
			return nil, out.RefusedErr("services/" + b + ": file names may use letters, digits, . _ and - only")
		}
		if cs := a.own.CheckService; cs != "" && b == cs+".yaml" {
			continue
		}
		list = append(list, "services/"+b)
	}
	if n := a.own.CheckServiceName; n != "" {
		list = append(list, n)
	}
	return list, nil
}

// composeRawTo is docker compose in a workspace, unchecked, its output to so and
// se (nil: out's). Only compose and the check itself call it. It runs in the
// workspace folder with an environment of exactly the kept variables and
// COMPOSE_FILE, in a fixed order. The error is one of compose's two outcomes
// (composeFailed tells them apart): a refused file name, which ends the
// caller, or compose failing, its status (out.StatusOf) or a folder it could
// not enter.
func (a *app) composeRawTo(p string, so, se *os.File, stdin io.Reader, args ...string) error {
	c, err := a.composeRawCmd(p, so, se, stdin, args...)
	if err != nil {
		return err
	}
	return out.StatusOf(c.Run())
}

// composeFailed says whether compose's error is compose failing (its own
// status, or a workspace folder it could not enter) rather than vscbox
// refusing to run it. out.IsStatus is enough to tell them: the failures are
// paths.Cd's out.StatusErr and out.StatusOf's, while composeCheck returns only
// a refusal or an exit (RefusedErr, FailErr) and composeFiles only a refusal,
// never a Status. It is the one place the two are told apart, so the day
// Status goes, this is what changes.
func composeFailed(err error) bool { return out.IsStatus(err) }

// composeRawCmd is composeRawTo up to the program: the files resolved (a
// refusal ends the caller: the error), the workspace folder entered (a
// failure is cd's diagnostic and its error, status 1), and the call, not yet
// run, for a caller that pipes it.
func (a *app) composeRawCmd(p string, so, se *os.File, stdin io.Reader, args ...string) (tool.Cmd, error) {
	// Resolved first, on its own: a refused file name ends the command for
	// every caller, and its message goes where compose's stderr goes.
	var files []string
	var err error
	withStreams(nil, se, func() { files, err = a.composeFiles(p, a.own.ComposeBaseOnly) })
	if err != nil {
		return tool.Cmd{}, err
	}
	argv := []string{"docker", "compose"}
	// `vscbox check` hands compose an env file of its own rather than .env.
	if n := a.own.ComposeEnvName; n != "" {
		argv = append(argv, "--env-file", n)
	}
	argv = append(argv, args...)
	// Of what every program is given (environ), the kept names alone,
	// sorted by name, then the files.
	var env []string
	for _, kv := range a.environ() {
		if slices.Contains(composeEnvKeep, kv[:strings.IndexByte(kv, '=')]) {
			env = append(env, kv)
		}
	}
	env = append(env, "COMPOSE_FILE="+strings.Join(files, ":"))
	// Always pass VSCBOX_PASSWORD empty so templates/compose.yaml's
	// `${VSCBOX_PASSWORD}` triggers no unset-variable warning and never carries
	// the real password in any compose process environment; compose.override.yaml
	// overrides editor's PASSWORD via a fresh per-run VSCBOX_VAULT_<nonce>_PW.
	env = append(env, "VSCBOX_PASSWORD=")
	if a.own.ComposePassSecrets {
		env = append(env, a.own.ComposeSecretEnv...)
	}
	// A workspace that cannot be entered is cd's diagnostic and its error
	// (status 1), and nothing runs.
	withStreams(nil, se, func() { _, err = paths.Cd(p) })
	if err != nil {
		return tool.Cmd{}, err
	}
	// The environment is exactly the kept variables, and docker is found
	// on their PATH.
	c := tool.Cmd{Name: argv[0], Args: argv[1:], Env: env, Stdin: stdin, Dir: p}
	if so != nil {
		c.Stdout = so
	}
	if se != nil {
		c.Stderr = se
	}
	return c, nil
}

// pipeFilter is the right side of a pipe vscbox reads itself: it reads r
// to its end (or stops early, as a program would). It has no status: the
// only one there is, recordFilter, cannot fail.
type pipeFilter func(r io.Reader)

// composePipe is compose's output, stderr discarded, read by filter as it
// comes (a stream the filter follows): the check, then both sides at once.
// The error is compose's status, as an exit (exitOf). A refusal ends
// compose's side only, its message not said: when compose never ran, the
// error is the refusal's or cd's (exitOf), carrying the refusal as its
// reason.
func (a *app) composePipe(p string, filter pipeFilter, args ...string) error {
	var c tool.Cmd
	var err error
	// Not said here: the refusal is the error's reason.
	withStreams(nil, tool.Devnull(), func() { err = a.composeCheck(p) })
	if err == nil {
		c, err = a.composeRawCmd(p, nil, tool.Devnull(), nil, args...)
	}
	if err != nil {
		// The filter still runs, on nothing.
		filter(strings.NewReader(""))
		return exitOf(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	c.Stdout = w
	wait := c.Start()
	w.Close()
	filter(r)
	r.Close()
	return exitOf(out.StatusOf(wait()))
}

// composeOrEnd is compose for its effect: the check's refusal ends the
// caller (a.stmt), and so does compose's failure, as an exit (exitOf): its
// Status dropped, so a caller's composeFailed never takes it for a compose
// call of its own.
func (a *app) composeOrEnd(p string, args ...string) error {
	err := a.compose(p, args...)
	if composeFailed(err) {
		return exitOf(err)
	}
	return a.stmt(err)
}

// recordFilter reads lines from r as they arrive, passing each to each and
// writing the result straight to vscbox's stdout (as it is when the filter is
// created) so streamed console output is not buffered. end, if non-nil, is
// written once r reaches EOF.
func recordFilter(each func(rec string) string, end func() string) pipeFilter {
	dst := out.Stdout
	return func(r io.Reader) {
		br := bufio.NewReader(r)
		for {
			l, err := br.ReadString('\n')
			if l != "" {
				l = strings.TrimSuffix(l, "\n")
				io.WriteString(dst, each(l))
			}
			if err != nil {
				if end != nil {
					io.WriteString(dst, end())
				}
				return
			}
		}
	}
}

// composeRaw is composeRawTo with its output where vscbox's goes.
func (a *app) composeRaw(p string, args ...string) error {
	return a.composeRawTo(p, nil, nil, nil, args...)
}

// composeRawOut is composeRawTo's output, stderr discarded, trimmed
// (tool.Trimmed), with its error: a refusal or compose failing, which every
// caller reads only as nil or not, so a refusal ends nothing.
func (a *app) composeRawOut(p string, args ...string) (string, error) {
	w, done := pipeBuf()
	err := a.composeRawTo(p, w, tool.Devnull(), nil, args...)
	// A program's output: its trailing newline is not part of the value.
	return tool.Trimmed(done()), err
}

// pipeBuf is a pipe whose read end is drained as it is written: the write
// end, for a stream, and done, which closes it and returns what came through.
func pipeBuf() (*os.File, func() string) {
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	var b bytes.Buffer
	ch := make(chan struct{})
	go func() { io.Copy(&b, r); r.Close(); close(ch) }()
	return w, func() string { w.Close(); <-ch; return b.String() }
}

// compose is docker compose in a workspace, checked first. Every compose
// command vscbox runs is checked, not only the build: a provider: service
// runs a program on your Mac at `up`, `down` and `stop`, so `vscbox down` on
// a tampered workspace is as dangerous as `up`. Its status, for the caller
// to judge, and the check's refusal, which ends the caller: one error,
// composeFailed telling which.
func (a *app) compose(p string, args ...string) error {
	if len(args) > 0 && args[0] == "down" {
		if err := a.composeCheckDown(p); err != nil {
			return err
		}
	} else if err := a.composeCheck(p); err != nil {
		return err
	}
	return a.composeRaw(p, args...)
}

// composeWithSecrets runs composeCheck WITHOUT secrets in the environment,
// then runs composeRaw WITH a.own.ComposeSecretEnv in the environment.
// Used only by `up` (and `deliverKey`'s `compose create` + `allow`'s `egress`
// recreate) so secrets never enter `compose config`, `down`, `ps`, or `logs`.
func (a *app) composeWithSecrets(p string, args ...string) error {
	if err := a.composeCheck(p); err != nil {
		return err
	}
	b := a.copy()
	b.own.ComposePassSecrets = true
	return b.composeRaw(p, args...)
}

// composeTo is compose with its output sent to so and se. The check's own
// refusal goes to se as well.
func (a *app) composeTo(p string, so, se *os.File, args ...string) error {
	var err error
	withStreams(so, se, func() { err = a.composeCheck(p) })
	if err != nil {
		return err
	}
	return a.composeRawTo(p, so, se, nil, args...)
}

// composeOut is compose's output, stderr discarded, trimmed, with compose's
// one error (a refusal or compose failing; composeFailed tells which). Not
// said again here, and no caller passes it on raw: they ignore it, or
// composeOutOrEnd makes it an exit.
func (a *app) composeOut(p string, args ...string) (string, error) {
	w, done := pipeBuf()
	err := a.composeTo(p, w, tool.Devnull(), args...)
	// A program's output: its trailing newline is not part of the value.
	return tool.Trimmed(done()), err
}

// composeOutOrEnd is composeOut with its error as the end of the caller
// (exitOf), the check's refusal its reason: either one ends the caller.
func (a *app) composeOutOrEnd(p string, args ...string) (string, error) {
	s, err := a.composeOut(p, args...)
	return s, exitOf(err)
}

// composeOutAnyStatus is compose's output, stderr discarded, with compose's own
// status ignored but the check's refusal returned: the caller decides what
// it ends.
func (a *app) composeOutAnyStatus(p string, args ...string) (string, error) {
	w, done := pipeBuf()
	err := a.composeTo(p, w, tool.Devnull(), args...)
	if composeFailed(err) {
		err = nil
	}
	// A program's output: its trailing newline is not part of the value.
	return tool.Trimmed(done()), err
}

// boxServices is the services compose.yaml and services/
// define, one per line, without vscbox's own sidecars. The editor reaches
// these directly on the box network, so they go in NO_PROXY. Sorted:
// compose lists them in no stable order, and a NO_PROXY that changed from one
// `up` to the next would make compose recreate the editor every time.
func (a *app) boxServices(p string) []string {
	// compose.yaml and services/ alone (ComposeBaseOnly), on a copy: the
	// setting is this call's alone.
	base := a.copy()
	base.own.ComposeBaseOnly = true
	text, _ := base.composeRawOut(p, "config", "--services")
	svcs := strings.Fields(text)
	slices.Sort(svcs)
	svcs = slices.Compact(svcs)
	var res []string
	// A NUL is no part of a service name: serviceName refuses it below.
	for _, s := range svcs {
		if !serviceName(s) {
			continue
		}
		if slices.Contains(Sidecars, s) {
			continue
		}
		res = append(res, s)
	}
	return res
}

// composeKeyReason is why a setting is refused, for the
// ones whose reason is known.
func composeKeyReason(k string) string {
	switch k {
	case "provider":
		return "runs a program from your Mac's PATH, on your Mac"
	case "env_file":
		return "is read on your Mac and passed into the container (vscbox delivers secrets from the vault, never through env_file)"
	case "label_file":
		return "is read on your Mac and sent to the daemon"
	case "use_api_socket":
		return "gives the container the Docker socket and your Mac's registry credentials"
	case "develop":
		return "copies files from your Mac into the container"
	case "secrets", "configs":
		return "can name files and environment variables on your Mac"
	case "models":
		return "runs the docker model plugin on your Mac"
	// These hand out the VM, not your Mac. The wording says what the setting
	// gives away, because the answer to "why can't I?" is usually "run it in
	// the box instead", and someone has to be able to tell which it is.
	case "privileged":
		return "gives the container nearly everything root on the VM can do"
	case "cap_add":
		return "adds Linux capabilities; several of them (SYS_ADMIN, SYS_MODULE, SYS_PTRACE) are a way out of the container and on to VM root"
	case "devices", "device_cgroup_rules":
		return "hands the container a device node from the VM, which is a way out of the container"
	case "group_add":
		return "joins the container to a group of the VM's, which is how a process reaches a socket or a device it does not own (vscbox renders no group_add at any setting, VSCBOX_DOCKER included)"
	case "gpus":
		return "hands the container a device node from the VM (vscbox has no GPU support: the box is a code editor, not a training rig)"
	case "pid", "ipc", "uts":
		return "can share a namespace with the VM, which takes the container's separation from it away"
	case "cgroup":
		return "can put the container in the VM's own cgroup namespace"
	case "cgroup_parent":
		return "puts the container in a cgroup of its own choosing, outside the limits set for it"
	case "userns_mode":
		return "can turn off the user-namespace separation between container root and VM root"
	case "runtime":
		return "picks another container runtime inside the VM, which vscbox has not reviewed"
	case "volumes_from":
		return "copies another container's mounts, including those of a container outside this workspace"
	case "external_links":
		return "connects this container to one outside this workspace, around the box network"
	case "deploy":
		return "can reserve devices (deploy.resources.reservations.devices); its limits are all available as plain service settings (cpus, mem_limit, pids_limit)"
	case "network_mode.host":
		return "puts the container in the VM's own network, where it reaches the VM's services and your Mac's loopback"
	case "security_opt":
		return "is not no-new-privileges:true — the other values turn off seccomp, AppArmor or the container's path protections, or read a profile from your Mac"
	case "build.additional_contexts":
		return "sends another directory from your Mac to the builder"
	case "build.secrets":
		return "reads a file or variable on your Mac and sends it to the builder"
	case "build.ssh":
		return "lends the builder your Mac's SSH agent, or a key file"
	case "build.cache_to":
		return "can write the build cache onto your Mac"
	case "build.cache_from":
		return "can read a cache from your Mac; only a plain image reference is allowed"
	}
	return "is not a setting vscbox knows to be safe, so it is refused until it is known to read no files and run no programs on your Mac"
}

// judge is composeJudge's state, shared by its helpers.
type judge struct {
	fs                        []finding
	ws, wsreal, wsname, sf    string
	svc                       string
	bad                       bool
	ctx, df, env              string
	editor, editorBuilt       bool
	workAt, workName, workExt string
}

// out is one finding: ok, LEAK or BROKEN, for a service or "-".
func (j *judge) out(kind, svc, text string) { j.fs = append(j.fs, finding{kind, svc, text}) }

// badf is a LEAK for the service being read.
func (j *judge) badf(text string) { j.out("LEAK", j.svc, text); j.bad = true }

// bindAllowed is the bind mounts vscbox itself puts in the
// model, whatever VSCBOX_EXTRA_MOUNTS names, which SafeMount has
// already judged as a path on your Mac. No exception for the Docker socket,
// at any setting: the box gets a rootless daemon of its own instead.
func (a *app) bindAllowed(src string) bool {
	for _, m := range strings.Fields(a.cfg.ExtraMounts) {
		if paths.Same(beforeColon(m), src) {
			return true
		}
	}
	return false
}

// bindAllowedList is the extra mounts' sources, for a refusal's message.
func (a *app) bindAllowedList() string {
	o := ""
	for _, m := range strings.Fields(a.cfg.ExtraMounts) {
		if o != "" {
			o += ", "
		}
		o += beforeColon(m) + " (VSCBOX_EXTRA_MOUNTS)"
	}
	if o == "" {
		return "nothing: this workspace has no configured mounts"
	}
	return o
}

// socketHint is what is added to the refusal when what was refused is
// the Docker socket, because the generic wording does not say the one thing
// the reader needs — whether this is a setting they can turn on, and where.
func socketHint(src string) string {
	if !strings.HasSuffix(src, "/docker.sock") {
		return ""
	}
	return ". That is the VM's Docker daemon — anything that can open it is root on the VM, over this workspace and over the egress proxy holding its credentials, so vscbox never renders it and never accepts it. For Docker IN the box, which runs a daemon of its own instead, see VSCBOX_DOCKER (vscbox help)"
}

// flush is the end of one service — its build context, then a
// summary line if nothing was wrong with it.
func (j *judge) flush() {
	if j.svc == "" {
		return
	}
	parts := ""
	if j.ctx != "" {
		if j.svc == "editor" {
			j.editorBuilt = true
		}
		// Compared as physical paths, so an image/ that is a symlink to some
		// other directory does not match.
		want := j.wsreal + "/services/" + j.svc
		if j.svc == "editor" {
			want = j.wsreal + "/image"
		}
		// "" when the context cannot be entered, its diagnostic not said.
		var real string
		out.Quiet(func() { real, _ = paths.Cd(j.ctx) })
		if real != want {
			if real != "" && real != j.ctx {
				j.ctx = j.ctx + " (really " + real + ")"
			}
			j.badf("build context is " + j.ctx + ", not " + want + " — everything in it is sent to the builder")
		} else {
			switch {
			case j.df == "": // dockerfile_inline
			case strings.Contains(j.df, "/") || j.df == "." || j.df == "..":
				j.badf("dockerfile '" + j.df + "' must be a file name in " + want + ", not a path")
			default:
				if isSymlink(want + "/" + j.df) {
					j.badf(want + "/" + j.df + " is a symlink — the builder would be sent the file it points to")
				}
			}
		}
		parts = "built from " + j.ctx
	}
	if j.env != "" {
		if parts != "" {
			parts += ", "
		}
		parts += "secrets from " + j.env
	}
	if !j.bad {
		if parts == "" {
			parts = "reads nothing on your Mac"
		}
		j.out("ok", j.svc, parts)
	}
	j.svc, j.bad, j.ctx, j.df, j.env = "", false, "", "", ""
}

// composeJudge reads composeFacts's facts, each field by its position, and
// gives a finding per service and per problem (judge.out).
func (a *app) composeJudge(p, sf string, facts []fact) []finding {
	j := &judge{ws: p, sf: sf}
	// A failed cd ends nothing: wsreal is "" and the judge goes on.
	j.wsreal, _ = paths.Cd(p)
	j.wsname = paths.Basename(p)
	for _, f := range facts {
		fa, b, c := f.at(1), f.at(2), f.at(3)
		switch f.at(0) {
		case "top":
			j.flush()
			j.svc = ""
			switch {
			case fa == "services" || fa == "networks" || fa == "volumes" || strings.HasPrefix(fa, "x-"):
			// Two workspaces with one project name would share containers:
			// `vscbox down` here would stop the other one.
			case fa == "name":
				if b != j.wsname {
					j.out("LEAK", "-", "the project name is '"+b+"', not '"+j.wsname+"': compose would act on another project's containers")
				}
			default:
				j.out("LEAK", "-", "top-level '"+fa+":' "+composeKeyReason(fa))
			}
		case "service":
			j.flush()
			j.svc = fa
			if j.svc == "editor" {
				j.editor = true
			}
		case "key":
			if !slices.Contains(composeSafeKeys, b) && b != "build" && b != "env_file" {
				// group_add is refused everywhere, at every setting.
				// `devices` is the editor's alone and only with a daemon of
				// its own, and is judged by VALUE below.
				if b == "devices" && j.svc == "editor" && a.dockerEnabled() {
				} else if !strings.HasPrefix(b, "x-") {
					j.badf("'" + b + ":' " + composeKeyReason(b))
				}
			}
		case "build":
			if !slices.Contains(composeSafeBuildKeys, b) {
				j.badf("'build: " + b + ":' " + composeKeyReason("build."+b))
				continue
			}
			switch b {
			case "context":
				j.ctx = c
			case "dockerfile":
				j.df = c
			}
		case "value":
			switch b {
			case "network_mode":
				// none, and another box service's, are networkReport's to
				// judge.
				if c == "host" || strings.HasPrefix(c, "container:") {
					j.badf("'network_mode: " + c + "' " + composeKeyReason("network_mode.host"))
				}
			case "devices":
				// Only the tap device slirp4netns needs, only on the editor,
				// only with the gate open.
				if !(j.svc == "editor" && a.dockerEnabled() && c == "/dev/net/tun") {
					j.badf("'devices: " + c + "' " + composeKeyReason("devices"))
				}
			case "security_opt":
				// With a daemon in the box, vscbox renders three `unconfined`
				// values for the EDITOR and no-new-privileges comes off.
				// Every other service, and every other value, is refused.
				if j.svc == "editor" && a.dockerEnabled() {
					switch c {
					case "seccomp=unconfined", "apparmor=unconfined", "systempaths=unconfined", "no-new-privileges:true":
					default:
						j.badf("'security_opt: " + c + "' " + composeKeyReason("security_opt"))
					}
				} else if c != "no-new-privileges:true" {
					j.badf("'security_opt: " + c + "' " + composeKeyReason("security_opt"))
				}
			}
		case "mount":
			// A named volume or a tmpfs stays inside the VM. A bind mount
			// names a path IN THE VM, so only the ones vscbox puts there
			// itself are allowed.
			if b != "bind" {
				continue
			}
			if !a.bindAllowed(c) {
				j.badf("mounts " + c + " from the VM into the container; vscbox mounts nothing there but " + a.bindAllowedList() + socketHint(c))
			}
		case "cache_from":
			if strings.Contains(b, "=") {
				j.badf("'build: cache_from: " + b + "' " + composeKeyReason("build.cache_from"))
			}
		case "target":
			// target <service> <type> <source> <target>.
			if fa == "editor" && f.at(4) == WorkMount {
				j.workAt = b + ":" + c
			}
		case "volume":
			if fa != "work" {
				continue
			}
			switch b {
			case "name":
				j.workName = c
			case "external":
				j.workExt = c
			}
		case "env_file":
			// vscbox delivers secrets via per-run compose environment variables,
			// never via env_file, so env_file is refused on every service.
			j.badf("env_file " + b + " " + composeKeyReason("env_file"))
		}
	}
	j.flush()
	if !j.editor {
		j.out("BROKEN", "-", "there is no editor service")
	}
	if j.editor && !j.editorBuilt {
		j.out("BROKEN", "editor", "no build section, so it is not built from "+p+"/image")
	}
	// A compose edit must not be able to make the code look gone. Judged only
	// where a start is at stake (`up` and `check`): `down` and `destroy` must
	// still work on such a workspace.
	if a.own.ComposeInvariants && j.editor {
		switch j.workAt {
		case "volume:work":
		case "":
			j.out("BROKEN", "editor", "nothing is mounted at "+WorkMount+", so the box would start with no code in it. Your code is still in the "+j.wsname+"_work volume; put back '- work:"+WorkMount+"' under the editor's volumes")
		default:
			i := strings.IndexByte(j.workAt, ':')
			j.out("BROKEN", "editor", WorkMount+" is "+j.workAt[:i]+" "+j.workAt[i+1:]+", not the work volume, so the box would start on a directory without your code in it. Your code is still in the "+j.wsname+"_work volume; put back '- work:"+WorkMount+"'")
		}
		if j.workAt == "volume:work" && !(j.workExt != "true" && j.workName == j.wsname+"_work") {
			n := j.workName
			if n == "" {
				n = "unnamed"
			}
			if j.workExt != "" {
				n += " (external)"
			}
			j.out("BROKEN", "-", "the work volume is "+n+", not "+j.wsname+"_work, so the box would start on a volume without your code in it. Remove the name:/external: settings from volumes: work:")
		}
	}
	return j.fs
}

// composeRawRefs refuses include: and extends: written in the workspace's
// compose files, plus any reference to vscbox's per-run VSCBOX_VAULT_ env
// prefix outside compose.override.yaml (and VSCBOX_PASSWORD in services/).
// Compose resolves include/extends and ${VAR} interpolation before vscbox sees
// the canonical model, so they are refused here, from the raw text.
func (a *app) composeRawRefs(p string) []finding {
	var fs []finding
	ovr := a.own.ComposeOverrideName
	if ovr == "" {
		ovr = "compose.override.yaml"
	}
	base := a.own.CheckComposeName
	if base == "" {
		base = "compose.yaml"
	}
	// A refused file name is said on stderr, and leaves no files to read
	// here; the check goes on.
	list, _ := a.composeFiles(p, false)
	for _, f := range list {
		data, err := os.ReadFile(p + "/" + f)
		if err != nil {
			if !errors.Is(err, syscall.EISDIR) {
				sayFileErr("read", p+"/"+f, err)
			}
			continue
		}
		lines := ascii.Lines(string(data))
		fs = append(fs, rawRefs(f, lines)...)
		if f != ovr {
			for nr, l := range lines {
				if rawComment(l) {
					continue
				}
				if strings.Contains(l, "VSCBOX_VAULT_") {
					fs = append(fs, finding{"LEAK", "-", f + " line " + strconv.Itoa(nr+1) + ": VSCBOX_VAULT_ is reserved for vscbox's generated override"})
				}
				if f != base && strings.Contains(l, "VSCBOX_PASSWORD") {
					fs = append(fs, finding{"LEAK", "-", f + " line " + strconv.Itoa(nr+1) + ": VSCBOX_PASSWORD is reserved for the editor in compose.yaml"})
				}
			}
		}
	}
	return fs
}

// envVarLeakRefs scans the resolved canonical compose model (after YAML
// decoding, before secret values exist in the environment) for environment
// keys or build args that would smuggle vscbox's internal vault variables or
// proxy secrets via bare env pass-through or YAML escapes.
func envVarLeakRefs(cfg string) []finding {
	var fs []finding
	var top, svc, skey, bkey string
	checkKey := func(where, envKey string) {
		if envKey == "" {
			return
		}
		switch {
		case strings.HasPrefix(envKey, "VSCBOX_VAULT_"):
			fs = append(fs, finding{"LEAK", svc, where + " '" + envKey + "' uses vscbox's internal vault prefix"})
		case envKey == "VSCBOX_PASSWORD":
			fs = append(fs, finding{"LEAK", svc, where + " 'VSCBOX_PASSWORD' is reserved for vscbox's editor password"})
		case svc != "egress" && (envKey == "EGRESS_CA" || strings.HasPrefix(envKey, "EGRESS_SECRET_")):
			fs = append(fs, finding{"LEAK", svc, where + " '" + envKey + "' is reserved for the egress proxy"})
		}
	}
	for _, rec := range ascii.Lines(cfg) {
		ind, rest := leadSpaces(rec)
		if rest == "" {
			continue
		}
		item := false
		if strings.HasPrefix(rest, "- ") {
			item, rest = true, rest[2:]
		}
		k := ""
		if i := strings.Index(rest, ": "); i >= 0 {
			k = composeFactsUnq(rest[:i])
		} else if strings.HasSuffix(rest, ":") {
			k = composeFactsUnq(rest[:len(rest)-1])
		}
		switch {
		case ind == 0:
			top, svc, skey, bkey = k, "", "", ""
		case top != "services":
		case ind == 2:
			svc, skey, bkey = k, "", ""
		case ind == 4:
			skey, bkey = k, ""
		case ind == 6 && skey == "build":
			bkey = k
		case ind == 6 && skey == "environment":
			envKey := k
			if item && envKey == "" {
				s := composeFactsUnq(rest)
				if i := strings.IndexByte(s, '='); i >= 0 {
					envKey = s[:i]
				} else {
					envKey = s
				}
			}
			checkKey("environment variable", envKey)
		case ind == 8 && skey == "build" && bkey == "args":
			argKey := k
			if item && argKey == "" {
				s := composeFactsUnq(rest)
				if i := strings.IndexByte(s, '='); i >= 0 {
					argKey = s[:i]
				} else {
					argKey = s
				}
			}
			checkKey("build arg", argKey)
		}
	}
	return fs
}

// composeOverrideOnly is set only around sidecarRefs's compose call;
// composeWithoutServices is set only around serviceEditorRefs's compose call.
var (
	composeOverrideOnly    bool
	composeWithoutServices bool
)

// sidecarRefs refuses a model in which one of vscbox's own sidecars is not what
// vscbox rendered. A service in compose.yaml or
// services/ with a sidecar's name is merged by compose into vscbox's: lists such
// as ports: add up whichever file comes first, and a services/ file, read after
// the override, wins outright. The judge trusts a sidecar by its name, so the
// sidecars are held to the render instead: each one's section of the model
// compose has read (cfg) must be the same, line for line, as its section of
// compose.override.yaml read alone, or missing from both. That catches a merge
// from any file, and a profile that hides a sidecar. Without an override, vscbox
// rendered no sidecar, so any in the model is someone else's.
//
// The override is vscbox's own file: if compose cannot read it alone (it needs
// --no-consistency, since it adds to an editor it does not define), that is
// BROKEN, since a check that did not run must not pass.
//
// A sidecar definition that changes nothing (egress: {}, or a key set to the
// value vscbox renders) passes: what is held is the sidecar, not the name.
func (a *app) sidecarRefs(p, cfg string) []finding {
	ovr := a.own.ComposeOverrideName
	if ovr == "" {
		ovr = "compose.override.yaml"
	}
	rendered := ""
	if isRegular(p + "/" + ovr) {
		// Cleared by defer: left set, every later compose call in the process
		// would read the override alone, and judge nothing of yours.
		text, err := func() (string, error) {
			composeOverrideOnly = true
			defer func() { composeOverrideOnly = false }()
			return a.composeRawOut(p, "config", "--no-consistency", "--no-env-resolution")
		}()
		if err != nil {
			// Named as the user knows it: under check, the file read is a
			// temporary copy that is gone once check ends.
			return []finding{{"BROKEN", "-", "docker compose cannot read compose.override.yaml on its own, so vscbox's sidecars cannot be compared with what it rendered (docker compose config --no-consistency failed; an old compose plugin can do this: vscbox doctor shows its version)"}}
		}
		rendered = text
	}
	have, want := serviceSections(cfg), serviceSections(rendered)
	var fs []finding
	for _, s := range Sidecars {
		// A sidecar missing from one side has an empty section there, which
		// no present one has (compose always gives it networks:).
		if have[s] != want[s] {
			fs = append(fs, finding{"LEAK", s, "is not the sidecar vscbox rendered: a service named " + s + " in compose.yaml or services/ is merged into it, so rename yours"})
		}
	}
	return fs
}

// serviceSections: each service's section of compose's canonical YAML, by
// name: its lines below "  <name>:", down to the next line indented two
// spaces or less.
func serviceSections(yaml string) map[string]string {
	res := map[string]string{}
	in, name := false, ""
	var b strings.Builder
	flush := func() {
		if name != "" {
			res[name] = b.String()
		}
		name = ""
		b.Reset()
	}
	for _, l := range strings.Split(yaml, "\n") {
		switch {
		case l == "services:":
			in = true
		case in && strings.HasPrefix(l, "    "):
			b.WriteString(l + "\n")
		case in && strings.HasPrefix(l, "  ") && strings.HasSuffix(l, ":") && l[2] != ' ':
			flush()
			name = strings.TrimSuffix(l[2:], ":")
		case in && l != "":
			flush()
			in = false
		}
	}
	flush()
	return res
}

// serviceEditorRefs refuses any services/*.yaml file (or CHECK_SERVICE_NAME
// under `check --file` / `file put`) that defines or modifies the `editor`
// service. Compose reads services/ files after compose.override.yaml, so an
// editor block there would override vscbox's rendered proxy, CA, and secret
// settings; the editor belongs in compose.yaml.
//
// Rather than scanning raw YAML (which misses JSON documents, Unicode escapes,
// explicit keys, tags, and other YAML forms Compose accepts), this asks Compose
// itself — comparing the editor section of the full model (cfg) against
// compose.yaml plus compose.override.yaml with no services/ files, mirroring
// sidecarRefs.
func (a *app) serviceEditorRefs(p, cfg string) []finding {
	hasServices := a.own.CheckServiceName != ""
	if !hasServices {
		cs := a.own.CheckService
		for _, f := range entries(p+"/services", ".yaml") {
			if !isRegular(f) {
				continue
			}
			if cs != "" && basenameOf(f) == cs+".yaml" {
				continue
			}
			hasServices = true
			break
		}
	}
	if !hasServices {
		return nil
	}
	without, err := func() (string, error) {
		composeWithoutServices = true
		defer func() { composeWithoutServices = false }()
		return a.composeRawOut(p, "config", "--no-consistency", "--no-env-resolution")
	}()
	if err != nil {
		return []finding{{"BROKEN", "-", "docker compose cannot read compose.yaml without services/, so vscbox cannot check whether a services/ file overrides the editor (docker compose config --no-consistency failed; an old compose plugin can do this: vscbox doctor shows its version)"}}
	}
	if serviceSections(cfg)["editor"] != serviceSections(without)["editor"] {
		return []finding{{"LEAK", "editor", "a file in services/ defines the 'editor' service, which belongs in compose.yaml (services/ files are read after compose.override.yaml and would override vscbox's rendered editor settings)"}}
	}
	return nil
}

// composeReport is the check, as findings, in the order they were found. Its
// error is only the docker CLI missing, when there is nothing to judge with;
// a model compose cannot read is a BROKEN finding.
func (a *app) composeReport(p string) ([]finding, error) {
	if _, ok := a.lookPath("docker"); !ok {
		return nil, out.FailErr("docker CLI not found. Run: vscbox doctor")
	}
	fs := a.composeRawRefs(p)
	// --no-env-resolution keeps env_file as the paths compose would read,
	// rather than their contents. stderr is kept out of what is parsed, and
	// fetched again only to explain a failure.
	cfg, err := a.composeRawOut(p, "config", "--no-env-resolution")
	if err != nil {
		// compose's own stderr, which is the reason: a program's output,
		// captured, not vscbox's. A refusal of vscbox's here goes to stderr,
		// and ends nothing.
		e, done := pipeBuf()
		a.composeRawTo(p, e, e, nil, "config", "-q")
		// A program's output: its trailing newline is not part of the value.
		return append(fs, finding{"BROKEN", "-", "docker compose cannot read the compose files: " + tool.Trimmed(strings.ReplaceAll(done(), "\n", " "))}), nil
	}
	// The facts read from the model, then judged.
	fs = append(fs, a.sidecarRefs(p, cfg)...)
	fs = append(fs, a.serviceEditorRefs(p, cfg)...)
	fs = append(fs, envVarLeakRefs(cfg+"\n")...)
	return append(fs, a.composeJudge(p, a.secretsFileFor(p), composeFacts(cfg+"\n"))...), nil
}

// composeCheck is the refusal, listing every problem,
// unless the model is safe.
func (a *app) composeCheck(p string) error {
	return a.composeCheckMode(p, false)
}

// composeCheckDown is composeCheck for `down`: every Mac/VM safety check still
// runs, except that vscbox's own stale Docker-in-box override lines on `editor`
// are tolerated when confirmed absent from compose.yaml and services/*.yaml.
// Without this, turning VSCBOX_VM_DOCKER=true -> false on a VM deadlocks
// `down`, `vm stop`, and `vm restart` for any running Docker-in-box workspace.
func (a *app) composeCheckDown(p string) error {
	return a.composeCheckMode(p, true)
}

func (a *app) composeCheckMode(p string, allowStaleDocker bool) error {
	fs, err := a.composeReport(p)
	if err != nil {
		return err
	}
	bad := reportProblems(fs)
	if bad == "" {
		return nil
	}
	if allowStaleDocker && a.isOnlyStaleDockerOverride(p, fs) {
		return nil
	}
	hint := a.staleDockerOverrideHint(p)
	// When the refusal is vscbox's own stale render, the usual advice names
	// two files that do not contain the problem, so it is replaced rather
	// than added to.
	if hint == "" {
		hint = "     Fix compose.yaml or the file in services/, then run the command again.\n" +
			"     A setting refused as unknown can be moved into image/Dockerfile or dropped."
	}
	return out.RefusedErr("refusing to run docker compose for " + paths.Basename(p) + ". It would read or run on your Mac:\n" + bad + "\n" + hint)
}

// isOnlyStaleDockerOverride reports whether every problem finding in fs is one
// of the exact Docker-in-box settings vscbox renders for `editor` into
// compose.override.yaml, AND compose.yaml + services/*.yaml without the
// override produce zero problems under composeJudge.
func (a *app) isOnlyStaleDockerOverride(p string, fs []finding) bool {
	if a.dockerEnabled() || !isRegular(p+"/compose.override.yaml") {
		return false
	}
	devKey := "'devices:' " + composeKeyReason("devices")
	devTun := "'devices: /dev/net/tun' " + composeKeyReason("devices")
	secSeccomp := "'security_opt: seccomp=unconfined' " + composeKeyReason("security_opt")
	secAppArmor := "'security_opt: apparmor=unconfined' " + composeKeyReason("security_opt")
	secSysPaths := "'security_opt: systempaths=unconfined' " + composeKeyReason("security_opt")
	sawProblem := false
	for _, f := range fs {
		if f.State != "LEAK" && f.State != "BROKEN" {
			continue
		}
		sawProblem = true
		if f.State != "LEAK" || f.Svc != "editor" {
			return false
		}
		switch f.Text {
		case devKey, devTun, secSeccomp, secAppArmor, secSysPaths:
		default:
			return false
		}
	}
	if !sawProblem {
		return false
	}
	b := a.copy()
	b.own.ComposeBaseOnly = true
	baseCfg, err := b.composeRawOut(p, "config", "--no-consistency", "--no-env-resolution")
	if err != nil {
		return false
	}
	baseFS := b.composeJudge(p, a.secretsFileFor(p), composeFacts(baseCfg+"\n"))
	return reportProblems(baseFS) == ""
}

// staleDockerOverrideHint is the one refusal
// above that is NOT the user editing something they should not have —
// vscbox renders the editor's Docker settings into compose.override.yaml when
// the gate is open, and that file stays on disk when the gate is shut again.
// Printed rather than repaired: re-rendering here would make read commands
// write files, and `up` already re-renders.
func (a *app) staleDockerOverrideHint(p string) string {
	f := p + "/compose.override.yaml"
	if a.dockerEnabled() || !isRegular(f) {
		return ""
	}
	// A line holding either; a file that cannot be read gives no hint.
	data, err := os.ReadFile(f)
	if err != nil || !bytes.Contains(data, []byte("seccomp=unconfined")) && !bytes.Contains(data, []byte("/dev/net/tun")) {
		return ""
	}
	wsName := paths.Basename(p)
	if conf.Or(a.cfg.Docker, "false") == "true" {
		vmName := a.vmName()
		if a.isDefaultVM() {
			return "     Those settings are in compose.override.yaml, which vscbox wrote when this\n" +
				"     workspace had Docker-in-box enabled. VM default never permits Docker-in-box,\n" +
				"     so they are no longer permitted — and nothing you edited is at fault.\n" +
				"     To clear it:\n" +
				"       vscbox set " + wsName + " VSCBOX_DOCKER=false && vscbox up " + wsName + "\n" +
				"     or move " + wsName + " to a named --docker VM (`vscbox vm create <vm> --docker`)."
		}
		return "     Those settings are in compose.override.yaml, which vscbox wrote when this\n" +
			"     workspace had Docker-in-box enabled. VM " + vmName + " no longer permits\n" +
			"     Docker-in-box (VSCBOX_VM_DOCKER=false), so they are no longer permitted —\n" +
			"     and nothing you edited is at fault. To clear it:\n" +
			"       vscbox set " + wsName + " VSCBOX_DOCKER=false && vscbox up " + wsName + "\n" +
			"     or re-enable Docker on VM " + vmName + " (`vscbox vm set " + vmName + " VSCBOX_VM_DOCKER=true && vscbox vm restart " + vmName + "`)."
	}
	return "     Those settings are in compose.override.yaml, which vscbox wrote when this\n" +
		"     workspace had VSCBOX_DOCKER=true. The setting is off now, so they are no\n" +
		"     longer permitted — but the file still has them, and nothing you edited is\n" +
		"     at fault. To clear it:\n" +
		"       vscbox up " + wsName + "      re-renders the file without them\n" +
		"     or put VSCBOX_DOCKER=true back, run the command, then turn it off."
}

// networkReport is the findings for the layout compose will create, in
// allowlist mode. The box must have no route out except through the proxy.
// `up` refuses a layout with a problem; `verify` checks what the runtime
// actually built. It cannot fail: a model compose cannot read is a BROKEN
// finding.
func (a *app) networkReport(p string) []finding {
	cfg, err := a.composeRawOut(p, "config", "--no-env-resolution")
	if err != nil {
		return []finding{{"BROKEN", "-", "docker compose cannot read the compose files"}}
	}
	// Sorted by service, then by kind.
	return sortFindings(networkJudge(networkFacts(cfg + "\n")))
}

// networkCheck is the refusal, listing every problem,
// unless the layout keeps the box in.
func (a *app) networkCheck(p string) error {
	bad := reportProblems(a.networkReport(p))
	if bad == "" {
		return nil
	}
	return out.RefusedErr("refusing to start " + paths.Basename(p) + ": the box would have a way out around the egress proxy:\n" + bad + "\n" +
		"     Fix compose.yaml or the file in services/. A service that needs the internet can use\n" +
		"     the proxy too: give it HTTPS_PROXY=http://egress:" + EgressPort + " and list its hosts in egress.allow.\n" +
		"     To turn the allowlist off for this workspace instead: VSCBOX_EGRESS=open in vscbox.conf.")
}
