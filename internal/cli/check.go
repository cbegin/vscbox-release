package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/secrets"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/validate"
	"github.com/cbegin/vscbox/internal/vault"
)

// checkState tracks whether any refusal-grade status (LEAK or BROKEN) has been
// recorded in the current check run.
type checkState struct {
	leak, broken bool
}

var checkWorst checkState

// checkRecord is one of check's records, as checkRec was given it.
type checkRecord struct{ Section, Status, Svc, Text, Line string }

// checkSink, when set, is given each record instead of its being printed:
// `file put` compares check's records before and after a save, and reads
// them here rather than from check's printed output.
var checkSink func(checkRecord)

// checkRec is one record of what `up` would make of a part of the
// workspace.
func checkRec(section, status, svc, text, line string) {
	switch status {
	case "LEAK":
		checkWorst.leak = true
	case "BROKEN":
		checkWorst.broken = true
	}
	if line == "" {
		line = "-"
	}
	if checkSink != nil {
		checkSink(checkRecord{section, status, svc, text, line})
		return
	}
	if out.Porcelain {
		out.Rec("check", section, status, svc, text, line)
		return
	}
	label, c := status, ""
	switch status {
	case "ok":
		label = "ok"
	case "warn":
		label, c = "!", out.CYel
	case "LEAK", "BROKEN":
		c = out.CRed
	case "skip":
		label = "-"
	}
	s := ""
	if svc != "-" {
		s = svc + ": "
	}
	l := ""
	if line != "-" {
		l = " (line " + line + ")"
	}
	out.Say("  " + c + padRight(label, 6) + out.CReset + " " + padRight(section, 8) + " " + s + text + l)
}

// checkStep runs one of up's checks and records what it said. A refusal is
// the failure and its message is the text; anything it warned on the way is
// a warn record. The step runs as the plain command would, out of porcelain
// mode and without the colours its messages carry, on a copy of the app.
// The helpers a step calls that could end at a file they cannot read are
// told to go on (loadWorkspaceAnyway, macPlaces(true), renderOverride(p,
// true)), so check reports every problem rather than the first.
func (a *app) checkStep(section, failas string, f func(b *app) error) bool {
	por := out.Porcelain
	r, y, red := out.CReset, out.CYel, out.CRed
	b := a.copy()
	// Captured: a step's warnings are check's records, in the order said.
	text, serr := stderrOf(func() error {
		out.Porcelain = false
		out.CReset, out.CYel, out.CRed = "", "", ""
		defer func() { out.Porcelain = por; out.CReset, out.CYel, out.CRed = r, y, red }()
		// Said here, out of porcelain mode, if it was not yet.
		return out.Report(f(b))
	})
	text = strings.TrimRight(text, "\n")
	if serr != nil {
		// The refusal's message: from the line that starts it, each line's
		// indent taken off, joined into one.
		ls := strings.Split(text, "\n")
		start := -1
		for i, l := range ls {
			if strings.HasPrefix(l, "error: ") {
				start = i
				break
			}
		}
		msg := ""
		if start >= 0 {
			ls = ls[start:]
			ls[0] = strings.TrimPrefix(ls[0], "error: ")
			for i := range ls {
				ls[i] = strings.TrimLeft(ls[i], " ")
			}
			msg = strings.TrimRight(strings.Join(ls, " "), " ")
		}
		checkRec(section, failas, "-", msg, "")
		return false
	}
	if text != "" {
		// Each warning, its continuation lines (indented) joined to it.
		var groups []string
		cur := ""
		for i, l := range strings.Split(text, "\n") {
			l = strings.TrimPrefix(l, "! ")
			if i > 0 && l != "" && l[0] != ' ' {
				groups = append(groups, cur)
				cur = ""
			}
			cur += l + " "
		}
		groups = append(groups, cur)
		// Trailing spaces go, and nothing else.
		for _, g := range groups {
			g = strings.TrimRight(g, " ")
			if g == "" {
				continue
			}
			checkRec(section, "warn", "-", squeezeSpaces(g), "")
		}
	}
	return true
}

// stderrOf is what f writes to stderr, its own programs' included, exactly
// as written; what it writes to stdout discarded; and its code alone, as the
// end of the step (its reason is in text already).
//
// What is said is collected from the stream, not from the error: a step's
// warnings, a program's complaint and vscbox's diagnostics all reach it,
// in the order they were said, and the records made from it keep that order.
// The streams are put back and the pipe drained in a defer, so a panic that
// passes through leaves nothing blocked.
func stderrOf(f func() error) (text string, err error) {
	devnull := tool.Devnull()
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	var buf strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(&buf, r)
		r.Close()
	}()
	so, se := out.Stdout, out.Stderr
	out.Stdout, out.Stderr = devnull, w
	defer func() {
		out.Stdout, out.Stderr = so, se
		w.Close()
		<-done
		text = buf.String()
	}()
	// Said here if f did not say it, so the text holds it.
	if ferr := f(); ferr != nil {
		err = out.CodeErr(out.AsExit(out.Report(ferr)).Code)
	}
	return
}

// squeezeSpaces is s with each run of spaces made one.
func squeezeSpaces(s string) string {
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	return s
}

// cmdCheck runs vscbox check <name> [--file <kind>] — what `up`
// would refuse, before `up`, as records. With --file, proposed content on
// stdin replaces one file for the length of the command.
//
// Its last step is the compose model: the override rendered from the config,
// and the reports composeCheck and networkCheck read.
func (a *app) cmdCheck(args []string) error {
	usage := "usage: vscbox check <name> [--file dockerfile|compose|egress|service:<name>]   (content on stdin)"
	name, kind := "", ""
	for len(args) > 0 {
		arg := args[0]
		switch {
		case arg == "--file":
			if len(args) < 2 {
				return out.UsageErr(usage)
			}
			kind = args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
		default:
			if name != "" {
				return out.UsageErr(usage)
			}
			name = arg
		}
		args = args[1:]
	}
	if name == "" {
		return out.UsageErr(usage)
	}
	p, err := a.requireWSDir(name)
	if err != nil {
		return err
	}
	a = a.copy()
	a.own.CheckWS, a.own.CheckName = p, name
	checkWorst = checkState{}
	// Proposed content replaces one file for the length of this command. It
	// is written into the workspace folder, because compose resolves every
	// relative path against the folder its first file is in.
	if kind != "" {
		svc := ""
		switch {
		case kind == "dockerfile" || kind == "compose" || kind == "egress":
		case strings.HasPrefix(kind, "service:"):
			svc = strings.TrimPrefix(kind, "service:")
			if !serviceName(svc) {
				return out.RefusedErr("invalid service name: '" + svc + "'")
			}
		default:
			return out.UsageErr(usage)
		}
		tmpf := p + "/.vscbox-check." + strconv.Itoa(os.Getpid()) + ".yaml"
		if err := a.remove(tmpf); err != nil {
			return err
		}
		out.OnExit(func() { removeFiles(tmpf) })
		if ok, err := writeNoClobber(tmpf, os.Stdin); err != nil {
			return err
		} else if !ok {
			return out.FailErr("could not write " + tmpf)
		}
		switch {
		case kind == "dockerfile":
			a.own.CheckDockerfile = tmpf
		case kind == "compose":
			a.own.CheckComposeName = basename(tmpf)
		case kind == "egress":
			a.own.CheckEgressFile = tmpf
		default:
			a.own.CheckService = svc
			a.own.CheckServiceName = basename(tmpf)
		}
	}
	if !out.Porcelain {
		with := ""
		if kind != "" {
			with = " with a proposed " + kind
		}
		out.Say("Checking " + out.CBld + name + out.CReset + with + " — what vscbox up would refuse:")
	}
	if err := a.checkAll(false); err != nil {
		return err
	}
	return a.checkDone()
}

// serviceName is the negation of `”|*[!A-Za-z0-9._-]*`.
func serviceName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// writeNoClobber is a new file, never an existing one or a symlink, mode
// 600, holding what r gives. The parent directory is opened without
// following a symlink and pinned by dirfd. A refusal is the error.
func writeNoClobber(f string, r io.Reader) (bool, error) {
	parent := paths.Dirname(f)
	dir, err := paths.OpenDirNoFollow(parent)
	if err != nil {
		if errors.Is(err, paths.ErrSymlink) {
			return false, out.RefusedErr(parent + " is a symlink; refusing to write through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return false, out.RefusedErr(parent + " changed while opening; refusing to write through it")
		}
		sayFileErr("write", f, err)
		return false, nil
	}
	defer dir.Close()
	return writeNoClobberIn(dir, parent, paths.Basename(f), r) == nil, nil
}

func basename(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// checkAll is every step, as records, with the overlays already
// set. The body of `check`, and what `file put` runs to judge content before
// saving it.
//
// anyway is `file put`'s: its judging goes on past a vscbox.conf it cannot
// read and a stale check file it cannot remove, since stopping there would
// judge nothing and let content up refuses be saved. `check` itself ends at
// them (each step still reports on its own).
func (a *app) checkAll(anyway bool) error {
	p := a.own.CheckWS
	name := a.own.CheckName
	if !isRegular(p+"/compose.yaml") && a.own.CheckComposeName == "" {
		checkRec("compose", "BROKEN", "-", p+" has no compose.yaml; vscbox list shows it as broken", "")
	}
	// The config is loaded here because every step after it reads it. A
	// value loadWorkspace refuses stops the check: nothing after it can be
	// judged against a config that does not load. The first load is the
	// step's alone, on its copy of the app; the second is this function's
	// own, kept for the steps after it.
	if !a.checkStep("config", "BROKEN", func(b *app) error { _, err := b.loadWorkspaceAnyway(p); return b.stmt(err) }) {
		return nil
	}
	// The load is kept only when it succeeds: a failed one gives no app, and
	// the check goes on (or ends) with a's, as the step above judged it.
	var loaded *app
	var err error
	out.Quiet(func() {
		withStdout(devnullFile(), func() {
			if anyway {
				loaded, err = a.loadWorkspaceAnyway(p)
			} else {
				loaded, err = a.loadWorkspace(p)
			}
		})
	})
	if err := a.stmt(err); err != nil {
		return err
	}
	if loaded != nil {
		a = loaded
	}
	a.checkStep("config", "BROKEN", func(b *app) error {
		if err := b.stmt(b.extraPortsCheck()); err != nil {
			return err
		}
		if err := b.stmt(b.bindAddressCheck()); err != nil {
			return err
		}
		return b.stmt(b.portCheck(p))
	})
	a.checkStep("vm", "BROKEN", func(b *app) error { return b.stmt(b.vmSwitchCheck(name, p, false)) })
	a.checkStep("mounts", "LEAK", func(b *app) error { return b.stmt(b.extraMountsCheck(name)) })
	egressOK, secretsOK := true, true
	if a.checkEgressLines(p) {
		if !a.checkStep("egress", "BROKEN", func(b *app) error {
			if err := b.stmt(b.validateEgress()); err != nil {
				return err
			}
			if b.cfg.Egress == "open" {
				return nil
			}
			_, err := egress.AllowList(p, b.egressSettings())
			return b.stmt(err)
		}) {
			egressOK = false
		}
	} else {
		egressOK = false
	}
	a.checkStep("docker", "BROKEN", func(b *app) error {
		if err := b.stmt(b.dockerGateCheck(name, p)); err != nil {
			return err
		}
		if b.dockerEnabled() {
			out.Warn("VSCBOX_DOCKER=true: this box runs its own Docker daemon, without seccomp, AppArmor or the masked paths")
		}
		return nil
	})
	a.checkStep("key", "LEAK", func(b *app) error {
		if b.sshKeyEnabled() {
			return b.stmt(validate.SafeKey(b.macPlaces(true), b.cfg.SSHKey))
		}
		return nil
	})
	if !a.checkStep("secrets", "BROKEN", func(b *app) error { return b.checkSecrets(p) }) {
		secretsOK = false
	}
	if isRegular(p+"/compose.yaml") || a.own.CheckComposeName != "" {
		a.checkStep("compose", "BROKEN", func(b *app) error {
			if !hasBuildSection(p + "/" + conf.Or(b.own.CheckComposeName, "compose.yaml")) {
				return out.RefusedErr("compose.yaml has no build section, so image/Dockerfile would never be used")
			}
			return nil
		})
		if egressOK && secretsOK {
			return a.checkComposeModel(p, name, anyway)
		}
		checkRec("compose", "skip", "-", "the compose model was not checked: the rendered file depends on egress.allow and the secrets above", "")
	}
	return nil
}

// checkSecrets is the secrets step: what up would refuse in the secrets
// store, stray plaintext files, and bindings. Works while the vault is locked.
func (a *app) checkSecrets(p string) error {
	name := basenameOf(p)
	hasVault, err := a.vaultExists()
	if err != nil {
		return a.stmt(err)
	}
	if a.usesExternalSecretsFile() {
		sf := a.cfg.SecretsFile
		if err := a.stmt(validate.SecretsFile(sf)); err != nil {
			return err
		}
		if !isRegular(sf) {
			return out.RefusedErr("secrets file not found: " + sf)
		}
		if err := a.stmt(secrets.EnvOK(p, sf)); err != nil {
			return err
		}
		if isSymlink(vault.WorkspaceStorePath(p)) {
			return out.RefusedErr(vault.WorkspaceStorePath(p) + " is a symlink; refusing to read through it")
		}
		for _, pf := range []struct{ path, msg string }{
			{p + "/.password", " is a symlink; refusing to read or write through it"},
			{p + "/.egress-ca.pem", " is a symlink. It holds the workspace CA's private key, so it must be the file itself."},
		} {
			if isSymlink(pf.path) {
				return out.RefusedErr(pf.path + pf.msg)
			}
			if hasVault && exists(pf.path) {
				return a.refuseStrayPlaintext(p, name)
			}
		}
		if a.cfg.Egress == "open" && !isRegular(secrets.BindingsFile(p)) {
			return nil
		}
		_, err := secrets.ProxySecrets(p, a.secretsSettings())
		return a.stmt(err)
	}
	if hasVault {
		if err := a.stmt(a.refuseStrayPlaintext(p, name)); err != nil {
			return err
		}
		if isSymlink(vault.WorkspaceStorePath(p)) {
			return out.RefusedErr(vault.WorkspaceStorePath(p) + " is a symlink; refusing to read through it")
		}
		if err := a.stmt(a.workspaceVaultEnvOK(p, name)); err != nil {
			return err
		}
		if a.cfg.Egress == "open" && !isRegular(secrets.BindingsFile(p)) {
			return nil
		}
		_, err := a.workspaceProxySecrets(p, name, nil)
		return a.stmt(err)
	}
	// Pre-migration workspace (no vault initialized yet).
	sf := a.secretsFileFor(p)
	if exists(sf) || isSymlink(sf) {
		if err := a.stmt(validate.SecretsFile(sf)); err != nil {
			return err
		}
		if !isRegular(sf) {
			return out.RefusedErr("secrets file not found: " + sf)
		}
		if err := a.stmt(secrets.EnvOK(p, a.cfg.SecretsFile)); err != nil {
			return err
		}
	}
	if a.cfg.Egress == "open" && !isRegular(secrets.BindingsFile(p)) {
		return nil
	}
	_, err = secrets.ProxySecrets(p, a.secretsSettings())
	return a.stmt(err)
}

// checkEgressLines is each line of egress.allow, and each
// `# vscbox-egress:` host in the Dockerfile, that up would refuse — one record
// each, against its line, so the console can mark it where it is. False if
// any would be.
func (a *app) checkEgressLines(p string) bool {
	f := conf.Or(a.own.CheckEgressFile, p+"/egress.allow")
	df := conf.Or(a.own.CheckDockerfile, p+"/image/Dockerfile")
	ok := true
	if a.cfg.Egress == "open" {
		return true
	}
	if isRegular(f) && !isSymlink(f) {
		for _, v := range egress.ScanFile(f, a.cfg.EgressAllowPrivate) {
			switch v.State {
			case "bad":
				checkRec("egress", "BROKEN", "-", "egress.allow: '"+v.Entry+"' — "+v.Why, strconv.Itoa(v.Line))
				ok = false
			case "off":
				// A private IP the global exemption no longer covers: up
				// leaves it out rather than refusing (egress.entryState), so
				// check warns rather than failing, against its line.
				checkRec("egress", "warn", "-", "egress.allow: '"+v.Entry+"' is left out — "+v.Why, strconv.Itoa(v.Line))
			}
		}
	}
	if isRegular(df) && !isSymlink(df) {
		data, err := os.ReadFile(df)
		if err != nil {
			sayFileErr("read", df, err)
		} else if bytes.IndexByte(data, 0) >= 0 {
			checkRec("egress", "BROKEN", "-", "Dockerfile contains a NUL byte", "-")
			ok = false
			data = nil
		}
		for _, s := range egress.StanzaLines(data) {
			if _, why, good := egress.Entry(s.Host); !good {
				// A stanza that is off contributes nothing, so up would not
				// refuse it yet; it would the moment the stanza is switched on.
				if s.On {
					checkRec("egress", "BROKEN", "-", "Dockerfile: vscbox-egress '"+s.Host+"' — "+why, strconv.Itoa(s.Line))
					ok = false
				} else {
					checkRec("egress", "warn", "-", "Dockerfile: vscbox-egress '"+s.Host+"' — "+why+" (its stanza is off)", strconv.Itoa(s.Line))
				}
			}
		}
	}
	return ok
}

// checkDone is a refusal if anything up would refuse was found.
func (a *app) checkDone() error {
	if checkWorst.leak || checkWorst.broken {
		if !out.Porcelain {
			out.Say("")
		}
		return out.RefusedErr("vscbox up would refuse " + a.own.CheckName + ": each LEAK or BROKEN line above says why.")
	}
	if !out.Porcelain {
		out.Say("")
		out.Ok("vscbox up would not refuse " + a.own.CheckName)
	}
	return nil
}

// checkCompose records the compose report's findings, in the order found,
// and then, if it failed, a BROKEN record with the reason: a check that did
// not run is never read as clean. It is whether the check ran.
func checkCompose(fs []finding, err error) bool {
	for _, f := range fs {
		checkRec("compose", f.State, f.Svc, f.Text, "")
	}
	if err != nil {
		checkRec("compose", "BROKEN", "-", out.AsExit(err).Reason, "")
		return false
	}
	return true
}

// checkComposeModel is the compose model, as `up`
// checks it — the override rendered from the config, then the same report
// composeCheck and networkCheck read. The override goes to a temporary file
// in place of compose.override.yaml, and nothing else of up's is written: no
// .env, no password, no CA. A stale check file it cannot remove is said,
// and ends it unless anyway (checkAll's).
func (a *app) checkComposeModel(p, name string, anyway bool) error {
	pid := strconv.Itoa(os.Getpid())
	ovr := p + "/.vscbox-check." + pid + ".override.yaml"
	envf := p + "/.vscbox-check." + pid + ".env"
	if err := removeFiles(ovr, envf); err != nil && !anyway {
		return exitOf(err)
	}
	out.OnExit(func() { removeFiles(ovr, envf) })
	a = a.copy()
	a.own.ComposeOverrideName = basename(ovr)
	a.own.CheckOnly = true
	a.own.ComposeInvariants = true
	a.own.ComposeEnvName = basename(envf)
	if !a.checkStep("compose", "BROKEN", func(b *app) error { return b.stmt(b.renderEnv(p, name)) }) {
		return nil
	}
	if !a.checkStep("compose", "BROKEN", func(b *app) error { return b.stmt(b.renderOverride(p, true)) }) {
		return nil
	}
	// Without the docker CLI there is nothing to judge with: one record says
	// so, and the network is not judged either.
	if _, ok := a.lookPath("docker"); !ok {
		checkRec("compose", "BROKEN", "-", "docker CLI not found. Run: vscbox doctor", "")
		return nil
	}
	// The findings, not the report's text read back: a diagnostic said while
	// the check runs goes to stderr, as in every other command, and cannot
	// be read as a record.
	if !checkCompose(a.composeReport(p)) || a.cfg.Egress == "open" {
		return nil
	}
	// The network report.
	for _, f := range a.networkReport(p) {
		checkRec("network", f.State, f.Svc, f.Text, "")
	}
	return nil
}
