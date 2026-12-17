package cli

import (
	"bytes"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/secrets"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/validate"
	"github.com/cbegin/vscbox/internal/vault"
)

// `.secrets` is the one place vscbox will write a credential, and only
// through the commands below: the value is read with echo off, the file is
// created 0600, and nothing is ever printed back.

var credentialAliases = strings.Join(secrets.Aliases, " ")

// stdinTerminal is whether stdin is a terminal (overridable in unit tests).
var stdinTerminal = func() bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&t)))
	return e == 0
}

// readLine is stdin up to its first newline, or to the end, read a byte at a
// time so nothing after the line is taken (the rest stays for whoever reads
// next). The line is kept only up to its first NUL byte, and read on to the
// newline all the same: dropping NULs instead stored "0" for "\x000", where
// the empty value is refused.
func readLine() string {
	var b []byte
	one := make([]byte, 1)
	cut := false
	for {
		n, err := os.Stdin.Read(one)
		if n == 0 || err != nil {
			break
		}
		if one[0] == '\n' {
			break
		}
		if one[0] == 0 {
			cut = true
		} else if !cut {
			b = append(b, one[0])
		}
	}
	return string(b)
}

var (
	termRestoreMu sync.Mutex
	termRestoreFn func()
)

func restoreTerm() {
	termRestoreMu.Lock()
	fn := termRestoreFn
	termRestoreFn = nil
	termRestoreMu.Unlock()
	if fn != nil {
		fn()
	}
}

// readHidden is a line read with the terminal's echo off.
// An exit hook restores the saved Termios if a trapped signal (SIGINT,
// SIGTERM) arrives while waiting for input, since dieOf kills the process
// before deferred calls run.
func readHidden() string {
	fd := os.Stdin.Fd()
	var t syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&t))); e != 0 {
		return readLine()
	}
	quiet := t
	// ECHO, ECHOK and ECHONL off, set and put back with TCSADRAIN
	// (TIOCSETAW), so typed-ahead input is not lost.
	quiet.Lflag &^= syscall.ECHO | syscall.ECHOK | syscall.ECHONL
	termRestoreMu.Lock()
	termRestoreFn = func() {
		syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCSETAW), uintptr(unsafe.Pointer(&t)))
	}
	termRestoreMu.Unlock()
	out.OnExit(restoreTerm)
	syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TIOCSETAW), uintptr(unsafe.Pointer(&quiet)))
	defer restoreTerm()
	return readLine()
}

func cSpace(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }

// secretReadValue is the value, from the terminal with
// echo off or the first line of a pipe, surrounding white space trimmed (a
// pasted token often arrives with some).
func secretReadValue(key string) (string, error) {
	v := ""
	if stdinTerminal() {
		io.WriteString(out.Stderr, "Paste the value for "+key+" (input is hidden): ")
		v = readHidden()
		io.WriteString(out.Stderr, "\n")
	} else {
		v = readLine()
	}
	i, j := 0, len(v)
	for i < j && cSpace(v[i]) {
		i++
	}
	for j > i && cSpace(v[j-1]) {
		j--
	}
	v = v[i:j]
	if v == "" {
		return "", out.RefusedErr("empty value — nothing written")
	}
	return v, nil
}

// keysHas says whether the secrets file f sets key, a variable name; the
// refusal of the file is the error.
func keysHas(f, key string) (bool, error) {
	ks, err := secrets.Keys(f)
	if err != nil {
		return false, err
	}
	for _, k := range ks {
		if k == key {
			return true, nil
		}
	}
	return false, nil
}

// secretBinding returns key's binding in secrets.bindings, whether it is
// bound, and Bindings' refusal, if there was one.
func secretBinding(p, key string) (secrets.Binding, bool, error) {
	bs, err := secrets.Bindings(p)
	for _, b := range bs {
		if b.Key == key {
			return b, true, err
		}
	}
	return secrets.Binding{}, false, err
}

// secretWrite upserts KEY in the secrets file (an empty
// value removes it), by a new file renamed over the old.
func (a *app) secretWrite(f, key, val string) error {
	tmp := f + ".tmp." + itoa(os.Getpid())
	// Checked here as well as by the callers: this reads the old file into
	// the new one, and through a symlink that would copy another file's
	// contents.
	if err := a.stmt(validate.SecretsFile(f)); err != nil {
		return err
	}
	if err := assertNoNul(f); err != nil {
		return err
	}
	if !isSymlink(tmp) && isDirectory(tmp) {
		return out.RefusedErr(tmp + " is a directory, where vscbox writes the new " + paths.Basename(f) + ". Remove it, then run this again.")
	}
	var b strings.Builder
	if isRegular(f) {
		// Every line that does not set key; the file has no NUL
		// (assertNoNul).
		b.WriteString(linesWithout(f, func(l string) bool { return strings.HasPrefix(l, key+"=") }))
	}
	if val != "" {
		b.WriteString(key + "=" + val + "\n")
	}
	if err := a.stmt(writeNew(tmp, strings.NewReader(b.String()))); err != nil {
		return err
	}
	return a.rename(tmp, f)
}

// assertNoNul refuses to rewrite a file containing a NUL byte or one that
// cannot be read completely, so malformed input is rejected rather than
// silently corrupted.
func assertNoNul(f string) error {
	if !isRegular(f) {
		return nil
	}
	if !secrets.Readable(f) {
		return out.RefusedErr(f + " cannot be read (check its owner and mode), so vscbox cannot rewrite it")
	}
	// A file that cannot be opened is its diagnostic, and refused; so is a
	// read that fails part-way.
	nul := true
	if in, err := os.Open(f); err != nil {
		sayFileErr("read", f, err)
	} else {
		data, err := io.ReadAll(in)
		in.Close()
		nul = err != nil || bytes.IndexByte(data, 0) >= 0
	}
	if nul {
		return out.RefusedErr(f + " contains a NUL byte, so vscbox cannot rewrite it without losing lines.\n" +
			"     Remove it by hand, then run this again.")
	}
	return nil
}

// bindingsWritable is what bindingSet and bindingUnset
// need before they write anything — the file itself, a regular file or none,
// readable, with no NUL in it, and nothing at its temporary name that
// writeNew cannot remove (a directory there made the write fail after
// .secrets had been written).
func bindingsWritable(p string) error {
	f := secrets.BindingsFile(p)
	if isSymlink(f) {
		return out.RefusedErr(f + " is a symlink; refusing to write through it")
	}
	if exists(f) && !isRegular(f) {
		return out.RefusedErr(f + " is not a regular file")
	}
	if err := assertNoNul(f); err != nil {
		return err
	}
	if !isSymlink(f+".new") && isDirectory(f+".new") {
		return out.RefusedErr(f + ".new is a directory, where vscbox writes the new " + paths.Basename(f) + ". Remove it, then run this again.")
	}
	return nil
}

// bindingUnset is secrets.bindings without KEY's line,
// rewritten whole, never through a symlink.
func (a *app) bindingUnset(p, key string) error {
	f := secrets.BindingsFile(p)
	if err := bindingsWritable(p); err != nil {
		return err
	}
	if !isRegular(f) {
		return nil
	}
	b := linesWithout(f, bindingLineOf(key))
	if err := a.stmt(writeNew(f+".new", strings.NewReader(b))); err != nil {
		return err
	}
	return a.rename(f+".new", f)
}

// bindingSet is KEY bound to domains and a header, the whole new
// file written in one pass, one write and one mv. Unsetting first and then
// appending was two renames with the KEY in neither version between them, so
// a failure there could leave a proxy secret unbound.
func (a *app) bindingSet(p, key, doms, hdr string) error {
	f := secrets.BindingsFile(p)
	if err := bindingsWritable(p); err != nil {
		return err
	}
	var b strings.Builder
	if isRegular(f) {
		b.WriteString(linesWithout(f, bindingLineOf(key)))
	} else {
		b.WriteString("# Credentials the egress proxy injects, one per line: KEY domain[,domain] [header]\n" +
			"# Written by `vscbox secret`. The box sees a placeholder for each KEY;\n" +
			"# the proxy puts the real value (from .vault) into <header> (default: authorization)\n" +
			"# for these hosts only, over HTTPS. A KEY not listed here reaches the box as its real\n" +
			"# value (env mode).\n")
	}
	b.WriteString(key + " " + doms + " " + hdr + "\n")
	if err := a.stmt(writeNew(f+".new", strings.NewReader(b.String()))); err != nil {
		return err
	}
	return a.rename(f+".new", f)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// aliasGuidance is where the credential comes from and what
// it is worth, said before its value is asked for.
func (a *app) aliasGuidance(alias, name string) {
	b, r := out.CBld, out.CReset
	switch alias {
	case "claude":
		out.Say("  1. On your Mac, run:  " + b + "claude setup-token" + r)
		out.Say("     Approve in the browser. The token prints once and is saved nowhere.")
		out.Say("")
		out.Say("It spends your " + b + "subscription's" + r + " inference and nothing else: the scope is")
		out.Say("user:inference, narrower than an interactive login, which also carries file-upload,")
		out.Say("profile and session scopes. It lasts a year and is revocable in seconds at")
		out.Say(b + "claude.ai > Settings > Claude Code" + r + ". Revoke it the moment a workspace looks")
		out.Say("wrong, then run this again.")
		if _, ok := a.lookPath("claude"); stdinTerminal() && !ok {
			out.Warn("no 'claude' on this Mac's PATH — mint the token on any machine where you are signed in.")
		}
	case "claude-api":
		out.Say("  1. Create a key at  " + b + "console.anthropic.com > API keys" + r)
		out.Say("")
		out.Say("This is " + b + "pay-per-use" + r + " Console billing, not your subscription, with a spend cap and")
		out.Say("a revoke button in the Console. Claude Code prefers it over a subscription token when")
		out.Say("both are set, so store only the one you mean to spend. OpenCode and Aider read it too;")
		out.Say("a subscription token is for Claude Code only.")
	case "github":
		out.Say("  1. Create a token at  " + b + "github.com/settings/tokens" + r)
		out.Say("")
		out.Say("Prefer a " + b + "fine-grained" + r + " token scoped to the repositories this box needs, over a")
		out.Say("classic one carrying your whole account. It covers the API and git over HTTPS; git")
		out.Say("over SSH uses the box's own key instead (vscbox pubkey " + name + ").")
	case "openai":
		out.Say("  1. Create a key at  " + b + "platform.openai.com > API keys" + r)
		out.Say("")
		out.Say("Pay-per-use API billing. A " + b + "project" + r + " key with a budget limits what a box can spend.")
		out.Say("OpenCode, Codex and Aider read it.")
	case "openrouter":
		out.Say("  1. Create a key at  " + b + "openrouter.ai > Keys" + r)
		out.Say("")
		out.Say("One key for many providers' models, billed from your OpenRouter credits. Give the key")
		out.Say("a " + b + "credit limit" + r + " so a box cannot spend more than you meant.")
	case "gemini":
		out.Say("  1. Create a key at  " + b + "aistudio.google.com > Get API key" + r)
		out.Say("")
		out.Say("A Gemini API key, sent in the x-goog-api-key header. OpenCode, Antigravity CLI and Aider read it.")
	case "opencode":
		out.Say("  1. Create a key at  " + b + "opencode.ai/zen" + r)
		out.Say("")
		out.Say("OpenCode Zen, OpenCode's own pay-per-use gateway to many models.")
	case "xai":
		out.Say("  1. Create a key at  " + b + "console.x.ai > API keys" + r)
		out.Say("")
		out.Say("An xAI API key for Grok models, pay-per-use API billing. Grok CLI, OpenCode and Aider read it.")
	}
}

// aliasValueCheck is a value of obviously the wrong kind
// is refused, naming the alias it belongs to; a merely unfamiliar one is
// warned about.
func aliasValueCheck(alias, name, v string) error {
	has := func(p string) bool { return strings.HasPrefix(v, p) }
	refuse := func(msg string) error { return out.RefusedErr(msg) }
	switch alias {
	case "claude":
		switch {
		case has("sk-ant-oat"):
		case has("sk-ant-api"):
			return refuse("that is a Console API key, not a 'claude setup-token' token.\n     They are billed differently. Store it as:  vscbox secret " + name + " claude-api")
		default:
			out.Warn("that does not look like a 'claude setup-token' token (expected sk-ant-oat...). Storing it anyway.")
		}
	case "claude-api":
		switch {
		case has("sk-ant-api"):
		case has("sk-ant-oat"):
			return refuse("that is a 'claude setup-token' token, not a Console API key.\n     They are billed differently. Store it as:  vscbox secret " + name + " claude")
		default:
			out.Warn("that does not look like a Console API key (expected sk-ant-api...). Storing it anyway.")
		}
	case "github":
		switch {
		case has("ghp_"), has("github_pat_"), has("gho_"), has("ghu_"), has("ghs_"):
		default:
			out.Warn("that does not look like a GitHub token (expected ghp_... or github_pat_...). Storing it anyway.")
		}
	case "openai":
		switch {
		case has("sk-ant-oat"):
			return refuse("that is a 'claude setup-token' token, not an OpenAI key. Store it as:  vscbox secret " + name + " claude")
		case has("sk-ant-"):
			return refuse("that is an Anthropic Console key, not an OpenAI one. Store it as:  vscbox secret " + name + " claude-api")
		case has("sk-or-"):
			return refuse("that is an OpenRouter key, not an OpenAI one. Store it as:  vscbox secret " + name + " openrouter")
		case has("xai-"):
			return refuse("that is an xAI API key, not an OpenAI one. Store it as:  vscbox secret " + name + " xai")
		case has("sk-"):
		default:
			out.Warn("that does not look like an OpenAI key (expected sk-...). Storing it anyway.")
		}
	case "openrouter":
		switch {
		case has("sk-or-"):
		case has("sk-ant-oat"):
			return refuse("that is a 'claude setup-token' token, not an OpenRouter key. Store it as:  vscbox secret " + name + " claude")
		case has("sk-ant-"):
			return refuse("that is an Anthropic Console key, not an OpenRouter one. Store it as:  vscbox secret " + name + " claude-api")
		case has("sk-proj-"), has("sk-svcacct-"), has("sk-admin-"):
			return refuse("that is an OpenAI key, not an OpenRouter one. Store it as:  vscbox secret " + name + " openai")
		case has("xai-"):
			return refuse("that is an xAI API key, not an OpenRouter one. Store it as:  vscbox secret " + name + " xai")
		default:
			out.Warn("that does not look like an OpenRouter key (expected sk-or-...). Storing it anyway.")
		}
	case "gemini":
		if !has("AIza") {
			out.Warn("that does not look like a Gemini API key (expected AIza...). Storing it anyway.")
		}
	case "xai":
		switch {
		case has("xai-"):
		case has("sk-ant-oat"):
			return refuse("that is a 'claude setup-token' token, not an xAI key. Store it as:  vscbox secret " + name + " claude")
		case has("sk-ant-"):
			return refuse("that is an Anthropic Console key, not an xAI one. Store it as:  vscbox secret " + name + " claude-api")
		case has("sk-or-"):
			return refuse("that is an OpenRouter key, not an xAI one. Store it as:  vscbox secret " + name + " openrouter")
		case has("sk-proj-"), has("sk-svcacct-"), has("sk-admin-"):
			return refuse("that is an OpenAI key, not an xAI one. Store it as:  vscbox secret " + name + " openai")
		default:
			out.Warn("that does not look like an xAI API key (expected xai-...). Storing it anyway.")
		}
	}
	return nil
}

// aliasReaders is the stanzas whose agent reads this alias's
// key, the one to suggest first.
func aliasReaders(alias string) ([]string, bool) {
	switch alias {
	case "claude":
		return []string{"claude-code"}, true
	case "claude-api":
		return []string{"claude-code", "opencode", "aider"}, true
	case "openai":
		return []string{"opencode", "codex", "codex-gemini", "aider"}, true
	case "gemini":
		return []string{"opencode", "antigravity", "codex-gemini", "aider"}, true
	case "openrouter":
		return []string{"opencode", "aider"}, true
	case "opencode":
		return []string{"opencode"}, true
	case "xai":
		return []string{"grok", "opencode", "aider"}, true
	}
	return nil, false
}

// dockerfileList returns the stanzas of df, or none when df is missing or
// unreadable. Used only for optional client-stanza hints after `add` and
// `secret`, so a missing Dockerfile never causes either command to fail.
func dockerfileList(df string) []Stanza {
	data, err := os.ReadFile(df)
	if err != nil {
		return nil
	}
	return StanzaList(data)
}

// aliasImageHint is a hint that a credential is only useful if the
// tool that reads it is in the image, and the stanzas that install one ship
// commented out.
func (a *app) aliasImageHint(alias, p, name string) error {
	df := p + "/image/Dockerfile"
	lib := a.env.VscboxLib
	if alias == "github" {
		st := stanzaState(dockerfileList(df), "github-cli")
		if st == "on" {
			return nil
		}
		out.Say("")
		out.Say("git over HTTPS uses this token as it is. " + out.CBld + "gh" + out.CReset + ", the GitHub CLI, is not in the image:")
		if st != "" {
			out.Say("       vscbox stanza " + name + " on github-cli   then   vscbox up " + name)
		} else {
			out.Say("       this Dockerfile predates its stanza. Copy the github-cli stanza from")
			out.Say("       " + lib + "/templates/Dockerfile into " + p + "/image/Dockerfile, then vscbox up " + name)
		}
		return nil
	}
	readers, ok := aliasReaders(alias)
	if !ok {
		return nil
	}
	list := dockerfileList(df)
	for _, s := range readers {
		if stanzaState(list, s) == "on" {
			return nil
		}
	}
	if slices.Contains(readers, "claude-code") {
		// A RUN line installing @anthropic-ai/claude-code.
		if data, err := os.ReadFile(df); err == nil {
			for _, l := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(l, "RUN ") && strings.Contains(l[4:], "@anthropic-ai/claude-code") {
					return nil
				}
			}
		}
	}
	first := readers[0]
	out.Say("")
	out.Warn("no agent that reads this key is on in " + p + "/image/Dockerfile yet (any of: " + strings.Join(readers, " ") + ").")
	if _, found := firstStanza(list, first); found {
		out.Say("       Turn one on:  vscbox stanza " + name + " on " + first + "   then   vscbox up " + name)
	} else {
		out.Say("       This Dockerfile predates the " + first + " stanza. Copy it from")
		out.Say("       " + lib + "/templates/Dockerfile into " + p + "/image/Dockerfile, then vscbox up " + name)
	}
	return nil
}

// validSecretKey is a variable name starting with an
// uppercase letter or an underscore, so it cannot be an alias.
func validSecretKey(k string) bool {
	return validate.ValidVarName(k) && (k[0] >= 'A' && k[0] <= 'Z' || k[0] == '_')
}

// cmdSecret runs vscbox secret <name> [KEY] [--unset | --env |
// --proxy [--domains a,b] [--header H]], or vscbox secret copy <from> <to>
// [KEY...]. Nothing here reaches the runtime.
func (a *app) cmdSecret(args []string) error {
	usage := "usage: vscbox secret <name> [KEY] [--unset | --env | --proxy [--domains host,host] [--header name]]\n       vscbox secret copy <from> <to> [KEY...]"
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr(usage)
	}
	if name == "copy" {
		return a.cmdSecretCopy(args[1:])
	}
	args = args[1:]
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	ext := a.usesExternalSecretsFile()
	f := a.secretsFileFor(p)
	if ext {
		if err := a.stmt(validate.SecretsFile(f)); err != nil {
			return err
		}
	} else {
		if isSymlink(p + "/.secrets") {
			return out.RefusedErr(p + "/.secrets is a symlink. A secrets file must be the file itself")
		}
		if isSymlink(vault.WorkspaceStorePath(p)) {
			return out.RefusedErr(vault.WorkspaceStorePath(p) + " is a symlink; refusing to read through it")
		}
	}
	key, unset, mode, doms, hdr := "", false, "", "", ""
	secretValue := ""
	for len(args) > 0 {
		arg := args[0]
		switch {
		case arg == "--unset" || arg == "--remove":
			unset = true
		case arg == "--env":
			mode = "env"
		case arg == "--proxy":
			mode = "proxy"
		case arg == "--domains":
			if len(args) < 2 {
				return out.UsageErr(usage)
			}
			doms, mode = args[1], "proxy"
			args = args[1:]
		case arg == "--header":
			if len(args) < 2 {
				return out.UsageErr(usage)
			}
			hdr, mode = args[1], "proxy"
			args = args[1:]
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
		default:
			if key != "" {
				return out.UsageErr("one KEY at a time (got '" + key + "' and '" + arg + "')")
			}
			key = arg
		}
		args = args[1:]
	}

	if key == "" {
		if unset || mode != "" {
			return out.UsageErr(usage)
		}
		// Read once out here, so a refusal ends the command: below, a
		// refusal reading the bindings would only leave a binding out.
		_, err = secrets.Bindings(p)
		if err := a.stmt(err); err != nil {
			return err
		}
		return a.secretList(p, name, f, ext)
	}

	// Everything below writes .vault (or external VSCBOX_SECRETS_FILE) or
	// secrets.bindings. Both are judged before either is written; and the
	// writes are ordered so that a failure between them fails closed: a proxy
	// binding goes in before its value, an env switch unbinds before the value
	// is written, and --unset removes the value before the binding (a binding
	// with no value injects nothing).
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	if ext {
		if err := assertNoNul(f); err != nil {
			return err
		}
	}
	if err := bindingsWritable(p); err != nil {
		return err
	}
	// An alias resolves to its KEY here and nowhere else: everything below
	// works on the real name, which is what ends up in the store.
	alias := ""
	if want, ok := secrets.CredentialAlias(key); ok {
		alias, key = key, want
	} else if !validSecretKey(key) {
		return out.RefusedErr("'" + key + "' is not a credential vscbox knows, and an environment variable name starts\n" +
			"     with an uppercase letter or underscore.\n" +
			"     Known: " + credentialAliases + "\n" +
			"     Or name the variable itself, for example NPM_TOKEN.")
	}

	// Vault-backed workspace secrets (the default whenever VSCBOX_SECRETS_FILE
	// is not set globally or in the environment).
	if !ext {
		if hasVault, err := a.vaultExists(); err != nil {
			return err
		} else if hasVault {
			if err := a.refuseStrayPlaintext(p, name); err != nil {
				return err
			}
		}
		if unset {
			if mode != "" {
				return out.UsageErr(usage)
			}
			pub, err := a.vaultPublicKey()
			if err != nil {
				return err
			}
			sf, err := a.loadWorkspaceStore(p, name, pub.VaultID())
			if err != nil {
				return err
			}
			has := false
			if sf != nil {
				_, has = sf.Get(vault.KindSecret, key)
			}
			if !has {
				if _, bound, _ := secretBinding(p, key); !bound {
					return out.NotFoundErr(key + " is not set in " + name)
				}
			}
			if has {
				sf.Delete(vault.KindSecret, key)
				if err := vault.SaveStore(vault.WorkspaceStorePath(p), sf); err != nil {
					return out.FailErr("could not save " + vault.WorkspaceStorePath(p) + ": " + err.Error())
				}
			}
			if err := a.bindingUnset(p, key); err != nil {
				return err
			}
			out.Ok("removed " + key + " from " + name)
			out.Say("Apply it with:  " + out.CBld + "vscbox up " + name + out.CReset)
			return nil
		}

		if secrets.IsReservedEditorVar(key) {
			return out.RefusedErr(key + " is set by vscbox itself in the editor's environment and cannot be used as a secret")
		}
		pub, err := a.vaultPublicKey()
		if err != nil {
			return err
		}
		sf, err := a.ensureWorkspaceStore(p, name, pub)
		if err != nil {
			return err
		}
		existingRec, have := sf.Get(vault.KindSecret, key)
		cur, bound, err := secretBinding(p, key)
		if err != nil {
			return err
		}
		proxyOK := existingRec.ProxyOK
		// A mode on its own switches a secret that already has a value (locked,
		// using stored ProxyOK metadata); anything else asks for the value.
		if mode == "" || !have {
			if alias != "" {
				if have {
					out.Say(out.CBld + name + out.CReset + " already has " + key + ". Pasting a new one replaces it.")
				}
				out.Say("")
				a.aliasGuidance(alias, name)
				out.Say("")
				out.Say("  2. Paste it below. Input is hidden; nothing is echoed or logged.")
				out.Say("")
			}
			if secretValue, err = secretReadValue(key); err != nil {
				return err
			}
			if alias != "" {
				if err := aliasValueCheck(alias, name, secretValue); err != nil {
					return err
				}
			}
			proxyOK = secrets.ProxyValueOK(secretValue)
			if mode == "" {
				_, known := secrets.BuiltinBinding(key)
				if bound || !have && known {
					mode = "proxy"
				} else {
					mode = "env"
				}
			}
		}
		if mode == "proxy" {
			var verr error
			doms, hdr, verr = validateProxyBinding(key, doms, hdr, cur, proxyOK)
			if verr != nil {
				return verr
			}
		}
		if mode == "proxy" {
			err = a.bindingSet(p, key, doms, hdr)
		} else {
			err = a.bindingUnset(p, key)
		}
		if err != nil {
			return err
		}
		if secretValue != "" {
			rec, err := sealSecretRecord(pub, name, key, secretValue)
			if err != nil {
				return out.FailErr("could not seal " + key + ": " + err.Error())
			}
			sf.Set(rec)
			if err := vault.SaveStore(vault.WorkspaceStorePath(p), sf); err != nil {
				return out.FailErr("could not save " + vault.WorkspaceStorePath(p) + ": " + err.Error())
			}
			secretValue = ""
		}
		return a.secretDone(p, name, key, mode, doms, hdr, alias)
	}

	// External VSCBOX_SECRETS_FILE path.
	if unset {
		if mode != "" {
			return out.UsageErr(usage)
		}
		has := false
		if isRegular(f) {
			if has, err = keysHas(f, key); err != nil {
				return err
			}
		}
		if !has {
			if _, bound, _ := secretBinding(p, key); !bound {
				return out.NotFoundErr(key + " is not set in " + f)
			}
		}
		if isRegular(f) {
			if err := a.secretWrite(f, key, ""); err != nil {
				return err
			}
		}
		if err := a.bindingUnset(p, key); err != nil {
			return err
		}
		out.Ok("removed " + key + " from " + name)
		out.Say("Apply it with:  " + out.CBld + "vscbox up " + name + out.CReset)
		return nil
	}

	if secrets.IsReservedEditorVar(key) {
		return out.RefusedErr(key + " is set by vscbox itself in the editor's environment and cannot be used as a secret")
	}

	have := false
	if isRegular(f) {
		if have, err = keysHas(f, key); err != nil {
			return err
		}
	}
	cur, bound, err := secretBinding(p, key)
	if err != nil {
		return err
	}
	val := ""
	if mode == "" || !have {
		if alias != "" {
			if isRegular(f) {
				if again, err := keysHas(f, key); err != nil {
					return err
				} else if again {
					out.Say(out.CBld + name + out.CReset + " already has " + key + ". Pasting a new one replaces it.")
				}
			}
			out.Say("")
			a.aliasGuidance(alias, name)
			out.Say("")
			out.Say("  2. Paste it below. Input is hidden; nothing is echoed or logged.")
			out.Say("")
		}
		if secretValue, err = secretReadValue(key); err != nil {
			return err
		}
		val = secretValue
		if alias != "" {
			if err := aliasValueCheck(alias, name, val); err != nil {
				return err
			}
		}
		if mode == "" {
			_, known := secrets.BuiltinBinding(key)
			if bound || !have && known {
				mode = "proxy"
			} else {
				mode = "env"
			}
		}
	} else {
		if val, err = secrets.Value(f, key); err != nil {
			return err
		}
	}
	if mode == "proxy" {
		var verr error
		doms, hdr, verr = validateProxyBinding(key, doms, hdr, cur, secrets.ProxyValueOK(val))
		if verr != nil {
			return verr
		}
	}
	if mode == "proxy" {
		err = a.bindingSet(p, key, doms, hdr)
	} else {
		err = a.bindingUnset(p, key)
	}
	if err != nil {
		return err
	}
	if secretValue != "" {
		if err := a.secretWrite(f, key, secretValue); err != nil {
			return err
		}
		secretValue = ""
	}
	val = ""
	return a.secretDone(p, name, key, mode, doms, hdr, alias)
}

func validateProxyBinding(key, doms, hdr string, cur secrets.Binding, proxyOK bool) (string, string, error) {
	want, _ := secrets.BuiltinBinding(key)
	if doms == "" {
		doms = cur.Domains
	}
	if doms == "" {
		doms = want.Domains
	}
	if hdr == "" {
		hdr = cur.Header
	}
	if hdr == "" {
		hdr = want.Header
	}
	if hdr == "" {
		hdr = "authorization"
	}
	if doms == "" {
		return "", "", out.UsageErr(key + " is not one vscbox knows, so say where it is sent: --domains host[,host]")
	}
	hdr = tool.Trimmed(lowerC(hdr))
	for i := 0; i < len(hdr); i++ {
		if c := hdr[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return "", "", out.RefusedErr("'" + hdr + "' is not a header name")
		}
	}
	o := ""
	for _, d := range strings.Fields(strings.ReplaceAll(doms, ",", " ")) {
		e, why, ok := egress.Entry(d)
		if !ok {
			return "", "", out.RefusedErr("'" + d + "': " + why)
		}
		if strings.ContainsAny(e, "*:") {
			return "", "", out.RefusedErr("'" + d + "': a credential is bound to exact host names on port 443: no wildcards, no port")
		}
		if o != "" {
			o += ","
		}
		o += e
	}
	if o == "" {
		return "", "", out.RefusedErr("no domains given — pass one or more host names with --domains host[,host]")
	}
	doms = o
	if !proxyOK {
		return "", "", out.RefusedErr(key + "'s value cannot be injected by the proxy: it must be at least 20 printable\n" +
			"     characters with no spaces. Store it with --env instead (its real value is then in the box).")
	}
	return doms, hdr, nil
}

func (a *app) secretDone(p, name, key, mode, doms, hdr, alias string) error {
	if mode == "proxy" {
		out.Ok(key + ": proxy — the box gets a placeholder; the real value is added in " + hdr + " for " + doms)
		for _, d := range strings.Fields(strings.ReplaceAll(doms, ",", " ")) {
			allow, _ := egress.AllowList(p, a.egressSettings())
			if !secrets.Allows(d, "443", allow) {
				out.Warn(d + " is not in egress.allow, so vscbox up will refuse this until: vscbox allow " + name + " " + d)
			}
		}
	} else {
		out.Ok(key + ": env — its real value is passed into the box")
	}
	if alias != "" {
		if err := a.aliasImageHint(alias, p, name); err != nil {
			return err
		}
	}
	out.Say("Apply it with:  " + out.CBld + "vscbox up " + name + out.CReset + "   " + out.CDim + "(restart alone does not reload secrets)" + out.CReset)
	return nil
}

// cmdSecretCopy runs vscbox secret copy <from> <to> [KEY...]: decrypts the
// chosen (or all) secrets from <from>'s vault and re-seals them under <to>'s
// workspace-bound AAD, copying their secrets.bindings entries too. Plaintext
// is never printed or placed on the clipboard.
func (a *app) cmdSecretCopy(args []string) error {
	usage := "usage: vscbox secret copy <from> <to> [KEY...] [--force]"
	force := false
	var pos []string
	for _, arg := range args {
		switch {
		case arg == "--force":
			force = true
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "  (" + usage + ")")
		default:
			pos = append(pos, arg)
		}
	}
	if len(pos) < 2 {
		return out.UsageErr(usage)
	}
	from, to := pos[0], pos[1]
	reqKeys := pos[2:]
	if from == to {
		return out.RefusedErr("source and destination workspace are the same (" + from + ")")
	}
	srcDir, err := a.requireWS(from)
	if err != nil {
		return err
	}
	dstDir, err := a.requireWS(to)
	if err != nil {
		return err
	}
	// Resolve and validate any explicitly named keys/aliases before locking or
	// unlocking the vault.
	var wantKeys []string
	seenReq := map[string]bool{}
	for _, raw := range reqKeys {
		k := raw
		if mapped, ok := secrets.CredentialAlias(k); ok {
			k = mapped
		} else if !validSecretKey(k) {
			return out.RefusedErr("'" + raw + "' is not a credential vscbox knows, and an environment variable name starts\n" +
				"     with an uppercase letter or underscore.\n" +
				"     Known: " + credentialAliases + "\n" +
				"     Or name the variable itself, for example NPM_TOKEN.")
		}
		if secrets.IsReservedEditorVar(k) {
			return out.RefusedErr(k + " is set by vscbox itself in the editor's environment and cannot be used as a secret")
		}
		if !seenReq[k] {
			seenReq[k] = true
			wantKeys = append(wantKeys, k)
		}
	}

	// Lock both workspaces in a deterministic order so two concurrent copies
	// between the same pair cannot deadlock.
	first, second := srcDir, dstDir
	if second < first {
		first, second = second, first
	}
	if err := a.stmt(a.lockWorkspace(first)); err != nil {
		return err
	}
	if err := a.stmt(a.lockWorkspace(second)); err != nil {
		return err
	}

	srcApp, err := a.fresh().loadWorkspace(srcDir)
	if err != nil {
		return err
	}
	dstApp, err := a.fresh().loadWorkspace(dstDir)
	if err != nil {
		return err
	}
	if srcApp.usesExternalSecretsFile() || dstApp.usesExternalSecretsFile() {
		return out.RefusedErr("VSCBOX_SECRETS_FILE is set; secrets come from that shared file rather than per-workspace vaults")
	}
	if hasVault, err := a.vaultExists(); err != nil {
		return err
	} else if hasVault {
		if err := srcApp.refuseStrayPlaintext(srcDir, from); err != nil {
			return err
		}
		if err := dstApp.refuseStrayPlaintext(dstDir, to); err != nil {
			return err
		}
	}
	for _, sp := range []string{vault.WorkspaceStorePath(srcDir), vault.WorkspaceStorePath(dstDir)} {
		if isSymlink(sp) {
			return out.RefusedErr(sp + " is a symlink; refusing to read or write through it")
		}
	}
	if err := bindingsWritable(dstDir); err != nil {
		return err
	}
	srcBindings, err := secrets.Bindings(srcDir)
	if err := a.stmt(err); err != nil {
		return err
	}
	bindMap := map[string]secrets.Binding{}
	for _, sb := range srcBindings {
		bindMap[sb.Key] = sb
	}
	dstBindings, err := secrets.Bindings(dstDir)
	if err := a.stmt(err); err != nil {
		return err
	}
	dstBindMap := map[string]secrets.Binding{}
	for _, db := range dstBindings {
		dstBindMap[db.Key] = db
	}

	// Load <from>/.vault metadata BEFORE unlocking when the vault is already
	// initialized so copying from an empty workspace or naming nonexistent keys
	// fails closed with NotFoundErr without prompting (and so an untrusted
	// agent.sock or --vault-fd bundle can never fabricate or inject keys).
	var srcStore *vault.StoreFile
	if hasVault, err := a.vaultExists(); err != nil {
		return err
	} else if hasVault {
		srcStore, err = srcApp.workspaceStore(srcDir, from)
		if err != nil {
			return err
		}
		if srcStore == nil || len(srcStore.SecretKeys()) == 0 {
			if len(wantKeys) > 0 {
				return out.NotFoundErr(wantKeys[0] + " is not set in " + from)
			}
			return out.NotFoundErr(from + " has no secrets to copy")
		}
		for _, k := range wantKeys {
			if _, has := srcStore.Get(vault.KindSecret, k); !has {
				return out.NotFoundErr(k + " is not set in " + from)
			}
		}
	}

	// Unlock source workspace (via --vault-fd, --passphrase-fd, console approval, or terminal).
	b, err := srcApp.vaultBundleFor(from, srcDir, "secret copy", "secrets", wantKeys, false)
	if err != nil {
		return err
	}
	pub, err := dstApp.vaultPublicKey()
	if err != nil {
		return err
	}
	// Reload srcStore if vaultBundleFor just auto-initialized and migrated the vault.
	if srcStore == nil {
		srcStore, err = srcApp.workspaceStore(srcDir, from)
		if err != nil {
			return err
		}
	}
	if srcStore == nil {
		if len(wantKeys) > 0 {
			return out.NotFoundErr(wantKeys[0] + " is not set in " + from)
		}
		return out.NotFoundErr(from + " has no secrets to copy")
	}

	var keys []string
	if len(wantKeys) == 0 {
		keys = srcStore.SecretKeys()
		sort.Strings(keys)
		if len(keys) == 0 {
			return out.NotFoundErr(from + " has no secrets to copy")
		}
	} else {
		for _, k := range wantKeys {
			if _, has := srcStore.Get(vault.KindSecret, k); !has {
				return out.NotFoundErr(k + " is not set in " + from)
			}
		}
		keys = wantKeys
	}
	// If reading from a supplied bundle (--vault-fd or console agent), verify
	// exact key equality against srcStore / wantKeys so a partial or untrusted
	// bundle can neither skip stored secrets nor inject/fabricate extra keys.
	if a.own.Vault.bundle != nil {
		allowed := make(map[string]bool, len(keys))
		for _, k := range keys {
			allowed[k] = true
			if _, ok := b.Secrets[k]; !ok {
				return out.RefusedErr("vault bundle is missing secret " + k + " for workspace " + from)
			}
		}
		for k := range b.Secrets {
			if !allowed[k] {
				return out.RefusedErr("vault bundle contains unexpected secret " + k + " for workspace " + from)
			}
		}
	} else {
		for _, k := range keys {
			if _, ok := b.Secrets[k]; !ok {
				return out.NotFoundErr(k + " is not set in " + from)
			}
		}
	}
	dstStore, err := dstApp.ensureWorkspaceStore(dstDir, to, pub)
	if err != nil {
		return err
	}
	// Validate every key before writing anything: valid var names, reserved
	// names, proxy value rules, destination collisions (without --force), and
	// proxy->env downgrades.
	for _, k := range keys {
		if !validSecretKey(k) {
			return out.RefusedErr(k + " is not a valid secret name")
		}
		if secrets.IsReservedEditorVar(k) {
			return out.RefusedErr(k + " is set by vscbox itself in the editor's environment and cannot be used as a secret")
		}
		_, srcBound := bindMap[k]
		if srcBound && !secrets.ProxyValueOK(b.Secrets[k]) {
			return out.RefusedErr(k + "'s value cannot be injected by the proxy")
		}
		if _, dstBound := dstBindMap[k]; dstBound && !srcBound {
			return out.RefusedErr(k + " is bound in proxy mode in " + to + ", while " + from + " has it in env mode; refusing to downgrade to env.\n" +
				"     Switch it explicitly first (vscbox secret " + to + " " + k + " --env) or bind it in " + from + ".")
		}
		if !force {
			if _, exists := dstStore.Get(vault.KindSecret, k); exists {
				return out.RefusedErr(k + " already exists in " + to + " (pass --force to overwrite)")
			}
		}
	}

	// Fail-closed order: write proxy bindings BEFORE saving .vault (so a
	// failure never exposes a proxy secret as env), save destination .vault
	// atomically, and only THEN remove bindings for env-mode keys.
	for _, k := range keys {
		if sb, bound := bindMap[k]; bound {
			if err := dstApp.bindingSet(dstDir, k, sb.Domains, sb.Header); err != nil {
				return err
			}
		}
	}
	for _, k := range keys {
		rec, err := sealSecretRecord(pub, to, k, b.Secrets[k])
		if err != nil {
			return out.FailErr("could not seal " + k + " for " + to + ": " + err.Error())
		}
		dstStore.Set(rec)
	}
	if err := vault.SaveStore(vault.WorkspaceStorePath(dstDir), dstStore); err != nil {
		return out.FailErr("could not save " + vault.WorkspaceStorePath(dstDir) + ": " + err.Error())
	}
	for _, k := range keys {
		if _, bound := bindMap[k]; !bound {
			if err := dstApp.bindingUnset(dstDir, k); err != nil {
				return err
			}
		}
	}

	// Warn if any copied proxy binding points to a host not yet in <to>'s egress.allow.
	// Quiet any error reading the allowlist so an advisory check never prints an
	// `error:` line on stderr while returning exit 0.
	var allow []string
	var allowErr error
	out.Quiet(func() { allow, allowErr = egress.AllowList(dstDir, dstApp.egressSettings()) })
	if allowErr == nil {
		warned := map[string]bool{}
		for _, k := range keys {
			sb, bound := bindMap[k]
			if !bound {
				continue
			}
			for _, d := range strings.Fields(strings.ReplaceAll(sb.Domains, ",", " ")) {
				if !warned[d] && !secrets.Allows(d, "443", allow) {
					warned[d] = true
					out.Warn(d + " is not in " + to + "'s egress.allow, so vscbox up will refuse this until: vscbox allow " + to + " " + d)
				}
			}
		}
	}
	out.Ok("copied " + strings.Join(keys, ", ") + " from " + from + " to " + to + " (re-sealed for " + to + ")")
	out.Say("Apply it with:  " + out.CBld + "vscbox up " + to + out.CReset + "   " + out.CDim + "(restart alone does not reload secrets)" + out.CReset)
	return nil
}

// lowerC is s with ASCII upper case made lower, nothing else (as the C
// locale does).
func lowerC(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// secretList is cmdSecret with no KEY: the secrets by name and how each
// reaches the box, never a value. Works while the vault is locked.
func (a *app) secretList(p, name, f string, ext bool) error {
	ks, err := a.workspaceSecretKeys(p, name)
	if err != nil {
		return err
	}
	hasKey := make(map[string]bool, len(ks))
	for _, k := range ks {
		hasKey[k] = true
	}
	bs, _ := secrets.Bindings(p) // a refusal ends nothing here: read above
	if out.Porcelain {
		// Names, modes and where each is sent: never a value. A binding with
		// no value yet is listed too, since the console offers to set it.
		for _, k := range uniqueOf(append(ks, bindingKeys(bs)...)) {
			bd, bound, err := secretBinding(p, k)
			if err != nil {
				return err
			}
			has := "false"
			if hasKey[k] {
				has = "true"
			}
			if bound {
				out.Rec("secret", k, "proxy", bd.Domains, bd.Header, has)
			} else {
				out.Rec("secret", k, "env", "-", "-", has)
			}
		}
		return nil
	}
	source := vault.WorkspaceStorePath(p)
	if ext {
		source = f
	} else if !isRegular(source) && isRegular(p+"/.secrets") {
		source = p + "/.secrets"
	}
	if len(ks) == 0 && !isRegular(secrets.BindingsFile(p)) {
		out.Say("No secrets for " + name + " yet.")
		out.Say("Add one with:  vscbox secret " + name + " KEY     " + out.CDim + "(or an alias: " + credentialAliases + ")" + out.CReset)
		return nil
	}
	d, r := out.CDim, out.CReset
	out.Say("Secrets for " + out.CBld + name + r + " from " + source + " " + d + "(names only)" + r + ":")
	n := 0
	for _, k := range uniqueOf(ks) {
		cur, bound, err := secretBinding(p, k)
		if err != nil {
			return err
		}
		if bound {
			io.WriteString(out.Stdout, "  "+padRight(k, 26)+" proxy → "+cur.Domains+"  "+d+"("+cur.Header+"; the box holds a placeholder)"+r+"\n")
		} else {
			io.WriteString(out.Stdout, "  "+padRight(k, 26)+" env  "+d+"(its real value is in the box)"+r+"\n")
		}
		n++
	}
	for _, b := range bs {
		if !hasKey[b.Key] {
			io.WriteString(out.Stdout, "  "+padRight(b.Key, 26)+" proxy → "+b.Domains+"  "+d+"(no value yet: vscbox secret "+name+" "+b.Key+")"+r+"\n")
		}
	}
	if n == 0 {
		out.Say("  (none)")
	}
	out.Say("")
	out.Say(d + "Well-known credentials can be set by name: " + credentialAliases + r)
	return nil
}
