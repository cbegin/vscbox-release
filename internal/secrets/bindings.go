package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/validate"
)

// ReservedEditorVars is the set of environment variable names vscbox itself
// sets on the editor service (in templates/compose.yaml and render.go). A
// secret bound or set under one of these names would shadow vscbox's own
// proxy, CA, git, or runtime setup; TestReservedEditorVarsInSync in
// internal/cli holds this list in sync with both sources.
var ReservedEditorVars = map[string]bool{
	"HTTP_PROXY":          true,
	"HTTPS_PROXY":         true,
	"http_proxy":          true,
	"https_proxy":         true,
	"NO_PROXY":            true,
	"no_proxy":            true,
	"NODE_USE_ENV_PROXY":  true,
	"SSL_CERT_FILE":       true,
	"REQUESTS_CA_BUNDLE":  true,
	"CURL_CA_BUNDLE":      true,
	"GIT_SSL_CAINFO":      true,
	"NODE_EXTRA_CA_CERTS": true,
	"VSCBOX_EGRESS_CA":    true,
	"GIT_CONFIG_COUNT":    true,
	"GIT_CONFIG_KEY_0":    true,
	"GIT_CONFIG_VALUE_0":  true,
	"GIT_AUTHOR_NAME":     true,
	"GIT_COMMITTER_NAME":  true,
	"GIT_AUTHOR_EMAIL":    true,
	"GIT_COMMITTER_EMAIL": true,
	"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": true,
	"CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN":     true,
	"DOCKER_HOST":                              true,
	"XDG_RUNTIME_DIR":                          true,
	"PASSWORD":                                 true,
	"TZ":                                       true,
	"DOCKER_USER":                              true,
}

// IsReservedEditorVar reports whether name is set by vscbox itself in the
// editor's environment and therefore cannot be used as a secret KEY.
func IsReservedEditorVar(name string) bool {
	return ReservedEditorVars[name]
}

// FileFor is the file `up` will use. secretsFile is
// VSCBOX_SECRETS_FILE, "" for the workspace's own .secrets.
func FileFor(ws, secretsFile string) string {
	if secretsFile != "" {
		return secretsFile
	}
	return ws + "/.secrets"
}

// Settings is what reading a workspace's proxy secrets takes from its loaded
// settings.
type Settings struct {
	SecretsFile string // VSCBOX_SECRETS_FILE
	Egress      string // VSCBOX_EGRESS
	// Allow is what reading its allowlist takes.
	Allow egress.Settings
}

// BindingsFile is the workspace's secrets.bindings.
func BindingsFile(ws string) string { return ws + "/secrets.bindings" }

func isLink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}
func isFile(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }
func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Readable is test(1)'s -r: access(2) with R_OK.
func Readable(p string) bool { return syscall.Access(p, 4) == nil }

// lower is tr's [:upper:] to [:lower:] in the C locale.
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// Binding is one line of secrets.bindings, normalised: the KEY, the hosts
// its value is sent to (comma-separated, each a validated host name), and the
// header it goes in (lower case).
type Binding struct{ Key, Domains, Header string }

// Bindings is the workspace's bindings, normalised, in the file's order.
// Every bad line is listed, then vscbox stops. A binding decides where a real
// credential is sent, so the rules are strict: exact host names only (a
// wildcard would hand the token to every name under it, anyone's pages on a
// shared domain included), no port (injection is HTTPS, 443), one line per
// KEY.
//
// The refusal comes after the whole file is read, and the good bindings come
// with it, so a caller that goes on past it has them.
//
// A file that cannot be read is its diagnostic, said now, and a failed
// command's error (out.StatusErr).
func Bindings(ws string) ([]Binding, error) {
	f := BindingsFile(ws)
	if isLink(f) {
		return nil, out.RefusedErr(f + " is a symlink. It decides where a credential is sent, so it must be the\n" +
			"     file itself, in the workspace folder.")
	}
	// Not there means no bindings; present and not a regular file must fail
	// closed rather than falling back to env mode and exposing real values.
	if exists(f) && !isFile(f) {
		return nil, out.RefusedErr(f + " is not a regular file")
	}
	if !isFile(f) {
		return nil, nil
	}
	// Unreadable is not "none" either.
	if !Readable(f) {
		return nil, out.RefusedErr(f + " cannot be read (check its owner and mode)")
	}
	data, err := os.ReadFile(f)
	if err != nil {
		// A failed command: the secret listing's up-front read ends with
		// exit 1; a caller that takes a failed read as no bindings
		// (out.IsStatus: EnvOK, ProxySecretsTo, where's boundKeys) has none.
		out.DiagErr(&out.FileErr{Op: "read", Path: f, Err: err})
		return nil, out.StatusErr(1)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, out.RefusedErr(f + " contains a NUL byte")
	}
	var bs []Binding
	bad := ""
	seen := map[string]bool{}
	for i, line := range conf.Lines(data) {
		n := itoa(i + 1)
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		line = egress.TrimSpace(line)
		if line == "" {
			continue
		}
		a := strings.Fields(line)
		key, doms, hdr := "", "", "authorization"
		if len(a) > 0 {
			key = a[0]
		}
		if len(a) > 1 {
			doms = a[1]
		}
		if len(a) > 2 && a[2] != "" {
			hdr = a[2]
		}
		hdr = strings.TrimRight(lower(hdr), "\n")
		if len(a) < 2 || len(a) > 3 {
			bad += "\n       line " + n + ": '" + line + "' — expected: KEY domain[,domain] [header]"
			continue
		}
		if !validate.ValidVarName(key) {
			bad += "\n       line " + n + ": '" + key + "' is not a variable name"
			continue
		}
		if IsReservedEditorVar(key) {
			bad += "\n       line " + n + ": '" + key + "' is set by vscbox itself in the editor's environment"
			continue
		}
		if seen[key] {
			bad += "\n       line " + n + ": " + key + " is bound twice"
			continue
		}
		seen[key] = true
		if !headerName(hdr) {
			bad += "\n       line " + n + ": '" + hdr + "' is not a header name"
			continue
		}
		o, before := "", bad
		for _, d := range strings.Fields(strings.ReplaceAll(doms, ",", " ")) {
			e, why, ok := egress.Entry(d)
			if !ok {
				bad += "\n       line " + n + ": '" + d + "' — " + why
				o = ""
				break
			}
			if strings.ContainsAny(e, "*:") {
				bad += "\n       line " + n + ": '" + d + "' — a credential is bound to exact host names on port 443: no wildcards, no port"
				o = ""
				break
			}
			if o != "" {
				o += ","
			}
			o += e
		}
		// A list of only commas names no host; refuse rather than silently
		// leaving the KEY unbound and falling back to env mode.
		if o == "" && bad == before {
			bad += "\n       line " + n + ": '" + line + "' — expected: KEY domain[,domain] [header]"
		}
		if o != "" {
			bs = append(bs, Binding{Key: key, Domains: o, Header: hdr})
		}
	}
	if bad != "" {
		return bs, out.RefusedErr(f + " has lines vscbox cannot use:" + bad)
	}
	return bs, nil
}

// headerName is whether h is a header name Bindings accepts: not empty,
// and only lower-case letters, digits and '-'.
func headerName(h string) bool {
	if h == "" {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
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

// Keys is the variable names a secrets file sets, never values,
// in order: each line that starts with a variable name and =.
func Keys(f string) ([]string, error) {
	if !isFile(f) {
		return nil, nil
	}
	data, err := os.ReadFile(f)
	if err != nil {
		out.DiagErr(&out.FileErr{Op: "read", Path: f, Err: err})
		return nil, nil
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, out.RefusedErr(f + " contains a NUL byte")
	}
	var ks []string
	for _, l := range ascii.Lines(string(data)) {
		i := strings.IndexByte(l, '=')
		if i > 0 && validate.ValidVarName(l[:i]) {
			ks = append(ks, l[:i])
		}
	}
	return ks, nil
}

// Value is the last value a secrets file gives KEY, without
// one pair of surrounding quotes.
func Value(f, key string) (string, error) {
	data, err := os.ReadFile(f)
	if err != nil {
		return "", nil
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", out.RefusedErr(f + " contains a NUL byte")
	}
	v := ""
	for _, l := range ascii.Lines(string(data)) {
		if strings.HasPrefix(l, key+"=") {
			v = l[len(key)+1:]
		}
	}
	// Trailing newlines are not part of the value.
	v = strings.TrimRight(v, "\n")
	if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		v = v[1 : len(v)-1]
	}
	return v, nil
}

// EnvOK refuses an env-mode secret whose value compose
// would change on the way into the box.
//
// Compose interpolates `$` in the values it reads from an env_file, so a
// secret like `pa$$w0rd` or `abc$HOME` arrives altered — or truncated to
// nothing — and the box then fails to authenticate with no sign of why.
// Refused rather than escaped: writing `$$` into .secrets would mean vscbox
// owning the escaping of a file people edit by hand, and a value silently
// changed is worse than one that will not start. Proxy-mode secrets are
// unaffected — their values go through `environment:` in the generated
// override, where vscbox doubles the `$` itself. secretsFile is as FileFor's.
//
// A refusal reading the bindings ends the check, for every caller. It used to
// go on inside check's steps (a copy of bash's errexit): the refusal was said
// here and again by check's next reader of the same file, and under open
// egress, where no next reader runs, check called the step a warning where up
// refuses.
func EnvOK(ws, secretsFile string) error {
	name := basename(ws)
	sf := FileFor(ws, secretsFile)
	if !isFile(sf) {
		return nil
	}
	if data, err := os.ReadFile(sf); err == nil && bytes.IndexByte(data, 0) >= 0 {
		return out.RefusedErr(sf + " contains a NUL byte")
	}
	// A failed read (IsStatus) is no bindings.
	bs, err := Bindings(ws)
	if err != nil && !out.IsStatus(err) {
		return err
	}
	bound := make(map[string]bool, len(bs))
	for _, b := range bs {
		bound[b.Key] = true
	}
	seen := map[string]bool{}
	keys, err := Keys(sf)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if seen[k] {
			continue
		}
		seen[k] = true
		if IsReservedEditorVar(k) {
			return out.RefusedErr(k + " is set by vscbox itself in the editor's environment and cannot be set in " + sf)
		}
		if bound[k] {
			continue // proxy mode: passed verbatim
		}
		v, err := Value(sf, k)
		if err != nil {
			return err
		}
		if strings.Contains(v, "$") {
			return out.RefusedErr(k + "'s value contains a $, and compose would expand it on the way into the box:\n" +
				"     the box would get a different value, or none, and nothing would say so.\n" +
				"     Either remove the $ from the value, or have the proxy inject it instead\n" +
				"     (the box then never holds it):  vscbox secret " + name + " " + k + " --proxy")
		}
	}
	return nil
}

func basename(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// TokenPrefix is the part of a token that names its kind, for
// the kinds tools check for. Only known prefixes: a general "up to the last
// -" rule would copy the first word of an ordinary password into the box.
func TokenPrefix(v string) string {
	switch {
	case strings.HasPrefix(v, "sk-ant-") && strings.Contains(v[len("sk-ant-"):], "-"):
		seg := v[len("sk-ant-"):]
		seg = seg[:strings.IndexByte(seg, '-')]
		if seg != "" && lowerAlnum(seg) && len(seg) <= 8 {
			return "sk-ant-" + seg + "-"
		}
		// Not a kind it knows: no other prefix is tried.
		return ""
	case strings.HasPrefix(v, "github_pat_"):
		return "github_pat_"
	case len(v) >= 4 && v[:2] == "gh" && strings.IndexByte("pousr", v[2]) >= 0 && v[3] == '_':
		return v[:4]
	case len(v) >= 5 && v[:3] == "xox" && strings.IndexByte("abpr", v[3]) >= 0 && v[4] == '-':
		return v[:5]
	case strings.HasPrefix(v, "glpat-") || strings.HasPrefix(v, "pypi-") || strings.HasPrefix(v, "xai-"):
		return v[:strings.IndexByte(v, '-')+1]
	case strings.HasPrefix(v, "npm_") || strings.HasPrefix(v, "hf_"):
		return v[:strings.IndexByte(v, '_')+1]
	case strings.HasPrefix(v, "sk-proj-"):
		return "sk-proj-"
	case strings.HasPrefix(v, "sk-"):
		return "sk-"
	}
	return ""
}

func lowerAlnum(s string) bool {
	for i := 0; i < len(s); i++ {
		if !(s[i] >= 'a' && s[i] <= 'z' || s[i] >= '0' && s[i] <= '9') {
			return false
		}
	}
	return true
}

// ProxyValueOK is a value the proxy can carry — printable
// ASCII, no spaces, at least 20 characters, and at least 12 after its prefix,
// so its placeholder (just as long) is mostly vscbox's own characters.
func ProxyValueOK(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '!' || v[i] > '~' {
			return false
		}
	}
	return len(v) >= 20 && len(v)-len(TokenPrefix(v)) >= 12
}

// Placeholder is what the box holds instead of a proxy
// secret. It keeps the value's kind (TokenPrefix), so a tool that checks for
// it is satisfied, and is exactly as long as the value. The rest is derived
// in pure Go from the workspace and the KEY by SHA-256 (requiring no external
// openssl binary), so it is stable across `up`s; it is not a secret.
func Placeholder(name, key, v string) string {
	p := TokenPrefix(v)
	n := len(v) - len(p)
	sum := sha256.Sum256([]byte("vscbox-placeholder\n" + name + "\n" + key + "\n"))
	h := hex.EncodeToString(sum[:])
	filler := "vscbox" + h
	for len(filler) < n {
		filler += h
	}
	return p + filler[:n]
}

// Allows says whether the allowlist entries (as egress.AllowList gives them)
// let the box reach host:port. The same rules as the proxy's Allowlist.
func Allows(host, port string, entries []string) bool {
	for _, e := range entries {
		// Credential bindings are strictly hostnames; bracketed IPv6 entries
		// can never match a bound host and contain colons before any port.
		if strings.HasPrefix(e, "[") {
			continue
		}
		eh, ep := e, ""
		if i := strings.IndexByte(e, ':'); i >= 0 {
			eh, ep = e[:i], e[i+1:]
		}
		if ep != "" {
			if port != ep {
				continue
			}
		} else if port != "80" && port != "443" {
			continue
		}
		switch {
		case strings.HasPrefix(eh, "**."):
			if strings.HasSuffix(host, "."+eh[3:]) {
				return true
			}
		case strings.HasPrefix(eh, "*."):
			rest := eh[2:]
			if strings.HasSuffix(host, "."+rest) && !strings.Contains(strings.TrimSuffix(host, "."+rest), ".") {
				return true
			}
		default:
			if host == eh {
				return true
			}
		}
	}
	return false
}

// Proxy is one proxy secret: what is injected, where, and what the box holds.
type Proxy struct{ Key, Domains, Header, Placeholder string }

// SecretMeta holds non-secret per-key metadata read from a workspace's .vault
// while locked, so bindings, allowlist and placeholder checks run without
// unlocking the vault.
type SecretMeta struct {
	Key         string
	ProxyOK     bool
	Placeholder string
}

// ProxySecretsFromMeta resolves proxy secrets against metadata read from
// <ws>/.vault (works locked), applying the exact same allowlist, open-egress,
// ProxyValueOK and usual-domains checks as ProxySecretsTo.
func ProxySecretsFromMeta(ws string, s Settings, meta []SecretMeta, emit func(Proxy)) error {
	name := basename(ws)
	bindings, err := Bindings(ws)
	if err != nil && !out.IsStatus(err) {
		return err
	}
	if len(bindings) == 0 {
		return nil
	}
	allow, err := egress.AllowList(ws, s.Allow)
	if err != nil {
		return err
	}
	byKey := make(map[string]SecretMeta, len(meta))
	for _, m := range meta {
		byKey[m.Key] = m
	}
	for _, b := range bindings {
		key, doms, hdr := b.Key, b.Domains, b.Header
		m, ok := byKey[key]
		if !ok {
			out.Warn(key + " is bound in secrets.bindings but has no value in " + ws + "/.vault; nothing is injected, and the box gets it empty")
			continue
		}
		if s.Egress == "open" {
			return out.RefusedErr(key + " is a proxy secret, which needs the egress proxy, and " + name + " has VSCBOX_EGRESS=open.\n" +
				"     Give the box its real value instead:  vscbox secret " + name + " " + key + " --env")
		}
		if !m.ProxyOK {
			return out.RefusedErr(key + "'s value cannot be injected by the proxy: it must be at least 20 printable\n" +
				"     characters with no spaces. Give the box its real value instead:  vscbox secret " + name + " " + key + " --env")
		}
		for _, d := range strings.Fields(strings.ReplaceAll(doms, ",", " ")) {
			if !Allows(d, "443", allow) {
				return out.RefusedErr(key + " is bound to " + d + ", which egress.allow does not let the box reach on port 443.\n" +
					"     Add it (vscbox allow " + name + " " + d + ") or change the binding (vscbox secret " + name + " " + key + " --proxy --domains ...)")
			}
		}
		if want, ok := BuiltinBinding(key); ok {
			if wd := want.Domains; doms != wd {
				out.Warn(key + " is injected for " + doms + ", not its usual " + wd + " (secrets.bindings). Check that is meant.")
			}
		}
		emit(Proxy{key, doms, hdr, m.Placeholder})
	}
	return nil
}

// ProxySecrets is the proxy secrets that will be injected.
// Values are never printed. Stops on a binding that cannot work (its host is
// not allowed, its value cannot be carried, or egress is open), and warns
// about one that is merely odd.
func ProxySecrets(ws string, s Settings) ([]Proxy, error) {
	var res []Proxy
	err := ProxySecretsTo(ws, s, func(x Proxy) { res = append(res, x) })
	return res, err
}

// ProxySecretsTo is ProxySecrets with each line given to emit as it is
// made, so a caller (verify) has the lines before a refusal.
//
// A secrets file that cannot be read for its odd lines goes on as having
// none, for every caller: Value reads the same file next, so it finds no
// value there either, and nothing is injected for the KEY.
func ProxySecretsTo(ws string, s Settings, emit func(Proxy)) error {
	name, sf := basename(ws), FileFor(ws, s.SecretsFile)
	// A refusal reading the bindings ends the command, for every caller; a
	// failed read (IsStatus) is no bindings.
	bindings, err := Bindings(ws)
	if err != nil && !out.IsStatus(err) {
		return err
	}
	if len(bindings) == 0 {
		return nil
	}
	allow, err := egress.AllowList(ws, s.Allow)
	if err != nil {
		return err
	}
	for _, b := range bindings {
		key, doms, hdr := b.Key, b.Domains, b.Header
		// A line that sets a bound KEY in a form Value does not read (`export
		// K=`, ` K=`, `K =`, `K: `): vscbox saw no value and wrote no
		// placeholder for it, while compose's env_file reader may still pass
		// it into the box as it is. Refused early, with the reason, for the
		// forms people write; what guarantees the rest is the render, which
		// gives every bound KEY an `environment:` entry.
		if isFile(sf) {
			d, _ := oddLines(sf, key)
			if d != "" {
				return out.RefusedErr(sf + " sets " + key + " in a form vscbox does not read (line " + d + "): write it as " + key + "=value.\n" +
					"     " + key + " is bound, so vscbox injects it, but only from a line it can read; compose may\n" +
					"     pass this one into the box as it is.")
			}
		}
		val := ""
		if isFile(sf) {
			if val, err = Value(sf, key); err != nil {
				return err
			}
		}
		if val == "" {
			out.Warn(key + " is bound in secrets.bindings but has no value vscbox can read in " + sf + "; nothing is injected, and the box gets it empty")
			continue
		}
		if s.Egress == "open" {
			return out.RefusedErr(key + " is a proxy secret, which needs the egress proxy, and " + name + " has VSCBOX_EGRESS=open.\n" +
				"     Give the box its real value instead:  vscbox secret " + name + " " + key + " --env")
		}
		if !ProxyValueOK(val) {
			return out.RefusedErr(key + "'s value cannot be injected by the proxy: it must be at least 20 printable\n" +
				"     characters with no spaces. Give the box its real value instead:  vscbox secret " + name + " " + key + " --env")
		}
		for _, d := range strings.Fields(strings.ReplaceAll(doms, ",", " ")) {
			if !Allows(d, "443", allow) {
				return out.RefusedErr(key + " is bound to " + d + ", which egress.allow does not let the box reach on port 443.\n" +
					"     Add it (vscbox allow " + name + " " + d + ") or change the binding (vscbox secret " + name + " " + key + " --proxy --domains ...)")
			}
		}
		if want, ok := BuiltinBinding(key); ok {
			if wd := want.Domains; doms != wd {
				out.Warn(key + " is injected for " + doms + ", not its usual " + wd + " (secrets.bindings). Check that is meant.")
			}
		}
		emit(Proxy{key, doms, hdr, Placeholder(name, key, val)})
	}
	return nil
}

// oddLines returns the comma-separated 1-based line numbers in f that set key
// in a form other than KEY=value at column 0 (for example leading whitespace,
// `export KEY=`, or `KEY:`). A file that cannot be read is said now, and an
// error (status 2); its one caller passes over it, finding nothing.
func oddLines(f, key string) (string, error) {
	data, err := os.ReadFile(f)
	if err != nil {
		if errors.Is(err, syscall.EISDIR) {
			return "", nil
		}
		out.DiagErr(&out.FileErr{Op: "read", Path: f, Err: err})
		return "", out.CodeErr(2)
	}
	k := key
	o := ""
	for i, rec := range ascii.Lines(string(data)) {
		l := strings.TrimLeft(rec, " \t")
		if strings.HasPrefix(l, "export") {
			if r := strings.TrimLeft(l[6:], " \t"); len(r) < len(l)-6 {
				l = r
			}
		}
		if k == "" || !strings.HasPrefix(l, k) || strings.HasPrefix(rec, k+"=") {
			continue
		}
		rest := strings.TrimLeft(l[len(k):], " \t")
		if rest == "" || rest[0] != '=' && rest[0] != ':' {
			continue
		}
		if o != "" {
			o += ","
		}
		o += strconv.Itoa(i + 1)
	}
	return o, nil
}
