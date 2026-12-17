package cli

import (
	"maps"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/secrets"
	"github.com/cbegin/vscbox/internal/ws"
)

// What is running against what is saved. Settings, egress.allow and the files
// apply on the next start (`vscbox allow` at once). So a box can be running
// with WIDER settings than the ones on screen: an egress host already removed,
// VSCBOX_EGRESS already set back to allowlist. `up` records what it started
// from in <workspace>/.applied, and `status --porcelain` reports what changed
// since, classed by risk — a change that narrows is the one that matters,
// because then the box is less contained than it looks.
//
// .applied holds file versions, the values of the settings that are not
// neutral, the allowlist, and the names of the secrets and of the bound ones:
// nothing secret. .secrets and .password are recorded by their SHA-256 like
// every other file, because a replaced value changes nothing else that is
// tracked, and the box keeps the old one until `up`.
//
// up writes .applied after the start, and status --porcelain reads it after
// compose.

// fileVersionWord is f's version (ws.FileVersion) for a comparison: "" when
// it cannot be read, its diagnostic said, and nothing ended.
func fileVersionWord(f string) string {
	v, _ := ws.FileVersion(f)
	return v
}

// allowListQuiet is the workspace's allowlist, or nothing when it is
// refused, the refusal not said.
func (a *app) allowListQuiet(p string) []string {
	var entries []string
	out.Quiet(func() { entries, _ = egress.AllowList(p, a.egressSettings()) })
	return entries
}

// boundKeysQuiet is the bound keys, those read before a refusal included, the
// refusal not said.
func boundKeysQuiet(p string) []string {
	var bs []secrets.Binding
	out.Quiet(func() { bs, _ = secrets.Bindings(p) })
	return bindingKeys(bs)
}

// secretKeysQuiet is the keys a secrets file sets; a refusal (a NUL byte) is
// the error, not said.
func secretKeysQuiet(f string) ([]string, error) {
	var ks []string
	var err error
	out.Quiet(func() { ks, err = secrets.Keys(f) })
	return ks, err
}

// appliedSecretsState returns the version words for secrets and password and
// the secret key names for p, reading from <p>/.vault when the vault is active
// (works locked) and falling back to legacy .secrets/.password before
// migration (or when VSCBOX_SECRETS_FILE is set).
func (a *app) appliedSecretsState(p string) (secVer, passVer string, keys []string, err error) {
	sf, serr := a.workspaceStore(p, basenameOf(p))
	if serr != nil {
		return "none", "none", nil, serr
	}
	hasVault, verr := a.vaultExists()
	if verr != nil {
		return "none", "none", nil, verr
	}
	if a.usesExternalSecretsFile() {
		secVer = fileVersionWord(a.cfg.SecretsFile)
		ks, kerr := secretKeysQuiet(a.cfg.SecretsFile)
		if kerr != nil {
			return secVer, "none", nil, kerr
		}
		if sf != nil || hasVault {
			passVer = "none"
			if sf != nil {
				if pv := sf.PasswordVersion(); pv != "" {
					passVer = pv
				}
			}
		} else {
			passVer = fileVersionWord(p + "/.password")
		}
		return secVer, passVer, ks, nil
	}
	if sf != nil || hasVault {
		if sf == nil {
			return "none", "none", nil, nil
		}
		secVer = "none"
		if sv := sf.SecretsVersion(); sv != "" {
			secVer = shasumOf(sv)
		}
		passVer = sf.PasswordVersion()
		if passVer == "" {
			passVer = "none"
		}
		return secVer, passVer, sf.SecretKeys(), nil
	}
	secVer = fileVersionWord(p + "/.secrets")
	passVer = fileVersionWord(p + "/.password")
	ks, kerr := secretKeysQuiet(p + "/.secrets")
	if kerr != nil {
		return secVer, passVer, nil, kerr
	}
	return secVer, passVer, ks, nil
}

// appliedSnapshot is what this workspace is about to start
// from, as the lines .applied holds. A secrets file it refuses (a NUL byte)
// is the error.
func (a *app) appliedSnapshot(p string) (string, error) {
	var b strings.Builder
	for _, v := range []struct{ kind, f string }{
		{"conf", p + "/vscbox.conf"}, {"global", a.globalConf()}, {"dockerfile", p + "/image/Dockerfile"},
		{"compose", p + "/compose.yaml"}, {"egress", p + "/egress.allow"}, {"bindings", secrets.BindingsFile(p)},
	} {
		b.WriteString("version\t" + v.kind + "\t" + fileVersionWord(v.f) + "\n")
	}
	secVer, passVer, keys, err := a.appliedSecretsState(p)
	if err != nil {
		return "", err
	}
	b.WriteString("version\tsecrets\t" + secVer + "\n")
	b.WriteString("version\tpassword\t" + passVer + "\n")
	for _, v := range keys {
		b.WriteString("secret\t" + v + "\n")
	}
	for _, s := range conf.Schema() {
		if s.Risk == "neutral" || s.Scope == "vm" {
			continue
		}
		v := a.cfg.Value(p, s.Key, a.cfg.Source(p, s.Key))
		b.WriteString("setting\t" + s.Key + "\t" + v + "\n")
	}
	for _, v := range a.allowListQuiet(p) {
		b.WriteString("allow\t" + v + "\n")
	}
	for _, v := range boundKeysQuiet(p) {
		b.WriteString("bound\t" + v + "\n")
	}
	for _, v := range entries(p+"/services", ".yaml") {
		if isRegular(v) {
			b.WriteString("service\t" + baseNoSuffix(v, ".yaml") + "\t" + fileVersionWord(v) + "\n")
		}
	}
	return b.String(), nil
}

// appliedWrite writes appliedSnapshot to the workspace's .applied, as a new
// file only you can read (writeNew).
func (a *app) appliedWrite(p string) error {
	snap, err := a.appliedSnapshot(p)
	if err != nil {
		return err
	}
	return writeNew(p+"/.applied", strings.NewReader(snap))
}

// appliedEgressUpdate records an allowlist `vscbox allow` applied at once, so
// the running box's allowlist is the new one: record that, and nothing else.
func (a *app) appliedEgressUpdate(p string) error {
	af := p + "/.applied"
	if !isRegular(af) || isSymlink(af) {
		return nil
	}
	var b strings.Builder
	for _, rec := range readFileLines(af) {
		f := strings.Split(rec, "\t")
		f1 := fieldAt(f, 0)
		if f1 != "allow" && !(f1 == "version" && fieldAt(f, 1) == "egress") {
			b.WriteString(rec + "\n")
		}
	}
	b.WriteString("version\tegress\t" + fileVersionWord(p+"/egress.allow") + "\n")
	for _, v := range a.allowListQuiet(p) {
		b.WriteString("allow\t" + v + "\n")
	}
	return writeAtomic(af, b.String(), false)
}

// setOf is the set of the strings of ws.
func setOf(ws []string) map[string]bool {
	m := make(map[string]bool, len(ws))
	for _, w := range ws {
		m[w] = true
	}
	return m
}

// settingChange is whether moving KEY from old to new
// narrows, widens, or is neutral.
func settingChange(key, old, nw string) string {
	if old == nw {
		return "neutral"
	}
	row, _ := conf.SchemaRow(key)
	if row.Risk == "neutral" {
		return "neutral"
	}
	switch row.Type {
	case "cidrs", "ports", "mounts", "paths":
		// A list narrows when every new entry was already there.
		have := setOf(strings.Fields(old))
		for _, e := range strings.Fields(nw) {
			if !have[e] {
				return "widens"
			}
		}
		return "narrows"
	}
	if row.Narrowing != "" && nw == row.Narrowing {
		return "narrows"
	}
	return "widens"
}

// appliedField returns the version value recorded for kind in .applied.
func appliedField(af, kind string) string {
	var vs []string
	for _, rec := range readFileLines(af) {
		f := strings.Split(rec, "\t")
		if fieldAt(f, 0) == "version" && fieldAt(f, 1) == kind {
			vs = append(vs, fieldAt(f, 2))
		}
	}
	return joinValues(vs)
}

// joinValues is the values recorded for one key of .applied, one per line:
// a single one for a file vscbox wrote. Trailing empty ones add nothing, as
// when the values were lines whose final newlines were dropped.
func joinValues(vs []string) string {
	return strings.TrimRight(strings.Join(vs, "\n"), "\n")
}

// pendingChange is one file changed since the last `up` wrote .applied, and
// what applying it does to the box: narrows, widens or neutral.
type pendingChange struct {
	File   string `json:"file"`
	Effect string `json:"effect"`
}

// pendingChanges is each file changed since the last `up` wrote .applied.
// Nothing before a first start. A secrets file it refuses ends it, with
// nothing, and the error.
func (a *app) pendingChanges(p string) ([]pendingChange, error) {
	af := p + "/.applied"
	if !isRegular(af) || isSymlink(af) {
		return nil, nil
	}
	var b []pendingChange
	// The settings: vscbox.conf and the global config, judged key by key.
	if appliedField(af, "conf") != fileVersionWord(p+"/vscbox.conf") || appliedField(af, "global") != fileVersionWord(a.globalConf()) {
		worst := "neutral"
		// A last line with no newline is not read.
		data, _ := readFile(af)
		s := strings.ReplaceAll(string(data), "\x00", "")
		if i := strings.LastIndexByte(s, '\n'); i >= 0 {
			s = s[:i+1]
		} else {
			s = ""
		}
		for _, l := range ascii.Lines(s) {
			// .applied, a file vscbox wrote: kind, key, value.
			x := ascii.FieldsN(l, "\t", 3)
			if x[0] != "setting" {
				continue
			}
			k, old := x[1], x[2]
			v := a.cfg.Value(p, k, a.cfg.Source(p, k))
			switch settingChange(k, old, v) {
			case "narrows":
				worst = "narrows"
			case "widens":
				if worst != "narrows" {
					worst = "widens"
				}
			}
		}
		b = append(b, pendingChange{"vscbox.conf", worst})
	}
	// egress.allow and the stanzas' hosts, as one allowlist.
	egSame := appliedField(af, "egress") == fileVersionWord(p+"/egress.allow")
	dfSame := appliedField(af, "dockerfile") == fileVersionWord(p+"/image/Dockerfile")
	if !egSame || !dfSame {
		oldSet := setOf(appliedColumn(af, "allow"))
		newSet := setOf(a.allowListQuiet(p))
		cls := "neutral"
		if !maps.Equal(oldSet, newSet) {
			cls = "narrows"
			for e := range newSet {
				if !oldSet[e] {
					cls = "widens"
					break
				}
			}
		}
		if !egSame {
			b = append(b, pendingChange{"egress.allow", cls})
		}
		if !dfSame {
			b = append(b, pendingChange{"image/Dockerfile", cls})
		}
	}
	if appliedField(af, "compose") != fileVersionWord(p+"/compose.yaml") {
		b = append(b, pendingChange{"compose.yaml", "neutral"})
	}
	// A secret no longer bound is now in the box as its real value: widens.
	if appliedField(af, "bindings") != fileVersionWord(secrets.BindingsFile(p)) {
		oldSet := setOf(appliedColumn(af, "bound"))
		newSet := setOf(boundKeysQuiet(p))
		cls := "neutral"
		for e := range oldSet {
			if !newSet[e] {
				cls = "widens"
			}
		}
		if cls != "widens" {
			for e := range newSet {
				if !oldSet[e] {
					cls = "narrows"
				}
			}
		}
		b = append(b, pendingChange{"secrets.bindings", cls})
	}
	// Secrets & password: read from .vault when active (locked) or legacy
	// .secrets/.password pre-migration. A value replaced is neutral; a new
	// secret the proxy does not inject puts a real value in the box (widens);
	// one removed is still in the box until `up` (narrows).
	curSecVer, curPassVer, curKeys, kerr := a.appliedSecretsState(p)
	if old := appliedField(af, "secrets"); old != "" && old != curSecVer {
		if kerr != nil {
			return nil, kerr
		}
		oldSet := setOf(appliedColumn(af, "secret"))
		newSet := setOf(curKeys)
		boundSet := setOf(boundKeysQuiet(p))
		cls := "neutral"
		for e := range newSet {
			if !oldSet[e] && !boundSet[e] {
				cls = "widens"
			}
		}
		for e := range oldSet {
			if !newSet[e] {
				cls = "narrows"
			}
		}
		b = append(b, pendingChange{".secrets", cls})
	}
	// Password: `password --new` replaced it, and the editor keeps the old one
	// until `up`. Neutral: it changes who can sign in, not what the box may
	// reach. An older .applied without the line says nothing.
	if old := appliedField(af, "password"); old != "" && old != curPassVer {
		b = append(b, pendingChange{".password", "neutral"})
	}
	// Services: added, removed or changed.
	for _, f := range entries(p+"/services", ".yaml") {
		if !isRegular(f) {
			continue
		}
		svc := baseNoSuffix(f, ".yaml")
		var vs []string
		for _, rec := range readFileLines(af) {
			fields := strings.Split(rec, "\t")
			if fieldAt(fields, 0) == "service" && fieldAt(fields, 1) == svc {
				vs = append(vs, fieldAt(fields, 2))
			}
		}
		if joinValues(vs) != fileVersionWord(f) {
			b = append(b, pendingChange{"services/" + baseNoSuffix(f, ""), "neutral"})
		}
	}
	for _, l := range appliedColumn(af, "service") {
		k := strings.Trim(l, " \t\n")
		if !isRegular(p + "/services/" + k + ".yaml") {
			b = append(b, pendingChange{"services/" + k + ".yaml", "neutral"})
		}
	}
	return b, nil
}

// appliedColumn returns the second tab-separated field of every line in af
// whose first field equals kind.
func appliedColumn(af, kind string) []string {
	var res []string
	for _, rec := range readFileLines(af) {
		f := strings.Split(rec, "\t")
		if fieldAt(f, 0) == kind {
			res = append(res, fieldAt(f, 1))
		}
	}
	return res
}
