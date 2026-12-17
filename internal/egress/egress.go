// Package egress is the allowlist's grammar: one entry (Entry), an
// egress.allow file (Scan, Read), the stanza hosts in a Dockerfile, the list
// the proxy is given (AllowList), and the VSCBOX_EGRESS settings (Validate).
package egress

import (
	"bytes"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
)

// VMHostLoopback is the address inside the VM that reaches
// your Mac's 127.0.0.1.
const VMHostLoopback = "192.168.5.2"

// lower is s with ASCII upper case made lower, nothing else (as the C
// locale does).
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parsePort validates a decimal port string (1..65535) and strips leading
// zeros. At most 5 digits before arithmetic, so a huge number cannot overflow.
func parsePort(port string) (string, bool) {
	if port == "" || !allDigits(port) || len(port) > 5 {
		return "", false
	}
	n, _ := strconv.Atoi(port)
	if n < 1 || n > 65535 {
		return "", false
	}
	return strconv.Itoa(n), true
}

// Entry is one hostname allowlist entry, normalised, or why it
// is refused. Strictly hostname-only (no IP literals); credential bindings and
// Dockerfile `# vscbox-egress:` stanzas depend on that. Hosts are lowercased
// and lose a trailing dot, a port loses its leading zeros, and a wildcard is
// only ever the leftmost label.
func Entry(raw string) (entry, why string, ok bool) {
	// Trailing newlines are not part of an entry.
	e := strings.TrimRight(lower(raw), "\n")
	switch {
	case strings.Contains(e, "/"):
		return "", "name the host only, with no scheme (https://) or path", false
	case e == "*" || e == "**" || strings.HasPrefix(e, "*:") || strings.HasPrefix(e, "**:") || e == "*." || e == "**.":
		return "", "a bare wildcard would allow every host; set VSCBOX_EGRESS=open for that", false
	case strings.Count(e, ":") >= 2 || strings.HasPrefix(e, "["):
		return "", "IPv6 addresses are not accepted; name the host", false
	}
	host, port := e, ""
	if i := strings.IndexByte(e, ':'); i >= 0 {
		host, port = e[:i], e[i+1:]
		p, ok := parsePort(port)
		if !ok {
			return "", "the port must be a number from 1 to 65535", false
		}
		port = p
	}
	host = strings.TrimSuffix(host, ".")
	switch {
	case host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "host.docker.internal" ||
		host == "host.lima.internal" || host == "gateway.docker.internal":
		return "", "that names your Mac or this machine, which the box must not reach", false
	}
	if len(host) > 253 {
		return "", "host names are at most 253 characters", false
	}
	// One label at a time.
	rest, n, lits, wild, last := host, 0, 0, "", ""
	for {
		label := rest
		if i := strings.IndexByte(rest, '.'); i >= 0 {
			label = rest[:i]
		}
		n++
		if n == 1 && (label == "*" || label == "**") {
			wild = label
		} else {
			if !validLabel(label) {
				return "", "'" + label + "' is not a valid part of a host name (letters, digits, - and _)", false
			}
			if len(label) > 63 {
				return "", "each part of a host name is at most 63 characters", false
			}
			lits++
			last = label
		}
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			break
		}
		rest = rest[i+1:]
	}
	if n < 2 {
		return "", "a single-label name is not a public host (write example.com, not example)", false
	}
	if wild != "" && lits < 2 {
		return "", "a wildcard needs at least two labels after it (*.example.com, not *.com)", false
	}
	if allDigits(last) {
		return "", "IP addresses are not accepted; name the host", false
	}
	if port != "" {
		return host + ":" + port, "", true
	}
	return host, "", true
}

// AllowEntry validates one egress.allow entry: either a hostname (via Entry)
// or an exact private IP literal (IPv4 or bracketed IPv6, with optional :port)
// covered by exempt (global VSCBOX_EGRESS_ALLOW_PRIVATE) and never in the
// never-exempt ranges (loopback, link-local, VM gateway).
func AllowEntry(raw string, exempt []netip.Prefix) (entry, why string, ok bool) {
	entry, why, st := allowEntry(raw, exempt)
	if st != entryOK {
		return "", why, false
	}
	return entry, why, true
}

// entryState is what an egress.allow line is: usable, wrong, or a private IP
// literal that is right in itself but not covered by the global exemption.
//
// The third is not an error in the workspace's file. It is the global key
// turned off: VSCBOX_EGRESS_ALLOW_PRIVATE narrowed or cleared after the entry
// was added. Refusing the workspace for it would stop the very `up` that
// recreates the proxy with the narrower exemption, so a box already running
// would keep reaching the address until it was stopped. Such an entry is left
// out of the list instead, with a warning, and the narrowing applies like any
// other at the next `up` (or `vscbox allow`, which recreates the proxy).
type entryState int

const (
	entryOK entryState = iota
	entryBad
	entryUncovered
)

// fromEntry is Entry's answer as an entryState.
func fromEntry(e, why string, ok bool) (string, string, entryState) {
	if ok {
		return e, why, entryOK
	}
	return e, why, entryBad
}

func allowEntry(raw string, exempt []netip.Prefix) (string, string, entryState) {
	e := strings.TrimRight(lower(raw), "\n")
	if strings.Contains(e, "/") {
		return fromEntry(Entry(raw))
	}
	if strings.HasPrefix(e, "[") {
		end := strings.IndexByte(e, ']')
		if end < 0 {
			return "", "IPv6 addresses must be bracketed like [fd00::1] or [fd00::1]:11434", entryBad
		}
		hostPart, rest := e[1:end], e[end+1:]
		port := ""
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "the port must be a number from 1 to 65535", entryBad
			}
			p, ok := parsePort(rest[1:])
			if !ok {
				return "", "the port must be a number from 1 to 65535", entryBad
			}
			port = p
		}
		if strings.Contains(hostPart, "%") {
			return "", "IPv6 zone IDs are not accepted", entryBad
		}
		addr, err := netip.ParseAddr(hostPart)
		if err != nil || !addr.Is6() {
			return "", "not a valid IPv6 address", entryBad
		}
		return allowIP(addr, port, exempt)
	}
	// Bare unbracketed IPv6 is refused; give a bracket hint when it's a valid
	// private IPv6 address so the user knows the exact spelling.
	if strings.Count(e, ":") >= 2 {
		if why := bracketHint(e); why != "" {
			return "", why, entryBad
		}
		return fromEntry(Entry(raw))
	}
	host, port, hasColon := strings.Cut(e, ":")
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
		if hasColon {
			p, ok := parsePort(port)
			if !ok {
				return "", "the port must be a number from 1 to 65535", entryBad
			}
			port = p
		}
		return allowIP(addr, port, exempt)
	}
	return fromEntry(Entry(raw))
}

// bracketHint is the spelling to suggest for an unbracketed IPv6 entry, or "".
// Without brackets a trailing ":<digits>" is ambiguous: fd00::1:8080 is a
// whole address, and also fd00::1 with port 8080. So the hint names each
// reading that is a private IPv6 address, rather than guessing one: guessing
// the whole address would have the user allow a different host on ports 80
// and 443 than the one they meant.
func bracketHint(e string) string {
	private6 := func(s string) (netip.Addr, bool) {
		a, err := netip.ParseAddr(s)
		return a, err == nil && a.Is6() && a.Zone() == "" && !a.Is4In6() && isPrivateExemptionTarget(a)
	}
	whole, port := "", ""
	if a, ok := private6(e); ok {
		whole = "[" + a.String() + "]"
	}
	if i := strings.LastIndexByte(e, ':'); i > 0 {
		if a, ok := private6(e[:i]); ok {
			if p, ok := parsePort(e[i+1:]); ok {
				port = "[" + a.String() + "]:" + p
			}
		}
	}
	switch {
	case whole != "" && port != "":
		return "IPv6 addresses must be bracketed: write " + port + " if the last part is a port, or " + whole + " if it is part of the address"
	case port != "":
		return "IPv6 addresses must be bracketed (write " + port + ")"
	case whole != "":
		return "IPv6 addresses must be bracketed (write " + whole + ")"
	}
	return ""
}

func allowIP(addr netip.Addr, port string, exempt []netip.Prefix) (string, string, entryState) {
	if isNeverExempt(addr) {
		if addr.Unmap() == netip.MustParseAddr(VMHostLoopback) {
			return "", VMHostLoopback + " is the VM's gateway to your Mac's 127.0.0.1, which the box must not reach", entryBad
		}
		return "", addr.String() + " is a loopback or link-local address, which reaches this machine", entryBad
	}
	if addr.Is4In6() {
		return "", "write the IPv4 address directly instead of an IPv4-mapped IPv6 address", entryBad
	}
	if !isPrivateExemptionTarget(addr) {
		if addr.Is6() {
			return "", "IPv6 addresses are not accepted; name the host", entryBad
		}
		return "", "IP addresses are not accepted; name the host", entryBad
	}
	h := addr.String()
	if addr.Is6() {
		h = "[" + h + "]"
	}
	if port != "" {
		h += ":" + port
	}
	for _, pfx := range exempt {
		if pfx.Contains(addr) {
			return h, "", entryOK
		}
	}
	bits := "/32"
	if addr.Is6() {
		bits = "/128"
	}
	return h, addr.String() + " is a private IP not covered by VSCBOX_EGRESS_ALLOW_PRIVATE; exempt it in global config first (e.g. VSCBOX_EGRESS_ALLOW_PRIVATE=" + addr.String() + bits + ")", entryUncovered
}

// AllowEntryFor validates one egress.allow entry against a
// VSCBOX_EGRESS_ALLOW_PRIVATE value, the loaded global setting.
func AllowEntryFor(raw, allowPrivate string) (entry, why string, ok bool) {
	return AllowEntry(raw, ParsePrivate(allowPrivate))
}

// Settings is what reading a workspace's allowlist takes from its loaded
// settings and from the command reading it.
type Settings struct {
	// AllowPrivate is VSCBOX_EGRESS_ALLOW_PRIVATE: the private ranges an
	// IP literal may be in.
	AllowPrivate string
	// Lib is VSCBOX_LIB: its templates/egress.allow is the list of a
	// workspace that has none yet.
	Lib string
	// EgressFile and Dockerfile are the files `check --file` proposes, read
	// in place of the workspace's egress.allow and image/Dockerfile; "" for
	// the workspace's own.
	EgressFile, Dockerfile string
}

func (s Settings) egressFile(ws string) string { return conf.Or(s.EgressFile, ws+"/egress.allow") }
func (s Settings) dockerfile(ws string) string { return conf.Or(s.Dockerfile, ws+"/image/Dockerfile") }

// validLabel is the negation of `”|-*|*-|*[!a-z0-9_-]*`.
func validLabel(l string) bool {
	if l == "" || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// TrimSpace is s without its leading and trailing ASCII white space.
func TrimSpace(s string) string {
	i, j := 0, len(s)
	for i < j && ascii.IsSpace(s[i]) {
		i++
	}
	for j > i && ascii.IsSpace(s[j-1]) {
		j--
	}
	return s[i:j]
}

// Verdict is one entry of an allowlist, judged. State is "ok" (Entry is the
// entry normalised), "bad" (refused: Entry is the line as written, Why the
// reason), or "off" (a private IP literal VSCBOX_EGRESS_ALLOW_PRIVATE does not
// cover, entryState: left out, not refused). Line is the entry's line number.
type Verdict struct {
	State string
	Line  int
	Entry string
	Why   string
}

// Scan is each entry of an allowlist, judged: the one reading of the format,
// shared by `up` (Read) and by `vscbox check`, which reports each bad line
// against its number. allowPrivate is VSCBOX_EGRESS_ALLOW_PRIVATE.
func Scan(data []byte, allowPrivate string) []Verdict {
	exempt := ParsePrivate(allowPrivate)
	return scanWith(data, func(line string) (string, string, entryState) {
		return allowEntry(line, exempt)
	})
}

// ScanHosts is Scan restricted strictly to hostnames (never IP literals), used
// for Dockerfile `# vscbox-egress:` stanza hosts.
func ScanHosts(data []byte) []Verdict {
	return scanWith(data, func(line string) (string, string, entryState) {
		return fromEntry(Entry(line))
	})
}

func scanWith(data []byte, judge func(string) (string, string, entryState)) []Verdict {
	var vs []Verdict
	for n, line := range conf.Lines(data) {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.IndexFunc(line, func(r rune) bool { return r < 0x80 && ascii.IsSpace(byte(r)) }) >= 0 {
			vs = append(vs, Verdict{State: "bad", Line: n + 1, Entry: line, Why: "one host per line"})
			continue
		}
		switch e, why, st := judge(line); st {
		case entryOK:
			vs = append(vs, Verdict{State: "ok", Line: n + 1, Entry: e})
		case entryUncovered:
			vs = append(vs, Verdict{State: "off", Line: n + 1, Entry: line, Why: why})
		default:
			vs = append(vs, Verdict{State: "bad", Line: n + 1, Entry: line, Why: why})
		}
	}
	return vs
}

// ScanFile is the file's Scan. A file that cannot be opened is its diagnostic
// and nothing scanned.
func ScanFile(f, allowPrivate string) []Verdict {
	return scanFileWith(f, func(data []byte) []Verdict { return Scan(data, allowPrivate) })
}

func scanFileWith(f string, scan func([]byte) []Verdict) []Verdict {
	data, err := os.ReadFile(f)
	if err != nil {
		out.DiagErr(&out.FileErr{Op: "read", Path: f, Err: err})
		return nil
	}
	return scan(data)
}

// Read is a file's entries, normalised.
// Everything after a # is a comment. Every bad line is listed, then vscbox
// stops: an entry silently dropped would be a host the box unexpectedly
// cannot reach, and one silently "fixed" could be one it unexpectedly can.
// The one exception is a private IP literal the global exemption no longer
// covers, which is left out (entryState) and warned of by WarnLeftOut.
// Nothing, with the refusal, for a file it refuses.
func Read(f, allowPrivate string) ([]string, error) {
	ok, err := readInto(f, func(data []byte) []Verdict { return Scan(data, allowPrivate) })
	if err != nil {
		return nil, err
	}
	return ok, nil
}

// ReadKeep is Read for a caller that wants the entries even when the file is
// refused: those before a refusal included (the refusal comes after the
// whole file is read), and the refusal.
func ReadKeep(f, allowPrivate string) ([]string, error) {
	return readInto(f, func(data []byte) []Verdict { return Scan(data, allowPrivate) })
}

func readInto(f string, scan func([]byte) []Verdict) ([]string, error) {
	if isLink(f) {
		return nil, out.RefusedErr(f + " is a symlink. vscbox reads it on your Mac and passes it to the proxy,\n" +
			"     so it must be the file itself, in the workspace folder.")
	}
	if !isFile(f) {
		return nil, out.RefusedErr(f + " is missing")
	}
	return judgeScanned(f, scanFileWith(f, scan))
}

// judgeScanned takes a scan's verdicts on what was read from where (a file's
// path, or what the hosts came from): returns the good entries and one
// refusal naming every bad line, if there is one.
func judgeScanned(where string, scanned []Verdict) ([]string, error) {
	var ok []string
	bad := ""
	for _, v := range scanned {
		switch v.State {
		case "ok":
			ok = append(ok, v.Entry)
		case "bad":
			bad += "\n       line " + strconv.Itoa(v.Line) + ": '" + v.Entry + "' — " + v.Why
			// "off": left out of the list, not refused (entryState). Read
			// says nothing of it: it runs several times a command, some of
			// them quietly. WarnLeftOut says it once, where it applies.
		}
	}
	if bad != "" {
		return ok, out.RefusedErr(where + " has entries vscbox cannot use:" + bad)
	}
	return ok, nil
}

// LeftOut is the egress.allow lines Read leaves out of the list: private IP
// literals VSCBOX_EGRESS_ALLOW_PRIVATE no longer covers, each as
// "egress.allow line N: '<entry>' is left out: <why>". Nothing for a file
// Read would refuse or could not open; that is Read's to say.
func LeftOut(ws string, s Settings) []string {
	f := s.egressFile(ws)
	if isLink(f) || !isFile(f) {
		return nil
	}
	data, err := os.ReadFile(f)
	if err != nil {
		return nil
	}
	var r []string
	for _, v := range Scan(data, s.AllowPrivate) {
		if v.State == "off" {
			r = append(r, "egress.allow line "+strconv.Itoa(v.Line)+": '"+v.Entry+"' is left out: "+v.Why)
		}
	}
	return r
}

// WarnLeftOut warns of each line LeftOut finds: a host the box will not reach,
// said where the list is about to be applied.
func WarnLeftOut(ws string, s Settings) {
	for _, w := range LeftOut(ws, s) {
		out.Warn(w)
	}
}

func isLink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}
func isFile(p string) bool { st, err := os.Stat(p); return err == nil && st.Mode().IsRegular() }

// StanzaLine is one host of StanzaLines.
type StanzaLine struct {
	Line int
	On   bool
	Host string
}

// stanzaEgressPrefix is /^[[:space:]]*#[[:space:]]*vscbox-egress:/, and what
// the sub() of it and of the spaces after it leaves.
func stanzaEgressRest(l string) (string, bool) {
	i := 0
	for i < len(l) && ascii.IsSpace(l[i]) {
		i++
	}
	if i >= len(l) || l[i] != '#' {
		return "", false
	}
	i++
	for i < len(l) && ascii.IsSpace(l[i]) {
		i++
	}
	if !strings.HasPrefix(l[i:], "vscbox-egress:") {
		return "", false
	}
	i += len("vscbox-egress:")
	for i < len(l) && ascii.IsSpace(l[i]) {
		i++
	}
	return l[i:], true
}

func comment(l string) bool {
	t := strings.TrimLeftFunc(l, func(r rune) bool { return r < 0x80 && ascii.IsSpace(byte(r)) })
	return strings.HasPrefix(t, "#")
}

// StanzaLines is every host on a `# vscbox-egress:` line
// of a Dockerfile, with its line number and whether its stanza is on. A
// stanza counts as enabled when the block the comment introduces contains at
// least one uncommented instruction; blocks are separated by blank lines.
func StanzaLines(data []byte) []StanzaLine {
	var res, pend []StanzaLine
	enabled := false
	flush := func() {
		for _, p := range pend {
			p.On = enabled
			res = append(res, p)
		}
		pend, enabled = nil, false
	}
	for n, l := range ascii.Lines(string(data)) {
		switch {
		case ascii.Blank(l):
			flush()
		case func() bool { _, ok := stanzaEgressRest(l); return ok }():
			rest, _ := stanzaEgressRest(l)
			for _, h := range ascii.Fields(rest) {
				pend = append(pend, StanzaLine{Line: n + 1, Host: h})
			}
		case comment(l):
		case strings.IndexFunc(l, func(r rune) bool { return !(r < 0x80 && ascii.IsSpace(byte(r))) }) >= 0:
			enabled = true
		}
	}
	flush()
	return res
}

// StanzaDomains is the hosts of the enabled stanzas of the
// workspace's Dockerfile (or the one `check --file dockerfile` proposes), one
// per line, in order.
func StanzaDomains(ws string, s Settings) ([]string, error) {
	_, on, err := stanzaHosts(ws, s)
	if err != nil {
		return nil, err
	}
	var hs []string
	for _, s := range on {
		hs = append(hs, s.Host)
	}
	return hs, nil
}

// stanzaHosts is the Dockerfile StanzaDomains reads, and its enabled stanzas'
// hosts with the line each is on.
func stanzaHosts(ws string, s Settings) (string, []StanzaLine, error) {
	f := s.dockerfile(ws)
	if !isFile(f) || isLink(f) {
		return f, nil, nil
	}
	data, err := os.ReadFile(f)
	if err != nil {
		out.DiagErr(&out.FileErr{Op: "read", Path: f, Err: err})
		return f, nil, nil
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return f, nil, out.RefusedErr(f + " contains a NUL byte")
	}
	var on []StanzaLine
	for _, s := range StanzaLines(data) {
		if s.On {
			on = append(on, s)
		}
	}
	return f, on, nil
}

// AllowList is the workspace's allowlist as the proxy
// gets it — its egress.allow (or the one `check --file egress` proposes), or
// the default for a workspace that has none yet, then the hosts of its enabled
// stanzas, each read by the same reader, the first of each kept.
func AllowList(ws string, s Settings) ([]string, error) {
	ea := s.egressFile(ws)
	// A refusal of the file ends the command, for every caller.
	if !(exists(ea) || isLink(ea)) {
		ea = s.Lib + "/templates/egress.allow"
	}
	base, err := Read(ea, s.AllowPrivate)
	if err != nil {
		return nil, err
	}
	// Stanza domains are validated by the same reader, so a typo in a
	// `# vscbox-egress:` line is refused with its Dockerfile line number
	// rather than silently dropped — the entry would otherwise be a host the
	// box unexpectedly cannot reach.
	df, on, err := stanzaHosts(ws, s)
	if err != nil {
		return nil, err
	}
	var sd []string
	if len(on) > 0 {
		hs := make([]string, 0, len(on))
		for _, h := range on {
			hs = append(hs, h.Host)
		}
		// Read as egress.allow is, but hosts only (never IP literals), one
		// host per line; a verdict's line number is then made the
		// Dockerfile's own.
		scanned := ScanHosts([]byte(strings.Join(hs, "\n") + "\n"))
		for i, v := range scanned {
			if v.State != "ok" && v.Line >= 1 && v.Line <= len(on) {
				scanned[i].Line = on[v.Line-1].Line
			}
		}
		if sd, err = judgeScanned(df, scanned); err != nil {
			return nil, err
		}
	}
	seen := make(map[string]bool, len(base)+len(sd))
	var res []string
	for _, list := range [][]string{base, sd} {
		for _, l := range list {
			if l == "" || seen[l] {
				continue
			}
			seen[l] = true
			res = append(res, l)
		}
	}
	return res, nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// IP4Int is a dotted quad as a number, or false if it is not one.
func IP4Int(s string) (int64, bool) {
	if s == "" || strings.Trim(s, "0123456789.") != "" || s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return 0, false
	}
	p := strings.Split(s, ".")
	if len(p) != 4 {
		return 0, false
	}
	var v int64
	for _, x := range p {
		if len(x) > 3 {
			return 0, false
		}
		n, _ := strconv.Atoi(x)
		if n > 255 {
			return 0, false
		}
		v = v<<8 + int64(n)
	}
	return v, true
}

var (
	v4LoopbackAndLinkLocal = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
	}
	v4VMGateway            = netip.MustParsePrefix(VMHostLoopback + "/32")
	v6LoopbackAndLinkLocal = []netip.Prefix{
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("::ffff:127.0.0.0/104"),
		netip.MustParsePrefix("::ffff:169.254.0.0/112"),
	}
	v6VMGateway = netip.MustParsePrefix("::ffff:" + VMHostLoopback + "/128")
	// Private ranges eligible for IP literals when also covered by global
	// VSCBOX_EGRESS_ALLOW_PRIVATE; matches egress.py's PRIVATE_EXEMPTIBLE.
	privateExemptionRanges = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

func isNeverExempt(addr netip.Addr) bool {
	if v6VMGateway.Contains(addr) {
		return true
	}
	for _, pfx := range v6LoopbackAndLinkLocal {
		if pfx.Contains(addr) {
			return true
		}
	}
	u := addr.Unmap()
	if v4VMGateway.Contains(u) {
		return true
	}
	for _, pfx := range v4LoopbackAndLinkLocal {
		if pfx.Contains(u) {
			return true
		}
	}
	return false
}

func isPrivateExemptionTarget(addr netip.Addr) bool {
	if addr.Is4In6() || isNeverExempt(addr) {
		return false
	}
	for _, pfx := range privateExemptionRanges {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// parsePrivateToken parses and validates one CIDR entry of
// VSCBOX_EGRESS_ALLOW_PRIVATE, returning its masked prefix or the refusal
// message. Shared by Validate and ParsePrivate so both enforce identical
// prefix-length and never-exempt rules.
func parsePrivateToken(raw string) (netip.Prefix, string, bool) {
	c := strings.TrimRight(lower(raw), "\n")
	ip, bits, ok := strings.Cut(c, "/")
	if !ok {
		return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE entries are address ranges like 10.20.0.0/16 (got: " + c + ")", false
	}
	if bits == "" || !allDigits(bits) {
		return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE: '" + c + "' needs a prefix length after the /", false
	}
	// Parse the prefix length once as decimal so leading zeros (e.g. /08, /010)
	// are never misread as octal or rejected by octal arithmetic.
	nb, err := strconv.ParseInt(bits, 10, 64)
	if netv4, ok := IP4Int(ip); ok {
		if err != nil || nb < 8 || nb > 32 {
			return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE: '" + c + "' — the prefix length must be 8 to 32", false
		}
		addr := netip.AddrFrom4([4]byte{byte(netv4 >> 24), byte(netv4 >> 16), byte(netv4 >> 8), byte(netv4)})
		pfx := netip.PrefixFrom(addr, int(nb)).Masked()
		if pfx.Overlaps(v4VMGateway) {
			return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE: '" + c + "' contains " + VMHostLoopback + ", the VM's gateway to your Mac's 127.0.0.1", false
		}
		for _, blocked := range v4LoopbackAndLinkLocal {
			if pfx.Overlaps(blocked) {
				return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE: '" + c + "' covers loopback or link-local addresses, which reach this machine", false
			}
		}
		return pfx, "", true
	}
	addr, aerr := netip.ParseAddr(ip)
	if aerr != nil || !addr.Is6() || addr.Zone() != "" {
		return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE: '" + c + "' is not an address range", false
	}
	if err != nil || nb < 8 || nb > 128 {
		return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE: '" + c + "' — the prefix length must be 8 to 128", false
	}
	pfx := netip.PrefixFrom(addr, int(nb)).Masked()
	for _, blocked := range v6LoopbackAndLinkLocal {
		if pfx.Overlaps(blocked) {
			return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE: '" + c + "' covers loopback or link-local addresses, which reach this machine", false
		}
	}
	if pfx.Overlaps(v6VMGateway) {
		return netip.Prefix{}, "VSCBOX_EGRESS_ALLOW_PRIVATE: '" + c + "' contains " + VMHostLoopback + ", the VM's gateway to your Mac's 127.0.0.1", false
	}
	return pfx, "", true
}

// ParsePrivate parses all valid, non-never-exempt CIDR prefixes from a
// VSCBOX_EGRESS_ALLOW_PRIVATE value. Invalid or never-exempt tokens are
// omitted (fail-closed); Validate still refuses them explicitly.
func ParsePrivate(raw string) []netip.Prefix {
	var res []netip.Prefix
	for _, c := range strings.Fields(raw) {
		if pfx, _, ok := parsePrivateToken(c); ok {
			res = append(res, pfx)
		}
	}
	return res
}

// Validate is VSCBOX_EGRESS and VSCBOX_EGRESS_ALLOW_PRIVATE,
// checked before anything is rendered. The private exemption exists for
// corporate hosts (an internal package mirror); a range that takes in the
// VM's gateway, loopback or link-local would give the box your Mac's
// 127.0.0.1 or the VM itself back through the proxy, so it is refused here and
// ignored by the proxy as well. mode and allowPrivate are the two settings.
func Validate(mode, allowPrivate string) error {
	switch v := mode; v {
	case "allowlist", "open":
	default:
		return out.RefusedErr("VSCBOX_EGRESS must be allowlist or open (got: '" + v + "')")
	}
	for _, c := range strings.Fields(allowPrivate) {
		if _, why, ok := parsePrivateToken(c); !ok {
			return out.RefusedErr(why)
		}
	}
	return nil
}
