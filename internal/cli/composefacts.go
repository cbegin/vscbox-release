package cli

import (
	"sort"
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
)

// The compose model's readers: composeFacts, networkFacts and networkJudge,
// and reportProblems, the reading composeCheck and networkCheck give their
// findings.
// No YAML library: the refusals
// depend on this exact line-by-line reading of compose's canonical form, and
// a library would read some texts differently.

// leadSpaces is the length of the run of spaces at the start of l, and the
// rest.
func leadSpaces(l string) (int, string) {
	i := 0
	for i < len(l) && l[i] == ' ' {
		i++
	}
	return i, l[i:]
}

// composeFactsUnq is a scalar's text: a double-quoted scalar's inside as it
// is; a single-quoted one's with each ” made one '.
func composeFactsUnq(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

// fact is one thing composeFacts or networkFacts read in the model: its kind,
// then its fields, by position. Typed rather than written as a line of text
// and split again, so a field holding a tab, or an empty one, stays where it
// is.
type fact []string

// at is the fact's field i (0 is the kind), or "" past its end.
func (f fact) at(i int) string {
	if i < len(f) {
		return f[i]
	}
	return ""
}

// finding is one line of a report: what the judges found in the model. State
// is ok, LEAK or BROKEN; Svc is the service, or "-" for the model as a whole.
type finding struct {
	State string `json:"state"`
	Svc   string `json:"svc"`
	Text  string `json:"text"`
}

// composeFacts is compose's canonical YAML in, one fact per thing read out,
// for the judge. compose prints its
// canonical form: two spaces per level, one key per line, block scalars
// indented deeper than their key. So a key's level is its exact indent, and
// text inside a multi-line value can never pass for a key at the level a rule
// looks at. Anything odd (a quoted or complex key) comes out as an unknown
// key, which is refused.
func composeFacts(in string) []fact {
	var fs []fact
	add := func(f ...string) { fs = append(fs, fact(f)) }
	var top, vol, svc, skey, bkey, vtype, vsrc string
	for _, rec := range ascii.Lines(in) {
		ind, rest := leadSpaces(rec)
		if rest == "" {
			continue
		}
		item := false
		if strings.HasPrefix(rest, "- ") {
			item, rest = true, rest[2:]
		}
		k, v := "", ""
		if i := strings.Index(rest, ": "); i >= 0 {
			k, v = rest[:i], composeFactsUnq(rest[i+2:])
		} else if strings.HasSuffix(rest, ":") {
			k = rest[:len(rest)-1]
		} else {
			v = composeFactsUnq(rest)
		}
		switch {
		case ind == 0:
			top = k
			if v != "" {
				add("top", k, v)
			} else {
				add("top", k)
			}
			continue
		// Top-level volumes: the name and external flag of each, so the
		// check can tell that `work` is still the code volume of this
		// workspace.
		case top == "volumes" && ind == 2:
			vol = k
			continue
		case top == "volumes" && ind == 4 && (k == "name" || k == "external"):
			add("volume", vol, k, v)
			continue
		case top != "services":
			continue
		case ind == 2:
			svc, skey, bkey = k, "", ""
			add("service", svc)
			continue
		case ind == 4:
			skey, bkey = k, ""
			add("key", svc, k)
			// Kept keys whose VALUE decides whether they are safe.
			// network_mode is checked here as well as in networkReport,
			// which runs at `up` only and not when egress is open: `host` is
			// never all right, whatever the mode.
			if k == "network_mode" && v != "" {
				add("value", svc, k, v)
			}
			continue
		// security_opt: a list. vscbox writes no-new-privileges:true itself,
		// so the key cannot simply be refused — each entry is judged
		// instead.
		case ind == 6 && skey == "security_opt" && item:
			add("value", svc, "security_opt", v)
			continue
		// devices: the same treatment, for the same reason — vscbox renders
		// one device for a box with its own Docker daemon, and every other
		// one stays refused. Compose canonicalises the long form, so the
		// path arrives either as a bare item or under source:.
		case ind == 6 && skey == "devices" && item && k == "":
			add("value", svc, "devices", v)
			continue
		case ind == 6 && skey == "devices" && item && k == "source":
			add("value", svc, "devices", v)
			continue
		// volumes: compose canonicalises every form to type/source/target,
		// so one reading covers `- /a:/b`, the long syntax and a named
		// volume.
		case ind == 6 && skey == "volumes" && item && k == "type":
			vtype, vsrc = v, ""
			continue
		case ind == 8 && skey == "volumes" && k == "source":
			vsrc = v
			add("mount", svc, vtype, v)
			continue
		case ind == 8 && skey == "volumes" && k == "target":
			s := vsrc
			if s == "" {
				s = "-"
			}
			add("target", svc, vtype, s, v)
			continue
		case ind == 6 && skey == "build" && !item:
			bkey = k
			if v != "" {
				add("build", svc, k, v)
			} else {
				add("build", svc, k)
			}
			continue
		case ind == 8 && skey == "build" && bkey == "cache_from" && item:
			add("cache_from", svc, v)
			continue
		case ind == 6 && skey == "env_file" && item && (k == "path" || k == ""):
			add("env_file", svc, v)
			continue
		case ind == 8 && skey == "env_file" && k == "path":
			add("env_file", svc, v)
			continue
		}
	}
	return fs
}

// networkFactsUnq is a scalar with either kind of quote taken off, its
// inside as it is.
func networkFactsUnq(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

// networkFacts is the same canonical-form reading as composeFacts, for
// networkReport.
func networkFacts(in string) []fact {
	var fs []fact
	add := func(f ...string) { fs = append(fs, fact(f)) }
	var top, svc, skey, net string
	for _, rec := range ascii.Lines(in) {
		ind, rest := leadSpaces(rec)
		if rest == "" || strings.HasPrefix(rest, "- ") {
			continue
		}
		k, v := "", ""
		if i := strings.Index(rest, ": "); i >= 0 {
			k, v = networkFactsUnq(rest[:i]), networkFactsUnq(rest[i+2:])
		} else if strings.HasSuffix(rest, ":") {
			k = networkFactsUnq(rest[:len(rest)-1])
		} else {
			continue
		}
		switch {
		case ind == 0:
			top = k
		case top == "services" && ind == 2:
			svc, skey = k, ""
		case top == "services" && ind == 4:
			skey = k
			if k == "network_mode" {
				add("mode", svc, v)
			}
			if k == "ports" {
				add("ports", svc)
			}
		case top == "services" && ind == 6 && skey == "networks":
			add("net", svc, k)
		case top == "networks" && ind == 2:
			net = k
			add("internal", net, "false")
		case top == "networks" && ind == 4 && k == "internal":
			add("internal", net, v)
		}
	}
	return fs
}

// networkJudge judges networkFacts's facts: a finding per problem and per
// service, in no particular order (the caller sorts them).
func networkJudge(facts []fact) []finding {
	side := map[string]bool{}
	for _, s := range Sidecars {
		side[s] = true
	}
	internal := map[string]bool{}
	type join struct{ svc, net string }
	var joins []join
	svcs := map[string]bool{}
	var svcOrder []string
	addSvc := func(s string) {
		if !svcs[s] {
			svcs[s] = true
			svcOrder = append(svcOrder, s)
		}
	}
	mode := map[string]string{}
	var modeOrder []string
	ports := map[string]bool{}
	var portOrder []string
	for _, f := range facts {
		f2, f3 := f.at(1), f.at(2)
		switch f.at(0) {
		case "internal":
			internal[f2] = f3 == "true"
		case "net":
			joins = append(joins, join{f2, f3})
			addSvc(f2)
		case "mode":
			if _, ok := mode[f2]; !ok {
				modeOrder = append(modeOrder, f2)
			}
			mode[f2] = f3
			addSvc(f2)
		case "ports":
			if !ports[f2] {
				ports[f2] = true
				portOrder = append(portOrder, f2)
			}
		}
	}
	var fs []finding
	bad := map[string]bool{}
	leak := func(svc, text string) {
		fs = append(fs, finding{"LEAK", svc, text})
		bad[svc] = true
	}
	for _, j := range joins {
		if side[j.svc] {
			if j.net != "default" && j.net != "outside" {
				leak(j.svc, "joins network "+j.net+": vscbox runs this sidecar on the box network and its own routed one only")
			}
		} else if !internal[j.net] {
			leak(j.svc, "joins network "+j.net+", which has a route out: it would reach the internet around the egress proxy")
		}
	}
	for _, svc := range modeOrder {
		m := mode[svc]
		if m == "none" {
			continue
		}
		if strings.HasPrefix(m, "service:") && !side[m[8:]] && !side[svc] {
			continue
		}
		leak(svc, "network_mode: "+m+" gives it a network the egress proxy does not control")
	}
	for _, svc := range portOrder {
		if svc != "ingress" {
			leak(svc, "publishes ports, which Docker does not do for a container on the internal box network. Publish through the editor with VSCBOX_EXTRA_PORTS")
		}
	}
	if !internal["default"] {
		fs = append(fs, finding{"LEAK", "-", "the default network is not internal, so every service on it has a route out"})
	}
	for _, svc := range svcOrder {
		if bad[svc] {
			continue
		}
		if side[svc] {
			fs = append(fs, finding{"ok", svc, "box network and the routed one (vscbox sidecar)"})
		} else {
			fs = append(fs, finding{"ok", svc, "internal networks only"})
		}
	}
	return fs
}

// sortFindings sorts findings by service, then state, then text, each by
// bytes: the order the network report has always been given.
func sortFindings(fs []finding) []finding {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Svc != b.Svc {
			return a.Svc < b.Svc
		}
		if a.State != b.State {
			return a.State < b.State
		}
		return a.Text < b.Text
	})
	return fs
}

// reportProblems is the reading composeCheck and networkCheck give a
// report: each finding that is not ok as "       <service>: <text>", or the
// text alone for "-", one per line, with no newline after the last ("" for a
// clean report).
func reportProblems(fs []finding) string {
	var ls []string
	for _, f := range fs {
		switch {
		case f.State == "ok":
		case f.Svc == "-":
			ls = append(ls, "       "+f.Text)
		default:
			ls = append(ls, "       "+f.Svc+": "+f.Text)
		}
	}
	return strings.Join(ls, "\n")
}

// rawRefs scans one compose file's lines for include: and extends: written as
// a key, at the start of a line or after { or , in flow style, quoted or not;
// whole-line comments are skipped. f is the file name reported in messages.
func rawRefs(f string, recs []string) []finding {
	var fs []finding
	for nr, l := range recs {
		if rawComment(l) {
			continue
		}
		if rawRefAt(l, 0, true) || rawRefFlow(l) {
			fs = append(fs, finding{"LEAK", "-", f + " line " + strconv.Itoa(nr+1) + ": include/extends reads other files on your Mac, which vscbox cannot check"})
		}
	}
	return fs
}

// rawComment is /^[[:space:]]*#/.
func rawComment(l string) bool {
	i := 0
	for i < len(l) && ascii.IsSpace(l[i]) {
		i++
	}
	return i < len(l) && l[i] == '#'
}

// rawRefAt is ["\047]?(include|extends)["\047]?[[:space:]]*: at l[i:],
// after /^[[:space:]-]*/ when lead is set (the first form), or after
// [[:space:]]* when it is not (the flow form, after its { or ,).
func rawRefAt(l string, i int, lead bool) bool {
	for i < len(l) && (ascii.IsSpace(l[i]) || lead && l[i] == '-') {
		i++
	}
	if i < len(l) && (l[i] == '"' || l[i] == '\'') {
		i++
	}
	switch {
	case strings.HasPrefix(l[i:], "include"):
		i += len("include")
	case strings.HasPrefix(l[i:], "extends"):
		i += len("extends")
	default:
		return false
	}
	if i < len(l) && (l[i] == '"' || l[i] == '\'') {
		i++
	}
	for i < len(l) && ascii.IsSpace(l[i]) {
		i++
	}
	return i < len(l) && l[i] == ':'
}

// rawRefFlow is /[{,][[:space:]]*["\047]?(include|extends)["\047]?[[:space:]]*:/
// anywhere in the line.
func rawRefFlow(l string) bool {
	for i := 0; i < len(l); i++ {
		if (l[i] == '{' || l[i] == ',') && rawRefAt(l, i+1, false) {
			return true
		}
	}
	return false
}
