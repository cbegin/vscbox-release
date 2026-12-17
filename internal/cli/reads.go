package cli

import (
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/tool"
)

// The read commands that ask the runtime about a workspace's containers:
// status, logs, egress and stats (verify is verify.go). None starts a VM to
// answer: a read that booted the VM to report a stopped box would undo `vm
// stop` or `down` just by looking.

// cmdStatus runs vscbox status [<name>]. With no name, list.
func (a *app) cmdStatus(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return a.cmdList()
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	if out.Porcelain {
		// A read, polled by the console every few seconds: it never starts a
		// VM to answer. A runtime that is down has no containers to report.
		if !a.runtimeUp() {
			return nil
		}
		ps, _ := a.composeOut(p, "ps", "-a", "--format", `{{.Service}}{{"\t"}}{{.State}}{{"\t"}}{{.Health}}`)
		for _, l := range ascii.Lines(ps + "\n") {
			f := ascii.FieldsN(l, "\t", 3) // docker compose ps
			if f[0] == "" {
				continue
			}
			out.Rec("container", f[0], f[1], f[2])
		}
		// Only a running box can be running with older settings.
		if ids, _ := a.composeOut(p, "ps", "-q"); ids != "" {
			pc, _ := a.pendingChanges(p)
			for _, c := range pc {
				out.Rec("pending", c.File, c.Effect)
			}
		}
		return nil
	}
	// Nor does it in a terminal: a read that booted the VM to report a
	// stopped box would undo `vm stop` or `down` just by looking.
	if !a.runtimeUp() {
		out.Say(name + " is not running (its VM is stopped). vscbox up " + name + " starts it.")
		return nil
	}
	return a.composeOrEnd(p, "ps")
}

// logChars is the negation of `-*|*[!A-Za-z0-9._-]*`: a service name logs
// passes to compose.
func logChars(a string) bool {
	if a == "" || a[0] == '-' {
		return a == ""
	}
	return serviceName(a)
}

// cmdLogs runs vscbox logs <name> [service...].
func (a *app) cmdLogs(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox logs <name>")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	rest := args[1:]
	if out.Porcelain {
		// A stream the console follows: it never starts a VM to answer.
		if !a.runtimeUp() {
			return out.FailErr(name + " is not running")
		}
		for _, arg := range rest {
			if !logChars(arg) {
				return out.UsageErr("usage: vscbox logs <name> [service...]")
			}
		}
		nonce := out.Nonce
		return a.composePipe(p, recordFilter(func(l string) string { return logRecord(nonce, name, l) }, nil),
			append([]string{"logs", "-f", "--no-color", "--tail", "200"}, rest...)...)
	}
	if !a.runtimeUp() {
		return out.FailErr(name + " is not running (its VM is stopped). vscbox up " + name + " starts it.")
	}
	return a.composeOrEnd(p, append([]string{"logs", "-f"}, rest...)...)
}

// logRecord is one line of `vscbox logs --porcelain`: compose's "prefix |
// text" lines as log <service> <text>, anything else as it is. The prefix
// is compose's, so the service is; the text is the container's. The editor's
// container is named vscbox-<name>; the others <name>-<svc>-<n>.
func logRecord(n, ws, line string) string {
	// A prefix of no spaces or bars, spaces, then "| ".
	i := 0
	for i < len(line) && line[i] != ' ' && line[i] != '|' {
		i++
	}
	j := i
	for j < len(line) && line[j] == ' ' {
		j++
	}
	if i == 0 || j == i || !strings.HasPrefix(line[j:], "| ") {
		return line + "\n"
	}
	p, t := line[:i], line[j+2:]
	if p == "vscbox-"+ws {
		p = "editor"
	} else {
		if strings.HasPrefix(p, ws+"-") {
			p = p[len(ws)+1:]
		}
		// The trailing -<n> taken off.
		k := len(p)
		for k > 0 && p[k-1] >= '0' && p[k-1] <= '9' {
			k--
		}
		if k < len(p) && k > 0 && p[k-1] == '-' {
			p = p[:k-1]
		}
	}
	t = strings.ReplaceAll(t, "\t", " ")
	if t == "" {
		t = "-"
	}
	return n + "log\t" + p + "\t" + t + "\n"
}

// egressRecord is one line of `vscbox egress --porcelain`: the proxy's log
// lines (templates/sidecars/egress.py, _log) as egress <time> <allow|deny|
// inject|skip|ready> <target> <reason or ->. A line that is not the proxy's
// own format is passed through as output. The box decides much of what
// reaches this log, so the console shows target and reason as text the box
// wrote.
func egressRecord(n, line string) string {
	if !egressLogLine(line) {
		return line + "\n"
	}
	f := strings.Fields(line)
	t, w := fieldAt(f, 0), fieldAt(f, 1)
	// sub(/^[^ ]+ +[^ ]+ +/, "", rest)
	k := 0
	for _, word := range []bool{true, false, true, false} {
		start := k
		for k < len(line) && (line[k] != ' ') == word {
			k++
		}
		if k == start {
			k = 0
			break
		}
	}
	rest, r := line[k:], "-"
	if i := strings.Index(rest, "  ("); i >= 0 && strings.HasSuffix(rest, ")") {
		r, rest = rest[i+3:len(rest)-1], rest[:i]
	}
	rest, r = strings.ReplaceAll(rest, "\t", " "), strings.ReplaceAll(r, "\t", " ")
	if rest == "" {
		rest = "-"
	}
	if r == "" {
		r = "-"
	}
	return n + "egress\t" + t + "\t" + w + "\t" + rest + "\t" + r + "\n"
}

// egressLogLine is /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z (allow|deny|inject|skip|ready) /.
func egressLogLine(l string) bool {
	digits := func(i, n int) bool {
		if i+n > len(l) {
			return false
		}
		for k := i; k < i+n; k++ {
			if l[k] < '0' || l[k] > '9' {
				return false
			}
		}
		return true
	}
	if !digits(0, 4) || len(l) < 11 || l[4] != '-' || !digits(5, 2) || l[7] != '-' || !digits(8, 2) || l[10] != 'T' {
		return false
	}
	i := 11
	for i < len(l) && (l[i] >= '0' && l[i] <= '9' || l[i] == ':') {
		i++
	}
	if i == 11 || !strings.HasPrefix(l[i:], "Z ") {
		return false
	}
	for _, w := range []string{"allow ", "deny ", "inject ", "skip ", "ready "} {
		if strings.HasPrefix(l[i+2:], w) {
			return true
		}
	}
	return false
}

// cmdEgress runs vscbox egress <name>, the proxy's log.
func (a *app) cmdEgress(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox egress <name>")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	if a.cfg.Egress == "open" {
		return out.RefusedErr(name + " has VSCBOX_EGRESS=open: there is no proxy, and the box connects to any host directly")
	}
	if out.Porcelain {
		if !a.runtimeUp() {
			return out.FailErr(name + " is not running")
		}
		nonce := out.Nonce
		return a.composePipe(p, recordFilter(func(l string) string { return egressRecord(nonce, l) }, nil),
			"logs", "-f", "--no-log-prefix", "--no-color", "--tail", "100", "egress")
	}
	if !a.runtimeUp() {
		return out.FailErr(name + " is not running (its VM is stopped). vscbox up " + name + " starts it.")
	}
	out.Say(out.CDim + "Egress for " + name + " — allow/deny, host:port, reason. Ctrl-C to stop." + out.CReset)
	return a.composeOrEnd(p, "logs", "-f", "--no-log-prefix", "--tail", "100", "egress")
}

// cmdStats runs vscbox stats <name>.
func (a *app) cmdStats(args []string) error {
	if len(args) != 1 || args[0] == "" {
		return out.UsageErr("usage: vscbox stats <name>")
	}
	name := args[0]
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	// A read, polled by the console: never starts a VM to answer.
	if !a.runtimeUp() {
		if !out.Porcelain {
			out.Say(name + " is not running.")
		}
		return nil
	}
	// Check the compose model out loud before asking compose for containers,
	// matching status, so a refused model prints its reason rather than
	// dying silently inside a redirected call.
	if err := a.stmt(a.composeCheck(p)); err != nil {
		return err
	}
	ids, _ := a.composeRawOut(p, "ps", "-q")
	if ids == "" {
		if !out.Porcelain {
			out.Say(name + " is not running.")
		}
		return nil
	}
	if !out.Porcelain {
		out.Say(padRight("SERVICE", 10) + " " + padLeft("CPU", 7) + " " + padLeft("MEMORY", 22) + " " + padLeft("NET RX / TX", 22))
	}
	// One tab-separated line per container, stderr discarded.
	sargs := append([]string{"stats", "--no-stream", "--format", `{{.Container}}{{"\t"}}{{.CPUPerc}}{{"\t"}}{{.MemUsage}}{{"\t"}}{{.NetIO}}`}, strings.Fields(ids)...)
	var b strings.Builder
	serr := out.StatusOf(tool.Cmd{Env: a.environ(), Name: "docker", Args: sargs, Stdout: &b, Stderr: tool.Devnull()}.Run())
	for _, l := range readLoop(b.String()) {
		f := ascii.FieldsN(l, "\t", 4) // docker stats
		id, cpu, mem, net := f[0], f[1], f[2], f[3]
		svc, _ := a.output("docker", "inspect", "-f", `{{index .Config.Labels "com.docker.compose.service"}}`, id)
		if svc == "" {
			svc = id
		}
		if out.Porcelain {
			mu, ml := cutFirst(mem, " / "), cutLast(mem, " / ")
			ni, no := cutFirst(net, " / "), cutLast(net, " / ")
			out.Rec("stats", svc, strings.TrimSuffix(cpu, "%"), toBytes(mu), toBytes(ml), toBytes(ni), toBytes(no))
		} else {
			out.Say(padRight(svc, 10) + " " + padLeft(cpu, 7) + " " + padLeft(mem, 22) + " " + padLeft(net, 22))
		}
	}
	// What was read is said, then docker stats' status ends the command.
	return exitOf(serr)
}

// padLeft is s right-aligned in n bytes.
func padLeft(s string, n int) string {
	for len(s) < n {
		s = " " + s
	}
	return s
}

// cutFirst is v before the first sep, and cutLast v after the last; each is
// all of v when sep is not in it.
func cutFirst(v, sep string) string {
	if i := strings.Index(v, sep); i >= 0 {
		return v[:i]
	}
	return v
}
func cutLast(v, sep string) string {
	if i := strings.LastIndex(v, sep); i >= 0 {
		return v[i+len(sep):]
	}
	return v
}

// toBytes converts a Docker size string (such as "1.5MiB" or "12.3kB") into a
// rounded integer number of bytes as a string.
func toBytes(v string) string {
	s := strings.TrimSpace(v)
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	n, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		n = 0
	}
	u := s[i:]
	m := map[string]float64{"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12,
		"KiB": 1024, "MiB": 1048576, "GiB": 1073741824, "TiB": 1099511627776}
	if x, ok := m[u]; ok {
		return strconv.FormatFloat(n*x, 'f', 0, 64)
	}
	return strconv.FormatFloat(n, 'f', 0, 64)
}

// readLoop is the lines a `while read` loop runs its body for: each line
// ended by a newline. A last line without one is read, but read fails on it
// and the loop ends there.
func readLoop(text string) []string {
	ls := strings.Split(text, "\n")
	return ls[:len(ls)-1]
}
