package cli

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/ws"
)

// Stanza is one entry of StanzaList: a stanza of the Dockerfile, its
// id, whether its instructions are on, its title, what it needs, its egress
// hosts and the server it pairs with ("-" for none of the last three).
type Stanza struct{ ID, State, Title, Needs, Hosts, Svc string }

var (
	reServer     = regexp.MustCompile(`vscbox add <name> [A-Za-z0-9_-]+`)
	reServerTail = regexp.MustCompile(`[\t\n\v\f\r ]+server: vscbox add <name> [A-Za-z0-9_-]+.*$`)
	reSpaces     = regexp.MustCompile(`[\t\n\v\f\r ]+`)
	reMarker     = regexp.MustCompile(`^#[\t\n\v\f\r ]*vscbox-(stanza|needs|egress):[\t\n\v\f\r ]*`)
	reInst       = regexp.MustCompile(`^#?(RUN|ARG|ENV|COPY|USER|WORKDIR)([\t\n\v\f\r ]|$)`)
)

// marker is whether line is a `# vscbox-<kind>:` comment (white space allowed
// after the #), and the rest of the line after it and the white space that
// follows.
func marker(line, kind string) (string, bool) {
	m := reMarker.FindStringSubmatch(line)
	if m == nil || m[1] != kind {
		return "", false
	}
	return line[len(m[0]):], true
}

// commaWords is the words of s, split on runs of space, joined with commas.
func commaWords(s string) string {
	var ws []string
	for _, w := range reSpaces.Split(s, -1) {
		if w != "" {
			ws = append(ws, w)
		}
	}
	return strings.Join(ws, ",")
}

// StanzaList is the stanzas of a Dockerfile's text, in
// order. A stanza opens at a `# --- <title>` line and ends at a blank one; it
// is listed only if it has a `# vscbox-stanza: <id>` line. Its instructions
// are the RUN/ARG/ENV/COPY/USER/WORKDIR lines, commented out or not, and the
// lines a backslash continues; it is on when all of them are uncommented,
// off when none is, empty with none, and mixed otherwise.
func StanzaList(data []byte) []Stanza {
	res, _ := stanzaScan(data, "", "")
	return res
}

// stanzaToggle toggles the instructions of the stanza whose id is want
// (compared as text) commented out (off) or in (on), leaving every other line
// as it was and ensuring each line ends with a newline. Callers refuse NUL
// bytes before calling stanzaToggle.
func stanzaToggle(data []byte, want, to string) string {
	_, t := stanzaScan(data, want, to)
	return t
}

// stanzaScan reads a Dockerfile's stanzas: the list, and, when to is on or
// off, the text with stanza want toggled.
func stanzaScan(data []byte, want, to string) ([]Stanza, string) {
	var res []Stanza
	var tb strings.Builder
	toggle := to != ""
	open, cont := false, false
	var id, needs, hosts, svc, title string
	ninst, non := 0, 0
	flush := func() {
		if open && id != "" {
			state := "mixed"
			switch {
			case ninst == 0:
				state = "empty"
			case non == ninst:
				state = "on"
			case non == 0:
				state = "off"
			}
			res = append(res, Stanza{id, state, dash(title), dash(needs), dash(hosts), dash(svc)})
		}
		open, id, needs, hosts, svc, ninst, non, cont, title = false, "", "", "", "", 0, 0, false, ""
	}
	var lines []string
	if len(data) > 0 {
		lines = strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	}
	for _, line := range lines {
		inst := false
		blank := true
		for i := 0; i < len(line); i++ {
			if !ascii.IsSpace(line[i]) {
				blank = false
				break
			}
		}
		if blank {
			flush()
			if toggle {
				tb.WriteString(line + "\n")
			}
			continue
		}
		if strings.HasPrefix(line, "# --- ") {
			flush()
			open = true
			title = line[6:]
			// The server a stanza pairs with is named in its title already:
			// "server: vscbox add <name> postgres".
			if m := reServer.FindString(title); m != "" {
				svc = m[18:]
			}
			if loc := reServerTail.FindStringIndex(title); loc != nil {
				title = title[:loc[0]]
			}
			title = reSpaces.ReplaceAllString(title, " ")
		} else if s, ok := marker(line, "stanza"); open && ok {
			id = strings.TrimRightFunc(s, func(r rune) bool { return r < 0x80 && ascii.IsSpace(byte(r)) })
		} else if s, ok := marker(line, "needs"); open && ok {
			needs = commaWords(s)
		} else if s, ok := marker(line, "egress"); open && ok {
			hosts = commaWords(s)
		} else if open && (cont || reInst.MatchString(line)) {
			inst = true
			ninst++
			if line[0] != '#' {
				non++
			}
			cont = strings.HasSuffix(line, "\\")
		}
		if toggle {
			if inst && id == want {
				if to == "on" && line[0] == '#' {
					line = line[1:]
				} else if to == "off" && line[0] != '#' {
					line = "#" + line
				}
			}
			tb.WriteString(line + "\n")
		}
	}
	flush()
	return res, tb.String()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// stanzaList is the workspace's stanzas, after the refusals of a Dockerfile
// vscbox will not read.
func stanzaList(p string) ([]Stanza, error) {
	f := p + "/image/Dockerfile"
	if isSymlink(f) {
		return nil, out.RefusedErr(f + " is a symlink. It decides what is installed in the box, so it must be the file itself.")
	}
	if isSymlink(p + "/image") {
		return nil, out.RefusedErr(p + "/image is a symlink. It is the build context, so it must be a real folder.")
	}
	if !isRegular(f) {
		return nil, out.NotFoundErr(f + " does not exist (vscbox up " + basenameOf(p) + " writes the default)")
	}
	data, err := os.ReadFile(f)
	if err != nil {
		// A file that cannot be read is its diagnostic and exit 1.
		sayFileErr("read", f, err)
		return nil, out.CodeErr(1)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, out.RefusedErr(f + " contains a NUL byte")
	}
	return StanzaList(data), nil
}

// firstStanza is the first of list whose id is id, compared as text: a
// Dockerfile edited by hand can repeat one, and the first is the one
// `vscbox stanza` reads.
func firstStanza(list []Stanza, id string) (Stanza, bool) {
	for _, st := range list {
		if st.ID == id {
			return st, true
		}
	}
	return Stanza{}, false
}

// stanzaState is the state of the stanza whose id is id (firstStanza), or ""
// for none.
func stanzaState(list []Stanza, id string) string {
	st, _ := firstStanza(list, id)
	return st.State
}

// cmdStanzas runs vscbox stanzas <name> — the listed stanzas of
// image/Dockerfile and whether each is on.
func (a *app) cmdStanzas(args []string) error {
	if len(args) != 1 || args[0] == "" {
		return out.UsageErr("usage: vscbox stanzas <name>")
	}
	name := args[0]
	p, err := a.requireWSDir(name)
	if err != nil {
		return err
	}
	list, err := stanzaList(p)
	if err != nil {
		return err
	}
	if out.Porcelain {
		v, _ := ws.FileVersion(p + "/image/Dockerfile")
		out.Rec("file", "dockerfile", v)
	} else {
		out.Say(padRight("STANZA", 14) + " " + padRight("STATE", 6) + " TITLE")
	}
	for _, st := range list {
		// The fields after the id are dash()ed by stanzaScan already.
		f := []string{st.ID, st.State, st.Title, st.Needs, st.Hosts, st.Svc}
		if f[0] == "-" {
			continue
		}
		if out.Porcelain {
			out.Rec("stanza", f...)
		} else {
			io.WriteString(out.Stdout, padRight(f[0], 14)+" "+padRight(f[1], 6)+" "+f[2]+"\n")
			if f[3] != "-" {
				io.WriteString(out.Stdout, padRight("", 21)+" needs: "+f[3]+"\n")
			}
		}
	}
	if !out.Porcelain {
		out.Say(out.CDim + "Switch one with: vscbox stanza " + name + " on|off <stanza>" + out.CReset)
	}
	return nil
}
