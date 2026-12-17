package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/ws"
)

func readFile(f string) ([]byte, error) { return os.ReadFile(f) }

// fileKindPath is where a kind of file lives. The console never builds a path:
// it names a kind, and this maps it, so symlink refusal, the checks and the file
// modes stay here.
func fileKindPath(p, kind string) (string, error) {
	switch {
	case kind == "dockerfile":
		return p + "/image/Dockerfile", nil
	case kind == "compose":
		return p + "/compose.yaml", nil
	case kind == "egress":
		return p + "/egress.allow", nil
	case strings.HasPrefix(kind, "service:"):
		s := strings.TrimPrefix(kind, "service:")
		if !serviceName(s) || strings.HasPrefix(s, ".") {
			return "", out.RefusedErr("invalid service name: '" + s + "'")
		}
		return p + "/services/" + s + ".yaml", nil
	}
	return "", out.UsageErr("unknown file kind '" + kind + "' (dockerfile, compose, egress or service:<name>)")
}

// fileKindTemplate is the shipped template, or "".
func (a *app) fileKindTemplate(kind string) string {
	lib := a.env.VscboxLib
	switch {
	case kind == "dockerfile":
		return lib + "/templates/Dockerfile"
	case kind == "compose":
		return lib + "/templates/compose.yaml"
	case kind == "egress":
		return lib + "/templates/egress.allow"
	case strings.HasPrefix(kind, "service:"):
		t := lib + "/templates/services/" + strings.TrimPrefix(kind, "service:") + ".yaml"
		if isRegular(t) {
			return t
		}
	}
	return ""
}

// fileKindDirOK refuses unless the folders a kind lives in are
// real ones. image/ is the build context, and a services/ that is a link
// would put the file somewhere else on your Mac.
func fileKindDirOK(p, kind string) error {
	switch {
	case kind == "dockerfile":
		if isSymlink(p + "/image") {
			return out.RefusedErr(p + "/image is a symlink. It is the build context, so it must be a real folder.")
		}
	case strings.HasPrefix(kind, "service:"):
		if isSymlink(p + "/services") {
			return out.RefusedErr(p + "/services is a symlink; refusing to write through it")
		}
	}
	return nil
}

// historyName is the name a kind's old versions are kept under in .history.
func historyName(kind string) string {
	if strings.HasPrefix(kind, "service:") {
		return "service-" + strings.TrimPrefix(kind, "service:")
	}
	return kind
}

// checkProblem is one LEAK or BROKEN record of check's, its fields as
// porcelain prints them (out.Pfield), so that the same problem compares equal
// before and after a save whatever its text holds. The line number is left
// out, so the same problem compares equal wherever it sits.
type checkProblem struct{ Section, Status, Svc, Text string }

// key is the problem as one string: what problems are compared and sorted by.
func (c checkProblem) key() string {
	return c.Section + "\t" + c.Status + "\t" + c.Svc + "\t" + c.Text
}

// checkProblems is the LEAK and BROKEN records `check` would make, with f in
// place of the kind's file (or as it is on disk, for f ""), sorted by key and
// unique.
//
// checkAll runs on a copy of the app, going on past files it cannot read
// or remove (checkAll's anyway), in porcelain mode (so a refusal is one of
// the records, not said), with its records given to checkSink and its
// stdout and stderr discarded.
//
// The status is checkAll's, with no reason: a refusal inside checkAll is one
// of the records, said nowhere else, so it is not what the command reports
// if that status ends it.
func (a *app) checkProblems(p, name, kind, f string) ([]checkProblem, error) {
	var recs []checkRecord
	var err error
	// The overlays and the config checkAll loads are b's, a copy of a, and
	// the porcelain state, the sink and what it found are put back, so they
	// end with it (TestCheckProblemsIsolated). Without that, the allowlist
	// would be read from the proposed file by every later caller.
	func() {
		por, nonce, worst, sink := out.Porcelain, out.Nonce, checkWorst, checkSink
		defer func() { out.Porcelain, out.Nonce, checkWorst, checkSink = por, nonce, worst, sink }()
		out.Porcelain, out.Nonce = true, ""
		checkSink = func(r checkRecord) { recs = append(recs, r) }
		b := a.copy()
		b.own.CheckWS, b.own.CheckName = p, name
		checkWorst = checkState{}
		if f != "" {
			switch {
			case kind == "dockerfile":
				b.own.CheckDockerfile = f
			case kind == "compose":
				b.own.CheckComposeName = basename(f)
			case kind == "egress":
				b.own.CheckEgressFile = f
			case strings.HasPrefix(kind, "service:"):
				b.own.CheckService = strings.TrimPrefix(kind, "service:")
				b.own.CheckServiceName = basename(f)
			}
		}
		out.Quiet(func() { withStdout(devnullFile(), func() { err = b.checkAll(true) }) })
	}()
	// NULs dropped, as the text these were once read back from had them.
	field := func(v string) string { return strings.ReplaceAll(out.Pfield(v), "\x00", "") }
	var ps []checkProblem
	seen := map[string]bool{}
	for _, r := range recs {
		if r.Status != "LEAK" && r.Status != "BROKEN" {
			continue
		}
		c := checkProblem{field(r.Section), r.Status, field(r.Svc), field(r.Text)}
		if !seen[c.key()] {
			seen[c.key()] = true
			ps = append(ps, c)
		}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].key() < ps[j].key() })
	// The code alone, with no reason (see above): exitOf would keep one.
	if err != nil {
		return ps, out.CodeErr(out.AsExit(out.Report(err)).Code)
	}
	return ps, nil
}

const maxWorkspaceFileBytes = 1048576

// readBounded reads up to maxWorkspaceFileBytes+1 bytes from r so callers can
// enforce the 1 MB limit in memory without re-reading an unpinned temp file.
func readBounded(r io.Reader) (data []byte, tooBig bool, err error) {
	data, err = io.ReadAll(io.LimitReader(r, maxWorkspaceFileBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxWorkspaceFileBytes {
		return nil, true, nil
	}
	return data, false, nil
}

// fileWrite is the one way `file put` and `file restore` change
// a file. The content is judged by `check` first, then the version, then the
// previous one is kept and the new one renamed into place, all inside the
// workspace's lock.
//
// A save is refused if it would ADD a problem `up` would refuse — not merely
// because one exists. A workspace already refused for another reason must
// still be fixable one file at a time.
func (a *app) fileWrite(p, name, kind, expect string, wsRoot *os.Root, tmpBase string, data []byte, tooBig bool) error {
	f, err := fileKindPath(p, kind)
	if err != nil {
		return err
	}
	if err := fileKindDirOK(p, kind); err != nil {
		return err
	}
	if isSymlink(f) {
		return out.RefusedErr(f + " is a symlink. vscbox writes the file itself, never through a link.")
	}
	if tooBig {
		return out.RefusedErr("that is more than 1 MB, which no file vscbox reads needs to be")
	}
	tmp := p + "/" + tmpBase
	if !removeFileIn(wsRoot, p, tmpBase) {
		return exitOf(out.StatusErr(1))
	}
	defer removeFileIn(wsRoot, p, tmpBase)
	out.OnExit(func() { removeFiles(tmp) })
	if err := writeNoClobberIn(wsRoot, p, tmpBase, bytes.NewReader(data)); err != nil {
		return out.FailErr("could not write " + tmp)
	}
	before, err := a.checkProblems(p, name, kind, "")
	if err != nil {
		return err
	}
	after, err := a.checkProblems(p, name, kind, tmp)
	if err != nil {
		return err
	}
	// Problems after that were not already there before, so any number of
	// existing problems leaves a save possible.
	had := map[string]bool{}
	for _, c := range before {
		had[c.key()] = true
	}
	var added []checkProblem
	for _, c := range after {
		if !had[c.key()] {
			added = append(added, c)
		}
	}
	if len(added) > 0 {
		for _, c := range added {
			if out.Porcelain {
				out.Rec("check", c.Section, c.Status, c.Svc, c.Text, "-")
			} else {
				svc := ""
				if c.Svc != "-" {
					svc = c.Svc + ": "
				}
				io.WriteString(out.Stdout, "  "+padRight(c.Status, 6)+" "+padRight(c.Section, 8)+" "+svc+c.Text+"\n")
			}
		}
		return out.RefusedErr("not saved: vscbox up would refuse " + name + " with this " + kind + ", for the reasons above.")
	}
	if err := a.expectVersion(f, expect); err != nil {
		return err
	}
	targetDir, targetDirPath, _, err := openFileKindDir(p, kind, true)
	if err != nil {
		return err
	}
	defer targetDir.Close()
	base := paths.Basename(f)
	if err := a.stmt(a.historyKeepIn(p, kind, targetDir, base, f)); err != nil {
		return err
	}
	return a.stmt(writeAtomicIn(targetDir, targetDirPath, base, string(data), false))
}

// cmdFile runs vscbox file <name> get|put|restore|delete <kind>
// [previous|template] [--expect <version>] — one workspace file, by kind.
//
// put and restore judge the content with checkAll before saving it.
func (a *app) cmdFile(args []string) error {
	usage := "usage: vscbox file <name> get <kind>\n" +
		"       vscbox file <name> put <kind> [--expect <version>]        (content on stdin)\n" +
		"       vscbox file <name> restore <kind> previous|template [--expect <version>]\n" +
		"       vscbox file <name> delete service:<name> [--expect <version>]\n" +
		"     <kind> is dockerfile, compose, egress or service:<name>"
	name, op, kind, which, expect := "", "", "", "", ""
	for len(args) > 0 {
		arg := args[0]
		switch {
		case arg == "--expect":
			if len(args) < 2 {
				return out.UsageErr(usage)
			}
			expect = args[1]
			args = args[1:]
		case strings.HasPrefix(arg, "-"):
			return out.UsageErr("unknown option: " + arg + "\n" + usage)
		default:
			switch {
			case name == "":
				name = arg
			case op == "":
				op = arg
			case kind == "":
				kind = arg
			case which == "":
				which = arg
			default:
				return out.UsageErr(usage)
			}
		}
		args = args[1:]
	}
	if kind == "" {
		return out.UsageErr(usage)
	}
	p, err := a.requireWSDir(name)
	if err != nil {
		return err
	}
	f, err := fileKindPath(p, kind)
	if err != nil {
		return err
	}
	pid := strconv.Itoa(os.Getpid())
	switch op {
	case "get":
		if which != "" {
			return out.UsageErr(usage)
		}
		if err := fileKindDirOK(p, kind); err != nil {
			return err
		}
		if isSymlink(f) {
			return out.RefusedErr(f + " is a symlink; vscbox reads the file itself, never through a link.")
		}
		// Read once, into a private copy, so the version, the length and
		// the bytes all describe the same file even if it is being written.
		dir := conf.Or(a.env.TmpDir, "/tmp")
		tf, err := os.CreateTemp(dir, "vscbox-get.")
		if err != nil {
			return out.FailErr("could not make a temporary file in " + dir + ": " + out.ErrText(err))
		}
		tmp := tf.Name()
		tf.Close()
		out.OnExit(func() { removeFiles(tmp) })
		v := "none"
		if isRegular(f) {
			fh, err := a.redirect(tmp)
			if err != nil {
				return err
			}
			// Closed, then the end.
			cerr := copyFileTo(f, fh)
			fh.Close()
			if cerr != nil {
				return exitOf(cerr)
			}
			if v, err = ws.FileVersion(tmp); err != nil {
				return err
			}
		}
		data, _ := os.ReadFile(tmp)
		if out.Porcelain {
			out.Rec("file", kind, v, strconv.Itoa(len(data)))
		}
		out.Stdout.Write(data)
		return nil
	case "put":
		if which != "" {
			return out.UsageErr(usage)
		}
		if err := a.stmt(a.lockWorkspace(p)); err != nil {
			return err
		}
		wsRoot, err := paths.OpenDirNoFollow(p)
		if err != nil {
			if errors.Is(err, paths.ErrSymlink) {
				return out.RefusedErr(p + " is a symlink; refusing to write through it")
			}
			if errors.Is(err, paths.ErrDirChanged) {
				return out.RefusedErr(p + " changed while opening; refusing to write through it")
			}
			return out.FailErr("could not open " + p + ": " + out.ErrText(err))
		}
		defer wsRoot.Close()
		data, tooBig, err := readBounded(os.Stdin)
		if err != nil {
			out.Diag("stdin: " + out.ErrText(err))
			return out.CodeErr(1)
		}
		if err := a.fileWrite(p, name, kind, expect, wsRoot, ".vscbox-put."+pid+".yaml", data, tooBig); err != nil {
			return err
		}
	case "restore":
		if err := a.stmt(a.lockWorkspace(p)); err != nil {
			return err
		}
		wsRoot, err := paths.OpenDirNoFollow(p)
		if err != nil {
			if errors.Is(err, paths.ErrSymlink) {
				return out.RefusedErr(p + " is a symlink; refusing to write through it")
			}
			if errors.Is(err, paths.ErrDirChanged) {
				return out.RefusedErr(p + " changed while opening; refusing to write through it")
			}
			return out.FailErr("could not open " + p + ": " + out.ErrText(err))
		}
		defer wsRoot.Close()
		h, n := p+"/.history", historyName(kind)
		var data []byte
		var tooBig bool
		switch which {
		case "previous":
			// Pin .history before anything in it is read.
			histDir, herr := paths.OpenSubdirNoFollow(wsRoot, ".history")
			if herr != nil {
				if errors.Is(herr, paths.ErrSymlink) {
					return out.RefusedErr(h + " is a symlink; refusing to keep history through it")
				}
				if errors.Is(herr, paths.ErrDirChanged) {
					return out.RefusedErr(h + " changed while opening; refusing to keep history through it")
				}
				if os.IsNotExist(herr) {
					return out.NotFoundErr("no previous version of " + kind + " is kept for " + name)
				}
				return out.FailErr(h + ": " + out.ErrText(herr))
			}
			if st, err := histDir.Lstat(n + ".absent"); err == nil && st.Mode().IsRegular() {
				histDir.Close()
				// The previous version was no file at all: undoing its
				// creation. Judged as fileWrite judges the other restores.
				if err := fileKindDirOK(p, kind); err != nil {
					return err
				}
				targetDir, targetDirPath, ok, err := openFileKindDir(p, kind, false)
				if err != nil {
					return err
				}
				if !ok {
					return out.NotFoundErr(f + " does not exist, and did not before")
				}
				defer targetDir.Close()
				base := paths.Basename(f)
				st, err := targetDir.Lstat(base)
				if err != nil {
					if os.IsNotExist(err) {
						return out.NotFoundErr(f + " does not exist, and did not before")
					}
					return out.FailErr(f + ": " + out.ErrText(err))
				}
				if st.Mode()&os.ModeSymlink != 0 {
					return out.RefusedErr(f + " is a symlink. vscbox writes the file itself, never through a link.")
				}
				if !st.Mode().IsRegular() {
					return out.NotFoundErr(f + " does not exist, and did not before")
				}
				if err := a.expectVersion(f, expect); err != nil {
					return err
				}
				if err := a.stmt(a.historyKeepIn(p, kind, targetDir, base, f)); err != nil {
					return err
				}
				if !removeFileIn(targetDir, targetDirPath, base) {
					return exitOf(out.StatusErr(1))
				}
				if out.Porcelain {
					out.Rec("file", kind, "none")
				} else {
					out.Ok("restored " + f + " to what it was: no file")
				}
				return nil
			}
			st, stErr := histDir.Lstat(n)
			if stErr != nil || !st.Mode().IsRegular() {
				histDir.Close()
				return out.NotFoundErr("no previous version of " + kind + " is kept for " + name)
			}
			// Read into memory before historyKeepIn replaces .history/<n>.
			fh, oerr := histDir.OpenFile(n, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
			if oerr != nil {
				histDir.Close()
				sayFileErr("read", h+"/"+n, oerr)
				return out.CodeErr(1)
			}
			data, tooBig, err = readBounded(fh)
			cerr := fh.Close()
			histDir.Close()
			if err != nil || cerr != nil {
				if err == nil {
					err = cerr
				}
				sayFileErr("read", h+"/"+n, err)
				return out.CodeErr(1)
			}
		case "template":
			src := a.fileKindTemplate(kind)
			if src == "" || !isRegular(src) {
				return out.NotFoundErr("there is no shipped template for " + kind)
			}
			fh, oerr := os.Open(src)
			if oerr != nil {
				sayFileErr("read", src, oerr)
				return out.CodeErr(1)
			}
			data, tooBig, err = readBounded(fh)
			cerr := fh.Close()
			if err != nil || cerr != nil {
				if err == nil {
					err = cerr
				}
				sayFileErr("read", src, err)
				return out.CodeErr(1)
			}
		default:
			return out.UsageErr(usage)
		}
		if err := a.fileWrite(p, name, kind, expect, wsRoot, ".vscbox-put."+pid+".yaml", data, tooBig); err != nil {
			return err
		}
	case "delete":
		if !strings.HasPrefix(kind, "service:") {
			return out.UsageErr("only a service can be deleted: vscbox file " + name + " delete service:<name>")
		}
		if which != "" {
			return out.UsageErr(usage)
		}
		if err := a.stmt(a.lockWorkspace(p)); err != nil {
			return err
		}
		// Refuse symlinked service directories before touching history or deleting.
		if err := fileKindDirOK(p, kind); err != nil {
			return err
		}
		targetDir, targetDirPath, ok, err := openFileKindDir(p, kind, false)
		if err != nil {
			return err
		}
		if !ok {
			return out.NotFoundErr(name + " has no service " + strings.TrimPrefix(kind, "service:"))
		}
		defer targetDir.Close()
		base := paths.Basename(f)
		st, err := targetDir.Lstat(base)
		if err != nil {
			if os.IsNotExist(err) {
				return out.NotFoundErr(name + " has no service " + strings.TrimPrefix(kind, "service:"))
			}
			return out.FailErr(f + ": " + out.ErrText(err))
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return out.RefusedErr(f + " is a symlink; refusing to act on it")
		}
		if !st.Mode().IsRegular() {
			return out.NotFoundErr(name + " has no service " + strings.TrimPrefix(kind, "service:"))
		}
		if err := a.expectVersion(f, expect); err != nil {
			return err
		}
		if err := a.stmt(a.historyKeepIn(p, kind, targetDir, base, f)); err != nil {
			return err
		}
		if !removeFileIn(targetDir, targetDirPath, base) {
			return exitOf(out.StatusErr(1))
		}
		// Its data stays: the volume belongs to the compose project, not to
		// the file, and only `reset --hard` or `destroy` removes it.
		if out.Porcelain {
			out.Rec("file", kind, "none")
		} else {
			out.Ok("removed " + strings.TrimPrefix(kind, "service:") + " from " + name + ". Its data volume is kept: adding the service again brings it back")
			out.Say("(reset --hard or destroy removes it). Apply with:  " + out.CBld + "vscbox up " + name + out.CReset)
		}
		return nil
	default:
		return out.UsageErr(usage)
	}
	if out.Porcelain {
		v, _ := ws.FileVersion(f)
		out.Rec("file", kind, v)
	} else {
		out.Ok("wrote " + f)
		out.Say("Apply it with:  " + out.CBld + "vscbox up " + name + out.CReset)
	}
	return nil
}
