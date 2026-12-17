package cli

import (
	"strings"

	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/validate"
	"github.com/cbegin/vscbox/internal/ws"
)

// isBoxSpec says whether s is <workspace>:<path>, the name a valid one.
func isBoxSpec(s string) bool {
	i := strings.IndexByte(s, ':')
	return i >= 0 && ws.ValidName(s[:i])
}

// boxRel is a box path as typed, relative to /workspace, refusing
// anything that would reach outside it.
func boxRel(typed string) (string, error) {
	p := typed
	switch {
	case p == WorkMount:
		p = ""
	case strings.HasPrefix(p, WorkMount+"/"):
		p = strings.TrimPrefix(p, WorkMount+"/")
	case strings.HasPrefix(p, "/"):
		return "", out.RefusedErr("vscbox cp only reaches " + WorkMount + " in the box (got: '" + p + "').\n" +
			"     The rest of the box is the image's, or the editor's own state.")
	}
	if strings.Contains("/"+p+"/", "/../") {
		return "", out.RefusedErr("'..' is not allowed in a box path: " + typed)
	}
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return ".", nil
	}
	return p, nil
}

// cmdCp runs vscbox cp <name>:<path> <file.tar> (out of the box), or
// vscbox cp <path> <name>:<path> (into it).
//
// Everything that can be judged without the runtime is judged first — the
// box path, the destination, the source and its mount refusals, and the lock
// a copy in takes — then the copy runs through a throwaway container.
func (a *app) cmdCp(args []string) error {
	usage := "usage: vscbox cp <name>:" + WorkMount + "[/path] <file.tar>   (out of the box)\n" +
		"       vscbox cp <path> <name>:" + WorkMount + "[/path]   (into the box)"
	if len(args) != 2 {
		return out.UsageErr(usage)
	}
	var name, boxside, host, dir string
	switch {
	case isBoxSpec(args[0]):
		name, boxside, host, dir = beforeColon(args[0]), args[0][strings.IndexByte(args[0], ':')+1:], args[1], "out"
		if isBoxSpec(args[1]) {
			return out.UsageErr("one side must be a path on your Mac.\n" + usage)
		}
	case isBoxSpec(args[1]):
		name, boxside, host, dir = beforeColon(args[1]), args[1][strings.IndexByte(args[1], ':')+1:], args[0], "in"
	default:
		return out.UsageErr("one side must be <workspace>:<path>.\n" + usage)
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	rel, err := boxRel(boxside)
	if err != nil {
		return err
	}
	var dest, sdir, sbase string
	// Everything that can be judged without the runtime is judged first, so a
	// refusal reads as what it is rather than as "docker is not running".
	if dir == "out" {
		dest = host
		if dest == "-" {
			// The tar on stdout, for the web console to stream as a download
			// without writing a file on your Mac. Records would be mixed into
			// the archive.
			if out.Porcelain {
				return out.UsageErr("cp to - writes the archive to stdout, which has no porcelain form")
			}
		} else {
			// A directory for a destination means "put it in here, you pick
			// the name".
			if isDirectory(dest) {
				dest = strings.TrimSuffix(dest, "/") + "/" + name + "-workspace.tar"
			}
			if exists(dest) || isSymlink(dest) {
				return out.RefusedErr(dest + " already exists. Remove it, or name another file.")
			}
		}
	} else {
		if !exists(host) {
			return out.NotFoundErr("no such file or directory: " + host)
		}
		// Resolved before the check, not after: SafeMount judges mount
		// sources, which must be absolute, and handed `./project` it refused
		// with "mount source must be an absolute path" — a message about a
		// mount the user never asked for, for a path the copy itself could
		// resolve.
		real, err := paths.Resolve(host)
		if err := a.stmt(err); err != nil {
			return err
		}
		// The same refusal list as a mount: copying your home directory or a
		// credential store into the box hands over exactly what this tool
		// exists to keep out, and a copy is no safer than a mount for that.
		if err := a.stmt(validate.SafeMount(a.macPlaces(false), real)); err != nil {
			return err
		}
		// Copying in changes the workspace; copying out is a read, and takes
		// no lock.
		if err := a.stmt(a.lockWorkspace(p)); err != nil {
			return err
		}
		sdir = paths.Dirname(real)
		sbase = paths.Basename(real)
	}
	return a.cpRun(name, dir, rel, host, dest, sdir, sbase)
}
