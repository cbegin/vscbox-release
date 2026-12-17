// Package vm manages first-class named VM configurations under
// <VSCBOX_HOME>/vms/.
//
// Each VM is an explicit trust zone owned by the Mac owner:
//   - "default" is built-in (mapped to Colima's "default" profile and the
//     "colima" Docker context) and works with built-in defaults even before
//     <VSCBOX_HOME>/vms/default.conf exists.
//   - Any other VM <name> must have a regular, non-symlink config file at
//     <VSCBOX_HOME>/vms/<name>.conf (mode 0600 inside a 0700 vms/ directory)
//     and maps to Colima profile "vscbox-<name>" (context "colima-vscbox-<name>").
//
// All directory and file reads/writes use dirfd-pinned *os.Root handles
// (paths.OpenDirNoFollow) and O_NOFOLLOW so a symlink planted at vms/,
// <name>.conf, .applied-<name>, or .history/ is refused rather than followed.
package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
)

const (
	// DefaultName is the built-in VM name mapped to Colima's default profile.
	DefaultName = "default"
	// ProfilePrefix is prepended to non-default VM names to form their Colima
	// profile name so they never collide with unrelated user profiles.
	ProfilePrefix = "vscbox-"
	// MaxNameLen keeps Colima profile "vscbox-<name>" well within macOS's
	// 104-byte Unix domain socket sun_path limit under ~/.colima/_lima/.
	MaxNameLen = 40
	// NameRule describes valid VM names in user-facing refusals.
	NameRule = "1-40 lowercase letters, digits, - and _, starting with a letter or digit"
)

// Keys lists the scope: vm setting keys in canonical order.
var Keys = []string{
	"VSCBOX_VM_CPUS",
	"VSCBOX_VM_MEMORY",
	"VSCBOX_VM_DISK",
	"VSCBOX_VM_TYPE",
	"VSCBOX_MOUNT_TYPE",
	"VSCBOX_VM_MOUNTS",
	"VSCBOX_VM_DOCKER",
}

// Sentinel errors returned wrapped by Resolve/ReadRaw/Exists so callers can
// distinguish "not found" from security refusals without parsing text.
var (
	ErrNotFound        = errors.New("no such VM")
	ErrDockerOnDefault = errors.New("VSCBOX_VM_DOCKER=true is not permitted on the default VM")
)

// IsKey reports whether k is one of the VM-scoped settings.
func IsKey(k string) bool {
	for _, x := range Keys {
		if x == k {
			return true
		}
	}
	return false
}

// DefaultOf returns the built-in default value for a VM-scoped setting key.
func DefaultOf(k string) string {
	switch k {
	case "VSCBOX_VM_CPUS":
		return "4"
	case "VSCBOX_VM_MEMORY":
		return "8"
	case "VSCBOX_VM_DISK":
		return "60"
	case "VSCBOX_VM_TYPE":
		return "vz"
	case "VSCBOX_MOUNT_TYPE":
		return "virtiofs"
	case "VSCBOX_VM_MOUNTS":
		return ""
	case "VSCBOX_VM_DOCKER":
		return "false"
	}
	return ""
}

// ValidName reports whether name matches ASCII ^[a-z0-9][a-z0-9_-]{0,39}$.
func ValidName(name string) bool {
	if len(name) == 0 || len(name) > MaxNameLen {
		return false
	}
	c0 := name[0]
	if !(c0 >= 'a' && c0 <= 'z' || c0 >= '0' && c0 <= '9') {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ValidateCreateName validates a VM name for `vscbox vm create`.
func ValidateCreateName(name string) error {
	if !ValidName(name) {
		return out.NewErr(out.Refused, "invalid VM name: '"+name+"' (use "+NameRule+")")
	}
	if name == DefaultName {
		return out.NewErr(out.Refused, "'default' is the built-in VM and cannot be created")
	}
	if strings.HasPrefix(name, ProfilePrefix) {
		return out.NewErr(out.Refused, "VM name '"+name+"' must not start with '"+ProfilePrefix+"' (vscbox adds that prefix to Colima profiles automatically)")
	}
	return nil
}

// Profile returns the Colima profile name for VM name ("default" for default,
// "vscbox-<name>" for any other VM).
func Profile(name string) string {
	if name == "" || name == DefaultName {
		return DefaultName
	}
	return ProfilePrefix + name
}

// ColimaProfileFlag returns the value for Colima's -p flag: "" for default
// (so `colima start` runs without -p), and "vscbox-<name>" for named VMs.
func ColimaProfileFlag(name string) string {
	if name == "" || name == DefaultName {
		return ""
	}
	return ProfilePrefix + name
}

// NameFromProfile maps a Colima profile name ("default" or "vscbox-<name>")
// back to its VM name. Rejects "vscbox-default", "vscbox-", and any invalid
// name so Profile and NameFromProfile form a bijection for valid VMs.
func NameFromProfile(profile string) (string, bool) {
	if profile == DefaultName {
		return DefaultName, true
	}
	if strings.HasPrefix(profile, ProfilePrefix) {
		name := strings.TrimPrefix(profile, ProfilePrefix)
		if name != "" && name != DefaultName && ValidName(name) {
			return name, true
		}
	}
	return "", false
}

// DockerContext returns the Docker CLI context name for VM name under Colima.
func DockerContext(name string) string {
	if name == "" || name == DefaultName {
		return "colima"
	}
	return "colima-" + ProfilePrefix + name
}

// Dir is <VSCBOX_HOME>/vms.
func Dir(vscboxHome string) string { return vscboxHome + "/vms" }

// ConfPath is <VSCBOX_HOME>/vms/<name>.conf.
func ConfPath(vscboxHome, name string) string { return Dir(vscboxHome) + "/" + name + ".conf" }

// AppliedPath is <VSCBOX_HOME>/vms/.applied-<name>.
func AppliedPath(vscboxHome, name string) string { return Dir(vscboxHome) + "/.applied-" + name }

// HistoryDir is <VSCBOX_HOME>/vms/.history.
func HistoryDir(vscboxHome string) string { return Dir(vscboxHome) + "/.history" }

// HistoryPath is <VSCBOX_HOME>/vms/.history/<name>.conf.
func HistoryPath(vscboxHome, name string) string {
	return HistoryDir(vscboxHome) + "/" + name + ".conf"
}

// Config holds the resolved settings for one VM, together with each key's
// source ("env", "vm", or "default").
type Config struct {
	Name           string
	Profile        string
	CPUs           string
	Memory         string
	Disk           string
	VMType         string
	MountType      string
	Mounts         string
	Docker         bool
	DockerRaw      string
	FileDockerTrue bool // true if <name>.conf itself set VSCBOX_VM_DOCKER=true
	Sources        map[string]string
}

// Value returns the string value for one of Keys.
func (c Config) Value(key string) string {
	switch key {
	case "VSCBOX_VM_CPUS":
		return c.CPUs
	case "VSCBOX_VM_MEMORY":
		return c.Memory
	case "VSCBOX_VM_DISK":
		return c.Disk
	case "VSCBOX_VM_TYPE":
		return c.VMType
	case "VSCBOX_MOUNT_TYPE":
		return c.MountType
	case "VSCBOX_VM_MOUNTS":
		return c.Mounts
	case "VSCBOX_VM_DOCKER":
		if c.DockerRaw != "" {
			return c.DockerRaw
		}
		if c.Docker {
			return "true"
		}
		return "false"
	}
	return ""
}

// DefaultConfig returns a Config initialized to built-in defaults for name.
func DefaultConfig(name string) Config {
	if name == "" {
		name = DefaultName
	}
	src := make(map[string]string, len(Keys))
	for _, k := range Keys {
		src[k] = "default"
	}
	return Config{
		Name:      name,
		Profile:   Profile(name),
		CPUs:      DefaultOf("VSCBOX_VM_CPUS"),
		Memory:    DefaultOf("VSCBOX_VM_MEMORY"),
		Disk:      DefaultOf("VSCBOX_VM_DISK"),
		VMType:    DefaultOf("VSCBOX_VM_TYPE"),
		MountType: DefaultOf("VSCBOX_MOUNT_TYPE"),
		Mounts:    DefaultOf("VSCBOX_VM_MOUNTS"),
		Docker:    false,
		DockerRaw: DefaultOf("VSCBOX_VM_DOCKER"),
		Sources:   src,
	}
}

// openVMsDir opens <vscboxHome>/vms as a pinned *os.Root without following
// symlinks at vscboxHome or vms/. When create is false and either directory
// does not exist, returns (nil, nil). Any symlink or non-directory at either
// component is refused.
func openVMsDir(vscboxHome string, create bool) (*os.Root, error) {
	if create {
		if _, err := os.Lstat(vscboxHome); os.IsNotExist(err) {
			old := syscall.Umask(0o077)
			mkErr := os.MkdirAll(vscboxHome, 0o700)
			syscall.Umask(old)
			if mkErr != nil {
				return nil, out.NewErr(out.Failed, "could not create "+vscboxHome+": "+out.ErrText(mkErr))
			}
			_ = os.Chmod(vscboxHome, 0o700)
		}
	}
	homeRoot, err := paths.OpenDirNoFollow(vscboxHome)
	if err != nil {
		if !create && os.IsNotExist(err) {
			return nil, nil
		}
		if errors.Is(err, paths.ErrSymlink) {
			return nil, out.NewErr(out.Refused, vscboxHome+" is a symlink; refusing to use it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return nil, out.NewErr(out.Refused, vscboxHome+" changed while opening; refusing to use it")
		}
		return nil, out.NewErr(out.Failed, "could not open "+vscboxHome+": "+out.ErrText(err))
	}
	defer homeRoot.Close()

	var vmsRoot *os.Root
	if create {
		old := syscall.Umask(0o077)
		vmsRoot, err = paths.EnsureSubdirNoFollow(homeRoot, "vms", 0o700)
		syscall.Umask(old)
	} else {
		vmsRoot, err = paths.OpenSubdirNoFollow(homeRoot, "vms")
	}
	if err != nil {
		if !create && os.IsNotExist(err) {
			return nil, nil
		}
		d := Dir(vscboxHome)
		if errors.Is(err, paths.ErrSymlink) {
			return nil, out.NewErr(out.Refused, d+" is a symlink; refusing to read or write through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return nil, out.NewErr(out.Refused, d+" changed while opening; refusing to use it")
		}
		if errors.Is(err, syscall.ENOTDIR) {
			return nil, out.NewErr(out.Refused, d+" is not a directory")
		}
		return nil, out.NewErr(out.Failed, "could not open "+d+": "+out.ErrText(err))
	}
	return vmsRoot, nil
}

// readRegularNoFollow reads a single regular file entry inside a pinned
// *os.Root without following symlinks. Returns (nil, false, nil) when missing.
func readRegularNoFollow(root *os.Root, dirPath, base string) ([]byte, bool, error) {
	full := dirPath + "/" + base
	st, err := root.Lstat(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, out.NewErr(out.Failed, "could not stat "+full+": "+out.ErrText(err))
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, false, out.NewErr(out.Refused, full+" is a symlink; refusing to read through it")
	}
	if !st.Mode().IsRegular() {
		return nil, false, out.NewErr(out.Refused, full+" is not a regular file")
	}
	fh, err := root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, out.NewErr(out.Refused, full+" is a symlink; refusing to read through it")
		}
		return nil, false, out.NewErr(out.Failed, "could not read "+full+": "+out.ErrText(err))
	}
	defer fh.Close()
	fst, err := fh.Stat()
	if err != nil || !fst.Mode().IsRegular() {
		return nil, false, out.NewErr(out.Refused, full+" is not a regular file")
	}
	data, err := io.ReadAll(fh)
	if err != nil {
		return nil, false, out.NewErr(out.Failed, "could not read "+full+": "+out.ErrText(err))
	}
	return data, true, nil
}

// writeAtomicNoFollow atomically replaces base inside pinned root with mode
// 0600 content using an O_EXCL|O_NOFOLLOW temp file and dirfd Rename.
func writeAtomicNoFollow(root *os.Root, dirPath, base, content string) error {
	full := dirPath + "/" + base
	if st, err := root.Lstat(base); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return out.NewErr(out.Refused, full+" is a symlink; refusing to write through it")
		}
		if st.IsDir() {
			return out.NewErr(out.Refused, full+" is a directory; refusing to replace it")
		}
	}
	tmp := "." + base + ".vscbox-new." + strconv.Itoa(os.Getpid())
	if st, err := root.Lstat(tmp); err == nil {
		if st.IsDir() {
			return out.NewErr(out.Failed, "could not replace "+dirPath+"/"+tmp+": is a directory")
		}
		_ = root.Remove(tmp)
	}
	old := syscall.Umask(0o077)
	fh, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	syscall.Umask(old)
	if err != nil {
		return out.NewErr(out.Failed, "could not write "+dirPath+"/"+tmp+": "+out.ErrText(err))
	}
	_, werr := io.WriteString(fh, content)
	cerr := fh.Close()
	if werr != nil || cerr != nil {
		_ = root.Remove(tmp)
		if werr == nil {
			werr = cerr
		}
		return out.NewErr(out.Failed, "could not write "+dirPath+"/"+tmp+": "+out.ErrText(werr))
	}
	if err := root.Rename(tmp, base); err != nil {
		_ = root.Remove(tmp)
		return out.NewErr(out.Failed, "could not replace "+full+": "+out.ErrText(err))
	}
	return nil
}

// Exists reports whether VM name exists (always true for "default" once
// symlink checks pass; for any other name, requires a regular non-symlink
// <VSCBOX_HOME>/vms/<name>.conf). Returns an error if vms/ or <name>.conf is a
// symlink or non-regular.
func Exists(vscboxHome, name string) (bool, error) {
	if name == "" {
		name = DefaultName
	}
	if !ValidName(name) {
		return false, nil
	}
	vmsRoot, err := openVMsDir(vscboxHome, false)
	if err != nil {
		return false, err
	}
	if vmsRoot == nil {
		return name == DefaultName, nil
	}
	defer vmsRoot.Close()
	base := name + ".conf"
	full := ConfPath(vscboxHome, name)
	st, err := vmsRoot.Lstat(base)
	if err != nil {
		if os.IsNotExist(err) {
			return name == DefaultName, nil
		}
		return false, out.NewErr(out.Failed, "could not stat "+full+": "+out.ErrText(err))
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, out.NewErr(out.Refused, full+" is a symlink; refusing to read through it")
	}
	if !st.Mode().IsRegular() {
		return false, out.NewErr(out.Refused, full+" is not a regular file")
	}
	return true, nil
}

// ListRegistered returns all registered VM names, with "default" always first
// followed by any other <name>.conf entries in <VSCBOX_HOME>/vms/ sorted
// bytewise. Refuses if <VSCBOX_HOME>/vms is a symlink or not a directory.
func ListRegistered(vscboxHome string) ([]string, error) {
	vmsRoot, err := openVMsDir(vscboxHome, false)
	if err != nil {
		return nil, err
	}
	outNames := []string{DefaultName}
	if vmsRoot == nil {
		return outNames, nil
	}
	defer vmsRoot.Close()
	f, err := vmsRoot.Open(".")
	if err != nil {
		return nil, out.NewErr(out.Failed, "could not read "+Dir(vscboxHome)+": "+out.ErrText(err))
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return nil, out.NewErr(out.Failed, "could not read "+Dir(vscboxHome)+": "+out.ErrText(err))
	}
	var extra []string
	for _, n := range names {
		if strings.HasPrefix(n, ".") || !strings.HasSuffix(n, ".conf") {
			continue
		}
		vmName := strings.TrimSuffix(n, ".conf")
		if vmName == DefaultName || !ValidName(vmName) {
			continue
		}
		extra = append(extra, vmName)
	}
	sort.Strings(extra)
	return append(outNames, extra...), nil
}

// ReadRaw resolves VM name from env -> <VSCBOX_HOME>/vms/<name>.conf ->
// built-in defaults WITHOUT validating field values, so `vscbox vm settings`
// can display and let the user repair a malformed file. Still refuses invalid
// names, missing non-default VMs (wrapping ErrNotFound), and symlinks.
func ReadRaw(env conf.Vars, vscboxHome, name string) (Config, error) {
	if name == "" {
		name = DefaultName
	}
	if !ValidName(name) {
		return Config{}, out.NewErr(out.Refused, "invalid VM name: '"+name+"' (use "+NameRule+")")
	}
	vmsRoot, err := openVMsDir(vscboxHome, false)
	if err != nil {
		return Config{}, err
	}
	var data []byte
	var found bool
	if vmsRoot != nil {
		defer vmsRoot.Close()
		data, found, err = readRegularNoFollow(vmsRoot, Dir(vscboxHome), name+".conf")
		if err != nil {
			return Config{}, err
		}
	}
	if !found && name != DefaultName {
		return Config{}, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	home := ""
	if env != nil {
		home, _ = env.Lookup("HOME")
	}
	fileVals := map[string]string{}
	if found {
		for _, raw := range conf.Lines(data) {
			l, ok := conf.ParseLine(raw, home)
			if !ok || !IsKey(l.Key) {
				continue
			}
			// First non-empty value wins, matching internal/conf.LoadInto.
			if strings.TrimRight(fileVals[l.Key], "\n") == "" && strings.TrimRight(l.Val, "\n") != "" {
				fileVals[l.Key] = l.Val
			}
		}
	}
	cfg := DefaultConfig(name)
	cfg.FileDockerTrue = (fileVals["VSCBOX_VM_DOCKER"] == "true")
	for _, k := range Keys {
		var val, src string
		if env != nil && conf.NonEmpty(env, k) {
			v, _ := env.Lookup(k)
			val = strings.TrimRight(v, "\n")
			src = "env"
		} else if fv := strings.TrimRight(fileVals[k], "\n"); fv != "" {
			val = fv
			src = "vm"
		} else {
			val = DefaultOf(k)
			src = "default"
		}
		cfg.Sources[k] = src
		switch k {
		case "VSCBOX_VM_CPUS":
			cfg.CPUs = val
		case "VSCBOX_VM_MEMORY":
			cfg.Memory = val
		case "VSCBOX_VM_DISK":
			cfg.Disk = val
		case "VSCBOX_VM_TYPE":
			cfg.VMType = val
		case "VSCBOX_MOUNT_TYPE":
			cfg.MountType = val
		case "VSCBOX_VM_MOUNTS":
			cfg.Mounts = val
		case "VSCBOX_VM_DOCKER":
			cfg.DockerRaw = val
			cfg.Docker = (val == "true")
		}
	}
	return cfg, nil
}

// validSize checks whether v is a positive decimal size string (digits and at
// most one dot, not starting or ending with a dot).
func validSize(v string) bool {
	if v == "" || v[0] == '.' || v[len(v)-1] == '.' || strings.Count(v, ".") >= 2 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !(v[i] >= '0' && v[i] <= '9' || v[i] == '.') {
			return false
		}
	}
	return true
}

// Validate checks every setting in cfg, unconditionally refusing
// VSCBOX_VM_DOCKER=true on the default VM (from either config file or env).
func Validate(cfg Config) error {
	for _, kv := range [][2]string{
		{"VSCBOX_VM_CPUS", cfg.CPUs},
		{"VSCBOX_VM_MEMORY", cfg.Memory},
		{"VSCBOX_VM_DISK", cfg.Disk},
	} {
		if !validSize(kv[1]) {
			return out.NewErr(out.Refused, kv[0]+" must be a number (got: '"+kv[1]+"')")
		}
	}
	if cfg.VMType != "vz" && cfg.VMType != "qemu" {
		return out.NewErr(out.Refused, "VSCBOX_VM_TYPE must be one of: vz, qemu (got: '"+cfg.VMType+"')")
	}
	if cfg.MountType != "virtiofs" && cfg.MountType != "sshfs" {
		return out.NewErr(out.Refused, "VSCBOX_MOUNT_TYPE must be one of: virtiofs, sshfs (got: '"+cfg.MountType+"')")
	}
	for _, m := range strings.Fields(cfg.Mounts) {
		if !strings.HasPrefix(m, "/") {
			return out.NewErr(out.Refused, "VSCBOX_VM_MOUNTS entries must be absolute paths (got: "+m+")")
		}
		if strings.ContainsAny(m, "\"'$`") {
			return out.NewErr(out.Refused, "VSCBOX_VM_MOUNTS: '"+m+"' contains a quote or shell character")
		}
	}
	if cfg.DockerRaw != "true" && cfg.DockerRaw != "false" {
		return out.NewErr(out.Refused, "VSCBOX_VM_DOCKER must be true or false (got: '"+cfg.DockerRaw+"')")
	}
	if cfg.Name == DefaultName && (cfg.Docker || cfg.FileDockerTrue) {
		return out.NewErr(out.Refused, ErrDockerOnDefault.Error()+".\n"+
			"     Create a named VM for Docker-in-box instead: vscbox vm create <name> --docker")
	}
	return nil
}

// Resolve reads and validates VM name. env must be the process environment
// (conf.Env), never a Config with defaults already populated.
func Resolve(env conf.Vars, vscboxHome, name string) (Config, error) {
	cfg, err := ReadRaw(env, vscboxHome, name)
	if err != nil {
		return Config{}, err
	}
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Version returns the SHA-256 hex digest of <VSCBOX_HOME>/vms/<name>.conf, or
// "none" if it does not exist. Refuses symlinks and non-regular files.
func Version(vscboxHome, name string) (string, error) {
	if !ValidName(name) {
		return "", out.NewErr(out.Refused, "invalid VM name: '"+name+"' (use "+NameRule+")")
	}
	vmsRoot, err := openVMsDir(vscboxHome, false)
	if err != nil {
		return "", err
	}
	if vmsRoot == nil {
		return "none", nil
	}
	defer vmsRoot.Close()
	data, found, err := readRegularNoFollow(vmsRoot, Dir(vscboxHome), name+".conf")
	if err != nil {
		return "", err
	}
	if !found {
		return "none", nil
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// ReadConfBytes reads the raw bytes of <VSCBOX_HOME>/vms/<name>.conf without
// following symlinks. Returns (nil, false, nil) if absent.
func ReadConfBytes(vscboxHome, name string) ([]byte, bool, error) {
	if !ValidName(name) {
		return nil, false, out.NewErr(out.Refused, "invalid VM name: '"+name+"' (use "+NameRule+")")
	}
	vmsRoot, err := openVMsDir(vscboxHome, false)
	if err != nil {
		return nil, false, err
	}
	if vmsRoot == nil {
		return nil, false, nil
	}
	defer vmsRoot.Close()
	return readRegularNoFollow(vmsRoot, Dir(vscboxHome), name+".conf")
}

// WriteConf atomically writes <VSCBOX_HOME>/vms/<name>.conf (mode 0600 inside
// 0700 vms/), refusing symlinks at every path component. When keepHistory is
// true, the previous version (or an .absent marker if none existed) is saved
// in <VSCBOX_HOME>/vms/.history/<name>.conf (never a shared "conf" key).
func WriteConf(vscboxHome, name, content string, keepHistory bool) error {
	if !ValidName(name) {
		return out.NewErr(out.Refused, "invalid VM name: '"+name+"' (use "+NameRule+")")
	}
	vmsRoot, err := openVMsDir(vscboxHome, true)
	if err != nil {
		return err
	}
	defer vmsRoot.Close()
	base := name + ".conf"
	dirPath := Dir(vscboxHome)
	if keepHistory {
		if err := keepVMHistory(vmsRoot, dirPath, base); err != nil {
			return err
		}
	}
	return writeAtomicNoFollow(vmsRoot, dirPath, base, content)
}

func keepVMHistory(vmsRoot *os.Root, dirPath, base string) error {
	old := syscall.Umask(0o077)
	histRoot, err := paths.EnsureSubdirNoFollow(vmsRoot, ".history", 0o700)
	syscall.Umask(old)
	if err != nil {
		hd := dirPath + "/.history"
		if errors.Is(err, paths.ErrSymlink) {
			return out.NewErr(out.Refused, hd+" is a symlink; refusing to keep history through it")
		}
		if errors.Is(err, paths.ErrDirChanged) {
			return out.NewErr(out.Refused, hd+" changed while opening; refusing to keep history through it")
		}
		return out.NewErr(out.Failed, "could not open "+hd+": "+out.ErrText(err))
	}
	defer histRoot.Close()
	histPath := dirPath + "/.history"

	// Remove previous history entry and absent marker safely.
	for _, n := range []string{base, base + ".absent"} {
		if st, err := histRoot.Lstat(n); err == nil {
			if st.IsDir() {
				return out.NewErr(out.Failed, "could not replace "+histPath+"/"+n+": is a directory")
			}
			if err := histRoot.Remove(n); err != nil && !os.IsNotExist(err) {
				return out.NewErr(out.Failed, "could not remove "+histPath+"/"+n+": "+out.ErrText(err))
			}
		}
	}

	prev, found, err := readRegularNoFollow(vmsRoot, dirPath, base)
	if err != nil {
		return err
	}
	if found {
		return writeAtomicNoFollow(histRoot, histPath, base, string(prev))
	}
	return writeAtomicNoFollow(histRoot, histPath, base+".absent", "")
}

// RenderConf formats cfg as a clean, commented <name>.conf file.
func RenderConf(cfg Config) string {
	var b strings.Builder
	b.WriteString("# VSCBox VM settings — " + cfg.Name + " (Colima profile: " + Profile(cfg.Name) + ")\n")
	b.WriteString("# Parsed line by line, never executed. Edit with: vscbox vm set " + cfg.Name + " KEY=VALUE\n\n")
	b.WriteString("VSCBOX_VM_CPUS=" + cfg.CPUs + "\n")
	b.WriteString("VSCBOX_VM_MEMORY=" + cfg.Memory + "\n")
	b.WriteString("VSCBOX_VM_DISK=" + cfg.Disk + "\n")
	b.WriteString("VSCBOX_VM_TYPE=" + cfg.VMType + "\n")
	b.WriteString("VSCBOX_MOUNT_TYPE=" + cfg.MountType + "\n")
	if cfg.Mounts != "" {
		b.WriteString("VSCBOX_VM_MOUNTS=" + cfg.Mounts + "\n")
	} else {
		b.WriteString("#VSCBOX_VM_MOUNTS=\n")
	}
	if cfg.Name != DefaultName {
		if cfg.Docker {
			b.WriteString("VSCBOX_VM_DOCKER=true\n")
		} else {
			b.WriteString("VSCBOX_VM_DOCKER=false\n")
		}
	}
	return b.String()
}

// WriteApplied atomically records the VM's active settings in
// <VSCBOX_HOME>/vms/.applied-<name> (mode 0600). Callers must invoke this ONLY
// when `colima start` actually ran and succeeded, never when the VM was
// already running.
func WriteApplied(vscboxHome string, cfg Config) error {
	if !ValidName(cfg.Name) {
		return out.NewErr(out.Refused, "invalid VM name: '"+cfg.Name+"'")
	}
	vmsRoot, err := openVMsDir(vscboxHome, true)
	if err != nil {
		return err
	}
	defer vmsRoot.Close()
	var b strings.Builder
	for _, k := range Keys {
		b.WriteString(k + "\t" + cfg.Value(k) + "\n")
	}
	return writeAtomicNoFollow(vmsRoot, Dir(vscboxHome), ".applied-"+cfg.Name, b.String())
}

// ReadApplied reads <VSCBOX_HOME>/vms/.applied-<name>. Returns (nil, false, nil)
// when absent. Refuses symlinks and non-regular files.
func ReadApplied(vscboxHome, name string) (map[string]string, bool, error) {
	if !ValidName(name) {
		return nil, false, out.NewErr(out.Refused, "invalid VM name: '"+name+"'")
	}
	vmsRoot, err := openVMsDir(vscboxHome, false)
	if err != nil {
		return nil, false, err
	}
	if vmsRoot == nil {
		return nil, false, nil
	}
	defer vmsRoot.Close()
	data, found, err := readRegularNoFollow(vmsRoot, Dir(vscboxHome), ".applied-"+name)
	if err != nil || !found {
		return nil, false, err
	}
	m := make(map[string]string, len(Keys))
	for _, line := range conf.Lines(data) {
		i := strings.IndexByte(line, '\t')
		if i <= 0 {
			continue
		}
		k, v := line[:i], line[i+1:]
		if IsKey(k) {
			m[k] = v
		}
	}
	return m, true, nil
}

// PendingClass compares configured settings cfg against the active snapshot
// applied (as read from .applied-<name>). Returns the worst pending-change
// class ("narrows", "widens", "neutral", or "" when identical or when applied
// is nil) and the keys that differ.
//
// A change is classified "narrows" whenever the running VM is wider than its
// saved configuration until restarted:
//   - VSCBOX_VM_DOCKER changed true -> false (userns=0 still live)
//   - any host path removed from VSCBOX_VM_MOUNTS (mount still live in VM)
func PendingClass(cfg Config, applied map[string]string) (string, []string) {
	if applied == nil {
		return "", nil
	}
	worst := ""
	var changed []string
	upgrade := func(cls string) {
		switch cls {
		case "narrows":
			worst = "narrows"
		case "widens":
			if worst != "narrows" {
				worst = "widens"
			}
		case "neutral":
			if worst == "" {
				worst = "neutral"
			}
		}
	}
	for _, k := range Keys {
		cur := cfg.Value(k)
		old := applied[k]
		switch k {
		case "VSCBOX_VM_MOUNTS":
			oldSet := wordSet(old)
			newSet := wordSet(cur)
			if maps.Equal(oldSet, newSet) {
				continue
			}
			changed = append(changed, k)
			removed := false
			for p := range oldSet {
				if !newSet[p] {
					removed = true
					break
				}
			}
			if removed {
				upgrade("narrows")
			} else {
				upgrade("widens")
			}
		case "VSCBOX_VM_DOCKER":
			if cur == old {
				continue
			}
			changed = append(changed, k)
			if old == "true" && cur == "false" {
				upgrade("narrows")
			} else {
				upgrade("widens")
			}
		default:
			if cur == old {
				continue
			}
			changed = append(changed, k)
			upgrade("neutral")
		}
	}
	return worst, changed
}

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// RemoveFiles removes <name>.conf, .applied-<name>, and per-VM history entries
// from <VSCBOX_HOME>/vms/ using dirfd-pinned I/O. Never removes "default".
func RemoveFiles(vscboxHome, name string) error {
	if name == DefaultName {
		return out.NewErr(out.Refused, "the built-in 'default' VM cannot be deleted")
	}
	if !ValidName(name) {
		return out.NewErr(out.Refused, "invalid VM name: '"+name+"'")
	}
	vmsRoot, err := openVMsDir(vscboxHome, false)
	if err != nil || vmsRoot == nil {
		return err
	}
	defer vmsRoot.Close()
	dirPath := Dir(vscboxHome)
	for _, base := range []string{name + ".conf", ".applied-" + name} {
		st, err := vmsRoot.Lstat(base)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return out.NewErr(out.Failed, "could not stat "+dirPath+"/"+base+": "+out.ErrText(err))
		}
		if st.IsDir() {
			return out.NewErr(out.Failed, "could not remove "+dirPath+"/"+base+": is a directory")
		}
		if err := vmsRoot.Remove(base); err != nil && !os.IsNotExist(err) {
			return out.NewErr(out.Failed, "could not remove "+dirPath+"/"+base+": "+out.ErrText(err))
		}
	}
	if histRoot, err := paths.OpenSubdirNoFollow(vmsRoot, ".history"); err == nil {
		defer histRoot.Close()
		for _, n := range []string{name + ".conf", name + ".conf.absent"} {
			if st, err := histRoot.Lstat(n); err == nil && !st.IsDir() {
				_ = histRoot.Remove(n)
			}
		}
	}
	return nil
}
