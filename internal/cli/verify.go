package cli

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/cbegin/vscbox/internal/ascii"
	"github.com/cbegin/vscbox/internal/conf"
	"github.com/cbegin/vscbox/internal/egress"
	"github.com/cbegin/vscbox/internal/out"
	"github.com/cbegin/vscbox/internal/paths"
	"github.com/cbegin/vscbox/internal/secrets"
	"github.com/cbegin/vscbox/internal/tool"
	"github.com/cbegin/vscbox/internal/vault"
)

// The in-box probes verify runs in the editor (the stubs see the argv, byte
// for byte): every one of the first group MUST fail from inside the
// container. Kept as files so their text is fixed, and passed as positional
// args so each stays a static string.
//
//go:embed verify-probe.sh
var verifyProbe string

// What verify runs in the editor as the box's own user to read how it was
// started: the
// process table and the files the box can read, not the compose file vscbox
// rendered.
//
//go:embed editor-start.sh
var editorStartScript string

// What verify runs in the editor as its configured default user to read the
// confinement the Linux kernel actually applied (UID, capabilities,
// NoNewPrivs, Seccomp, AppArmor and /proc/self/mountinfo), rather than
// trusting Docker's HostConfig alone.
//
//go:embed verify-kernel.sh
var verifyKernelScript string

// printf is fmt.Fprintf to vscbox's stdout.
func printf(format string, a ...any) { fmt.Fprintf(out.Stdout, format, a...) }

// verifyKnownGaps prints the known gaps verify cannot check.
func (a *app) verifyKnownGaps(name string) {
	out.Say("  ---- known gaps, not checked here (see README.md, \"Known gaps\") ----")
	printf("  %s!%s      after a container escape, the VM itself can still reach your Mac's 127.0.0.1\n", out.CYel, out.CReset)
	printf("         (Lima forwards it with no switch to turn it off — a permanent residual)\n")
	// Said here as well as in the section above, because this is the list a
	// reader takes away as "what is still open".
	dnb := a.vmNeighboursWithDocker(a.vmName(), name)
	if a.dockerEnabled() {
		printf("  %s!%s      with VSCBOX_DOCKER on, an escape from THIS box is easier than from an\n", out.CYel, out.CReset)
		printf("         ordinary one: its daemon needs seccomp, AppArmor and the masked paths off.\n")
		printf("         Capabilities are kept, so it is still an escape and not an API call.\n")
	} else if a.own.VM.Docker {
		printf("  %s!%s      VM %s allows Docker-in-box (VSCBOX_VM_DOCKER=true): unprivileged user\n", out.CYel, out.CReset, a.vmName())
		printf("         namespaces are permitted in this VM, widening the kernel attack surface\n")
		printf("         for every workspace in VM %s.\n", a.vmName())
	}
	if len(dnb) > 0 {
		printf("  %s!%s      neighbour(s) in VM %s run with VSCBOX_DOCKER=true (%s): an escape from\n", out.CYel, out.CReset, a.vmName(), strings.Join(dnb, ", "))
		printf("         those less-confined boxes would reach this workspace's volumes and containers.\n")
	}
}

// firstUnboundHost is the first plain
// host in egress.allow (no wildcard, no port) that no credential is bound to
// — what verify probes to show a host still passes through untouched.
func (a *app) firstUnboundHost(p string, bound []string) string {
	var entries []string
	out.Quiet(func() { entries, _ = egress.ReadKeep(p+"/egress.allow", a.cfg.EgressAllowPrivate) })
	boundSet := setOf(bound)
	for _, d := range entries {
		if strings.ContainsAny(d, "*:") {
			continue
		}
		if _, err := netip.ParseAddr(d); err == nil {
			continue
		}
		if boundSet[d] {
			continue
		}
		return d
	}
	return ""
}

// containerEnv is the container's environment as Docker
// holds it, one KEY=value per line, and whether docker inspect succeeded.
func (a *app) containerEnv(cid string) (string, bool) {
	s, err := a.output("docker", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", cid)
	return s, err == nil
}

// envValueOf returns key's value from a newline-separated KEY=value
// environment block, and whether key was present.
func envValueOf(env, key string) (string, bool) {
	prefix := key + "="
	for _, line := range ascii.Lines(env) {
		if val, ok := strings.CutPrefix(line, prefix); ok {
			return val, true
		}
	}
	return "", false
}

// composeService is the `docker inspect` of a container's compose service
// label, and whether docker inspect succeeded.
func (a *app) composeService(cid string) (string, bool) {
	s, err := a.output("docker", "inspect", "-f", `{{index .Config.Labels "com.docker.compose.service"}}`, cid)
	return s, err == nil
}

// secretsVerify prints one line per secret, by how it reaches the box; false
// on a LEAK or BROKEN. Everything is compared here, on your Mac: no value is
// printed or sent into a container. A secret it cannot judge is a verdict, not
// the end; only a refusal or an exit, the error, ends it.
//
// When the vault is locked and proxy secrets exist, placeholder checks and
// egress presence checks still run from .vault metadata, while the real-value
// container leak scan is reported as a warning ("not run: vault locked"),
// never as a pass.
func (a *app) secretsVerify(p, name string, ps []secrets.Proxy, ids []string) (bool, error) {
	r, red, y := out.CReset, out.CRed, out.CYel
	ok := true
	ext := a.usesExternalSecretsFile()
	sf := a.secretsFileFor(p)
	hasVault, verr := a.vaultExists()
	if verr != nil {
		return false, verr
	}
	if hasVault && !ext {
		plain, perr := checkWorkspacePlaintext(p)
		if perr != nil {
			return false, perr
		}
		if len(plain) > 0 {
			printf("  %s!%s      plaintext secret file(s) left on disk (%s) — migrate with: vscbox vault migrate %s\n", y, r, strings.Join(plain, ", "), name)
		}
	}
	var keys []string
	var kerr error
	out.Quiet(func() { keys, kerr = a.workspaceSecretKeys(p, name) })
	if err := a.stmt(kerr); err != nil {
		return false, err
	}
	if len(keys) == 0 && len(ps) == 0 {
		printf("  -      no secrets for this workspace\n")
		return true, nil
	}
	// Obtain real values for the proxy leak scan when possible (external
	// VSCBOX_SECRETS_FILE, pre-migration .secrets, --vault-fd, --passphrase-fd,
	// unlocked console approval, or optional interactive terminal prompt). When
	// locked with no non-empty passphrase provided, stay locked and report a
	// warning rather than fail.
	var unlocked *vault.Bundle
	vaultLocked := false
	if len(ps) > 0 && !ext && hasVault {
		switch {
		case a.own.Vault.bundle != nil || a.own.Vault.vaultFD >= 0 || a.own.Vault.passphraseFD >= 0 || a.own.Vault.priv != nil:
			b, err := a.vaultBundleFor(name, p, "verify", "secrets", nil, false)
			if err != nil {
				return false, err
			}
			unlocked = b
		case stdinTerminal() && !out.Porcelain:
			b, fallback, err := a.requestConsoleBundle(agentRequest{
				Action:    "request",
				Command:   "verify",
				Workspace: name,
				Scope:     "secrets",
			})
			if err != nil {
				return false, err
			}
			if !fallback {
				sub, err := extractWorkspaceBundle(b, name)
				if err != nil {
					return false, err
				}
				a.own.Vault.bundle = b
				unlocked = sub
			} else {
				a.writeVaultPassphraseNotice(false)
				io.WriteString(out.Stderr, "vscbox vault passphrase for real-value leak scan (Enter to skip): ")
				pass := strings.TrimRight(readHidden(), "\r\n")
				io.WriteString(out.Stderr, "\n")
				if pass == "" {
					vaultLocked = true
				} else {
					vf, err := a.vaultLoadHeader()
					if err != nil {
						return false, err
					}
					pk, err := a.unlockWithPassphrase(vf, pass)
					if err != nil {
						return false, err
					}
					a.own.Vault.priv = pk
					b, err := a.vaultBundleFor(name, p, "verify", "secrets", nil, false)
					if err != nil {
						return false, err
					}
					unlocked = b
				}
			}
		default:
			vaultLocked = true
		}
	}
	editorEnv, egressEnv := "", ""
	for _, cid := range ids {
		svc, svcOK := a.composeService(cid)
		if !svcOK {
			printf("  %sBROKEN%s %-10s could not inspect container service label\n", red, r, cid)
			ok = false
			continue
		}
		switch svc {
		case "editor":
			var envOK bool
			editorEnv, envOK = a.containerEnv(cid)
			if !envOK {
				printf("  %sBROKEN%s %-10s could not inspect container environment\n", red, r, svc)
				ok = false
			}
		case "egress":
			var envOK bool
			egressEnv, envOK = a.containerEnv(cid)
			if !envOK {
				printf("  %sBROKEN%s %-10s could not inspect container environment\n", red, r, svc)
				ok = false
			}
		}
	}
	bound := make(map[string]bool, len(ps))
	for _, x := range ps {
		key, sd, ph := x.Key, x.Domains, x.Placeholder
		bound[key] = true
		real := ""
		if unlocked != nil {
			real = unlocked.Secrets[key]
		} else if ext || !hasVault {
			// External VSCBOX_SECRETS_FILE or pre-migration .secrets.
			rv, err := secrets.Value(sf, key)
			if err != nil {
				out.Report(err)
			} else {
				real = rv
			}
		}
		got, _ := envValueOf(editorEnv, key)
		switch {
		case got == ph:
			if vaultLocked {
				printf("  ok     %-24s proxy: the box holds a placeholder (added for %s)\n", key, sd)
			} else {
				// The placeholder is in the box and the real value is not, which
				// is what --proxy promises.
				printf("  ok     %-24s proxy: the box holds a placeholder; the real value is added for %s\n", key, sd)
			}
		case real != "" && got == real:
			printf("  %sLEAK%s   %s is a proxy secret, but its real value is in the box\n", red, r, key)
			ok = false
		default:
			printf("  %sBROKEN%s %s in the box is not its placeholder (run: vscbox up %s)\n", red, r, key, name)
			ok = false
		}
		if _, has := envValueOf(egressEnv, "EGRESS_SECRET_"+key); !has {
			printf("  %sBROKEN%s the proxy does not hold %s, so nothing is injected (run: vscbox up %s)\n", red, r, key, name)
			ok = false
		}
		// Anywhere else, the real value is a leak: every running container
		// of the workspace except the proxy, the editor included under
		// another name.
		if real == "" {
			if !vaultLocked && unlocked != nil {
				printf("  %s!%s      real-value leak check not run for %s: not included in unlocked vault bundle\n", y, r, key)
			}
			continue
		}
		for _, cid := range ids {
			svc, svcOK := a.composeService(cid)
			if !svcOK {
				printf("  %sBROKEN%s %-10s could not inspect container service label\n", red, r, cid)
				ok = false
				continue
			}
			if svc == "egress" {
				continue
			}
			cenv, envOK := a.containerEnv(cid)
			if !envOK {
				printf("  %sBROKEN%s %-10s could not inspect container environment\n", red, r, conf.Or(svc, cid))
				ok = false
				continue
			}
			for _, line := range readLoop(cenv + "\n") {
				v := line
				if i := strings.IndexByte(line, '='); i >= 0 {
					v = line[i+1:]
				}
				if v == real || (len(real) >= 8 && strings.Contains(v, real)) {
					k := line
					if i := strings.IndexByte(line, '='); i >= 0 {
						k = line[:i]
					}
					printf("  %sLEAK%s   %s has %s's real value in its environment (as %s)\n", red, r, svc, key, k)
					ok = false
				}
			}
		}
	}
	if vaultLocked {
		printf("  %s!%s      real-value leak check not run: vault locked (unlock with --passphrase-fd or the console to scan containers for real secret values)\n", y, r)
	}
	for _, k := range keys {
		if bound[k] {
			continue
		}
		if _, has := envValueOf(editorEnv, k); has {
			printf("  %s!%s      %-24s env: its real value is in the box", y, r, k)
			if _, b := secrets.BuiltinBinding(k); b {
				printf(" (vscbox secret %s %s --proxy keeps it out)", name, k)
			}
			printf("\n")
		} else {
			printf("  %sBROKEN%s %s is not set in the box (run: vscbox up %s)\n", red, r, k, name)
			ok = false
		}
	}
	return ok, nil
}

// hostConfig is what hostconfigRead reads of one container's HostConfig,
// one field per LINE: tab-separated fields split at runs of tabs would
// collapse an empty field and shift every later field left.
type hostConfig struct {
	priv, caps, devs, pidm, ipcm, utsm, usern, rt, sopt, devpaths string
	cgroupns, cgroupParent, groupAdd, devCgroup, netm             string
	maskedPaths, readonlyPaths                                    string
}

const hostConfigFormat = `{{.HostConfig.Privileged}}
{{len .HostConfig.CapAdd}}
{{len .HostConfig.Devices}}
{{.HostConfig.PidMode}}
{{.HostConfig.IpcMode}}
{{.HostConfig.UTSMode}}
{{.HostConfig.UsernsMode}}
{{.HostConfig.Runtime}}
{{json .HostConfig.SecurityOpt}}
{{range .HostConfig.Devices}}{{.PathOnHost}} {{end}}
{{.HostConfig.CgroupnsMode}}
{{.HostConfig.CgroupParent}}
{{len .HostConfig.GroupAdd}}
{{len .HostConfig.DeviceCgroupRules}}
{{.HostConfig.NetworkMode}}
{{json .HostConfig.MaskedPaths}}
{{json .HostConfig.ReadonlyPaths}}`

const hostConfigFields = 17

// parseHostConfig parses the 17-line output of hostConfigFormat. Returns false
// on truncated or shifted output so callers never mistake partial data for an
// unprivileged container.
func parseHostConfig(s string) (hostConfig, bool) {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return hostConfig{}, false
	}
	ls := strings.Split(s, "\n")
	if len(ls) != hostConfigFields {
		return hostConfig{}, false
	}
	var f [hostConfigFields]string
	for i := range f {
		f[i] = strings.Trim(ls[i], " \t")
	}
	return hostConfig{
		priv:          f[0],
		caps:          f[1],
		devs:          f[2],
		pidm:          f[3],
		ipcm:          f[4],
		utsm:          f[5],
		usern:         f[6],
		rt:            f[7],
		sopt:          f[8],
		devpaths:      f[9],
		cgroupns:      f[10],
		cgroupParent:  f[11],
		groupAdd:      f[12],
		devCgroup:     f[13],
		netm:          f[14],
		maskedPaths:   f[15],
		readonlyPaths: f[16],
	}, true
}

// hostconfigRead reads one container's HostConfig. Returns false when docker
// inspect fails or prints fewer (or more) than the 17 required lines, so callers
// never mistake an empty or truncated HostConfig for an unprivileged container.
func (a *app) hostconfigRead(cid string) (hostConfig, bool) {
	s, err := a.output("docker", "inspect", "-f", hostConfigFormat, cid)
	if err != nil {
		return hostConfig{}, false
	}
	return parseHostConfig(s)
}

// securityOptTokens parses Docker's JSON-encoded HostConfig.SecurityOpt array.
// Returns false on malformed JSON so callers fail closed.
func securityOptTokens(sopt string) ([]string, bool) {
	if sopt == "" || sopt == "null" {
		return nil, true
	}
	var opts []string
	if err := json.Unmarshal([]byte(sopt), &opts); err != nil {
		return nil, false
	}
	return opts, true
}

// hasNoNewPrivileges reports whether SecurityOpt enables no-new-privileges
// (and does not explicitly disable it).
func hasNoNewPrivileges(sopt string) bool {
	opts, ok := securityOptTokens(sopt)
	if !ok {
		return false
	}
	enabled := false
	for _, o := range opts {
		switch o {
		case "no-new-privileges", "no-new-privileges:true", "no-new-privileges=true":
			enabled = true
		case "no-new-privileges:false", "no-new-privileges=false":
			return false
		}
	}
	return enabled
}

// hostconfigRisks is what a running container is allowed
// to do in the VM beyond an ordinary container, in a phrase, or nothing.
func hostconfigRisks(h hostConfig) string {
	o := ""
	if h.priv == "true" {
		o += ", privileged"
	}
	if conf.Or(h.caps, "0") != "0" {
		o += ", " + h.caps + " added capabilities"
	}
	if conf.Or(h.devs, "0") != "0" {
		o += ", " + h.devs + " device nodes from the VM"
	}
	if h.pidm == "host" {
		o += ", the VM's process namespace"
	} else if strings.HasPrefix(h.pidm, "container:") {
		o += ", another container's process namespace"
	}
	if h.ipcm == "host" {
		o += ", the VM's IPC namespace"
	} else if strings.HasPrefix(h.ipcm, "container:") {
		o += ", another container's IPC namespace"
	}
	if h.utsm == "host" {
		o += ", the VM's UTS namespace"
	} else if strings.HasPrefix(h.utsm, "container:") {
		o += ", another container's UTS namespace"
	}
	if h.usern == "host" {
		o += ", VM root through userns=host"
	}
	if h.cgroupns == "host" {
		o += ", the VM's cgroup namespace"
	}
	if h.cgroupParent != "" {
		o += ", a custom cgroup parent (" + h.cgroupParent + ")"
	}
	if conf.Or(h.groupAdd, "0") != "0" {
		o += ", " + h.groupAdd + " supplementary VM groups"
	}
	if conf.Or(h.devCgroup, "0") != "0" {
		o += ", " + h.devCgroup + " device cgroup rules"
	}
	if h.netm == "host" {
		o += ", the VM's network namespace"
	} else if strings.HasPrefix(h.netm, "container:") {
		o += ", another container's network namespace"
	}
	if h.rt != "runc" && h.rt != "" {
		o += ", the " + h.rt + " runtime"
	}
	// seccomp=unconfined, apparmor=unconfined, systempaths=unconfined and
	// label:disable each remove a layer Docker puts on by default.
	if strings.Contains(h.sopt, "unconfined") || strings.Contains(h.sopt, "label:disable") || strings.Contains(h.sopt, "label=disable") {
		o += ", " + h.sopt
	}
	// Docker strips systempaths=unconfined from SecurityOpt and empties
	// MaskedPaths and ReadonlyPaths; null stays tolerated for runtimes that
	// omit default path lists.
	if h.maskedPaths == "[]" || h.readonlyPaths == "[]" {
		o += ", unmasked system paths"
	}
	return strings.TrimPrefix(o, ", ")
}

// dockerEditorExpected is true only for EXACTLY what vscbox renders for a
// Docker-enabled editor — the unconfined options (including emptied
// MaskedPaths/ReadonlyPaths when Docker strips systempaths=unconfined from
// SecurityOpt) and the one tap device, with nothing
// added. A subset of the security options is accepted because fewer means
// more confinement.
func dockerEditorExpected(h hostConfig) bool {
	if h.priv == "true" || conf.Or(h.caps, "0") != "0" {
		return false
	}
	if h.pidm == "host" || strings.HasPrefix(h.pidm, "container:") ||
		h.ipcm == "host" || strings.HasPrefix(h.ipcm, "container:") ||
		h.utsm == "host" || strings.HasPrefix(h.utsm, "container:") ||
		h.usern == "host" {
		return false
	}
	if h.cgroupns == "host" || h.cgroupParent != "" {
		return false
	}
	if conf.Or(h.groupAdd, "0") != "0" || conf.Or(h.devCgroup, "0") != "0" {
		return false
	}
	if h.netm == "host" || strings.HasPrefix(h.netm, "container:") {
		return false
	}
	if conf.Or(h.devs, "0") != "1" || h.devpaths != "/dev/net/tun" {
		return false
	}
	if h.rt != "runc" && h.rt != "" {
		return false
	}
	opts, ok := securityOptTokens(h.sopt)
	if !ok {
		return false
	}
	for _, o := range opts {
		switch o {
		case "seccomp=unconfined", "apparmor=unconfined", "systempaths=unconfined":
		default:
			return false
		}
	}
	return true
}

// defaultDockerCapBnd is Docker's 14 default bounding-set capabilities:
// CHOWN(0), DAC_OVERRIDE(1), FOWNER(3), FSETID(4), KILL(5), SETGID(6),
// SETUID(7), SETPCAP(8), NET_BIND_SERVICE(10), NET_RAW(13), SYS_CHROOT(18),
// MKNOD(27), AUDIT_WRITE(29), SETFCAP(31).
const defaultDockerCapBnd uint64 = 0x00000000a80425fb

var highRiskCapNames = map[int]string{
	2:  "CAP_DAC_READ_SEARCH",
	9:  "CAP_LINUX_IMMUTABLE",
	12: "CAP_NET_ADMIN",
	16: "CAP_SYS_MODULE",
	17: "CAP_SYS_RAWIO",
	19: "CAP_SYS_PTRACE",
	21: "CAP_SYS_ADMIN",
	22: "CAP_SYS_BOOT",
	32: "CAP_MAC_OVERRIDE",
	33: "CAP_MAC_ADMIN",
	34: "CAP_SYSLOG",
	38: "CAP_PERFMON",
	39: "CAP_BPF",
	40: "CAP_CHECKPOINT_RESTORE",
}

func formatCapMask(mask uint64) string {
	var names []string
	for bit := 0; bit < 64; bit++ {
		if mask&(uint64(1)<<bit) == 0 {
			continue
		}
		if name, ok := highRiskCapNames[bit]; ok {
			names = append(names, name)
		} else {
			names = append(names, "cap_"+strconv.Itoa(bit))
		}
	}
	return strings.Join(names, ", ")
}

func mountHasRO(opts string) bool {
	for _, tok := range strings.Split(opts, ",") {
		if tok == "ro" {
			return true
		}
	}
	return false
}

type mountEntry struct {
	root, opts string
}

// kernelConfinementJudge evaluates verifyKernelScript's output from inside the
// running editor container. Returns true when all required checks pass and
// false on any LEAK or BROKEN (including missing or invalid required fields).
func kernelConfinementJudge(records string, dockerBox bool, runtime string) bool {
	red, y, r := out.CRed, out.CYel, out.CReset
	vals := make(map[string]string)
	mounts := make(map[string]mountEntry)
	for _, l := range ascii.Lines(records) {
		f := ascii.FieldsN(l, " \t\n", 2)
		k := f[0]
		v := strings.TrimSpace(f[1])
		switch k {
		case "uid", "nonewprivs", "seccomp", "capeff", "capprm", "capamb", "capbnd", "apparmor":
			vals[k] = v
		case "mount":
			mf := strings.Fields(v)
			if len(mf) >= 3 {
				mounts[mf[0]] = mountEntry{root: mf[1], opts: mf[2]}
			}
		}
	}

	var bad []string
	uid, err := strconv.ParseUint(vals["uid"], 10, 32)
	if err != nil {
		bad = append(bad, "uid")
	}
	noNewPrivs := vals["nonewprivs"]
	if noNewPrivs != "0" && noNewPrivs != "1" {
		bad = append(bad, "NoNewPrivs")
	}
	seccomp := vals["seccomp"]
	if seccomp == "" {
		bad = append(bad, "Seccomp")
	} else if _, err := strconv.ParseUint(seccomp, 10, 8); err != nil {
		bad = append(bad, "Seccomp")
	}
	parseCap := func(key, label string) uint64 {
		s := vals[key]
		if s == "" {
			bad = append(bad, label)
			return 0
		}
		v, err := strconv.ParseUint(s, 16, 64)
		if err != nil {
			bad = append(bad, label)
			return 0
		}
		return v
	}
	capEff := parseCap("capeff", "CapEff")
	capPrm := parseCap("capprm", "CapPrm")
	capAmb := parseCap("capamb", "CapAmb")
	capBnd := parseCap("capbnd", "CapBnd")
	if len(bad) > 0 {
		printf("  %sBROKEN%s could not parse kernel confinement inside the editor (missing or invalid: %s)\n", red, r, strings.Join(bad, ", "))
		return false
	}

	ok := true

	if uid == 0 {
		printf("  %sLEAK%s   editor runs as root (uid 0) — check USER coder in image/Dockerfile and user: in compose.yaml\n", red, r)
		ok = false
	} else {
		printf("  ok     editor runs as non-root (uid %d)\n", uid)
	}

	capOK := true
	if (capEff | capPrm | capAmb) != 0 {
		printf("  %sLEAK%s   editor holds active capabilities (CapEff=%016x CapPrm=%016x CapAmb=%016x)\n", red, r, capEff, capPrm, capAmb)
		ok = false
		capOK = false
	}
	if extra := capBnd &^ defaultDockerCapBnd; extra != 0 {
		printf("  %sLEAK%s   capability bounding set includes unexpected capabilities: %s (CapBnd=%016x)\n", red, r, formatCapMask(extra), capBnd)
		ok = false
		capOK = false
	}
	if capOK {
		printf("  ok     no effective capabilities; bounding set has no capabilities beyond Docker's default\n")
	}

	if !dockerBox {
		if noNewPrivs == "1" {
			printf("  ok     no-new-privileges is enforced by the kernel (NoNewPrivs=1)\n")
		} else {
			printf("  %sLEAK%s   no-new-privileges is not enforced by the kernel (NoNewPrivs=%s)\n", red, r, noNewPrivs)
			ok = false
		}
		if seccomp == "2" || seccomp == "1" {
			printf("  ok     seccomp filter is enforcing (Seccomp=%s)\n", seccomp)
		} else {
			printf("  %sLEAK%s   seccomp is disabled in the kernel (Seccomp=%s)\n", red, r, seccomp)
			ok = false
		}
	} else {
		if noNewPrivs == "1" {
			printf("  ok     no-new-privileges is enforced by the kernel (NoNewPrivs=1)\n")
		} else {
			printf("  %s!%s      no-new-privileges is off in the kernel (NoNewPrivs=%s), as expected for VSCBOX_DOCKER=true\n", y, r, noNewPrivs)
		}
		if seccomp == "2" || seccomp == "1" {
			printf("  ok     seccomp filter is enforcing (Seccomp=%s)\n", seccomp)
		} else {
			printf("  %s!%s      seccomp is off in the kernel (Seccomp=%s), as expected for VSCBOX_DOCKER=true\n", y, r, seccomp)
		}
	}

	aa := conf.Or(vals["apparmor"], "-")
	if !dockerBox {
		switch {
		case strings.HasSuffix(aa, "(enforce)"):
			printf("  ok     AppArmor profile is enforcing (%s)\n", aa)
		case runtime == "colima":
			printf("  %sLEAK%s   AppArmor is not enforcing (%s)\n", red, r, aa)
			ok = false
		default:
			printf("  %s!%s      AppArmor is not enforcing (%s); external runtime may not ship AppArmor\n", y, r, aa)
		}
	} else if strings.HasSuffix(aa, "(enforce)") {
		printf("  ok     AppArmor profile is enforcing (%s)\n", aa)
	} else {
		printf("  %s!%s      AppArmor is not enforcing (%s), as expected for VSCBOX_DOCKER=true\n", y, r, aa)
	}

	if cg, hasCG := mounts["/sys/fs/cgroup"]; hasCG && mountHasRO(cg.opts) {
		printf("  ok     /sys/fs/cgroup is mounted read-only\n")
	} else if !hasCG {
		printf("  %sLEAK%s   /sys/fs/cgroup is not mounted read-only (missing from mountinfo)\n", red, r)
		ok = false
	} else {
		printf("  %sLEAK%s   /sys/fs/cgroup is not mounted read-only (%s)\n", red, r, cg.opts)
		ok = false
	}
	if !dockerBox {
		if ps, hasPS := mounts["/proc/sys"]; hasPS && mountHasRO(ps.opts) {
			printf("  ok     /proc/sys is mounted read-only\n")
		} else if !hasPS {
			printf("  %sLEAK%s   /proc/sys is not mounted read-only (missing from mountinfo)\n", red, r)
			ok = false
		} else {
			printf("  %sLEAK%s   /proc/sys is not mounted read-only (%s)\n", red, r, ps.opts)
			ok = false
		}
		if kc, hasKC := mounts["/proc/kcore"]; hasKC && (kc.root == "/null" || kc.root == "/dev/null" || mountHasRO(kc.opts)) {
			printf("  ok     /proc/kcore is masked\n")
		} else {
			printf("  %sLEAK%s   /proc/kcore is not masked\n", red, r)
			ok = false
		}
	}

	return ok
}

// editorStartJudge prints what editorStartScript reported, as verify lines.
// Telemetry and Claude settings are warnings; code-server running as uid 0 is
// a LEAK and returns false.
func editorStartJudge(records string, claude bool, mode string) bool {
	y, red, r := out.CYel, out.CRed, out.CReset
	ok := true
	nargs, notel, env, uid, onb := 0, false, "-", "-", "absent"
	for _, l := range ascii.Lines(records) {
		f := ascii.FieldsN(l, " \t\n", 2) // the in-box probe's records: kind, rest
		switch f[0] {
		case "args":
			nargs++
			if !slices.Contains(strings.Fields(f[1]), "--disable-telemetry") {
				notel = true
			}
		case "env":
			env = f[1]
		case "uid":
			uid = strings.TrimSpace(f[1])
		case "onboard":
			onb = f[1]
		}
	}
	if uid == "0" {
		printf("  %sLEAK%s   code-server is running as root (uid 0)\n", red, r)
		ok = false
	}
	switch {
	case nargs == 0:
		printf("  %s!%s      no code-server process was found in the editor, so whether it runs with\n", y, r)
		printf("         --disable-telemetry is not known (a custom VSCBOX_BASE_IMAGE?)\n")
	case !notel:
		printf("  ok     code-server runs with --disable-telemetry\n")
	default:
		printf("  %s!%s      code-server is running WITHOUT --disable-telemetry, which vscbox passes it.\n", y, r)
		if mode == "open" {
			printf("         With egress open its telemetry is sent, to v1.telemetry.coder.com.\n")
		} else {
			printf("         The proxy refuses it, but the refusals fill the egress log.\n")
		}
		printf("         An entrypoint that drops its arguments (a custom VSCBOX_BASE_IMAGE?) does this.\n")
	}
	if !claude {
		printf("  -      no Claude credential is stored, so Claude Code's settings are not expected\n")
		return ok
	}
	switch {
	case nargs == 0:
		// Nothing was read, so nothing can be said to be missing from it.
		printf("  -      no editor process to read CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC from\n")
	case env == "1":
		printf("  ok     the editor has CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1, so claude sends no\n")
		printf("         telemetry or error reports, and does not update itself\n")
	default:
		printf("  %s!%s      the editor lacks CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1: claude in its\n", y, r)
		s := " (refused at the proxy)"
		if mode == "open" {
			s = ""
		}
		printf("         terminals sends telemetry and error reports%s\n", s)
	}
	if onb == "true" {
		printf("  ok     Claude Code's first-run setup is marked done, so claude runs on the proxied token\n")
	} else {
		printf("  %s!%s      Claude Code's first-run setup is not marked done (~/.claude.json: %s).\n", y, r, onb)
		printf("         Interactive claude will ask you to sign in, and signing in there puts a\n")
		printf("         broader credential in the box than the token vscbox keeps out of it\n")
	}
	return ok
}

// vmShares is the host directories a VM shares, from its own
// mount table — the virtiofs, 9p and sshfs mounts.
func vmShares(mtab string) []string {
	var s []string
	for _, rec := range ascii.Lines(mtab) {
		f := strings.Fields(rec)
		if t := fieldAt(f, 4); t == "virtiofs" || t == "9p" || t == "fuse.sshfs" {
			s = append(s, fieldAt(f, 2))
		}
	}
	return s
}

// shareExpected says whether the share is one of the paths it should
// be, compared by inode like every other path check here.
func shareExpected(m, want string) bool {
	for _, w := range strings.Fields(want) {
		if paths.Same(m, w) {
			return true
		}
	}
	return false
}

// vmHomeChosen says whether this VM's VSCBOX_VM_MOUNTS itself asks for the
// home directory, the documented way to get Colima's old behaviour back.
func (a *app) vmHomeChosen() bool {
	for _, m := range strings.Fields(a.own.VM.Mounts) {
		if paths.Within(a.env.Home, m) {
			return true
		}
	}
	return false
}

// verifyRecords turns verify's report into `check` records. The report is read
// rather than each line rewritten, because half of it is printed by a script
// inside the box. Each line is read as it arrives, and what it gives printed at
// once.
type verifyRecords struct {
	n, sec, st, svc, txt string
}

func (v *verifyRecords) flush(w io.Writer) {
	if v.st != "" {
		svc := v.svc
		if svc == "" {
			svc = "-"
		}
		io.WriteString(w, v.n+"check\t"+v.sec+"\t"+v.st+"\t"+svc+"\t"+v.txt+"\t-\n")
	}
	v.st, v.svc = "", ""
}

// verifySection is which part of the report a heading begins.
func verifySection(t string) string {
	has := func(ws ...string) bool {
		for _, w := range ws {
			if strings.Contains(t, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("what docker compose reads"):
		return "compose"
	case has("network egress: only through", "credentials: decrypted"):
		return "egress"
	case has("Docker in the box", "SHOULD work", "may do in the VM", "kernel confinement", "the editor, as it was started"):
		return "box"
	case has("secrets, by how"):
		return "secrets"
	case has("host paths mounted into"):
		return "mounts"
	case has("network egress, from the runtime", "loopback, blocked"):
		return "network"
	case has("the VM itself shares"):
		return "vm"
	case has("known gaps"):
		return "gaps"
	}
	return "box"
}

// nameCharsLen is how much of s, from its start, is [A-Za-z0-9._-].
func nameCharsLen(s string) int {
	i := 0
	for i < len(s) && (s[i] >= 'A' && s[i] <= 'Z' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= '0' && s[i] <= '9' || s[i] == '.' || s[i] == '_' || s[i] == '-') {
		i++
	}
	return i
}

func (v *verifyRecords) line(w io.Writer, l string) {
	switch {
	case strings.HasPrefix(l, "  ---- ") && strings.HasSuffix(l, " ----") && len(l) >= 12:
		v.flush(w)
		v.sec = verifySection(l[7 : len(l)-5])
	case strings.TrimLeft(l, " \t\n\v\f\r") == "":
		v.flush(w)
		if v.sec == "compose" {
			v.sec = "box"
		}
	case strings.HasPrefix(l, "Verifying isolation for "):
	case strings.HasPrefix(l, "         ") && v.st != "":
		v.txt += " " + strings.TrimLeft(l, " ")
	case verifyMark(l):
		v.flush(w)
		t := l[2:]
		sp := strings.IndexByte(t, ' ')
		s := t[:sp]
		t = strings.TrimLeft(t[sp:], " ")
		switch s {
		case "!":
			v.st = "warn"
		case "-":
			v.st = "skip"
		default:
			v.st = s
		}
		v.txt, v.svc = strings.ReplaceAll(t, "\t", " "), ""
		// The compose section names its service: in a column on an ok
		// line, as "<service>: " on a refusal.
		if k := nameCharsLen(v.txt); v.sec == "compose" && v.st == "ok" && k > 0 && k < len(v.txt) && v.txt[k] == ' ' {
			e := k
			for e < len(v.txt) && v.txt[e] == ' ' {
				e++
			}
			v.svc, v.txt = v.txt[:k], v.txt[e:]
		} else if v.sec == "compose" && k > 0 && strings.HasPrefix(v.txt[k:], ": ") {
			v.svc, v.txt = v.txt[:k], v.txt[k+2:]
		}
	default:
		v.flush(w)
		io.WriteString(w, l+"\n")
	}
}

// verifyMark is /^  (ok|!|LEAK|BROKEN|-) /.
func verifyMark(l string) bool {
	for _, m := range []string{"ok ", "! ", "LEAK ", "BROKEN ", "- "} {
		if strings.HasPrefix(l, "  "+m) {
			return true
		}
	}
	return false
}

// cmdVerify runs vscbox verify <name>. With --porcelain the report's stdout
// goes through verifyRecords, and the report runs in a scope of its own, so
// the lock it takes is released when it ends rather than outliving it.
func (a *app) cmdVerify(args []string) error {
	if !out.Porcelain {
		return a.verifyReport(args)
	}
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	// The records are made beside the report, as it writes.
	so := out.Stdout
	vr := &verifyRecords{n: out.Nonce, sec: "compose"}
	filter := recordFilter(func(l string) string {
		var b strings.Builder
		vr.line(&b, l)
		return b.String()
	}, func() string {
		var b strings.Builder
		vr.flush(&b)
		return b.String()
	})
	done := make(chan struct{})
	go func() { filter(r); close(done) }()
	out.Stdout = w
	// The report's own scope: the lock it takes is released when it ends,
	// before the records are flushed.
	var rerr error
	func() {
		defer out.Scope()()
		rerr = a.verifyReport(args)
	}()
	e := out.AsExit(out.Report(rerr))
	out.Stdout = so
	w.Close()
	<-done
	r.Close()
	if e == nil {
		return nil
	}
	return e
}

// verifyReport is the report of vscbox verify <name> — each check, with the
// runtime's own answer where it has one.
func (a *app) verifyReport(args []string) error {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		return out.UsageErr("usage: vscbox verify <name>")
	}
	p, err := a.requireWS(name)
	if err != nil {
		return err
	}
	if err := a.stmt(a.lockWorkspace(p)); err != nil {
		return err
	}
	if a, err = a.loadWorkspace(p); err != nil {
		return err
	}
	r, red, y := out.CReset, out.CRed, out.CYel
	egressMode := a.cfg.Egress
	open := egressMode == "open"

	out.Say("Verifying isolation for " + out.CBld + name + r + "...")
	out.Say("")
	// First, because everything after it runs compose, and compose refuses
	// to run on a model this rejects; and before the runtime, which it does
	// not need. The same check `up` and every other command run, here
	// reported line by line.
	out.Say("  ---- what docker compose reads on your Mac, for every service ----")
	fs, err := a.composeReport(p)
	if err != nil {
		return out.AsExit(err)
	}
	cfail := false
	for _, f := range fs {
		svc, text := f.Svc, f.Text
		if svc == "-" {
			svc = ""
		}
		pre := ""
		if svc != "" {
			pre = svc + ": "
		}
		switch f.State {
		case "ok":
			printf("  ok     %-10s %s\n", svc, text)
		case "LEAK":
			printf("  %sLEAK%s   %s%s\n", red, r, pre, text)
			cfail = true
		default:
			printf("  %sBROKEN%s %s%s\n", red, r, pre, text)
			cfail = true
		}
	}
	if cfail {
		out.Say("")
		a.verifyKnownGaps(name)
		out.Say("")
		return out.RefusedErr("VERIFICATION FAILED. docker compose would read or run what is listed above on your Mac.\n" +
			"     Nothing else was checked, and no vscbox command will run compose for this workspace\n" +
			"     until compose.yaml and services/ are fixed.")
	}
	out.Say("")

	// The checks above need no runtime; the ones below need a running box,
	// and a stopped VM has none to check — verify reports, it does not start
	// things.
	if !a.runtimeUp() {
		return out.FailErr("no containers are running: " + name + "'s VM is stopped (try: vscbox up " + name + ")")
	}
	// compose's own failure is no containers; the check's refusal is the
	// caller's to take.
	cids, err := a.composeOutAnyStatus(p, "ps", "-q")
	if err != nil {
		return out.AsExit(out.Report(err))
	}
	if cids == "" {
		return out.FailErr("no containers are running (try: vscbox up " + name + ")")
	}
	ids := strings.Fields(cids)
	allowed, firstBound := "", ""
	var psecrets []secrets.Proxy
	if !open {
		// The proxy secrets, their messages discarded: the ones made before
		// a refusal are kept.
		out.Quiet(func() {
			a.workspaceProxySecrets(p, name, func(x secrets.Proxy) { psecrets = append(psecrets, x) })
		})
		bound := proxyDomains(psecrets)
		if len(bound) > 0 {
			firstBound = bound[0]
		}
		allowed = a.firstUnboundHost(p, bound)
	}
	fail := false
	dockerm := "off"
	if a.dockerEnabled() {
		dockerm = "on"
	}
	err = a.compose(p, "exec", "-T", "editor", "sh", "-c", "\n"+verifyProbe, "_", VMHostLoopback, a.cfg.Port, egressMode, allowed, firstBound, WorkMount, dockerm)
	if composeFailed(err) {
		fail = true
	} else if err := a.stmt(err); err != nil {
		return err
	}

	// Secrets, by how they are delivered — read from the runtime (each
	// container's environment as Docker holds it) and compared here, on your
	// Mac. Values are never printed.
	out.Say("")
	out.Say("  ---- secrets, by how they reach the box ----")
	// Its failure is a verdict (fail), not the end of verify.
	sv, err := a.secretsVerify(p, name, psecrets, ids)
	if err != nil {
		return err
	}
	if !sv {
		fail = true
	}

	// The checks above run inside the container and can only probe paths
	// they know about. The real test is the container's mount table as the
	// runtime sees it: every bind mount must be the work dir, or something
	// you explicitly configured. Every container in the workspace, not just
	// the editor.
	out.Say("")
	out.Say("  ---- host paths mounted into the workspace's containers ----")
	workvol := false
	for _, cid := range ids {
		svc, svcOK := a.composeService(cid)
		if !svcOK {
			printf("  %sBROKEN%s %-10s could not inspect container service label\n", red, r, cid)
			fail = true
			continue
		}
		svc = conf.Or(svc, cid)
		// A bind mount has no .Name, and fields split at runs of tabs would
		// lose an empty one, so the placeholder keeps the columns lined up.
		mounts, merr := a.outputErr("docker", "inspect", "-f", `{{range .Mounts}}{{.Type}}{{"\t"}}{{if .Name}}{{.Name}}{{else}}-{{end}}{{"\t"}}{{.Source}}{{"\t"}}{{.Destination}}{{"\n"}}{{end}}`, cid)
		if merr != nil {
			printf("  %sBROKEN%s %-10s could not inspect mounts\n", red, r, svc)
			fail = true
			continue
		}
		binds := 0
		for _, l := range readLoop(mounts + "\n") {
			f := ascii.FieldsN(l, "\t", 4) // docker inspect's mounts
			mtype, vname, src, dst := f[0], f[1], f[2], f[3]
			// The code must be a volume. A bind mount at /workspace would put
			// it back on your Mac, so it is a LEAK below like any other.
			if svc == "editor" && dst == WorkMount && mtype == "volume" {
				printf("  ok     your code is the %s volume, not a path on your Mac\n", vname)
				workvol = true
				continue
			}
			if mtype != "bind" {
				continue
			}
			binds++
			known := false
			if svc == "editor" {
				for _, m := range strings.Fields(a.cfg.ExtraMounts) {
					if paths.Same(beforeColon(m), src) {
						known = true
					}
				}
			}
			// No exception here for the VM's Docker socket: this design
			// renders it at no setting, so a socket bound into any service is
			// a LEAK like any other host path.
			if known {
				printf("  %s!%s      extra mount (from vscbox.conf) %s -> %s\n", y, r, src, dst)
			} else {
				printf("  %sLEAK%s   %s: unexpected host path %s -> %s\n", red, r, svc, src, dst)
				fail = true
			}
		}
		if binds == 0 {
			printf("  ok     %-10s no host paths\n", svc)
		}
	}
	if !workvol {
		printf("  %sBROKEN%s the editor has nothing mounted at %s, so your code is not where it should be\n", red, r, WorkMount)
		fail = true
	}

	// `up` refuses the settings that would hand a container the VM. That is
	// a check on the compose model; this is the runtime's own answer for
	// every container actually running.
	out.Say("")
	out.Say("  ---- what each container may do in the VM ----")
	for _, cid := range ids {
		svc, svcOK := a.composeService(cid)
		if !svcOK {
			printf("  %sBROKEN%s %-10s could not inspect container service label\n", red, r, cid)
			fail = true
			continue
		}
		svc = conf.Or(svc, cid)
		h, hOK := a.hostconfigRead(cid)
		if !hOK {
			printf("  %sBROKEN%s %-10s could not inspect HostConfig\n", red, r, svc)
			fail = true
			continue
		}
		bits := hostconfigRisks(h)
		if ((svc == "editor" && !a.dockerEnabled()) || svc == "egress" || svc == "ingress") && !hasNoNewPrivileges(h.sopt) {
			if bits != "" {
				bits += ", "
			}
			bits += "no-new-privileges disabled"
		}
		// The editor of a Docker-enabled box is expected to show exactly
		// what vscbox rendered for it. Anything MORE is a LEAK here as it is
		// anywhere.
		switch {
		case svc == "editor" && a.dockerEnabled() && dockerEditorExpected(h):
			printf("  %s!%s      %-10s runs unconfined (seccomp, AppArmor, masked paths) with one device,\n", y, r, svc)
			printf("         which is what its own Docker daemon needs. No added capabilities, not\n")
			printf("         privileged, no namespace of the VM's — that is the line it does not cross.\n")
		case bits != "":
			printf("  %sLEAK%s   %-10s has %s, which reaches root on the VM\n", red, r, svc, bits)
			fail = true
		default:
			printf("  ok     %-10s unprivileged: no added capabilities, no devices, no namespace of the VM's\n", svc)
		}
	}

	// What the Linux kernel actually enforces inside the editor, read from
	// /proc by the container's own default user rather than trusting HostConfig
	// alone.
	out.Say("")
	out.Say("  ---- kernel confinement, inside the editor ----")
	kids, err := a.composeOutOrEnd(p, "ps", "-q", "editor")
	if err != nil {
		return err
	}
	if kcid := firstLine(kids); kcid != "" {
		var kb strings.Builder
		if (tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"exec", kcid, "sh", "-c", "\n" + verifyKernelScript}, Stdout: &kb, Stderr: tool.Devnull()}).Run() != 0 {
			printf("  %sBROKEN%s could not read kernel confinement inside the editor\n", red, r)
			fail = true
		} else if !kernelConfinementJudge(kb.String(), a.dockerEnabled(), a.cfg.Runtime) {
			fail = true
		}
	} else {
		printf("  %sBROKEN%s the editor is not running, so kernel confinement could not be checked\n", red, r)
		fail = true
	}

	// What makes the probes hold for every container is the network each
	// one is attached to, so read it from the runtime.
	out.Say("")
	out.Say("  ---- network egress, from the runtime ----")
	if open {
		printf("  %s!%s      egress is open (VSCBOX_EGRESS=open): the box can connect to any host,\n", y, r)
		printf("         and send anything it can read there. The allowlist is not in force.\n")
	} else {
		egressSeen := false
		for _, cid := range ids {
			svc, svcOK := a.composeService(cid)
			if !svcOK {
				printf("  %sBROKEN%s %-10s could not inspect container service label\n", red, r, cid)
				fail = true
				continue
			}
			svc = conf.Or(svc, cid)
			nets, nerr := a.output("docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}", cid)
			if nerr != nil {
				printf("  %sBROKEN%s %-10s could not inspect networks\n", red, r, svc)
				fail = true
				continue
			}
			var routed []string
			for _, net := range strings.Fields(nets) {
				internal, ierr := a.output("docker", "network", "inspect", "-f", "{{.Internal}}", net)
				if ierr != nil {
					internal += "\nunknown"
					internal = strings.TrimPrefix(internal, "\n")
				}
				if internal != "true" {
					routed = append(routed, net)
				}
			}
			if slices.Contains(Sidecars, svc) {
				if len(routed) == 1 && routed[0] == name+"_outside" {
					printf("  ok     %-10s the box network and its own routed one (%s)\n", svc, routed[0])
				} else {
					found := "none"
					if len(routed) > 0 {
						found = strings.Join(routed, " ")
					}
					printf("  %sLEAK%s   %s: expected the box network and %s_outside, found routed: %s\n", red, r, svc, name, found)
					fail = true
				}
			} else {
				switch {
				case nets == "":
					printf("  ok     %-10s no network\n", svc)
				case len(routed) == 0:
					printf("  ok     %-10s internal network only (%s)\n", svc, strings.TrimRight(nets, " "))
				default:
					printf("  %sLEAK%s   %s is on %s, which has a route out around the egress proxy\n", red, r, svc, strings.Join(routed, " "))
					fail = true
				}
			}
			if svc == "egress" {
				egressSeen = true
				got, gerr := a.output("docker", "inspect", "-f", "{{.Config.Image}}", cid)
				if gerr != nil {
					printf("  %sBROKEN%s %-10s could not inspect proxy image\n", red, r, svc)
					fail = true
				} else if got == EgressImage {
					printf("  ok     the proxy is the pinned image (%s)\n", EgressImage[:strings.IndexByte(EgressImage, '@')])
				} else {
					printf("  %sLEAK%s   the proxy runs %s, not the pinned %s\n", red, r, conf.Or(got, "nothing"), EgressImage)
					fail = true
				}
				var wantEntries []string
				var wantCode int
				out.Quiet(func() {
					var err error
					wantEntries, err = egress.AllowList(p, a.egressSettings())
					if err != nil {
						wantCode = out.AsExit(out.Report(err)).Code
					}
				})
				want := strings.Join(wantEntries, " ")
				env, eerr := a.output("docker", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", cid)
				if eerr != nil {
					printf("  %sBROKEN%s %-10s could not inspect proxy environment\n", red, r, svc)
					fail = true
				} else {
					g := ""
					gp := ""
					for _, l := range ascii.Lines(env + "\n") {
						if strings.HasPrefix(l, "EGRESS_ALLOW=") {
							g += l[len("EGRESS_ALLOW="):] + "\n"
						}
						if strings.HasPrefix(l, "EGRESS_ALLOW_PRIVATE=") {
							gp += l[len("EGRESS_ALLOW_PRIVATE="):] + "\n"
						}
					}
					// A program's output: its trailing newline is not part of the value.
					got = tool.Trimmed(g)
					if wantCode == 0 && got == want {
						n := len(strings.Fields(got))
						printf("  ok     the proxy enforces egress.allow as it is now (%d entries)\n", n)
					} else {
						printf("  %s!%s      the running proxy has an older allowlist than egress.allow — run: vscbox up %s\n", y, r, name)
					}
					// A program's output: its trailing newline is not part of the value.
					gotPriv := strings.Join(strings.Fields(tool.Trimmed(gp)), " ")
					wantPriv := strings.Join(strings.Fields(a.cfg.EgressAllowPrivate), " ")
					if gotPriv != wantPriv {
						printf("  %s!%s      the running proxy has an older VSCBOX_EGRESS_ALLOW_PRIVATE — run: vscbox up %s\n", y, r, name)
					}
				}
			}
		}
		if !egressSeen {
			printf("  %sBROKEN%s the egress proxy is not running, so the box can reach nothing (run: vscbox up %s)\n", red, r, name)
			fail = true
		}
	}

	// What the feature actually put in place, read from the runtime rather
	// than from the settings that asked for it.
	if a.dockerEnabled() {
		out.Say("")
		out.Say("  ---- Docker in the box, from the runtime ----")
		// The editor's container: a failed compose ends verify.
		ids, err := a.composeOutOrEnd(p, "ps", "-q", "editor")
		if err != nil {
			return err
		}
		dcid := firstLine(ids)
		// The daemon is the BOX's, so the question is whether the box can
		// talk to a socket of its own — asked by running the client in
		// there.
		if dcid != "" && a.quiet("docker", "exec", dcid, "docker", "version", "--format", "{{.Server.Version}}") {
			v, _ := a.output("docker", "exec", dcid, "docker", "version", "--format", "{{.Server.Version}}")
			printf("  ok     the box runs its own rootless Docker daemon (%s), as its own user\n", v)
		} else {
			printf("  %sBROKEN%s VSCBOX_DOCKER is on, but the box has no working daemon of its own.\n", red, r)
			printf("         Its log is /tmp/dockerd.log in the box (vscbox shell %s). If it says the\n", name)
			printf("         user namespace could not be created, the VM needs: %s=0\n", VMUsernsSysctl)
			fail = true
		}
		// The whole design rests on this: no socket of the VM's anywhere in
		// the box.
		if dcid != "" && (tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"exec", dcid, "test", "-S", VMDockerSock}, Stderr: tool.Devnull()}).Run() == 0 {
			printf("  %sLEAK%s   the VM's own Docker socket is in the box at %s. vscbox never renders\n", red, r, VMDockerSock)
			printf("         that; it is root on the VM, over this workspace AND over the egress proxy\n")
			printf("         holding its credentials. Something put it there.\n")
			fail = true
		} else {
			printf("  ok     the VM's own daemon is NOT in the box, so the egress proxy beside it and\n")
			printf("         the credentials in that proxy stay out of the box's reach\n")
		}
		// What the box gave up to run a daemon, said plainly rather than
		// implied.
		printf("  %s!%s      this box runs with seccomp, AppArmor and the masked-path protections OFF,\n", y, r)
		printf("         and without no-new-privileges: a rootless daemon needs all four. Capabilities\n")
		printf("         are kept, which is what separates it from privileged — but a container escape\n")
		printf("         from THIS box is meaningfully easier than from an ordinary one.\n")
		if a.vmUsernsPermitted() {
			printf("  %s!%s      unprivileged user namespaces are permitted in VM %s, which the daemon\n", y, r, a.vmName())
			if nb := a.vmNeighbours(a.vmName(), name); len(nb) > 0 {
				printf("         needs. VM %s is shared with: %s (the default VM is untouched).\n", a.vmName(), strings.Join(nb, " "))
			} else {
				printf("         needs. No other workspace shares VM %s; the default VM is untouched.\n", a.vmName())
			}
		} else {
			printf("  %sBROKEN%s unprivileged user namespaces are denied in VM %s, so the box's daemon\n", red, r, a.vmName())
			printf("         cannot start. Run: vscbox up %s\n", name)
			fail = true
		}
	}

	// What vscbox arranges at the editor's start, read back from the running
	// process rather than from the compose file that asked for it.
	out.Say("")
	out.Say("  ---- the editor, as it was started ----")
	eids, err := a.composeOutOrEnd(p, "ps", "-q", "editor")
	if err != nil {
		return err
	}
	if ecid := firstLine(eids); ecid != "" {
		// The script's output, read whole, then judged.
		var b strings.Builder
		rerr := out.StatusOf(tool.Cmd{Env: a.environ(), Name: "docker", Args: []string{"exec", "-u", "1000", ecid, "sh", "-c", "\n" + editorStartScript}, Stdout: &b, Stderr: tool.Devnull()}.Run())
		claude, err := a.claudeSecretStored(p)
		if err := a.stmt(err); err != nil {
			return err
		}
		if !editorStartJudge(b.String(), claude, egressMode) {
			fail = true
		}
		// The read's failure ends verify, after what it read is judged.
		if err := exitOf(rerr); err != nil {
			return err
		}
	} else {
		printf("  %s!%s      the editor is not running, so how it was started was not checked\n", y, r)
	}

	// The VM the runtime runs in shares host directories too, and that is
	// what a container escape lands in. What cannot be checked fails as
	// well: a boundary that could not be read has not been verified.
	out.Say("")
	out.Say("  ---- host paths the VM itself shares (what a container escape reaches) ----")
	vmHome := false
	vmName := a.vmName()
	prof := a.own.VM.Profile
	rt := a.cfg.Runtime
	if nb := a.vmNeighbours(vmName, name); len(nb) > 0 {
		if rt == "colima" {
			printf("  %s!%s      %s shares VM %s (Colima profile %s) with: %s\n", y, r, name, vmName, prof, strings.Join(nb, " "))
			printf("         A container escape from any one of these reaches the others — their code (in\n")
			printf("         volumes in this VM), their running containers, and the secrets in those\n")
			printf("         containers. Not your Mac. Create a separate VM with: vscbox vm create <name>\n")
		} else {
			printf("  %s!%s      %s shares external runtime (%s) with: %s\n", y, r, name, rt, strings.Join(nb, " "))
			printf("         A container escape from any one of these reaches the others — their code,\n")
			printf("         running containers, and secrets in that runtime.\n")
		}
		if dnb := a.vmNeighboursWithDocker(vmName, name); len(dnb) > 0 {
			printf("  %s!%s      neighbour(s) in VM %s with VSCBOX_DOCKER=true: %s\n", y, r, vmName, strings.Join(dnb, " "))
			printf("         Those boxes run without seccomp, AppArmor or masked paths in the same VM.\n")
		}
	} else if rt == "colima" {
		printf("  ok     no other workspace shares VM %s (Colima profile %s), so there is nothing else here to reach\n", vmName, prof)
	} else {
		printf("  ok     no other workspace uses this external runtime (%s)\n", rt)
	}
	gc := a.globalConf()
	expect := a.vmMounts()
	if rt == "colima" {
		if !a.haveColima() {
			printf("  %sBROKEN%s VSCBOX_RUNTIME=colima but colima is not installed. If you run your own daemon,\n", red, r)
			printf("         set VSCBOX_RUNTIME=docker in %s\n", gc)
			fail = true
		} else {
			if mtab, err := a.output("colima", a.colimaArgs("ssh", "--", "sh", "-c", "mount")...); err != nil {
				printf("  %sBROKEN%s could not read the VM mount table (to see why: colima%s ssh -- mount). If the\n", red, r, a.profileSuffix(" -p "))
				printf("         daemon is not Colima, set VSCBOX_RUNTIME=docker in %s\n", gc)
				fail = true
			} else {
				shared := vmShares(mtab)
				if len(shared) == 0 {
					printf("  ok     the VM shares no host directory at all, so a container escape reaches no path on your Mac\n")
				}
				for _, m := range shared {
					switch a.vmShareStatus(m) {
					case "unknown":
						printf("  %sBROKEN%s the VM shares %s, which is not a path on this Mac — cannot tell what it exposes\n", red, r, m)
						fail = true
					case "home":
						if a.vmHomeChosen() && shareExpected(m, expect) {
							printf("  %s!%s      the VM shares %s — your whole home directory, read-write (VSCBOX_VM_MOUNTS asks for it)\n", y, r, m)
							vmHome = true
						} else {
							printf("  %sLEAK%s   the VM shares %s — your whole home directory, read-write.\n", red, r, m)
							printf("         VSCBOX_VM_MOUNTS for VM %s does not ask for that, so this VM was started some other way.\n", vmName)
							printf("         Fix: vscbox vm restart %s   (restarts it sharing %s;\n", vmName, conf.Or(expect, "nothing at all"))
							printf("         if the share survives that, colima delete -f --data -p %s first — it removes\n", prof)
							printf("         every image and volume in VM %s)\n", vmName)
							fail = true
						}
					case "workspace":
						printf("  %sLEAK%s   the VM shares %s, which holds every workspace's compose.yaml, vscbox.conf,\n", red, r, m)
						printf("         image/ and .secrets — the files a container escape could rewrite to reach your Mac.\n")
						printf("         It should share %s. Restart VM %s to narrow it:\n", conf.Or(expect, "nothing at all: the git key reaches the box with docker cp"), vmName)
						printf("         vscbox vm restart %s\n", vmName)
						printf("         (if the wide share survives that, colima delete -f --data -p %s first — it removes\n", prof)
						printf("         every image and volume in VM %s)\n", vmName)
						fail = true
					case "ok":
						// Uniform across every VM including default: any live host share
						// not listed in this VM's VSCBOX_VM_MOUNTS is a LEAK.
						if shareExpected(m, expect) {
							printf("  ok     VM shares %s\n", m)
						} else {
							printf("  %sLEAK%s   VM %s shares %s, which is not in its VSCBOX_VM_MOUNTS (%s).\n", red, r, vmName, m, conf.Or(expect, "empty: shares nothing"))
							printf("         Restart it to narrow its shares: vscbox vm restart %s\n", vmName)
							printf("         (if the share survives that: colima delete -f --data -p %s)\n", prof)
							fail = true
						}
					}
				}
			}
			// Read live unprivileged-userns sysctl on EVERY Colima VM:
			// userns=0 while VSCBOX_VM_DOCKER=false is a LEAK (catches default
			// started externally with userns=0 or VSCBOX_VM_DOCKER narrowed
			// true -> false without a vm restart).
			uv := a.usernsValue()
			if !a.own.VM.Docker {
				switch uv {
				case "0":
					printf("  %sLEAK%s   unprivileged user namespaces are permitted in VM %s (%s=0), but VSCBOX_VM_DOCKER=false.\n", red, r, vmName, VMUsernsSysctl)
					printf("         Restart VM %s to restore the restriction: vscbox vm restart %s\n", vmName, vmName)
					fail = true
				case "1":
					printf("  ok     unprivileged user namespaces are denied in VM %s (%s=1)\n", vmName, VMUsernsSysctl)
				default:
					printf("  -      could not read %s in VM %s\n", VMUsernsSysctl, vmName)
				}
			} else if !a.dockerEnabled() {
				switch uv {
				case "0":
					printf("  %s!%s      VM %s allows Docker-in-box (VSCBOX_VM_DOCKER=true): unprivileged user namespaces are permitted (%s=0)\n", y, r, vmName, VMUsernsSysctl)
				case "1":
					printf("  ok     unprivileged user namespaces are denied in VM %s (%s=1), though VSCBOX_VM_DOCKER=true\n", vmName, VMUsernsSysctl)
				}
			}
		}
	} else {
		printf("  -      not checked: VSCBOX_RUNTIME=%s is managed by you. Docker Desktop shares /Users by default.\n", rt)
	}

	// The editor probe shows the editor cannot reach the Mac's loopback.
	// This confirms the DROP rule is in the VM's DOCKER-USER chain, which is
	// what makes that true for every container.
	out.Say("")
	out.Say("  ---- the Mac's loopback, blocked from every container ----")
	if rt := a.cfg.Runtime; rt == "colima" {
		switch {
		case !a.haveColima():
			printf("  %sBROKEN%s VSCBOX_RUNTIME=colima but colima is not installed\n", red, r)
			fail = true
		case a.loopbackBlockPresent():
			printf("  ok     the VM drops container traffic to %s (host.docker.internal / host.lima.internal)\n", VMHostLoopback)
		default:
			printf("  %sLEAK%s   the VM does not drop container traffic to %s — containers can reach your\n", red, r, VMHostLoopback)
			printf("         Mac's loopback. The rule does not survive a VM restart; re-apply it with:\n")
			printf("         vscbox up %s\n", name)
			fail = true
		}
	} else {
		printf("  -      not checked: VSCBOX_RUNTIME=%s is managed by you (this block is Colima-only).\n", rt)
	}

	out.Say("")
	a.verifyKnownGaps(name)

	out.Say("")
	if fail {
		return out.RefusedErr("VERIFICATION FAILED. Do not trust this workspace. Each LEAK or BROKEN line above says what\n" +
			"     is wrong. For an unexpected container mount, check VSCBOX_EXTRA_MOUNTS in vscbox.conf and any\n" +
			"     edits to compose.yaml.")
	}
	if a.cfg.ExtraMounts == "" {
		out.Ok("Checks passed — the container can see no path on your Mac at all")
	} else {
		out.Ok("Checks passed — the only paths on your Mac the container can see are the extra")
		out.Warn("mounts listed above, which you configured. Your code is not one of them.")
	}
	if vmHome {
		out.Warn("The VM shares your home directory because VSCBOX_VM_MOUNTS asks it to, so a container")
		out.Warn("escape would reach it without a hypervisor escape.")
	}
	return nil
}
