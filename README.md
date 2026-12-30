# VSCBox

**Run VS Code inside a container, out of reach of your home directory and keys.**

VS Code executes code from the folders you open — tasks that auto-run, settings that name an
executable, extensions with no permission model. And the editor is the thing that *asks* for
access: you allow it into Documents once, and macOS binds that grant to the application
permanently. One malicious repository or one trojaned extension gets your SSH keys, your
cloud credentials, and every other project on disk. Coding agents make the same access worth
more — an agent never needs its own prompt, because the editor already did the asking.

VSCBox moves both off your Mac. The editor runs in a Linux container inside a virtual machine
and your browser is the client; your coding agents run in the same container. The only places
either can connect to are the hosts you list, and **no path on your Mac is visible to either**
— a container has no macOS permission identity at all, so there is nothing to prompt for and
nothing that persists.

```
   your Mac                        container (in a VM)
  ┌──────────────────┐            ┌────────────────────────────┐
  │  a browser tab   │◄──────────►│  VS Code server            │
  │                  │  localhost │  extensions, terminal,     │
  │  no editor       │            │  tasks, agents, toolchain  │
  │  no extensions   │            │                            │
  └──────────────────┘            └────────────────────────────┘
         │                                    │
    your home dir,                    your code, in a Docker volume
    SSH keys, other                   ── no path on your Mac, and
    projects: unreachable                none shared into the VM ──
                                              │
                                     the internet: only the hosts in
                                     egress.allow, through a proxy
```

> **One permanent residual.** A container escape lands in that workspace's Linux VM (`default`
> by default, or whichever named VM you placed it in), so it reaches other workspaces sharing
> that VM — not workspaces in other VMs, not your Mac's files, and not your Mac's `127.0.0.1`
> from a container. What remains after such an escape is that VM root itself can reach your
> Mac's loopback, which Lima gives no way to turn off. See [Known gaps](#known-gaps).

---

## Quick start

> **Release repository.** `vscbox-release` is the official source-available release repository
> for inspecting, compiling, and installing VSCBox — not a development repository. Development
> history, test suites, and internal design notes stay private, and pull requests are not
> accepted here. See [Verification and testing](#verification-and-testing) and
> [License](#license).

```text
Prerequisites (checked by ./install.sh — only missing items are installed via Homebrew, after asking):

  ✓ macOS            macOS 13+ (Apple Silicon or Intel), ~10 GB free disk
  ✓ Homebrew         https://brew.sh (the only prerequisite you install yourself)
  ✓ docker CLI       installed via brew if missing (CLI only — not Docker Desktop)
  ✓ docker compose   installed via brew if missing
  ✓ colima           installed via brew if missing (coexists with Docker Desktop)
  ✓ go               installed via brew if missing (Go 1.25+; builds vscbox offline from source)

  Zero build-time fetches: both the Go CLI/backend (standard library only, GOPROXY=off) and the
  vendored web console frontend are built entirely from the local files in this checkout; no Go
  modules, npm packages, or prebuilt binaries are downloaded during installation.
```

```bash
git clone https://github.com/cbegin/vscbox-release.git
cd vscbox-release
./install.sh                            # tells you what it will do, then asks
export PATH="$HOME/.vscbox/bin:$PATH"   # the one manual step; put it in ~/.zshrc

vscbox new myproject                    # creates ~/vscboxes/myproject/
vscbox up myproject                     # starts it and prints the editor's URL (vscbox open opens it)
vscbox verify myproject                 # checks what it can see of your Mac
vscbox ui                               # optional: the same, from a page at http://localhost:7300
```

Then get your code in, from the editor's own terminal:

```bash
git clone git@github.com:you/project.git .    # vscbox pubkey myproject prints the key to register
```

Your code lives in a Docker volume, not a folder on your Mac. Push it to get it out, or run
`vscbox cp myproject:/workspace ~/Desktop/myproject.tar` when it is not in git yet.

### Installing, upgrading, and uninstalling

- **Built from source, offline:** `./install.sh` installs only missing prerequisites via
  Homebrew (`colima`, `docker`, `docker-compose`, and `go`), then compiles `vscbox` and
  `vscbox-ui` offline with Go (`GOPROXY=off`, standard library only) into `~/.vscbox/bin`.
  Colima is always the default runtime so VSCBox controls the VM boundary (`--mount none`,
  named VMs, Docker-in-box, and `vscbox verify`), and starts with `--activate=false` so it
  coexists alongside Docker Desktop without changing your active context (set
  `VSCBOX_RUNTIME=docker ./install.sh` only if you explicitly want a self-managed daemon without
  VM management or VM verification). Nothing prebuilt is downloaded,
  nothing goes under `/usr/local`, no `sudo` is used, and your shell profile is never edited.
  Once installed, the clone can be deleted.
- **Upgrading:** Re-run `./install.sh` from a newer checkout. Your global config, VM configs,
  passphrase vault, git key, and workspaces are untouched; binaries are swapped atomically only
  after the new build runs and reports its expected version (`vscbox version`).
- **Uninstalling:** Run `vscbox uninstall` (or `vscbox uninstall --all` to also offer removing
  the Colima VMs and Homebrew packages). Every step asks first, and your code is never deleted
  without confirmation.

---

## Why a container is enough on macOS

On Linux, containers share the host kernel. **On macOS, there are no native Linux containers**:
Colima, Docker Desktop, Podman, and OrbStack all run Linux inside a virtual machine. A
container escape lands in that Linux VM, and reaching macOS from there takes a hypervisor
escape — a different and far rarer class of bug.

That holds only if the VM shares no host directories. Colima's default shares your entire home
directory read-write; Docker Desktop shares `/Users`. **VSCBox starts every Colima VM with
`--mount none`.** Your code lives in a Docker volume, the workspace folder holding
`compose.yaml`, `vscbox.conf`, `image/`, and `.vault` is never shared into the VM, and the git
key is streamed into the box via Docker copy. `vscbox verify` fails if any running Colima VM
shares an unexpected host path.

### What VSCBox is not

**It is not Dev Containers or Remote-SSH.** With Dev Containers, VS Code still runs *on your
Mac* with full macOS privileges, runs `initializeCommand` on your host before the container
exists, and exposes `VSCODE_IPC_HOOK_CLI` back to the host. VSCBox runs no editor on your Mac
at all — your browser tab is the only host-side client.

---

## Commands

| Command | What it does |
|---|---|
| `vscbox new <name> [--vm <vm>]` | Create a workspace in `default` or an existing named VM (names: lowercase letters, digits, `-`, `_`) |
| `vscbox up <name>` | Start the workspace and print the editor's URL; on a running workspace, apply saved changes (`--switch-vm` to move VMs) |
| `vscbox down <name> [--stop-vm]` | Stop its containers (`--stop-vm` also stops the VM if no other container remains) |
| `vscbox restart <name>` | Restart containers as they are without applying saved changes |
| `vscbox reset <name> [--hard]` | Re-fetch base image, rebuild, and recreate the container (`--hard` wipes editor state too; **never touches `/workspace`**) |
| `vscbox edit <name> [dockerfile\|conf]` | Open the workspace's `image/Dockerfile` or `vscbox.conf` in `$EDITOR` |
| `vscbox add <name> [service]` | Add a database or companion container (`postgres`, `mysql`, `mariadb`, `mssql`, `redis`, `mongo`, `elasticsearch`) |
| `vscbox allow <name> <host[:port]>...` | Add host(s) to `egress.allow` and apply immediately to a running workspace |
| `vscbox egress <name>` | Follow the egress proxy log: every connection allowed or refused, and why |
| `vscbox cp <src> <dst>` | Copy into or out of `/workspace` (copying out produces a tar archive; `-` writes to stdout) |
| `vscbox export <name>` | Copy `/workspace` out to a named tar archive |
| `vscbox destroy <name>` | Permanently delete a workspace and its code volume (requires typing `<name>`) |
| `vscbox list` | List all workspaces and their state (`running`, `stopped`, `refused`, or `broken`) |
| `vscbox status [name]` | Show container status and pending config changes (never starts a stopped VM) |
| `vscbox logs <name>` | Follow container logs |
| `vscbox shell <name>` | Open a shell inside the editor container |
| `vscbox open <name>` | Open the editor in your default browser |
| `vscbox password <name> [--copy \| --new]` | Print or copy the editor's password (requires unlocking the vault); `--new` queues a replacement while locked |
| `vscbox key` / `vscbox pubkey [name]` | Show or initialize the shared git key, or print its public half (works while locked) |
| `vscbox secret <name> [KEY\|alias] [--unset \| --env \| --proxy ...]` | List, set (hidden input), remove, or switch delivery mode (`proxy` vs `env`) for workspace secrets (works while locked) |
| `vscbox secret copy <from> <to> [KEY...] [--force]` | Re-seal secrets directly from one workspace to another without printing values |
| `vscbox vault <init\|status\|lock\|passphrase\|migrate\|reset>` | Manage the passphrase-encrypted secrets vault |
| `vscbox verify <name>` | Audit compose inputs, host/VM mounts, container and kernel confinement, egress policy, and credential isolation |
| `vscbox doctor` | Check prerequisites, configuration, FileVault status, and overly permissive workspace permissions |
| `vscbox check <name> [--file <kind>]` | Run every pre-flight refusal check without touching the runtime (`--file` checks stdin) |
| `vscbox settings [<name> \| --global]` | Show all settings with types/risks, or effective values and provenance |
| `vscbox stanzas <name>` / `vscbox stanza <name> on\|off <stanza>` | List or toggle language, tool, and agent stanzas in `image/Dockerfile` |
| `vscbox set <name\|--global> KEY=VALUE \| --unset KEY` | Update a single setting while preserving comments and checking types |
| `vscbox file <name> get\|put\|restore\|delete <kind>` | Read, validate-and-save, undo (`previous`/`template`), or remove `dockerfile`, `compose`, `egress`, or `service:<svc>` |
| `vscbox stats <name>` | Show CPU, memory, and network usage per container |
| `vscbox where [name]` | Show disk layout, VM config, mount map, secrets by name, and what each file is read by |
| `vscbox vm <list\|create\|start\|stop\|restart\|delete\|settings\|set>` | Manage `default` and named Colima VMs (`~/.vscbox/vms/<name>.conf`) |
| `vscbox ui [--port N] [--enrol]` | Run the local web console at `http://localhost:7300` in the foreground |
| `vscbox uninstall [--all]` | Remove VSCBox interactively |

### Scripting and safety guarantees

- **Exit codes:** `0` done, `1` runtime/build failure, `2` usage error, `3` refused by a check
  (unsafe setting/file or `verify` `LEAK`), `4` workspace busy (locked by another command),
  `5` optimistic concurrency conflict (`--expect`), `6` not found, `7` cancelled, `8` vault
  locked (pass `--passphrase-fd N`, approve via running `vscbox ui`, or run interactively).
- **`--porcelain`:** Supported on all commands except `shell`, `edit`, `ui`, `help`, and
  `uninstall`. Emits versioned tab-separated records (`porcelain 1 <command>` … `result <code> <class> <reason>`)
  to stdout and nothing to stderr.
- **Per-workspace locking & undo:** Only one mutating command runs on a workspace at a time;
  every save via `set`, `file`, or `stanza` keeps its previous version in `.history/` and
  supports `--expect <version>` to prevent clobbering concurrent edits. Interrupted commands
  clean up locks and temporary files before exiting with `128+signal`.

---

## Workspaces, code, and virtual machines

Each workspace lives in `~/vscboxes/<name>/` (mode `700`, files mode `600`) holding
`vscbox.conf`, `compose.yaml`, `image/Dockerfile`, `egress.allow`, `services/`,
`secrets.bindings`, and `.vault` (encrypted secrets, editor password, and egress CA key).

### Your code

Code lives in the `<name>_work` Docker volume mounted at `/workspace` — never as a host folder.
Bring code in with `git clone` inside the box (or `vscbox cp ~/src/proj myproject:/workspace`),
and take it out with `git push` (or `vscbox cp myproject:/workspace ~/out.tar`).

Copying out intentionally produces a **tar archive** (`.vscbox-tar` in the web console so
Safari never auto-unpacks it). Files written by a box are untrusted: unpacking them into a
working tree exposes them to `.git/config`, git hooks, `direnv`, Spotlight, and host editors.
Unpack into a fresh empty folder and inspect before `cd`-ing in. Because Docker volumes inside
Colima are not backed up by Time Machine and `vscbox destroy` deletes them permanently, push
your work regularly. `vscbox reset` and `vscbox reset --hard` never touch `/workspace`.

### Virtual machines

Every workspace runs in the built-in `default` Colima VM unless assigned to a named VM created
with `vscbox vm create <name>` (backed by Colima profile `vscbox-<name>` and configured in
`~/.vscbox/vms/<name>.conf`):

- `default` is built-in, cannot be deleted, and **never permits `VSCBOX_VM_DOCKER=true`**.
- Workspaces can only target existing VMs and can never size, mount, or widen a VM.
- Every VM starts with `--mount none` unless you explicitly set `VSCBOX_VM_MOUNTS` on that VM.
- Moving a workspace to another VM requires `vscbox up <name> --switch-vm` (typing `<name>` to
  confirm), which deletes the workspace's old volumes/containers/image in the VM it leaves —
  push or export your code first.
- Colima is always started with `--activate=false` and `--ssh-config=false`, leaving your
  active `docker` context and `~/.ssh/config` untouched.
- **Known Colima multi-VM DNS issue (automatic workaround):** Colima (`0.10.3`, upstream
  [`abiosoft/colima#1667`](https://github.com/abiosoft/colima/issues/1667)) can leave a VM's
  `dnsmasq` config pinned to an old DHCP IP when multiple VMs run, breaking DNS in builds and
  containers (`does not resolve` / `Temporary failure resolving`). VSCBox automatically detects
  and repairs that stale IP on `vscbox up`, `vscbox vm start`, and `vscbox vm restart` without
  touching any workspace volumes (do not run `colima delete`, which deletes workspace volumes).
  This temporary workaround will be removed once fixed upstream.

### Images and companion services

Every `vscbox up` builds `vscbox-<name>:local` from `image/Dockerfile` (`VSCBOX_BASE_IMAGE`
defaults to `codercom/code-server:latest`). The default Dockerfile ships commented stanzas for
10 languages, database clients, cloud/GitHub CLIs, and AI coding agents — toggle them with
`vscbox stanzas <name>` and `vscbox stanza <name> on|off <stanza>`. The shipped Dockerfile
removes `/etc/sudoers.d/nopasswd` and strips setuid from `/usr/bin/sudo`, so there is no `sudo`
inside the box; declare tools in the Dockerfile so they survive `reset --hard`.

Add databases and caches as companion containers with `vscbox add <name> <service>` (PostgreSQL,
MySQL, MariaDB, SQL Server, Redis, MongoDB, Elasticsearch). Before every compose command,
`vscbox` validates the resolved compose model with a strict allowlist and refuses host-reading
settings (`env_file`, `provider`, `include`, `extends`, `build.secrets`/`ssh`/extra contexts,
symlinks) and VM-escalation settings (`privileged`, `cap_add`, `devices`, `group_add`, host
namespaces, arbitrary bind mounts, `docker.sock`, and redefining VSCBox's own sidecars).

---

## Network access

By default (`VSCBOX_EGRESS=allowlist`), the editor and every companion service run on an
`internal` Docker network with no route out, no outside DNS, and no path to your Mac's
`127.0.0.1`. Two VSCBox sidecars bridge the workspace:

- **`egress`:** a pinned [mitmproxy](https://mitmproxy.org) forward proxy that permits
  connections only when the target host matches `egress.allow` **and** every resolved IP is
  public (loopback, RFC 1918 / IPv6 ULA, link-local including `169.254.169.254`, CGNAT, and
  the VM gateway `192.168.5.2` are refused regardless of the allowlist, with DNS resolved once
  to close rebinding windows). TLS is passed through untouched except for hosts with
  proxy-injected credentials.
- **`ingress`:** publishes the editor port and any `VSCBOX_EXTRA_PORTS` on `127.0.0.1` (by
  default) and relays traffic to the editor inside the internal network.

Allowlist rules in `egress.allow` (one entry per line):

```
example.com          # ports 80 and 443
example.com:22       # port 22 only (also enables SSH tunneling & known_hosts seeding)
*.example.com        # exactly one subdomain label deeper
**.example.com       # any subdomain depth (neither matches example.com itself)
```

- **Per-stanza domains:** Uncommenting a language or agent stanza in `image/Dockerfile`
  automatically adds its `# vscbox-egress:` hosts (such as `pypi.org` or `registry.npmjs.org`);
  re-commenting removes them on the next `up`.
- **Day-to-day workflow:** Run `vscbox egress <name>` to see blocked requests, and
  `vscbox allow <name> <host>` to add a host and immediately reload the proxy.
- **Corporate / LAN hosts:** Set `VSCBOX_EGRESS_ALLOW_PRIVATE=<cidr>` globally (refuses
  `192.168.5.2`, loopback, and link-local), then allow either the host's DNS name or exact
  private IP literal (`192.168.1.50:11434`, `[fd00::1]:11434`) in the workspace's
  `egress.allow`. Proxy-injected credentials are never allowed on IP literals.
- **Direct access:** `VSCBOX_EGRESS=open` turns off the allowlist for a workspace (`up` warns
  and `verify` flags it). Tools that ignore `HTTPS_PROXY` fail closed under `allowlist`;
  `NODE_USE_ENV_PROXY=1` is set automatically, and Java build tools need `-Dhttps.proxyHost=egress
  -Dhttps.proxyPort=3128`.

---

## Credentials and coding agents

### Git key

VSCBox creates one shared ed25519 key (`vscbox key` / `vscbox pubkey`), seals the private half
in `~/.vscbox/vault/git-key.vault`, and streams it into the box at startup. Register it as a
**repository deploy key** or on a dedicated machine account rather than your personal account,
or override `VSCBOX_SSH_KEY` per workspace (paths under `~/.ssh` and other host credential
stores are refused; set `VSCBOX_SSH_KEY=none` for no key).

### API secrets and the passphrase vault

Secrets are encrypted at rest in `<workspace>/.vault` (mode `600`), sealed to your dedicated
VSCBox passphrase vault (`~/.vscbox/vault/vault.json`, X25519 public-key sealing so writes work
while locked). Decrypted values are never written to `.env` or `compose.override.yaml` on disk;
they are passed in memory under random per-run names only during container creation.

Each secret reaches the box in one of two modes:

- **`proxy` (default for aliases):** The box receives a same-length placeholder; the `egress`
  sidecar swaps in the real value over HTTPS only when the CONNECT host, TLS SNI, and HTTP
  `Host` header all match an exact bound host in `secrets.bindings`, and scrubs any echoed
  value from responses. A per-workspace CA — name-constrained to the bound hosts and trusted
  only inside that box, never on your Mac — enables interception strictly for bound hosts.
- **`env` (default for other keys):** The real value is placed in the box's environment.

Built-in aliases bind hosts and headers automatically: `claude`, `claude-api`, `github`,
`openai`, `openrouter`, `gemini`, `opencode`, and `xai`.

```bash
claude setup-token                                 # on your Mac (inference-only scope)
vscbox secret myproject claude                     # sealed in .vault; proxied to api.anthropic.com
vscbox secret myproject github                     # proxied to github.com and api.github.com
vscbox secret myproject NPM_TOKEN --proxy --domains registry.npmjs.org
vscbox secret copy myproject otherproj             # re-seal directly between workspaces
```

- **Locked vs. unlocked:** Creating workspaces, listing, setting/unsetting secrets, switching
  modes, queuing `--new` passwords, `doctor`, `check`, `down`, `destroy`, and VM management
  all work while locked. Commands that deliver or read decrypted values (`up`, `reset`,
  `password`, `secret copy`, unlocked `verify`) unlock via interactive prompt, `--passphrase-fd
  N`, or **one-shot passkey approval in a running, unlocked `vscbox ui`** (showing the
  kernel-verified process executable, args, parent, and TTY; expires in 60 seconds, no "always
  allow").
- **Coding agents:** Run Claude Code, OpenCode, Codex CLI, Antigravity CLI, Grok CLI, or Aider
  inside the box via their Dockerfile stanzas so prompt injection or tool overreach stays
  contained. For Claude Code, VSCBox automatically marks onboarding complete, disables
  non-essential telemetry/auto-updates, and sets `CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN=1` so
  Cmd+C selection works cleanly in the browser terminal.
- **Keep out of the box:** Never copy host `~/.ssh`, cloud admin keys, or registry publish
  tokens into a workspace. Interactive logins run inside the box (`gh auth login`, interactive
  `claude` login) store real credentials inside the box's home volume rather than the proxy.

---

## The web console

Run `vscbox ui` to manage workspaces, VMs, settings, files, logs, egress refusals, secrets, and
`verify` checks from **`http://localhost:7300`** (runs in the foreground; no background daemon):

- **Host-only and authenticated:** Listens only on IPv6 loopback (`[::1]`, unreachable via
  Lima's IPv4 loopback forward), uses no cookies (per-tab session tokens expiring after 4 hours
  idle / 12 hours max), and authenticates with a **passkey** (Touch ID, iCloud Keychain, or
  security key; first run prints a 10-minute enrolment link; `vscbox ui --enrol` adds another).
- **Thin wrapper over the CLI:** Every action executes `vscbox` directly — one implementation
  of every check and refusal.
- **Step-up passkey protection:** Widening any of the five Mac-reaching settings
  (`VSCBOX_EXTRA_MOUNTS`, `VSCBOX_VM_MOUNTS`, `VSCBOX_BIND_ADDRESS`,
  `VSCBOX_EGRESS_ALLOW_PRIVATE`, `VSCBOX_SSH_KEY`), destroying a workspace, switching VMs, or
  deleting a named VM requires a fresh passkey confirmation cryptographically bound to that
  exact action and value.
- **Write-only secrets & safe downloads:** No API route returns secret values (only the editor
  sign-in password can be copied on click, never stored in job logs). Code downloads arrive as
  `.vscbox-tar` under a permanent untrusted-code warning; uploads through the console are
  intentionally absent.

---

## Configuration and layout

Settings resolve in four layers (highest priority first): **environment variables** →
**workspace `~/vscboxes/<name>/vscbox.conf`** → **global `~/.vscbox/vscbox.conf`** →
**built-in defaults**. Per-VM settings (`VSCBOX_VM_*`, `VSCBOX_MOUNT_TYPE`) live exclusively in
`~/.vscbox/vms/<name>.conf` (managed via `vscbox vm set`). Global-only keys (`VSCBOX_RUNTIME`,
`VSCBOX_WORKSPACES_DIR`, `VSCBOX_SECRETS_FILE`, `VSCBOX_EGRESS_ALLOW_PRIVATE`,
`VSCBOX_PORT_BASE`) are ignored with a warning if placed in a workspace config. Config files
are parsed line by line and never executed as shell; only a leading `~/` or `$HOME/` is
expanded.

- **Extra ports:** `VSCBOX_EXTRA_PORTS=3000 5173` publishes dev servers on `VSCBOX_BIND_ADDRESS`
  through `ingress`. Keep your dev server's `Host`-header check enabled (see [Known gaps](#known-gaps)).
- **Extra mounts:** `VSCBOX_EXTRA_MOUNTS` refuses by inode your home directory and ancestors,
  `~/Documents`, `~/Desktop`, `~/Downloads`, `~/Library`, and credential stores (`~/.ssh`,
  `~/.aws`, `~/.config`, `~/.gnupg`, `~/.docker`, `~/.kube`, `~/.vscbox`), and also requires the
  workspace's VM to explicitly list an enclosing `VSCBOX_VM_MOUNTS` share.

```
~/.vscbox/                  installed app & host state (mode 0700)
├── bin/vscbox, vscbox-ui   compiled CLI and web console
├── templates/  etc/        workspace templates and config reference
├── README.md   LICENSE     user guide and license
├── vscbox.conf             global config (kept across upgrades)
├── vms/                    per-VM configs (kept across upgrades)
├── vault/                  encrypted vault header & sealed git key
└── keys/                   shared git public key

~/vscboxes/<name>/          per-workspace config, compose, Dockerfile, .vault
                            (never shared into any VM; code lives in <name>_work volume)
```

---

## Security model

VSCBox assumes the editor and any coding agent inside it can be completely compromised, and
bounds the blast radius below what the editor controls.

### What is protected — and what is not

**Protected (short of a container escape):**
- Your Mac's home directory, Documents, Desktop, other projects, `~/.ssh`, `~/.aws`,
  `~/.config`, `~/.gnupg`, `~/.docker`, `~/.kube`, and macOS Keychain.
- macOS TCC permissions, AppleEvents, Launch Services, and host process execution.
- Every host not in `egress.allow`, your LAN, link-local/cloud metadata (`169.254.169.254`),
  and your Mac's `127.0.0.1` from inside any container.
- The raw values of `proxy`-mode secrets (the box only sees placeholders).

**Not protected (by design):**
- **The code inside `/workspace`:** the box can read, edit, and push it wherever its git key or
  tokens have access.
- **Traffic sent to allowlisted hosts:** the allowlist bounds *where* data goes, not *what* is
  sent there, and a compromised box can still *use* a proxy-injected token against its bound
  host while running.
- **Credentials you paste into the box** or interactive logins saved in the container's home
  volume.
- **Files you copy or pull back onto your Mac:** treat unpacked tars and branches pushed by a
  box as untrusted code.

### `vscbox verify` — check, don't trust

`vscbox verify <name>` audits the workspace from the runtime's own state rather than trusting
config files:

- Pre-flight compose allowlist check (what Docker Compose would read on your Mac).
- Container and Linux kernel confinement: reads Docker `HostConfig` for every container *and*
  probes `/proc` inside `editor` (non-root UID, zero active capabilities, Docker-default
  bounding set, `NoNewPrivs`, Seccomp, AppArmor, read-only `/sys/fs/cgroup` and `/proc/sys`,
  masked `/proc/kcore`, code-server UID, and `sudo -n true`).
- Live mount tables of every container and **every** Colima VM (fails `LEAK` on any unexpected
  host share or bind mount, and `BROKEN` if a table cannot be read).
- Egress checks both inside the box (no direct route, no outside DNS, unlisted hosts and
  `192.168.5.2` / `169.254.169.254` refused, listed host allowed) and from the runtime (only
  `egress`/`ingress` on routed networks, pinned proxy image and current allowlist).
- Credential isolation: verifies placeholders, workspace CA scope, and — when the vault is
  unlocked — scans every non-proxy container's environment for real proxy-secret values.
- Prints the standing [Known gaps](#known-gaps) on every run so a passing check is never
  misread as covering them.

<a id="docker-in-the-box"></a>
### Docker inside the box

**Off by default.** VSCBox never hands the VM's Docker socket to a container (`verify` fails if
it ever appears). Opting in gives a single workspace **its own rootless Docker daemon** inside
the box, so `docker build`, `docker compose`, and Testcontainers work with normal localhost
ports and bind mounts while still inheriting the box's egress allowlist and keeping proxy
secrets unreachable.

Enabling it requires four conditions together:

1. Colima runtime (`VSCBOX_RUNTIME=colima`).
2. A **non-`default` named VM** explicitly opted into Docker (`vscbox vm create docker-dev
   --docker`, which sets `VSCBOX_VM_DOCKER=true`; unconditionally refused on `default`).
3. The workspace assigned to that VM (`vscbox new myproject --vm docker-dev`) with
   `VSCBOX_DOCKER=true` in its own `vscbox.conf` (ignored if set globally).
4. The `docker` stanza enabled in `image/Dockerfile` (`vscbox stanza myproject on docker`).

**Security trade-off:** Running a rootless daemon requires turning off `seccomp`, `AppArmor`,
masked system paths, and `no-new-privileges` on that `editor` container (the shipped Dockerfile
strips setuid from `/usr/bin/sudo` and removes `/etc/sudoers.d/nopasswd` so dropping
`no-new-privileges` does not grant root), and permitting unprivileged user namespaces
(`kernel.apparmor_restrict_unprivileged_userns=0`) in that named VM. Capabilities remain restricted (no `CAP_SYS_ADMIN`), so
privileged containers (including `kind`, `k3d`, and minikube) cannot run. An escape from a
Docker-enabled box is meaningfully easier than from an ordinary box, and lands in that named VM
— never in `default`, other VMs, or your Mac's files. `up` warns on every start and `verify`
flags both the box and any neighbours sharing that VM.

**Java Testcontainers (2.0.2+ / 1.21.4+ on 1.x):** Set `ryuk.container.privileged=false` in
`~/.testcontainers.properties` inside the box (the env var does not work) and
`TESTCONTAINERS_HOST_OVERRIDE=localhost` in the box's environment. Note that port `8080` inside
the box is already used by code-server, and nested `docker pull` requests go through
`egress.allow`.

### Known gaps

1. **Mac loopback after a container escape (permanent residual):** From inside any container,
   your Mac's `127.0.0.1` is blocked both by the internal network and by an iptables
   `DOCKER-USER` drop rule on `192.168.5.2` (re-applied on every `vscbox up` and `vscbox vm
   start`; avoid starting VMs with bare `colima start`). After a **container escape**, however,
   VM root itself can reach your Mac's IPv4 `127.0.0.1` because Lima forwards the user-mode
   gateway with no switch to disable it. Don't leave sensitive unauthenticated services on
   `127.0.0.1` while boxes run (`vscbox ui` listens on `[::1]` only and requires a passkey).
2. **Workspaces sharing a VM share an escape boundary:** Short of a container escape,
   workspaces are completely isolated. After an escape, VM root can reach other workspaces'
   code volumes and running containers **in that same VM** (never workspaces in other VMs or
   files on your Mac). Place untrusted repositories or Docker-enabled boxes in separate named
   VMs (`vscbox vm create`). `up` and `verify` list every neighbour sharing a VM by name.
3. **Extra published ports and reused browser origins:** `VSCBOX_EXTRA_PORTS` are byte-relayed
   to `127.0.0.1` without inspecting HTTP `Host` headers, so a malicious webpage using DNS
   rebinding can read a dev server unless that server validates `Host` (Vite and
   webpack-dev-server do by default; bare HTTP servers do not). Publish only ports you need.
   Additionally, destroying a workspace frees its editor port for future workspaces; because
   browsers key site storage by port, open a new workspace in a private window or clear site
   data for that port if you want a completely fresh browser state.

---

## Limitations and Open VSX equivalents

- **No Cursor server:** Cursor has no compatible server build.
- **No native macOS toolchain:** Xcode, Swift, and codesigning cannot run in a Linux container.
- **Extensions use Open VSX:** Microsoft restricts its Marketplace to Microsoft-branded editors.
  Most extensions ship on both Open VSX and Microsoft's Marketplace; substitutes for
  Microsoft-proprietary extensions:

| Not on Open VSX | Substitute on Open VSX |
|---|---|
| Pylance (`ms-python.vscode-pylance`) | **basedpyright** (`detachhead.basedpyright`) + **Ruff** (`charliermarsh.ruff`) |
| C/C++ (`ms-vscode.cpptools`) | **clangd** (`llvm-vs-code-extensions.vscode-clangd`) + **CodeLLDB** (`vadimcn.vscode-lldb`) |
| C# (`ms-dotnettools.csharp`) | `muhammad-sammy.csharp` (community repackage; no substitute for C# Dev Kit) |
| GitHub Copilot | **Continue** (`continue.continue`), **Cline** (`saoudrizwan.claude-dev`), or **Claude Code** |
| Live Share / Remote Development | Not available (Remote Development is intentionally unsupported — browser is the client) |

---

## Verification and testing

Every release is gated against an offline multi-layer verification suite run in a bare,
clean-room environment (empty environment, `GOPROXY=off`, `SIGPIPE` ignored, zero failures and
zero skips allowed), complemented by `vscbox verify` against live runtimes:

| Layer | What it verifies | Latest gate result |
|---|---|---|
| **Proxy sidecar suite** | Egress allowlist parsing, private/loopback/gateway IP blocking, SNI/Host/CONNECT agreement, credential header injection, and response scrubbing | 27 passed, 0 failed, 0 skipped |
| **Distribution export suite** | Deterministic allowlist export, leak/license checks, offline `install.sh` build from exported tree, and target wipe-safety guards | 28 passed, 0 failed, 0 skipped |
| **CLI Go unit suite** | Compose/network parsers, workspace CA RFC 5280 DNS name constraints, symlink-safe filesystem primitives, locking, signals, vault cryptography, and proxy/CLI contract parity | 308 passed, 0 failed, 0 skipped |
| **Black-box CLI parity suite** | End-to-end CLI behavior against stubbed `docker`/`colima`: refusals before runtime calls, exit codes, `--porcelain` contracts, compose hardening, named VMs, Docker-in-box gates, vault flows, and `install.sh` | 2057 passed, 0 failed, 0 skipped |
| **Web console unit & invariant suite** | Passkey WebAuthn verification, route auth coverage, CSP/XSS guards, bound step-up actions, vault passphrase handling, and UI regression invariants | 156 passed, 0 failed, 0 skipped |
| **Web console API integration suite** | Live HTTP/SSE flows from the console server against the compiled `vscbox` binary across workspace, VM, secret, file, verify, and vault workflows | 134 steps run, 0 failed, 0 skipped |
| **Runtime `vscbox verify`** | Live verification on your Mac of container/VM mounts, kernel confinement, egress proxy enforcement, and credential isolation | Run per workspace |

*Last verified: 2026-12-30.*

---

## Dependencies

All third-party runtime, build, and UI dependencies are open source:

| Dependency | License | Role |
|---|---|---|
| [Colima](https://github.com/abiosoft/colima) | MIT | Provisions the Linux VM and container runtime |
| [Lima](https://github.com/lima-vm/lima) | Apache-2.0 | The VM layer (hypervisor boundary) |
| Docker CLI + Compose | Apache-2.0 | Client binaries only (not Docker Desktop) |
| [code-server](https://github.com/coder/code-server) | MIT | Browser-served VS Code built on Code-OSS |
| Apple Virtualization.framework | macOS | Hypervisor used when `VSCBOX_VM_TYPE=vz` |
| [Open VSX](https://open-vsx.org) | EPL-2.0 | Extension registry (Eclipse Foundation) |
| [mitmproxy](https://mitmproxy.org) | MIT | Egress proxy and ingress relay (pinned by digest) |
| [Go](https://go.dev) | BSD-3-Clause | Builds `vscbox` and `vscbox-ui` offline from source at install time |
| [Vue](https://vuejs.org), [CodeMirror](https://codemirror.net) | MIT | Vendored web console frontend (runtime-only, no `eval`; notices included) |
| [htm](https://github.com/developit/htm) | Apache-2.0 | Vendored tagged-template helper for Vue (notices included) |

---

## License

VSCBox is licensed under the **PolyForm Strict License 1.0.0** — see [`LICENSE`](LICENSE) for
the full terms.

In summary: you may read, compile, and use VSCBox for **noncommercial purposes** (including
personal projects, research, study, charities, educational institutions, and government
institutions). Commercial use, modification, derivative works, and redistribution are not
permitted without a separate license from the copyright holder. Third-party open-source
dependencies remain under their own licenses listed above.

---

*VSCBox is an independent project. It is not affiliated with, endorsed by, or sponsored by
Microsoft. "Visual Studio Code" and "VS Code" are trademarks of Microsoft Corporation.
VSCBox runs [code-server](https://github.com/coder/code-server), which is built on Code-OSS,
the MIT-licensed open-source base of VS Code — not on Microsoft's branded distribution.*
