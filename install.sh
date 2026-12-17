#!/usr/bin/env bash
# VSCBox installer.
#
# Installs: colima, docker CLI, docker-compose, go  (all via Homebrew, only what is missing)
# Builds:   vscbox, from cmd/vscbox, and the web console, vscbox-ui, from webui/,
#           with go, offline, into ~/.vscbox/bin. Each is replaced in one step,
#           and vscbox only once the new one has built and run.
# Copies:   its templates into ~/.vscbox (templates/, etc/, README.md, LICENSE) and writes
#           ~/.vscbox/vscbox.conf if there is none. When compose comes from
#           Homebrew, also links the plugin into ~/.docker/cli-plugins.
#
# It does not edit your shell profile. Add ~/.vscbox/bin to your PATH yourself;
# it prints the line. After that the clone you ran this from can be deleted.
#
# It tells you exactly what it will do and asks before doing any of it.
# Pass --yes to skip the prompt, --dry-run to see the plan and stop.
# Set VSCBOX_RUNTIME=docker to opt out of Colima and use a daemon you manage
# yourself (disables VM management, named VMs, Docker-in-box, and VM checks).
# Set VSCBOX_HOME to install somewhere other than ~/.vscbox.

set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CONFIG_DIR="${VSCBOX_HOME:-$HOME/.vscbox}"
ASSUME_YES=0
DRY_RUN=0

for a in "$@"; do
  case "$a" in
    -y|--yes)     ASSUME_YES=1 ;;
    -n|--dry-run) DRY_RUN=1 ;;
    -h|--help)
      sed -n '/^# VSCBox installer/,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) printf 'unknown option: %s\n' "$a" >&2; exit 1 ;;
  esac
done

if [ -t 1 ]; then B=$'\033[1m'; D=$'\033[2m'; G=$'\033[32m'; Y=$'\033[33m'; R=$'\033[31m'; N=$'\033[0m'
else B=""; D=""; G=""; Y=""; R=""; N=""; fi
die() { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
ok()  { printf '%s✓%s %s\n' "$G" "$N" "$*"; }
step(){ printf '\n%s==>%s %s\n' "$B" "$N" "$*"; }

[ "$(uname -s)" = "Darwin" ] || die "VSCBox currently supports macOS only."
[ -f "$SRC/cmd/vscbox/main.go" ] && [ -f "$SRC/internal/cli/main.go" ] \
  || die "run this from a vscbox checkout: $SRC/cmd/vscbox is missing"
# The install directory is where the copy goes, so it cannot also be the source.
if [ -e "$CONFIG_DIR" ] && [ "$(cd "$CONFIG_DIR" && pwd -P)" = "$SRC" ]; then
  die "$SRC is the install directory itself. Run install.sh from a clone of the repository."
fi
# The install directory and the folders the app goes in are written into, so
# a symbolic link at any of them would carry the writes to wherever it points
# (bin/ is no longer removed and recopied, so its link would be followed).
# Refused before anything is changed, a dry run included.
for p in "$CONFIG_DIR" "$CONFIG_DIR/bin" "$CONFIG_DIR/templates" "$CONFIG_DIR/etc"; do
  [ ! -L "$p" ] || die "$p is a symbolic link; refusing to install through it. Nothing was changed.
       Replace it with a real directory (or remove it), then re-run ./install.sh."
done

# What is installed is copied, never linked, so the checkout is disposable
# and `git pull` cannot silently change the command you run. Everything the
# command needs sits next to it; the file list here is the whole app.
# bin/ is not in the list: it holds the command and the console, and each is
# put in place on its own, by rename, so there is never a moment without one.
APP_DIRS="templates etc"
APP_FILES="README.md LICENSE"
# The version being installed, from the source it is built from: the Version
# constant in internal/cli. The built binary is checked against it before it
# replaces anything, so a checkout whose two disagree installs nothing.
NEW_VERSION="$(sed -n 's/^const Version = "\(.*\)"$/\1/p' "$SRC/internal/cli/main.go" | head -1)"
[ -n "$NEW_VERSION" ] || die "cannot read the version from $SRC/internal/cli/main.go"
# The line `vscbox version` prints: "vscbox <version>".
WANT_LINE="vscbox $NEW_VERSION"
# version_ok <line>: the line names the version the source states. It is only
# asked of the build just made from this checkout, which prints no marker.
version_ok() { [ "$1" = "$WANT_LINE" ]; }
# Ask the installed binary directly (`vscbox version` reads no files). Taking
# the first word after "vscbox" handles both plain "vscbox <version>" and any
# trailing marker an older install printed.
OLD_VERSION=""
if [ -f "$CONFIG_DIR/bin/vscbox" ] && [ -x "$CONFIG_DIR/bin/vscbox" ]; then
  INSTALLED_LINE="$("$CONFIG_DIR/bin/vscbox" version 2>/dev/null | head -1 || true)"
  OLD_VERSION="$(printf '%s\n' "$INSTALLED_LINE" | sed -n 's/^vscbox \([^ ]*\).*$/\1/p')"
  OLD_VERSION="${OLD_VERSION:-?}"
fi

# =============================================================================
# Work out what is actually missing
# =============================================================================
# Colima is always the default runtime so VSCBox controls the VM boundary
# (--mount none, named VMs, Docker-in-box, loopback blocking, and VM checks).
# VSCBox starts Colima with --activate=false and names --context explicitly, so
# it coexists alongside Docker Desktop without disturbing your active context.
# Set VSCBOX_RUNTIME=docker explicitly to opt into a daemon you manage yourself.
RUNTIME="${VSCBOX_RUNTIME:-colima}"
case "$RUNTIME" in colima|docker) ;; *) die "VSCBOX_RUNTIME must be 'colima' or 'docker' (got: $RUNTIME)" ;; esac

# If an existing global config already sets VSCBOX_RUNTIME, read it line by line
# (never sourced) so the plan can warn when the kept config disagrees with the
# runtime this install run chose.
CONF_RUNTIME=""
if [ -f "$CONFIG_DIR/vscbox.conf" ] && [ ! -L "$CONFIG_DIR/vscbox.conf" ]; then
  CONF_RUNTIME="$(awk -v q="'" '
    /^VSCBOX_RUNTIME=/ {
      v = substr($0, 16)
      sub(/[ \t\r]+$/, "", v)
      n = length(v)
      if (n >= 2) {
        c1 = substr(v, 1, 1); c2 = substr(v, n, 1)
        if ((c1 == "\"" && c2 == "\"") || (c1 == q && c2 == q)) v = substr(v, 2, n - 2)
      }
      last = v
    }
    END { if (last != "") print last }
  ' "$CONFIG_DIR/vscbox.conf" 2>/dev/null || true)"
fi

NEED_BREW_PKGS=""
if [ "$RUNTIME" = colima ] && ! command -v colima >/dev/null 2>&1; then
  NEED_BREW_PKGS="$NEED_BREW_PKGS colima"
fi
if ! command -v docker >/dev/null 2>&1; then
  NEED_BREW_PKGS="$NEED_BREW_PKGS docker"
fi
# Compose is a CLI plugin, not a binary, so test it by asking docker for it.
NEED_COMPOSE_LINK=0
if ! docker compose version >/dev/null 2>&1; then
  NEED_BREW_PKGS="$NEED_BREW_PKGS docker-compose"
  # Homebrew's compose formula does not register itself with the docker CLI;
  # the CLI only finds it through ~/.docker/cli-plugins. Without this link
  # `docker compose` reports "not a docker command" after a successful install.
  NEED_COMPOSE_LINK=1
fi
# Go builds vscbox and the web console from the source beside this script.
# Nothing is downloaded prebuilt: every binary on your Mac is one you built.
# An older Go than go.mod asks for is reported, not upgraded behind your back.
GO_MIN="$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' "$SRC/go.mod" 2>/dev/null | head -1)"
GO_FOR="vscbox and the web console"
GO_OLD=""
if ! command -v go >/dev/null 2>&1; then
  NEED_BREW_PKGS="$NEED_BREW_PKGS go"
else
  # Asked with a throwaway HOME (with telemetry mode off) and nothing of the
  # environment: `go env` otherwise creates its telemetry folder under your home
  # directory (and spawns a background helper that can race `rm -rf`), even for
  # a dry run, and a GOTOOLCHAIN you set could make it download one.
  GOENV_TMP="$(mktemp -d "${TMPDIR:-/tmp}/vscbox-goenv.XXXXXX")"
  mkdir -p "$GOENV_TMP/Library/Application Support/go/telemetry"
  printf 'off\n' > "$GOENV_TMP/Library/Application Support/go/telemetry/mode"
  GO_VERSION_LINE="$(env -i PATH="$PATH" HOME="$GOENV_TMP" TMPDIR="$GOENV_TMP" GOTOOLCHAIN=local GOWORK=off \
    GOCACHE="$GOENV_TMP/cache" GOPATH="$GOENV_TMP/gopath" go env GOVERSION 2>/dev/null || true)"
  rm -rf "$GOENV_TMP"
  GO_HAVE="$(printf '%s\n' "$GO_VERSION_LINE" | sed 's/^go//')"
  if [ -n "$GO_MIN" ] && [ -n "$GO_HAVE" ] \
     && [ "$(printf '%s\n%s\n' "$GO_MIN" "$GO_HAVE" | sort -t. -k1,1n -k2,2n -k3,3n | head -1)" != "$GO_MIN" ]; then
    GO_OLD="$GO_HAVE"
  fi
fi
NEED_BREW_PKGS="${NEED_BREW_PKGS# }"

printf '%sVSCBox installer%s\n' "$B" "$N"
printf '%sRuns VS Code inside a container, out of reach of your home directory and keys.%s\n' "$D" "$N"

# =============================================================================
# Report every prerequisite, found or not
# =============================================================================
# Found ones are named with their path and version so you can confirm the
# installer is looking at the same tools you are — a silent "already present"
# is a claim, this is the evidence.
found()   { printf '  %s✓%s %-16s %s\n' "$G" "$N" "$1" "$2"; }
missing() { printf '  %s✗%s %-16s %s\n' "$R" "$N" "$1" "$2"; }
printf '\nPrerequisites:\n\n'
found "macOS" "$(sw_vers -productVersion 2>/dev/null) ($(uname -m))"
if command -v brew >/dev/null 2>&1; then
  found "Homebrew" "$(command -v brew)  $(brew --version 2>/dev/null | head -1 | sed 's/^Homebrew //')"
elif [ -n "$NEED_BREW_PKGS" ]; then
  missing "Homebrew" "not found — needed to install:$NEED_BREW_PKGS. Get it from https://brew.sh"
else
  found "Homebrew" "not found, and not needed: nothing to install"
fi
if command -v docker >/dev/null 2>&1; then
  found "docker CLI" "$(command -v docker)  $(docker --version 2>/dev/null | sed 's/^Docker version //; s/,.*//')"
else
  missing "docker CLI" "not found — will install via Homebrew"
fi
if docker compose version >/dev/null 2>&1; then
  found "docker compose" "$(docker compose version --short 2>/dev/null || docker compose version 2>/dev/null | head -1)"
else
  missing "docker compose" "not found — will install via Homebrew and link the plugin"
fi
if [ "$RUNTIME" = colima ]; then
  if command -v colima >/dev/null 2>&1; then
    found "colima" "$(command -v colima)  $(colima version 2>/dev/null | head -1 | sed 's/^colima version //')"
  else
    missing "colima" "not found — will install via Homebrew"
  fi
fi
if ! command -v go >/dev/null 2>&1; then
  missing "go" "not found — will install via Homebrew, to build $GO_FOR"
elif [ -n "$GO_OLD" ]; then
  missing "go" "$(command -v go)  $GO_OLD is older than the $GO_MIN $GO_FOR need: brew upgrade go"
else
  found "go" "$(command -v go)  $GO_VERSION_LINE"
fi
# Not a check — the decision the checks led to. Drawn without a mark so it
# cannot be mistaken for something that was found.
printf '\n'
if [ "$RUNTIME" = colima ]; then
  if command -v colima >/dev/null 2>&1; then
    printf '  %sRuntime: Colima (managed by vscbox; starts on first `vscbox up` without changing your active docker context).%s\n' "$D" "$N"
  else
    printf '  %sRuntime: Colima, once installed (managed by vscbox; starts on first `vscbox up` without changing your active docker context).%s\n' "$D" "$N"
  fi
else
  printf '  %sRuntime: VSCBOX_RUNTIME=docker (self-managed daemon). Colima is skipped; VM management, named VMs, Docker-in-box, and VM mount verification are unavailable.%s\n' "$D" "$N"
fi
if [ -f "$CONFIG_DIR/vscbox.conf" ] && [ ! -L "$CONFIG_DIR/vscbox.conf" ]; then
  EXISTING_RUNTIME="${CONF_RUNTIME:-colima}"
  if [ "$EXISTING_RUNTIME" != "$RUNTIME" ]; then
    if [ "$RUNTIME" = colima ]; then
      printf '  %s! Note: existing %s/vscbox.conf sets VSCBOX_RUNTIME=%s and will be kept.%s\n' "$Y" "$CONFIG_DIR" "$EXISTING_RUNTIME" "$N"
      if [ "$EXISTING_RUNTIME" = docker ]; then
        printf '    %sRun `vscbox set --global VSCBOX_RUNTIME=colima` after upgrading to switch to Colima, or re-run with `VSCBOX_RUNTIME=docker ./install.sh` to upgrade without installing Colima.%s\n' "$D" "$N"
      else
        printf '    %sRun `vscbox set --global VSCBOX_RUNTIME=colima` after upgrading to switch to Colima.%s\n' "$D" "$N"
      fi
    else
      printf '  %s! Note: existing %s/vscbox.conf uses VSCBOX_RUNTIME=%s and will be kept (not changed to %s).%s\n' "$Y" "$CONFIG_DIR" "$EXISTING_RUNTIME" "$RUNTIME" "$N"
      printf '    %sRun `vscbox set --global VSCBOX_RUNTIME=%s` after upgrading to change an existing config.%s\n' "$D" "$RUNTIME" "$N"
    fi
  fi
fi

printf '\nThis will:\n\n'

if [ -n "$NEED_BREW_PKGS" ]; then
  printf '  1. Install via Homebrew: %s%s%s\n' "$B" "$NEED_BREW_PKGS" "$N"
  for pkg in $NEED_BREW_PKGS; do
    case "$pkg" in
      colima)         printf '     %scolima%s          MIT — runs a Linux VM and a container runtime in it\n' "$D" "$N" ;;
      docker)         printf '     %sdocker%s          Apache-2.0 — the CLI only, NOT Docker Desktop\n' "$D" "$N" ;;
      docker-compose) printf '     %sdocker-compose%s  Apache-2.0 — the compose plugin\n' "$D" "$N" ;;
      go)             printf '     %sgo%s              BSD-3-Clause — the toolchain that builds %s\n' "$D" "$N" "$GO_FOR" ;;
    esac
  done
  if [ "$NEED_COMPOSE_LINK" = 1 ]; then
    printf '     %sand link the compose plugin into ~/.docker/cli-plugins so `docker compose` can find it%s\n' "$D" "$N"
  fi
else
  printf '  1. %sInstall nothing — every prerequisite above was found.%s\n' "$D" "$N"
fi
[ "$RUNTIME" = colima ] \
  || printf '     %sVSCBOX_RUNTIME=docker: opted into a self-managed daemon; Colima will not be installed (VM management and VM checks disabled).%s\n' "$D" "$N"
# vscbox, named in the plan, with what it is and its licence.
if [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" = "$NEW_VERSION" ]; then
  printf '  2. Reinstall vscbox %s%s%s into %s%s%s (built from cmd/vscbox with go, offline; bin/vscbox and bin/vscbox-ui replaced by a rename; templates/, etc/ replaced)\n' "$B" "$NEW_VERSION" "$N" "$B" "$CONFIG_DIR" "$N"
elif [ -n "$OLD_VERSION" ]; then
  printf '  2. Upgrade vscbox %s%s → %s%s in %s%s%s (built from cmd/vscbox with go, offline; bin/vscbox and bin/vscbox-ui replaced by a rename; templates/, etc/ replaced)\n' "$B" "$OLD_VERSION" "$NEW_VERSION" "$N" "$B" "$CONFIG_DIR" "$N"
else
  printf '  2. Build vscbox %s%s%s from cmd/vscbox with go, offline, into %s%s%s (bin/, templates/, etc/; directory created 0700)\n' "$B" "$NEW_VERSION" "$N" "$B" "$CONFIG_DIR" "$N"
fi
printf '     %svscbox%s          PolyForm Strict 1.0.0 — built from this checkout; no binary is downloaded\n' "$D" "$N"
printf '  3. Write default config to %s%s/vscbox.conf%s (kept if it exists)\n' "$B" "$CONFIG_DIR" "$N"
printf '  4. Build the web console from %swebui/%s into %s%s/bin/vscbox-ui%s, with go, offline\n' "$B" "$N" "$B" "$CONFIG_DIR" "$N"
printf '     %s(it fetches nothing; its cache goes to a temporary directory, removed afterwards)%s\n' "$D" "$N"
printf '\nIt will NOT:\n'
printf '  %s- start a VM or download a container image (that happens on first `vscbox up`)%s\n' "$D" "$N"
printf '  %s- touch your existing Docker, VS Code or Cursor installations%s\n' "$D" "$N"
printf '  %s- edit your shell profile — you add %s/bin to PATH yourself (one line, printed at the end)%s\n' "$D" "$CONFIG_DIR" "$N"
if [ "$NEED_COMPOSE_LINK" = 1 ]; then
  printf '  %s- write anywhere in your home directory except %s and the compose plugin link above%s\n' "$D" "$CONFIG_DIR" "$N"
else
  printf '  %s- write anywhere in your home directory except %s%s\n' "$D" "$CONFIG_DIR" "$N"
fi
printf '  %s- touch your workspaces, config or git key on a reinstall%s\n' "$D" "$N"
# True of this script, but not of what it sets up. Colima writes to the home
# directory itself when the first `vscbox up` starts it, and a promise about
# the home directory should not stop at the edge of the installer. Colima adds
# a docker context for the VM; it does not make it the active one, because
# vscbox starts colima with --activate=false. Its other default, an entry
# in ~/.ssh/config, is turned off too: vscbox passes --ssh-config=false.
if [ "$RUNTIME" = colima ]; then
  printf '\nLater, the first `vscbox up` starts Colima, which writes to your home directory itself:\n'
  printf '  %s~/.colima   the VM, its disk and its settings%s\n' "$D" "$N"
  printf '  %s~/.docker   a "colima" context, named by vscbox on every command; your active one is left as it is%s\n' "$D" "$N"
  printf '  %sIt does not touch ~/.ssh: vscbox turns off the entry Colima adds to ~/.ssh/config by default.%s\n' "$D" "$N"
fi
printf '\nAfterwards this checkout is not needed. Uninstall any time with: %svscbox uninstall%s\n' "$B" "$N"

if [ "$DRY_RUN" = 1 ]; then printf '\n%sdry run — stopping here.%s\n' "$Y" "$N"; exit 0; fi
[ -z "$GO_OLD" ] || die "go $GO_OLD is older than the $GO_MIN $GO_FOR need. Upgrade it (brew upgrade go) and re-run. Nothing was changed."

if [ "$ASSUME_YES" != 1 ]; then
  [ -t 0 ] || die "stdin is not a terminal, so I cannot ask. Re-run with --yes to accept the plan above."
  printf '\nProceed? [y/N] '
  read -r reply
  case "$reply" in y|Y|yes|YES) ;; *) printf 'Cancelled. Nothing was changed.\n'; exit 0 ;; esac
fi

# =============================================================================
# Step 1 of 4 — prerequisites
# =============================================================================
# Installed one at a time, each announced with what it is and why VSCBox needs
# it, so a failure part way through leaves you knowing exactly where you are.
if [ -n "$NEED_BREW_PKGS" ]; then
  step "Step 1/4 — installing prerequisites"
  command -v brew >/dev/null 2>&1 \
    || die "Homebrew not found. Install it from https://brew.sh and re-run."

  for pkg in $NEED_BREW_PKGS; do
    case "$pkg" in
      # Colima provisions a Linux VM and runs a container runtime inside it.
      # It is the thing that makes a container on macOS a hypervisor boundary.
      colima)
        printf '\n  %scolima%s — MIT — provisions the Linux VM (via Lima) and the runtime.\n' "$B" "$N"
        printf '  %sThe VM it starts is the actual security boundary.%s\n' "$D" "$N" ;;
      # The docker CLI only. It talks to whatever daemon Colima started; it is
      # not Docker Desktop and carries none of its licensing conditions.
      docker)
        printf '\n  %sdocker%s — Apache-2.0 — the client binary only, NOT Docker Desktop.\n' "$B" "$N"
        printf '  %sIt talks to the daemon Colima runs. No subscription, no seat count.%s\n' "$D" "$N" ;;
      # Compose reads each workspace's compose.yaml. Ships as a CLI plugin
      # rather than a standalone binary, which is why it is detected
      # differently above.
      docker-compose)
        printf '\n  %sdocker-compose%s — Apache-2.0 — the compose plugin.\n' "$B" "$N"
        printf '  %sReads the compose.yaml in each workspace.%s\n' "$D" "$N" ;;
      # Go builds vscbox and vscbox-ui, the web console, from the source in
      # this checkout. Nothing prebuilt is downloaded.
      go)
        printf '\n  %sgo%s — BSD-3-Clause — the toolchain that builds %s.\n' "$B" "$N" "$GO_FOR"
        printf '  %sBoth are built here, from this checkout; no binary is downloaded.%s\n' "$D" "$N" ;;
    esac
    brew install "$pkg" || die "failed to install $pkg — nothing further was changed"
    ok "$pkg installed"
  done
  if [ "$NEED_COMPOSE_LINK" = 1 ]; then
    plugin="$(brew --prefix docker-compose 2>/dev/null)/bin/docker-compose"
    [ -x "$plugin" ] || die "docker-compose installed but $plugin is missing — check: brew info docker-compose"
    mkdir -p "$HOME/.docker/cli-plugins"
    ln -sfn "$plugin" "$HOME/.docker/cli-plugins/docker-compose"
    docker compose version >/dev/null 2>&1 \
      || die "linked $plugin into ~/.docker/cli-plugins but 'docker compose version' still fails"
    ok "compose plugin linked: ~/.docker/cli-plugins/docker-compose -> $plugin"
  fi
else
  step "Step 1/4 — prerequisites already present, nothing to install"
fi

# =============================================================================
# Building, offline, for vscbox and the web console
# =============================================================================
# From source, here, with no network: GOPROXY=off makes a build that would fetch
# a module fail instead, and go.mod has no requirements, so a correct build
# fetches nothing — a guarantee rather than an observation. GOTOOLCHAIN=local
# stops the go command downloading a newer toolchain by itself when go.mod asks
# for one, which would be an install nobody was asked about. HOME, GOCACHE and
# GOPATH point at a temporary directory removed afterwards: the go command
# otherwise writes its build cache, module cache and telemetry under your home
# directory (~/Library/Caches/go-build, ~/go, ~/Library/Application Support/go),
# and this installer writes nowhere but ~/.vscbox. -trimpath keeps this machine's
# paths out of the binary. CGO is off, so no C compiler is involved.
# Each build writes into the temporary directory; what it made is put in place
# afterwards, by rename, so a failed build leaves the installed one as it was.
BUILD_TMP="$(mktemp -d "${TMPDIR:-/tmp}/vscbox-build.XXXXXX")"
STAGED=""
trap 'rm -rf "$BUILD_TMP"; [ -z "$STAGED" ] || rm -f "$STAGED"' EXIT
mkdir -p "$BUILD_TMP/home/Library/Application Support/go/telemetry"
printf 'off\n' > "$BUILD_TMP/home/Library/Application Support/go/telemetry/mode"
gobuild() { # gobuild <module dir> <output> <package>: go's own output is shown
  ( cd "$1" && env -i PATH="$PATH" HOME="$BUILD_TMP/home" TMPDIR="$BUILD_TMP" \
      GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=readonly CGO_ENABLED=0 GOWORK=off \
      GOCACHE="$BUILD_TMP/cache" GOPATH="$BUILD_TMP/gopath" \
      go build -trimpath -o "$2" "$3" )
}
# place <file> <name>: <file> becomes $CONFIG_DIR/bin/<name> in one rename. It
# is copied next to its destination first, since a rename is only atomic
# within one file system and the build directory may be on another.
place() {
  STAGED="$CONFIG_DIR/bin/.$2.new.$$"
  rm -f "$STAGED"
  cp "$1" "$STAGED"
  chmod 755 "$STAGED"
}
place_commit() { mv -f "$STAGED" "$CONFIG_DIR/bin/$1"; STAGED=""; }

# =============================================================================
# Step 2 of 4 — build vscbox, and copy the app into its own directory
# =============================================================================
# One self-contained dotfolder, like ~/.ssh: the command, its templates, the
# config and the git key all live in ~/.vscbox, created 0700 because of the
# key. Only the app parts are replaced here; config and keys are never touched.
# Nothing goes to /usr/local, nothing needs sudo, and no shell profile is
# edited — you add one directory to your PATH and can see exactly what runs.
step "Step 2/4 — building and installing the vscbox command"
# Built before anything in the install directory is touched: a build that
# fails changes nothing, and the vscbox already there keeps working.
set +e
gobuild "$SRC" "$BUILD_TMP/vscbox" ./cmd/vscbox
built=$?
set -e
[ "$built" = 0 ] || die "vscbox did not build (go's output is above). Nothing in $CONFIG_DIR was changed;
       the vscbox already installed there, if any, is as it was. Fix the build and re-run ./install.sh."
[ -x "$BUILD_TMP/vscbox" ] || die "go reported success but built no vscbox. Nothing in $CONFIG_DIR was changed."
ok "built vscbox $NEW_VERSION from cmd/vscbox"
mkdir -p "$CONFIG_DIR"; chmod 700 "$CONFIG_DIR"
[ -w "$CONFIG_DIR" ] || die "$CONFIG_DIR is not writable"
mkdir -p "$CONFIG_DIR/bin"
# A copy staged by an install that was killed, or lost to a power cut, before
# its rename: nothing else names these files, and nothing would ever remove
# them.
rm -f "$CONFIG_DIR/bin/".vscbox.new.* "$CONFIG_DIR/bin/".vscbox-ui.new.*
# The new command goes next to the old one under another name, and has to
# run there before it replaces anything: it finds its templates relative to
# itself, and `version` must name the version the source says.
place "$BUILD_TMP/vscbox" vscbox
want="$WANT_LINE"
installed="$("$STAGED" version 2>/dev/null || true)"
version_ok "$installed" \
  || die "the new vscbox does not run, or is not the one asked for (it reported: '${installed:-nothing}', not '$want').
       The vscbox already installed in $CONFIG_DIR/bin, if any, is as it was."
for d in $APP_DIRS; do
  rm -rf "${CONFIG_DIR:?}/$d"
  cp -R "$SRC/$d" "$CONFIG_DIR/$d"
done
# Older installs copied the repository's docs/ directory here; remove a stale
# copy on upgrade without ever following a symlink.
if [ -d "$CONFIG_DIR/docs" ] && [ ! -L "$CONFIG_DIR/docs" ]; then
  rm -rf "${CONFIG_DIR:?}/docs"
fi
for f in $APP_FILES; do
  [ -f "$SRC/$f" ] && cp "$SRC/$f" "$CONFIG_DIR/$f"
done
place_commit vscbox
# And from where it landed, once more: the check that the layout survived.
installed="$("$CONFIG_DIR/bin/vscbox" version 2>/dev/null || true)"
version_ok "$installed" \
  || die "the installed copy does not run ($CONFIG_DIR/bin/vscbox reported: '${installed:-nothing}')"
if [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" != "$NEW_VERSION" ]; then
  ok "upgraded $CONFIG_DIR: vscbox $OLD_VERSION → $NEW_VERSION"
else
  ok "installed $installed into $CONFIG_DIR"
fi

# =============================================================================
# Step 3 of 4 — global configuration
# =============================================================================
# The shipped example has every option commented out, so a fresh config file
# doubles as the reference documentation. An existing file is never overwritten.
step "Step 3/4 — writing configuration"
if [ -f "$CONFIG_DIR/vscbox.conf" ]; then
  ok "kept existing $CONFIG_DIR/vscbox.conf"
else
  # Mode 600, as `vscbox set --global` writes it: cp gives the copy the
  # example's 644 less the umask, and the stock umask takes nothing from it.
  ( umask 077; cp "$SRC/etc/vscbox.conf.example" "$CONFIG_DIR/vscbox.conf" )
  if [ "$RUNTIME" = docker ]; then
    # Record the choice so `vscbox doctor` and `vscbox up` do not go looking
    # for Colima on a machine that runs its own daemon.
    ( umask 077; sed -i '' 's/^#VSCBOX_RUNTIME=colima$/VSCBOX_RUNTIME=docker/' "$CONFIG_DIR/vscbox.conf" )
    ok "wrote $CONFIG_DIR/vscbox.conf (VSCBOX_RUNTIME=docker, everything else default)"
  else
    ok "wrote $CONFIG_DIR/vscbox.conf (all defaults, nothing enabled)"
  fi
fi

# =============================================================================
# Step 4 of 4 — build the web console
# =============================================================================
# Offline and contained, as above; built into the temporary directory and
# then renamed into place, so a console that fails to build leaves the one
# already installed, if any.
step "Step 4/4 — building the web console"
set +e
gobuild "$SRC/webui" "$BUILD_TMP/vscbox-ui" .
built=$?
set -e
# A console missing for a reason nobody saw is worse than a clear stop.
[ "$built" = 0 ] || die "the web console did not build (go's output is above). vscbox itself is installed;
       fix the build and re-run ./install.sh, or report it with that output."
[ -x "$BUILD_TMP/vscbox-ui" ] || die "go reported success but built no vscbox-ui"
place "$BUILD_TMP/vscbox-ui" vscbox-ui
place_commit vscbox-ui
rm -rf "$BUILD_TMP"
ok "built $CONFIG_DIR/bin/vscbox-ui"

# =============================================================================
# PATH — reported, never edited
# =============================================================================
printf '\n%sInstalled.%s\n' "$G" "$N"
case ":$PATH:" in
  *":$CONFIG_DIR/bin:"*)
    ok "$CONFIG_DIR/bin is on your PATH" ;;
  *)
    printf '\n%sOne manual step:%s add the command to your PATH. In %s~/.zshrc%s (or your shell'"'"'s profile):\n\n' "$B" "$N" "$B" "$N"
    printf '    export PATH="%s/bin:$PATH"\n\n' "$CONFIG_DIR"
    printf '%sthen open a new terminal. The installer does not edit your profile for you.%s\n' "$D" "$N" ;;
esac
# A different vscbox earlier on the PATH would run instead of this one.
other="$(command -v vscbox 2>/dev/null || true)"
if [ -n "$other" ] && [ "$(cd "$(dirname "$other")" && pwd -P)/vscbox" != "$CONFIG_DIR/bin/vscbox" ]; then
  printf '\n%s!%s another vscbox is on your PATH at %s and will run instead of this one.\n' "$Y" "$N" "$other"
fi

printf '\nGet started:\n\n'
printf '  vscbox doctor           %scheck everything is ready%s\n' "$D" "$N"
printf '  vscbox new myproject    %screate a workspace%s\n' "$D" "$N"
printf '  vscbox up myproject     %sstart it (first run downloads the image)%s\n' "$D" "$N"
printf '  vscbox verify myproject %scheck what it can see of your Mac%s\n' "$D" "$N"
printf '  vscbox ui               %sthe web console, at http://localhost:7300%s\n' "$D" "$N"
printf '\nYour code lives in a Docker volume the box alone can see: git clone into it from the\n'
printf 'editor terminal, and push to get it out. Nothing on your Mac holds it, so reinstalling\n'
printf 'or uninstalling vscbox never touches it. This checkout can be deleted now.\n'
