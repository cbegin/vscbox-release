#!/usr/bin/env bash
# VSCBox uninstaller — a shim.
#
# The real uninstaller is `vscbox uninstall`, which ships inside the installed
# copy (~/.vscbox/bin/vscbox), so a checkout is not needed to remove VSCBox.
# This file only forwards to it, for anyone who reaches for ./uninstall.sh out
# of habit. All options (--yes, --all, --dry-run) pass through.

set -euo pipefail
CONFIG_DIR="${VSCBOX_HOME:-$HOME/.vscbox}"
if [ -x "$CONFIG_DIR/bin/vscbox" ]; then
  exec "$CONFIG_DIR/bin/vscbox" uninstall "$@"
fi
printf 'vscbox is not installed at %s — nothing to remove.\n' "$CONFIG_DIR" >&2
exit 1
