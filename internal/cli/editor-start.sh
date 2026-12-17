last=""; server=""
for p in $(ls /proc | grep -E "^[0-9]+$" | sort -n); do
  p="/proc/$p"
  # By the program, not by the text of its arguments: this script is itself a
  # process whose arguments mention code-server and --bind-addr, and matching
  # on the whole command line would match and judge this probe itself.
  a0="$(tr "\0" "\n" < "$p/cmdline" 2>/dev/null | head -1)"
  case "${a0##*/}" in dumb-init|node|code-server) ;; *) continue ;; esac
  a="$(tr "\0" " " < "$p/cmdline" 2>/dev/null)" || continue
  case "$a" in *code-server*--bind-addr*)
    printf "args %s\n" "$a"; last="$p"
    [ "${a0##*/}" = node ] && server="$p" ;;
  esac
done
[ -n "$server" ] || server="$last"
v="-"; u="-"
if [ -n "$server" ]; then
  v="$(tr "\0" "\n" < "$server/environ" 2>/dev/null | sed -n "s/^CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=//p" | head -1)"
  [ -n "$v" ] || v="-"
  u="$(awk '/^Uid:/{print ($2 == "0" || $3 == "0") ? "0" : $2; exit}' "$server/status" 2>/dev/null)"
  [ -n "$u" ] || u="-"
fi
printf "env %s\n" "$v"
printf "uid %s\n" "$u"
f="$HOME/.claude.json"
if [ ! -e "$f" ]; then printf "onboard absent\n"
elif [ -L "$f" ] || ! command -v jq >/dev/null 2>&1; then printf "onboard unreadable\n"
else printf "onboard %s\n" "$(jq -r ".hasCompletedOnboarding // false" "$f" 2>/dev/null || echo unreadable)"
fi