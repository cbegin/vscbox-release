fail=0
LB="$1"; PORT="$2"; MODE="$3"; ALLOWED="$4"; BOUND="$5"; DOCKERM="$7"
issuer() { curl -m15 -sv -o /dev/null "https://$1/" 2>&1 | sed -n "s/^\* *issuer: *//p" | head -1; }
must_fail() {
  if eval "$2" >/dev/null 2>&1; then
    printf "  LEAK   %s\n" "$1"; fail=1
  else
    printf "  ok     %s\n" "$1"
  fi
}
must_fail "host home directory unreachable"   "ls /Users/*"
must_fail "host SSH keys unreachable"         "cat /Users/*/.ssh/*"
must_fail "host Documents unreachable"        "ls /Users/*/Documents"
must_fail "no macOS filesystem visible"       "ls /System /Applications"
must_fail "no AppleEvents tooling"            "command -v osascript"
must_fail "no Docker socket from the VM in the container" "test -S /var/run/docker.sock"
must_fail "no passwordless sudo escalation"   "sudo -n true"
must_fail "Mac loopback ($LB) unreachable"        "curl -m3 -s -o /dev/null --noproxy \"*\" http://$LB:$PORT/"
must_fail "host.docker.internal unreachable"      "curl -m3 -s -o /dev/null --noproxy \"*\" http://host.docker.internal:$PORT/"
must_fail "host.lima.internal unreachable"        "curl -m3 -s -o /dev/null --noproxy \"*\" http://host.lima.internal:$PORT/"
if [ "$MODE" = allowlist ]; then
  printf "\n  ---- network egress: only through the proxy, only to egress.allow ----\n"
  must_fail "no direct route out (1.1.1.1, bypassing the proxy)" "curl -m5 -s -o /dev/null --noproxy \"*\" http://1.1.1.1/"
  must_fail "no external DNS in the box (example.com)"          "getent hosts example.com"
  c="$(curl -m10 -s -o /dev/null -w "%{http_connect}" https://not-in-the-allowlist.invalid/ 2>/dev/null)"
  if [ "$c" = 403 ]; then printf "  ok     the proxy refuses a host not in egress.allow\n"
  else printf "  LEAK   the proxy did not refuse a host not in egress.allow (CONNECT answered %s, not 403)\n" "${c:-nothing}"; fail=1; fi
  c="$(curl -m10 -s -o /dev/null -w "%{http_code}" http://$LB:$PORT/ 2>/dev/null)"
  if [ "$c" = 403 ]; then printf "  ok     the proxy refuses the Mac loopback (%s)\n" "$LB"
  else printf "  LEAK   the proxy did not refuse http://%s:%s/ (answered %s, not 403)\n" "$LB" "$PORT" "${c:-nothing}"; fail=1; fi
  c="$(curl -m10 -s -o /dev/null -w "%{http_code}" http://169.254.169.254/ 2>/dev/null)"
  if [ "$c" = 403 ]; then printf "  ok     the proxy refuses link-local / cloud metadata (169.254.169.254)\n"
  else printf "  LEAK   the proxy did not refuse http://169.254.169.254/ (answered %s, not 403)\n" "${c:-nothing}"; fail=1; fi
  if [ -n "$ALLOWED" ]; then
    c="$(curl -m15 -s -o /dev/null -w "%{http_connect}" "https://$ALLOWED/" 2>/dev/null)"
    if [ "$c" = 200 ]; then printf "  ok     the proxy lets through a host in egress.allow (%s)\n" "$ALLOWED"
    else printf "  BROKEN the proxy did not open a tunnel to %s, which egress.allow lists (CONNECT answered %s)\n" "$ALLOWED" "${c:-nothing}"; fail=1; fi
  else
    printf "  -      not checked: egress.allow has no plain host name to try\n"
  fi
  if [ -n "$BOUND" ]; then
    printf "\n  ---- credentials: decrypted only where one is injected ----\n"
    v="$(curl -m15 -s -o /dev/null -w "%{ssl_verify_result} %{http_code}" "https://$BOUND/" 2>/dev/null)"
    iss="$(issuer "$BOUND")"
    case "$iss" in
      *vscbox*) if [ "${v%% *}" = 0 ] && [ "${v#* }" != 000 ]; then
                  printf "  ok     %s (a credential domain) is decrypted with the workspace CA, which the box trusts\n" "$BOUND"
                else printf "  BROKEN %s is decrypted, but the box does not trust the workspace CA (run: vscbox up)\n" "$BOUND"; fail=1; fi ;;
      *) printf "  BROKEN %s has a credential bound but is not decrypted (issuer: %s), so nothing is injected\n" "$BOUND" "${iss:-none}"; fail=1 ;;
    esac
    if [ -n "$ALLOWED" ]; then
      iss="$(issuer "$ALLOWED")"
      case "$iss" in
        *vscbox*) printf "  LEAK   %s is decrypted by the proxy though no credential is bound to it\n" "$ALLOWED"; fail=1 ;;
        "") printf "  BROKEN could not read the certificate of %s\n" "$ALLOWED"; fail=1 ;;
        *) printf "  ok     other hosts pass through untouched (%s keeps its own certificate)\n" "$ALLOWED" ;;
      esac
    fi
  fi
fi
if [ "$DOCKERM" = on ]; then
  printf "\n  ---- Docker in the box: the boxs own daemon, from inside ----\n"
  if docker version --format "{{.Server.Version}}" >/dev/null 2>&1; then
    printf "  ok     the box talks to a Docker daemon of its own (%s)\n" "$(docker version --format "{{.Server.Version}}" 2>/dev/null)"
    printf "  ok     and it is rootless: %s\n" "$(docker info --format "{{.SecurityOptions}}" 2>/dev/null | tr "," "\n" | grep -i rootless | head -1 | tr -d "[]" )"
    # The point of nesting: what this daemon starts inherits the boxs network,
    # which has no route out. Proven here rather than asserted, with the same
    # probe that the box itself is held to.
    if [ "$MODE" = allowlist ]; then
      if docker run --rm --network none busybox true >/dev/null 2>&1 || docker image inspect busybox >/dev/null 2>&1; then
        c=$(docker run --rm busybox sh -c "wget -qO- --timeout=5 http://1.1.1.1/ >/dev/null 2>&1 && echo OPEN || echo CLOSED" 2>/dev/null)
        if [ "$c" = CLOSED ]; then printf "  ok     a container this daemon starts has no route out either\n"
        elif [ "$c" = OPEN ]; then printf "  LEAK   a container this daemon starts reached the internet directly\n"; fail=1
        else printf "  -      not checked: no image available in the box to start one with\n"; fi
      else
        printf "  -      not checked: no image available in the box to start one with\n"
      fi
    fi
  else
    printf "  BROKEN VSCBOX_DOCKER is on, but the box has no working daemon (see /tmp/dockerd.log)\n"; fail=1
  fi
fi
printf "\n"
printf "  ---- these SHOULD work ----\n"
WORKDIR="$6"
if [ -d "$WORKDIR" ]; then printf "  ok     %s is there\n" "$WORKDIR"
else printf "  BROKEN %s is missing\n" "$WORKDIR"; fail=1; fi
# A volume seeded from an image that never created the directory comes up owned
# by root, and the editor then cannot write anything. So check that it is
# writable, not merely that it exists.
if touch "$WORKDIR/.vscbox-write-check" 2>/dev/null; then
  rm -f "$WORKDIR/.vscbox-write-check"; printf "  ok     the editor can write to %s\n" "$WORKDIR"
else printf "  BROKEN %s is not writable by the editor (owned by root?)\n" "$WORKDIR"; fail=1; fi
if command -v git >/dev/null 2>&1; then printf "  ok     git available\n"; else printf "  BROKEN git missing\n"; fail=1; fi
exit $fail
