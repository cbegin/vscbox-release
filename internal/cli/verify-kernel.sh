u="$(id -u 2>/dev/null)"
printf "uid %s\n" "${u:-?}"
awk '/^(NoNewPrivs|Seccomp|CapEff|CapPrm|CapAmb|CapBnd):/{sub(/:/, " "); print tolower($1), $2}' /proc/self/status 2>/dev/null
a=""
if [ -r /proc/self/attr/apparmor/current ]; then
  a="$(cat /proc/self/attr/apparmor/current 2>/dev/null)"
fi
if [ -z "$a" ] && [ -r /proc/self/attr/current ]; then
  a="$(cat /proc/self/attr/current 2>/dev/null)"
fi
printf "apparmor %s\n" "${a:--}"
awk '$5=="/proc/sys" || $5=="/sys/fs/cgroup" || $5=="/proc/kcore" || $5=="/proc/keys" || $5=="/sys/firmware" {print "mount", $5, $4, $6}' /proc/self/mountinfo 2>/dev/null
