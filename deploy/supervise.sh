#!/usr/bin/env bash
# Called by the existing environment loader, never by ExecStartPre.
set -euo pipefail
: "${T3CODE_HOME:=$HOME/.t3}"
export T3CODE_HOME
state="$T3CODE_HOME/auth-proxy"
server_pid= proxy_pid= stopped=0

terminate() {
  local pid
  for pid in "$server_pid" "$proxy_pid"; do
    if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; fi
  done
}
trap 'stopped=1; terminate' TERM INT

# The official launcher still owns the T3 runtime, data directory, and upgrades.
t3 __service-launcher &
server_pid=$!
if (( stopped == 0 )); then
  "$state/t3-auth-proxy" -config "$state/config.toml" &
  proxy_pid=$!
fi

# Detect a child that failed even before wait could subscribe. The end of the
# supervisor is also a cgroup cleanup boundary (systemd KillMode=mixed).
if (( stopped == 0 )) && kill -0 "$server_pid" "$proxy_pid" 2>/dev/null; then
  wait -n -p exited "$server_pid" "$proxy_pid" 2>/dev/null || true
  if [[ ${exited:-} == "$server_pid" ]]; then server_pid=; fi
  if [[ ${exited:-} == "$proxy_pid" ]]; then proxy_pid=; fi
fi
terminate
if [[ -n $server_pid ]]; then wait "$server_pid" 2>/dev/null || true; fi
if [[ -n $proxy_pid ]]; then wait "$proxy_pid" 2>/dev/null || true; fi
if (( stopped )); then exit 0; fi
printf '%s\n' 'T3 launcher or auth proxy exited unexpectedly' >&2
exit 1
