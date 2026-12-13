#!/usr/bin/env bash
# Integrate into an existing Linux T3 deployment with a user environment wrapper.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $# == 2 ]] || { echo 'Usage: install.sh /path/to/binary 127.0.0.1|0.0.0.0' >&2; exit 2; }
binary=$1; bind=$2
[[ -x $binary && ( $bind == 127.0.0.1 || $bind == 0.0.0.0 ) ]] || exit 2
export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
base=${T3CODE_HOME:-$HOME/.t3}
state="$base/auth-proxy"
loader="$base/run-service"
envfile="$base/service.env"
unit=t3code.service
backup="$state/backup"
original='exec "$HOME/.local/bin/t3" __service-launcher'
integrated='exec "${T3CODE_HOME:-$HOME/.t3}/auth-proxy/supervise.sh"'
[[ -f $loader && -f $envfile && -x $HOME/.local/bin/t3 ]] || exit 1
systemctl --user is-active --quiet "$unit"
install -d -m 700 "$state" "$backup"
if grep -Fxq "$integrated" "$loader"; then
  [[ -f $backup/run-service && -f $backup/service.env ]] || exit 1
  grep -Fxq "bind = \"$bind:3773\"" "$state/config.toml"
  grep -Fxq 'T3CODE_PORT=3774' "$envfile"
  echo 'Already integrated; use the documented binary update procedure.'
  exit 0
fi
[[ $(grep -Fxc "$original" "$loader" || true) == 1 && ! -e $backup/run-service && ! -e $backup/service.env ]] || exit 1
[[ -z $(ss -H -lnt 'sport = :3774') ]] || { echo 'Port 3774 already in use' >&2; exit 1; }
[[ $(grep -c '^T3CODE_HOST=' "$envfile") == 1 && $(grep -c '^T3CODE_PORT=' "$envfile") == 1 ]]
install -m 600 "$envfile" "$backup/service.env"
install -m 700 "$loader" "$backup/run-service"
install -m 700 "$binary" "$state/t3-auth-proxy"
install -m 700 "$here/supervise.sh" "$state/supervise.sh"
printf 'bind = "%s:3773"\nupstream = "http://127.0.0.1:3774"\n' "$bind" > "$state/config.toml"
sed -e 's/^T3CODE_HOST=.*/T3CODE_HOST=127.0.0.1/' -e 's/^T3CODE_PORT=.*/T3CODE_PORT=3774/' "$envfile" > "$state/service.env.next"
awk -v original="$original" -v integrated="$integrated" '$0 == original {$0 = integrated} {print}' "$loader" > "$state/run-service.next"
chmod 700 "$state/run-service.next"
bash -n "$state/run-service.next"
bash -n "$state/supervise.sh"
mv -- "$state/service.env.next" "$envfile"
mv -- "$state/run-service.next" "$loader"
if systemctl --user restart "$unit"; then
  for attempt in {1..25}; do
    if curl --noproxy '*' -fs --max-time 1 -o /dev/null http://127.0.0.1:3774/api/auth/session &&
       curl --noproxy '*' -fs --max-time 1 -o /dev/null http://127.0.0.1:3773/api/auth/session; then
      exit 0
    fi
    sleep 0.4
  done
fi
echo 'New service did not become ready; restoring original files.' >&2
install -m 600 "$backup/service.env" "$envfile"
install -m 700 "$backup/run-service" "$loader"
systemctl --user restart "$unit"
exit 1
