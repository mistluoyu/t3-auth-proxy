#!/usr/bin/env bash
# Tests the deployed local proxy with fresh, private curl jars. No browser cookies.
set -euo pipefail
umask 077
scratch=$(mktemp -d)
declare -a ids=()
cleanup() {
  local code=$? id jar
  trap - EXIT
  for id in "${ids[@]}"; do
    if ! t3 auth session revoke "$id" >/dev/null 2>&1; then
      printf '%s\n' 'Failed to revoke a smoke-test session; revoke the specific test session via t3 auth session list.' >&2
      code=1
    fi
  done
  for jar in "$scratch"/*.jar; do if [[ -f $jar ]]; then unlink "$jar"; fi; done
  rmdir "$scratch"
  exit "$code"
}
trap cleanup EXIT
proxy=http://127.0.0.1:3773
upstream=http://127.0.0.1:3774
http=(curl --noproxy '*' -fsS --max-time 12)
fetch=(-H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Dest: empty' -H 'Sec-Fetch-Mode: cors')
unauthenticated() { jq -e '.authenticated == false' >/dev/null; }
# The upstream must remain native even with the same browser-shaped request.
"${http[@]}" "${fetch[@]}" -H "Referer: $upstream/" "$upstream/api/auth/session" | unauthenticated
"${http[@]}" "$proxy/api/auth/session" | unauthenticated
"${http[@]}" "${fetch[@]}" -H "Referer: $proxy/pair" "$proxy/api/auth/session" | unauthenticated
"${http[@]}" "${fetch[@]}" -H "Referer: $proxy/" -H 'Authorization: Bearer invalid-smoke-credential' "$proxy/api/auth/session" | unauthenticated
printf '%s\n' 'Upstream, bare API, explicit pairing and invalid Bearer retain native auth'
for scheme in http https; do
  jar="$scratch/$scheme.jar"
  args=()
  if [[ $scheme == https ]]; then args=(-H 'X-Forwarded-Proto: https'); fi
  ref="$scheme://127.0.0.1:3773/"
  state=$("${http[@]}" "${fetch[@]}" "${args[@]}" -H "Referer: $ref" -c "$jar" "$proxy/api/auth/session")
  id=$(jq -er 'select(.authenticated == true and .sessionMethod == "browser-session-cookie") | .sessionId | select(type == "string" and length > 0)' <<< "$state")
  ids+=("$id")
  cookie_secure=FALSE
  if [[ $scheme == https ]]; then cookie_secure=TRUE; fi
  awk -v expect="$cookie_secure" '$1 ~ /^#HttpOnly_/ && $3 == "/" && $4 == expect && $6 ~ /^t3_session_/ {ok=1} END {exit !ok}' "$jar"
  # Curl accepts Secure cookies for loopback; only the forwarded scheme is simulated.
  again=$("${http[@]}" "${fetch[@]}" "${args[@]}" -H "Referer: $ref" -b "$jar" "$proxy/api/auth/session" | jq -er 'select(.authenticated == true) | .sessionId')
  [[ $again == "$id" ]]
  printf '%s native session obtained; cookie Secure=%s; same session on repeat\n' "$scheme" "$cookie_secure"
  sleep 1
done
[[ ${ids[0]} != "${ids[1]}" ]]
for id in "${ids[@]}"; do t3 auth session revoke "$id" >/dev/null; done
ids=()
for jar in "$scratch"/*.jar; do "${http[@]}" -b "$jar" "$proxy/api/auth/session" | unauthenticated; done
printf '%s\n' 'The two independent native test sessions were revoked and are no longer valid'
