#!/usr/bin/env bash
# End-to-end test: runtime image -> restricted sshd endpoint -> VLESS -> HTTP target.
# Needs Docker. Leaves nothing behind.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tag="ghp-it-$$"
work=$(mktemp -d)
net="$tag-net"
id="7d0f5a8e-2c4b-4a1e-9f3d-5b6c7d8e9f01"

cleanup() {
  docker rm -f "$tag-rt" "$tag-ep" "$tag-target" "$tag-empty" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  docker rmi "$tag-ep" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; docker logs "$tag-rt" 2>&1 | tail -n 30 >&2 || true; exit 1; }
pass() { echo "PASS: $*"; }

docker build -q -t gh-proxy-runtime:it "$root" >/dev/null
docker build -q -t "$tag-ep" --build-arg RUNTIME_IMAGE=gh-proxy-runtime:it \
  -f "$here/endpoint.Dockerfile" "$here" >/dev/null

mkdir -p "$work/ep"
ssh-keygen -q -t ed25519 -N '' -f "$work/ep/host_ed25519" -C endpoint
ssh-keygen -q -t ed25519 -N '' -f "$work/client" -C account-test
listen=""
for p in 24400 24401 24402 24407; do listen="$listen,permitlisten=\"127.0.0.1:$p\""; done
echo "restrict,port-forwarding$listen $(cat "$work/client.pub")" > "$work/ep/authorized_keys"
chmod 0755 "$work/ep"; chmod 0644 "$work/ep/authorized_keys" "$work/ep/host_ed25519"
known="[endpoint]:2222 $(cut -d' ' -f1,2 "$work/ep/host_ed25519.pub")"

docker network create "$net" >/dev/null
docker run -d --name "$tag-target" --network "$net" --network-alias target gh-proxy-runtime:it \
  sh -c 'mkdir -p /srv && echo hello-from-target > /srv/hello && cd /srv && exec python3 -m http.server 8000' >/dev/null
docker run -d --name "$tag-ep" --network "$net" --network-alias endpoint \
  -v "$work/ep:/etc/ssh/ghp:ro" "$tag-ep" >/dev/null

b64() { base64 -w0 < "$1"; }
docker run -d --name "$tag-rt" --network "$net" \
  -e GHP_TUNNEL_ENDPOINT=endpoint:2222 \
  -e GHP_TUNNEL_PORTS=24400-24402 \
  -e GHP_TUNNEL_CONTROL_PORT=24407 \
  -e GHP_TUNNEL_KEY="$(b64 "$work/client")" \
  -e GHP_TUNNEL_KNOWN_HOSTS="$(printf '%s\n' "$known" | base64 -w0)" \
  -e GHP_TUNNEL_ID="$id" \
  gh-proxy-runtime:it >/dev/null

ep() { docker exec "$tag-ep" "$@"; }
control() { ep curl -fsS -m 5 -H "Authorization: Bearer $id" "$@"; }

for _ in $(seq 1 30); do
  control http://127.0.0.1:24407/status >/dev/null 2>&1 && break
  sleep 1
done
status=$(control http://127.0.0.1:24407/status) || fail "control endpoint not reachable through its reverse port"
running=$(printf '%s' "$status" | python3 -c 'import json,sys; print(sum(p["running"] for p in json.load(sys.stdin)["processes"]))')
[ "$running" = 5 ] || fail "expected 5 running processes, got $running"
pass "xray, three tunnels and the control tunnel are up"

[ "$(ep curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:24407/status)" = 401 ] || fail "control endpoint answered without a token"
pass "control endpoint rejects requests without the token"

cat > "$work/client.json" <<JSON
{"log":{"loglevel":"warning"},
 "inbounds":[{"listen":"127.0.0.1","port":1080,"protocol":"socks","settings":{"udp":false}}],
 "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":24401,
   "users":[{"id":"$id","encryption":"none"}]}]}}]}
JSON
docker cp "$work/client.json" "$tag-ep:/tmp/client.json"
docker exec -d "$tag-ep" xray run -c /tmp/client.json
sleep 2
body=$(ep curl -fsS -m 10 -x socks5h://127.0.0.1:1080 http://target:8000/hello) || fail "no data through the VLESS tunnel"
[ "$body" = hello-from-target ] || fail "unexpected body: $body"
pass "data flows through a reverse port to VLESS and out of the runtime"

cat > "$work/wrong.json" <<JSON
{"log":{"loglevel":"warning"},
 "inbounds":[{"listen":"127.0.0.1","port":1081,"protocol":"socks","settings":{"udp":false}}],
 "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":24401,
   "users":[{"id":"00000000-0000-4000-8000-000000000000","encryption":"none"}]}]}}]}
JSON
docker cp "$work/wrong.json" "$tag-ep:/tmp/wrong.json"
docker exec -d "$tag-ep" xray run -c /tmp/wrong.json
sleep 2
if ep curl -fsS -m 8 -x socks5h://127.0.0.1:1081 http://target:8000/hello >/dev/null 2>&1; then
  fail "a wrong VLESS id was accepted"
fi
pass "a wrong VLESS id is rejected"

code=$(control -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:24407/tunnels/t1/restart)
[ "$code" = 202 ] || fail "restart returned $code"
for _ in $(seq 1 20); do
  restarts=$(control http://127.0.0.1:24407/status | python3 -c 'import json,sys; print([p for p in json.load(sys.stdin)["processes"] if p["name"]=="t1"][0]["restarts"])')
  [ "$restarts" = 1 ] && break
  sleep 1
done
[ "$restarts" = 1 ] || fail "t1 was not restarted"
sleep 3
body=$(ep curl -fsS -m 10 -x socks5h://127.0.0.1:1080 http://target:8000/hello) || fail "t1 did not come back"
pass "the control endpoint restarts one tunnel and it comes back"

out=$(docker exec "$tag-rt" ghp-runtime ensure)
[ "$out" = "ghp-runtime already running" ] || fail "ensure started a second supervisor: $out"
pass "ensure is idempotent while the supervisor runs"

perms=$(docker exec "$tag-rt" sh -c 'stat -c "%a %n" /tmp/ghp-runtime /tmp/ghp-runtime/key /tmp/ghp-runtime/known_hosts /tmp/ghp-runtime/xray.json')
printf '%s\n' "$perms" | grep -qv '^\(700\|600\) ' && fail "state files are not private: $perms"
pass "state directory 0700, key and configs 0600"

docker exec -d "$tag-rt" sh -c 'ssh -N -p 2222 -i /tmp/ghp-runtime/key -o BatchMode=yes \
  -o UserKnownHostsFile=/tmp/ghp-runtime/known_hosts -o ExitOnForwardFailure=yes -o ConnectTimeout=10 \
  -R 127.0.0.1:24500:127.0.0.1:10800 ghp-tunnel@endpoint 2>/dev/null; echo $? > /tmp/outside.rc'
sleep 8
rc=$(docker exec "$tag-rt" cat /tmp/outside.rc 2>/dev/null || echo still-running)
case "$rc" in 0|still-running) fail "the endpoint allowed a port outside the account block ($rc)" ;; esac
pass "the endpoint refuses a port outside the account block"

docker run -d --name "$tag-empty" gh-proxy-runtime:it >/dev/null
sleep 4
[ "$(docker inspect -f '{{.State.Running}}' "$tag-empty")" = true ] || fail "runtime exited without secrets"
docker logs "$tag-empty" 2>&1 | grep -q "waiting for secrets: missing" || fail "no clear message without secrets"
pass "without secrets the runtime waits and says why"

logs=$(docker logs "$tag-rt" 2>&1)
for secret in "$id" "PRIVATE KEY"; do
  printf '%s' "$logs" | grep -qF "$secret" && fail "a secret appears in the runtime log"
done
pass "no secret in the runtime log"
echo "all integration checks passed"
