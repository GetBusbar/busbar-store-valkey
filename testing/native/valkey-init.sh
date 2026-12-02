#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SERVICE_INIT for conformance-kind-valkey only: the CI valkey service (host network, plain 6379) also serves verified
# TLS on 6380 with the fixture of testing/native/tls (IP SAN 127.0.0.1), and runs on its AOF (`durability: local`).
set -eu
cd "$(dirname "$0")/../.."

cli() { docker exec service valkey-cli "$@"; }
timeout 60 sh -c 'until docker exec service valkey-cli ping >/dev/null 2>&1; do sleep 1; done'

tls=/data/busbar-ci-tls
docker exec service mkdir -p "$tls"
for f in ca.pem server.pem server.key; do
  docker cp "testing/native/tls/$f" "service:$tls/$f"
done
docker exec service sh -c "chown -R valkey:valkey '$tls' && chmod 0700 '$tls' && chmod 0600 '$tls/server.key'"

cli CONFIG SET appendonly yes >/dev/null
# `durability: local` requires a healthy AOF with appendfsync always (the plugin refuses to open otherwise).
cli CONFIG SET appendfsync always >/dev/null
cli CONFIG SET tls-cert-file "$tls/server.pem" tls-key-file "$tls/server.key" tls-ca-cert-file "$tls/ca.pem" tls-auth-clients no >/dev/null
cli CONFIG SET tls-port 6380 >/dev/null

# Verify the same IP SAN and root the plugin uses, and wait for the AOF to be live.
timeout 60 sh -c "until docker exec service valkey-cli --tls --cacert '$tls/ca.pem' -h 127.0.0.1 -p 6380 ping >/dev/null 2>&1; do sleep 1; done" || {
  echo 'INIT FAIL: valkey does not serve verified TLS on 127.0.0.1:6380' >&2
  docker logs --tail 50 service >&2
  exit 1
}
timeout 60 sh -c 'until [ "$(docker exec service valkey-cli INFO persistence | tr -d "\r" | sed -n "s/^aof_rewrite_in_progress://p")" = 0 ]; do sleep 1; done'
