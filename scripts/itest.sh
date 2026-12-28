#!/usr/bin/env bash
# Integration tests against a throwaway OpenLDAP container.
# Requires docker or podman; the container is removed on exit.
set -euo pipefail

ENGINE=${ENGINE:-}
if [[ -z $ENGINE ]]; then
  if command -v docker >/dev/null; then ENGINE=docker
  elif command -v podman >/dev/null; then ENGINE=podman
  else echo "need docker or podman (or set ENGINE)" >&2; exit 1; fi
fi

CONTAINER=${IT_CONTAINER:-squid-ldap-helpers-it}
IMAGE=${IT_IMAGE:-squid-ldap-it:latest}
PORT=${IT_PORT:-1389}
TLS_PORT=${IT_TLS_PORT:-1636}

cleanup() { "$ENGINE" rm -f "$CONTAINER" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

"$ENGINE" build -q -t "$IMAGE" -f tests/ldap/Containerfile tests/ldap
"$ENGINE" run -d --name "$CONTAINER" -p "$PORT:389" -p "$TLS_PORT:636" "$IMAGE" >/dev/null

echo "waiting for LDAP on 127.0.0.1:$PORT..."
ready=0
for _ in $(seq 1 120); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
    exec 3>&- 3<&-
    ready=1
    break
  fi
  sleep 0.5
done
if [[ $ready -ne 1 ]]; then
  echo "LDAP server did not come up on 127.0.0.1:$PORT" >&2
  exit 1
fi

TEST_LDAP_URI="ldap://127.0.0.1:$PORT" \
TEST_LDAP_BASE="dc=example,dc=org" \
TEST_LDAP_ADMIN_DN="cn=admin,dc=example,dc=org" \
TEST_LDAP_ADMIN_PW="adminpassword" \
cargo test --workspace --features squid-ldap-helpers/test-util --test integration --test renew -- "$@"
