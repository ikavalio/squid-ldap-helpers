# squid-ldap-helpers

LDAP helpers for squid, reimplemented in Rust with concurrency support.
Licensed under GPL-2.0-or-later, like squid itself, since it follows the
interface and behavior of squid's native LDAP helpers:

- `basic_ldap_auth` — basic authentication helper (search-and-bind)
- `ext_ldap_group_acl` — LDAP group ACL helper

## Build

```
cargo build --release
```

## squid.conf

```
auth_param basic program /usr/local/bin/basic_ldap_auth \
    --concurrency=10 \
    -H ldap://dc.example.com -b dc=example,dc=com \
    -D cn=proxy,dc=example,dc=com -w secret \
    -f '(uid=%u)'

auth_param basic children 10 concurrency=10
auth_param basic realm Squid proxy

external_acl_type ldap_groups ttl=300 concurrency=10 %LOGIN \
    /usr/local/bin/ext_ldap_group_acl \
    --concurrency=10 \
    -H ldap://dc.example.com -b dc=example,dc=com \
    -D cn=proxy,dc=example,dc=com -w secret \
    -f '(&(cn=%g)(member=%u))'

acl allowed_groups external ldap_groups admins developers
http_access allow allowed_groups
```

When squid.conf sets `concurrency=N`, the helper must be started with
`--concurrency=N` to match: squid then prefixes each request line with a
channel ID, and the helper echoes it on the reply. Without the flag the
helper treats those IDs as part of the request and breaks. Omit both when
`concurrency` is not set (helper default: `--concurrency=0`).

Transports are picked by URI scheme, secure by default:

- `ldaps://` — TLS (also assumed when `-H` omits the scheme)
- `ldap://` — StartTLS is required; the helper fails if the server
  cannot upgrade (no silent fallback to plaintext)
- `ldap:// -z` — explicit plaintext, a warning is logged
- `ldapi://` — unix socket

`-Z` is accepted for compatibility with native squid helper arguments
but is a no-op, since StartTLS is already the default.

`--non-persistent` opens a fresh LDAP connection per request instead of
reusing one (the native helpers' default mode); `-P` is accepted as a
no-op since persistence is already the default here.

In the group helper's `-f` filter, `%u` is the user's DN when `-F` is
given, and the plain login otherwise — so `(&(cn=%g)(memberUid=%u))`
works for posixGroup-style groups without `-F`, while AD-style
`member=<DN>` filters need `-F` to resolve the DN first.

`-U userPassword` verifies passwords by comparing the password
attribute instead of binding as the user; the comparison runs as the
`-D` identity, so give `-D`/`-w` unless anonymous compares are
intended.

`-W secret-file` reads the bind password from a file (first line)
instead of putting it on the command line.

`-g` treats an optional third query field as a base DN extension and
searches `<extension>,<base>` instead of `<base>`; with `-F`, the user
lookup runs under `<extension>,<user-base or base>` likewise (native
parity). The field is used as received, so only enable `-g` when the
squid.conf format producing it is trusted.

## Debugging

Run with `RUST_LOG=debug` to see per-request tracing on stderr.

## Tests

Unit tests run offline (`cargo test --workspace`). Integration tests
against a real OpenLDAP server run via a throwaway container:

```
./scripts/itest.sh        # uses docker or podman
```

The same script runs in CI (`.github/workflows/ci.yml`). To point the
integration tests at an already-running server, set `TEST_LDAP_URI`,
`TEST_LDAP_BASE`, `TEST_LDAP_ADMIN_DN` and `TEST_LDAP_ADMIN_PW`.
