#!/bin/sh
set -e

mkdir -p /var/lib/openldap/data /var/run/openldap /etc/openldap/tls
chown -R ldap:ldap /var/lib/openldap/data /var/run/openldap

# Self-signed certificate for StartTLS/ldaps; tests connect with
# --no-tls-verify.
if [ ! -f /etc/openldap/tls/server.crt ]; then
  openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
    -keyout /etc/openldap/tls/server.key \
    -out /etc/openldap/tls/server.crt \
    -subj "/CN=ldap.example.org"
  chown ldap:ldap /etc/openldap/tls/server.*
fi

exec /usr/sbin/slapd -d 256 -u ldap -g ldap \
  -h "ldap://0.0.0.0:389 ldaps://0.0.0.0:636" \
  -f /etc/openldap/slapd.conf
