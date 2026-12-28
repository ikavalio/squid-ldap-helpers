//! Seed and skip helpers for integration tests against a live LDAP server.
//!
//! Tests read the server from the environment and skip when it is not
//! configured; scripts/itest.sh boots an OpenLDAP container and sets it.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::process::Child;
use std::time::{Duration, Instant};

use ldap3::{Ldap, LdapConnAsync, LdapError};

use crate::Result;

/// entryAlreadyExists result code (RFC 4511).
const ENTRY_EXISTS: u32 = 68;

pub struct TestLdap {
    pub uri: String,
    pub base: String,
    pub admin_dn: String,
    pub admin_password: String,
}

impl TestLdap {
    /// Read the server from the environment; None means "skip the test".
    pub fn from_env() -> Option<Self> {
        let uri = std::env::var("TEST_LDAP_URI").ok()?;
        Some(Self {
            uri,
            base: std::env::var("TEST_LDAP_BASE").unwrap_or_else(|_| "dc=example,dc=org".into()),
            admin_dn: std::env::var("TEST_LDAP_ADMIN_DN")
                .unwrap_or_else(|_| "cn=admin,dc=example,dc=org".into()),
            admin_password: std::env::var("TEST_LDAP_ADMIN_PW")
                .unwrap_or_else(|_| "adminpassword".into()),
        })
    }

    /// `from_env` plus seeding, for synchronous (process-based) tests.
    pub fn seeded_sync() -> Option<Self> {
        let server = Self::from_env()?;
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(server.seed())
            .expect("seed LDAP server");
        Some(server)
    }

    /// Connect and bind as admin, retrying while the server warms up.
    pub async fn connect_admin(&self) -> Result<Ldap> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.open().await {
                Ok(ldap) => return Ok(ldap),
                Err(e) if Instant::now() < deadline => {
                    eprintln!("waiting for LDAP server: {e}");
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn open(&self) -> Result<Ldap> {
        let (conn, mut ldap) = LdapConnAsync::new(&self.uri).await?;
        ldap3::drive!(conn);
        ldap.simple_bind(&self.admin_dn, &self.admin_password)
            .await?
            .success()?;
        Ok(ldap)
    }

    /// Populate the fixture tree, tolerating pre-existing entries.
    pub async fn seed(&self) -> Result<()> {
        let mut ldap = self.connect_admin().await?;
        let base = &self.base;
        // The suffix entry itself must exist before anything below it.
        let dc = base
            .split(',')
            .next()
            .and_then(|rdn| rdn.strip_prefix("dc="))
            .unwrap_or("example");
        // One LDAP entry: DN plus its attributes.
        type Entry = (String, Vec<(String, HashSet<String>)>);
        let entries: Vec<Entry> = vec![
            (
                base.clone(),
                vec![
                    ("objectClass", vec!["top", "dcObject", "organization"]),
                    ("o", vec!["Example"]),
                    ("dc", vec![dc]),
                ],
            ),
            (
                format!("ou=people,{base}"),
                vec![
                    ("objectClass", vec!["organizationalUnit"]),
                    ("ou", vec!["people"]),
                ],
            ),
            (
                format!("ou=groups,{base}"),
                vec![
                    ("objectClass", vec!["organizationalUnit"]),
                    ("ou", vec!["groups"]),
                ],
            ),
            (
                format!("uid=jdoe,ou=people,{base}"),
                vec![
                    ("objectClass", vec!["inetOrgPerson"]),
                    ("uid", vec!["jdoe"]),
                    ("cn", vec!["John Doe"]),
                    ("sn", vec!["Doe"]),
                    ("userPassword", vec!["goodpass"]),
                ],
            ),
            (
                format!("uid=ssmith,ou=people,{base}"),
                vec![
                    ("objectClass", vec!["inetOrgPerson"]),
                    ("uid", vec!["ssmith"]),
                    ("cn", vec!["Sam Smith"]),
                    ("sn", vec!["Smith"]),
                    ("userPassword", vec!["s3cret"]),
                ],
            ),
            (
                // Lives directly under the base for -u DN template tests.
                format!("uid=tdoe,{base}"),
                vec![
                    ("objectClass", vec!["inetOrgPerson"]),
                    ("uid", vec!["tdoe"]),
                    ("cn", vec!["T Doe"]),
                    ("sn", vec!["Doe"]),
                    ("userPassword", vec!["goodpass"]),
                ],
            ),
            (
                format!("cn=devs,ou=groups,{base}"),
                vec![
                    ("objectClass", vec!["groupOfNames"]),
                    ("cn", vec!["devs"]),
                    (
                        "member",
                        vec![format!("uid=jdoe,ou=people,{base}").as_str()],
                    ),
                ],
            ),
            (
                format!("cn=admins,ou=groups,{base}"),
                vec![
                    ("objectClass", vec!["groupOfNames"]),
                    ("cn", vec!["admins"]),
                    (
                        "member",
                        vec![format!("uid=ssmith,ou=people,{base}").as_str()],
                    ),
                ],
            ),
            (
                format!("cn=people-admins,ou=people,{base}"),
                vec![
                    ("objectClass", vec!["groupOfNames"]),
                    ("cn", vec!["people-admins"]),
                    (
                        "member",
                        vec![format!("uid=jdoe,ou=people,{base}").as_str()],
                    ),
                ],
            ),
            (
                // posixGroup with login-valued memberUid entries, for the
                // no--F group filter where %u is the plain login.
                format!("cn=ugrads,ou=groups,{base}"),
                vec![
                    ("objectClass", vec!["posixGroup"]),
                    ("cn", vec!["ugrads"]),
                    ("gidNumber", vec!["1000"]),
                    ("memberUid", vec!["jdoe", "ssmith"]),
                ],
            ),
        ]
        .into_iter()
        .map(|(dn, attrs)| {
            (
                dn,
                attrs
                    .into_iter()
                    .map(|(k, vs)| {
                        (
                            k.to_string(),
                            vs.iter().map(|v| v.to_string()).collect::<HashSet<_>>(),
                        )
                    })
                    .collect(),
            )
        })
        .collect();
        for (dn, attrs) in entries {
            if let Err(e) = ldap.add(&dn, attrs).await
                && !matches!(&e, LdapError::LdapResult { result } if result.rc == ENTRY_EXISTS)
            {
                return Err(e.into());
            }
        }
        ldap.unbind().await?;
        Ok(())
    }
}

/// Drive a spawned helper process: write the requests, assert the replies,
/// then close stdin and wait for exit. `in_order` selects between reading
/// replies in request order and matching them as a set (replies may overtake
/// when channel IDs are in use).
fn drive(child: &mut Child, requests: &[&str], expected: &[&str], in_order: bool) {
    let mut stdin = child.stdin.take().unwrap();
    for request in requests {
        writeln!(stdin, "{request}").unwrap();
    }
    stdin.flush().unwrap();
    let mut replies = BufReader::new(child.stdout.take().unwrap());
    if in_order {
        for want in expected {
            let mut line = String::new();
            replies.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), *want);
        }
    } else {
        let mut got: Vec<String> = Vec::with_capacity(expected.len());
        for _ in expected {
            let mut line = String::new();
            replies.read_line(&mut line).unwrap();
            got.push(line.trim().to_string());
        }
        got.sort();
        let mut want: Vec<&str> = expected.to_vec();
        want.sort();
        assert_eq!(got, want);
    }
    drop(stdin);
    child.wait().unwrap();
}

/// Drive a spawned helper process: write the requests, assert the replies in
/// order, then close stdin and wait for exit.
pub fn converse(child: &mut Child, requests: &[&str], expected: &[&str]) {
    drive(child, requests, expected, true);
}

/// Same as [`converse`], but replies may arrive in any order: with channel
/// IDs squid matches them by ID, and the helper writes replies as they
/// complete rather than in request order.
pub fn converse_unordered(child: &mut Child, requests: &[&str], expected: &[&str]) {
    drive(child, requests, expected, false);
}
