//! Integration tests for ext_ldap_group_acl against a live LDAP server.
//! Skipped unless TEST_LDAP_URI is set; see scripts/itest.sh.

use std::process::{Child, Command, Stdio};

use squid_ldap_helpers::testing::{TestLdap, converse};

fn spawn(server: &TestLdap, extra: &[&str]) -> Child {
    let args = [
        "-H",
        &server.uri,
        "-b",
        &server.base,
        "-z",
        "-D",
        &server.admin_dn,
        "-w",
        &server.admin_password,
        "-f",
        "(&(cn=%g)(member=%u))",
        // Resolve the member DN first, as needed for AD-style member= filters.
        "-B",
        &server.base,
        "-F",
        "(uid=%s)",
    ];
    let stderr = if std::env::var("IT_DEBUG").is_ok() {
        Stdio::inherit()
    } else {
        Stdio::null()
    };
    let mut extra: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
    if std::env::var("IT_DEBUG").is_ok() {
        extra.push("-d".to_string());
    }
    Command::new(env!("CARGO_BIN_EXE_ext_ldap_group_acl"))
        .args(args)
        .args(extra)
        .env("RUST_LOG", "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
        .expect("spawn ext_ldap_group_acl")
}

#[test]
fn reports_group_membership() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    let mut child = spawn(&server, &[]);
    converse(
        &mut child,
        &["jdoe devs", "jdoe admins", "ghost devs"],
        &[
            "OK",
            "ERR Group membership not found",
            "ERR Group membership not found",
        ],
    );
}

#[test]
fn matches_login_without_a_user_filter() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    // Without -F, %u is the plain login (posixGroup memberUid style).
    let args = [
        "-H",
        &server.uri,
        "-b",
        &server.base,
        "-z",
        "-D",
        &server.admin_dn,
        "-w",
        &server.admin_password,
        "-f",
        "(&(cn=%g)(memberUid=%u))",
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_ext_ldap_group_acl"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ext_ldap_group_acl");
    converse(
        &mut child,
        &["jdoe ugrads", "ghost ugrads", "jdoe devs"],
        &[
            "OK",
            "ERR Group membership not found",
            "ERR Group membership not found",
        ],
    );
}

#[test]
fn accepts_query_extension_dn() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    let mut child = spawn(&server, &["-g"]);
    // One extension DN scopes both lookups: the -F user search and the
    // group search run under <extension>,<their bases>.
    converse(
        &mut child,
        &[
            "jdoe people-admins ou=people",
            "jdoe people-admins ou=groups",
        ],
        &["OK", "ERR Group membership not found"],
    );
}

#[test]
fn extension_dn_scopes_the_user_lookup() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    let mut child = spawn(&server, &["-g"]);
    // Without an extension, both lookups run under their bases; with one,
    // the -F user lookup is scoped too (native parity), so uid=jdoe —
    // which only exists under ou=people — is not found under ou=groups.
    converse(
        &mut child,
        &["jdoe devs", "jdoe devs ou=groups"],
        &["OK", "ERR Group membership not found"],
    );
}
