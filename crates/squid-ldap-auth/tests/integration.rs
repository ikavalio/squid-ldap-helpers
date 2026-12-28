//! Integration tests for basic_ldap_auth against a live LDAP server.
//! Skipped unless TEST_LDAP_URI is set; see scripts/itest.sh.

use std::process::{Child, Command, Stdio};

use squid_ldap_helpers::testing::{TestLdap, converse, converse_unordered};

fn spawn(server: &TestLdap, extra: &[&str]) -> Child {
    let args = [
        "-H",
        &server.uri,
        "-b",
        &server.base,
        "-z", // allow plaintext for the test server
        "-D",
        &server.admin_dn,
        "-w",
        &server.admin_password,
        "-f",
        "(uid=%u)",
    ];
    Command::new(env!("CARGO_BIN_EXE_basic_ldap_auth"))
        .args(args)
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn basic_ldap_auth")
}

#[test]
fn accepts_valid_rejects_invalid_credentials() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    let mut child = spawn(&server, &[]);
    converse(
        &mut child,
        &["jdoe goodpass", "jdoe wrong", "ghost goodpass"],
        &["OK", "ERR Invalid credentials", "ERR Invalid credentials"],
    );
}

#[test]
fn decodes_url_escaped_credentials() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    // %61 = 'a': proves the RFC 1738 unescape step runs before binding.
    let mut child = spawn(&server, &[]);
    converse(&mut child, &["jdoe goodp%61ss"], &["OK"]);
}

#[test]
fn works_in_non_persistent_mode() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    // Every request gets a fresh LDAP connection; the startup-validation
    // connection is closed immediately.
    let mut child = spawn(&server, &["--non-persistent"]);
    converse(
        &mut child,
        &["jdoe goodpass", "jdoe wrong"],
        &["OK", "ERR Invalid credentials"],
    );
}

#[test]
fn echoes_channel_ids_in_concurrency_mode() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    // --concurrency must match squid.conf's concurrency=N: the leading
    // channel ID is parsed off the request and echoed on the reply. Replies
    // may overtake each other, so they are matched as a set.
    let mut child = spawn(&server, &["--concurrency=2"]);
    converse_unordered(
        &mut child,
        &["1 jdoe goodpass", "2 jdoe wrong", "3 ghost goodpass"],
        &[
            "1 OK",
            "2 ERR Invalid credentials",
            "3 ERR Invalid credentials",
        ],
    );
}

#[test]
fn fails_over_to_the_next_server() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    // The dead URI must be skipped; the request is answered by the live one.
    let mut child = spawn(&server, &["-H", "ldap://127.0.0.1:1"]);
    converse(&mut child, &["jdoe goodpass"], &["OK"]);
}

#[test]
fn handles_a_request_flood() {
    let Some(server) = TestLdap::seeded_sync() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return;
    };
    // Far more requests in flight than the concurrency window: every one
    // must get exactly one reply with its own channel ID and verdict.
    let mut child = spawn(&server, &["--concurrency=4"]);
    let mut requests: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    for i in 0..200 {
        let (login, password, verdict) = if i % 2 == 0 {
            ("jdoe", "goodpass", "OK")
        } else {
            ("ghost", "wrong", "ERR Invalid credentials")
        };
        requests.push(format!("{i} {login} {password}"));
        expected.push(format!("{i} {verdict}"));
    }
    let requests: Vec<&str> = requests.iter().map(String::as_str).collect();
    let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
    converse_unordered(&mut child, &requests, &expected);
}
