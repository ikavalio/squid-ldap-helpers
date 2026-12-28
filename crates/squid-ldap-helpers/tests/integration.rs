//! Integration tests for LdapClient against a live LDAP server: StartTLS,
//! password comparison, connection renewal and failover. Skipped unless
//! TEST_LDAP_URI is set; see scripts/itest.sh.

use std::sync::Arc;

use getopts::Options;

use squid_ldap_helpers::testing::TestLdap;
use squid_ldap_helpers::{
    LdapClient, LdapConfig, Result as LdapResult, add_common_options, common_args, dn_template,
};

async fn setup() -> Option<TestLdap> {
    let Some(server) = TestLdap::from_env() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return None;
    };
    server.seed().await.expect("seed LDAP server");
    Some(server)
}

fn option_table() -> Options {
    let mut opts = Options::new();
    add_common_options(&mut opts);
    opts
}

/// Build a client from native-style argv, as the binaries do.
async fn client(server: &TestLdap, extra: &[&str]) -> Arc<LdapClient> {
    let mut argv: Vec<String> = [
        "-H",
        &server.uri,
        "-b",
        &server.base,
        "-D",
        &server.admin_dn,
        "-w",
        &server.admin_password,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    argv.extend(extra.iter().map(|s| s.to_string()));
    let matches = option_table().parse(&argv).expect("parse helper arguments");
    let (config, _, _) = common_args(&matches).expect("valid helper arguments");
    Arc::new(LdapClient::connect(config).await.expect("connect"))
}

fn config(argv: &[&str]) -> LdapConfig {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let matches = option_table().parse(&argv).unwrap();
    common_args(&matches).unwrap().0
}

#[tokio::test]
async fn starttls_connection_searches_and_verifies_passwords() {
    let Some(server) = setup().await else { return };
    // No -z: StartTLS is required; --no-tls-verify accepts the container's
    // self-signed certificate.
    let client = client(&server, &["--no-tls-verify"]).await;
    let dn = search_dn(&client, &server, "jdoe").await.unwrap().unwrap();
    assert!(client.verify_password(&dn, "goodpass").await.unwrap());
    assert!(!client.verify_password(&dn, "wrong").await.unwrap());
}

#[tokio::test]
async fn compares_password_attribute_instead_of_binding() {
    let Some(server) = setup().await else { return };
    let client = client(&server, &["-z"]).await;
    let dn = search_dn(&client, &server, "jdoe").await.unwrap().unwrap();
    assert!(
        client
            .compare(&dn, "userPassword", "goodpass")
            .await
            .unwrap()
    );
    assert!(!client.compare(&dn, "userPassword", "wrong").await.unwrap());
}

#[tokio::test]
async fn dn_template_builds_the_native_fallback_dn() {
    let Some(server) = setup().await else { return };
    let client = client(&server, &["-z"]).await;
    let dn = dn_template("uid", "tdoe", &server.base);
    assert_eq!(dn, format!("uid=tdoe,{}", server.base));
    assert!(client.verify_password(&dn, "goodpass").await.unwrap());
}

#[tokio::test]
async fn oversized_matches_return_the_first_entry() {
    let Some(server) = setup().await else { return };
    let client = client(&server, &["-z"]).await;
    // Three seeded people match; the size limit of 1 delivers one entry
    // plus sizeLimitExceeded, which the client accepts instead of failing.
    let dnames = client
        .search_dnames(&server.base, "(objectClass=inetOrgPerson)")
        .await
        .unwrap();
    assert_eq!(dnames.len(), 1);
}

#[tokio::test]
async fn fails_over_to_the_next_server() {
    let Some(server) = setup().await else { return };
    let config = config(&[
        "-H",
        "ldap://127.0.0.1:1",
        "-H",
        &server.uri,
        "-b",
        &server.base,
        "-z",
    ]);
    let client = LdapClient::connect(config).await.unwrap();
    assert!(search_dn(&client, &server, "jdoe").await.unwrap().is_some());
}

async fn search_dn(
    client: &LdapClient,
    server: &TestLdap,
    login: &str,
) -> LdapResult<Option<String>> {
    Ok(client
        .search_dnames(&server.base, &format!("(uid={login})"))
        .await?
        .into_iter()
        .next())
}
