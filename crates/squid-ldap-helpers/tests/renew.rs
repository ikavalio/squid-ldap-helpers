//! Integration tests for persistent-connection renewal against a live LDAP
//! server: probe-driven renewal after an idle gap and the in-search retry
//! after a severed connection. A local TCP proxy sits between the client and
//! the server so tests can kill the client's connection on demand and count
//! reconnections. Skipped unless TEST_LDAP_URI is set; see scripts/itest.sh.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use getopts::Options;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use squid_ldap_helpers::testing::TestLdap;
use squid_ldap_helpers::{LdapClient, add_common_options, common_args};

async fn setup() -> Option<TestLdap> {
    let Some(server) = TestLdap::from_env() else {
        eprintln!("skipping integration test: TEST_LDAP_URI not set");
        return None;
    };
    server.seed().await.expect("seed LDAP server");
    Some(server)
}

/// Byte-level TCP proxy: forwards every accepted connection to `upstream`
/// unchanged. `sever` aborts the relaying tasks, which drops both halves of
/// each proxied connection; `connections` counts accepted client sockets.
struct Proxy {
    uri: String,
    sever: mpsc::Sender<()>,
    connections: Arc<AtomicUsize>,
}

impl Proxy {
    async fn spawn(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let addr = listener.local_addr().expect("proxy address");
        let connections = Arc::new(AtomicUsize::new(0));
        let (sever, mut kill) = mpsc::channel::<()>(1);
        let relays: Arc<tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let counts = connections.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = kill.recv() => {
                        for relay in relays.lock().await.drain(..) {
                            relay.abort();
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut client, _)) = accepted else { return };
                        counts.fetch_add(1, Ordering::SeqCst);
                        let Ok(mut upstream) = TcpStream::connect(upstream).await else {
                            continue;
                        };
                        let relay = tokio::spawn(async move {
                            let _ =
                                tokio::io::copy_bidirectional(&mut client, &mut upstream)
                                    .await;
                        });
                        relays.lock().await.push(relay);
                    }
                }
            }
        });
        Self {
            uri: format!("ldap://{addr}"),
            sever,
            connections,
        }
    }

    /// Drop the proxied connections; the client keeps its half until its
    /// next operation fails.
    async fn sever(&self) {
        self.sever.send(()).await.expect("sever proxy");
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

/// A persistent client through the proxy with a fast idle probe. The proxy
/// is plaintext, so no StartTLS anywhere on this path.
async fn proxied_client(server: &TestLdap, proxy: &Proxy) -> LdapClient {
    let argv: Vec<String> = [
        "-H",
        &proxy.uri,
        "-b",
        &server.base,
        "-z",
        "-D",
        &server.admin_dn,
        "-w",
        &server.admin_password,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut opts = Options::new();
    add_common_options(&mut opts);
    let matches = opts.parse(&argv).expect("parse helper arguments");
    let (mut config, _, _) = common_args(&matches).expect("valid helper arguments");
    config.idle_probe_after = Duration::from_millis(200);
    LdapClient::connect(config).await.expect("connect")
}

async fn search_jdoe(client: &LdapClient, server: &TestLdap) -> Option<String> {
    client
        .search_dnames(&server.base, "(uid=jdoe)")
        .await
        .expect("search")
        .into_iter()
        .next()
}

#[tokio::test]
async fn severed_connection_is_renewed_and_the_search_retried() {
    let Some(server) = setup().await else { return };
    let proxy = Proxy::spawn(server_addr(&server)).await;
    let client = proxied_client(&server, &proxy).await;

    assert!(search_jdoe(&client, &server).await.is_some());
    assert_eq!(proxy.connections(), 1, "one connection so far");

    proxy.sever().await;
    // The first search fails on the dead connection, the client renews
    // and retries once, transparently to the caller.
    assert!(search_jdoe(&client, &server).await.is_some());
    assert_eq!(proxy.connections(), 2, "renewed after severing");
}

#[tokio::test]
async fn idle_gap_probes_a_live_connection_without_renewing() {
    let Some(server) = setup().await else { return };
    let proxy = Proxy::spawn(server_addr(&server)).await;
    let client = proxied_client(&server, &proxy).await;

    assert!(search_jdoe(&client, &server).await.is_some());
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(search_jdoe(&client, &server).await.is_some());
    assert_eq!(proxy.connections(), 1, "WhoAmI probe succeeded in place");
}

#[tokio::test]
async fn idle_gap_probes_a_dead_connection_and_renews() {
    let Some(server) = setup().await else { return };
    let proxy = Proxy::spawn(server_addr(&server)).await;
    let client = proxied_client(&server, &proxy).await;

    assert!(search_jdoe(&client, &server).await.is_some());
    proxy.sever().await;
    // Idle past the probe interval: the WhoAmI probe fails, the renewal
    // happens before the search itself is attempted.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(search_jdoe(&client, &server).await.is_some());
    assert_eq!(proxy.connections(), 2, "probe-driven renewal");
}

/// The host:port behind the server URI, for the proxy's upstream.
fn server_addr(server: &TestLdap) -> SocketAddr {
    server
        .uri
        .split_once("://")
        .expect("scheme")
        .1
        .parse()
        .expect("host:port address")
}
