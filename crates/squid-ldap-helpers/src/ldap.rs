use std::time::Instant;

use ldap3::exop::WhoAmI;
use ldap3::{
    Ldap, LdapConnAsync, LdapConnSettings, LdapError, SearchEntry, SearchOptions, SearchResult,
    dn_escape,
};
use tokio::sync::Mutex as TokioMutex;

use crate::Result;
use crate::config::{LdapConfig, Transport};

/// Invalid credentials result code (RFC 4511 resultCode invalidCredentials).
const INVALID_CREDENTIALS: u32 = 49;

/// sizeLimitExceeded result code (RFC 4511).
const SIZE_LIMIT_EXCEEDED: u32 = 4;

/// A leased search connection: shared leases reference the persistent
/// connection and must not be unbound, owned leases (--non-persistent) are
/// unbound on release. Dropping the lease releases the connection, so
/// error paths and panics cannot leak it.
enum Conn {
    Shared(Ldap),
    Owned(Option<Ldap>),
}

impl Conn {
    fn get(&mut self) -> &mut Ldap {
        match self {
            Self::Shared(conn) => conn,
            Self::Owned(conn) => conn.as_mut().expect("taken only on drop"),
        }
    }

    /// Replace this lease's connection with a fresh one.
    async fn renew(&mut self, client: &LdapClient) -> Result<()> {
        let fresh = open_conn(&client.config, true).await?;
        match self {
            Self::Owned(stale) => {
                let mut old = stale.replace(fresh).expect("taken only on drop");
                let _ = old.unbind().await;
            }
            Self::Shared(_) => {
                let mut state = client.state.lock().await;
                let stale = std::mem::replace(&mut state.conn, fresh);
                *self = Self::Shared(state.conn.clone());
                state.last_used = Instant::now();
                drop(state);
                // Not unbound: other leases may hold clones with in-flight
                // operations; an unbind here would abort them.
                drop(stale);
            }
        }
        Ok(())
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let Self::Owned(ldap) = self else { return };
        let Some(mut ldap) = ldap.take() else { return };
        // Unbind from within the runtime if there is one; otherwise the
        // driver closes the socket when the handle drops anyway.
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    let _ = ldap.unbind().await;
                });
            }
            Err(_) => drop(ldap),
        };
    }
}

/// Connect to the first reachable server, binding with -D credentials.
async fn open_conn(config: &LdapConfig, bind: bool) -> Result<Ldap> {
    let mut last_err = None;
    for uri in &config.uris {
        match open_one(config, uri, bind).await {
            Ok(ldap) => return Ok(ldap),
            Err(e) => {
                if config.uris.len() > 1 {
                    tracing::warn!("connect to {uri} failed: {e}");
                }
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| crate::Error::Args("no LDAP servers configured".into())))
}

async fn open_one(config: &LdapConfig, uri: &str, bind: bool) -> Result<Ldap> {
    let mut settings = LdapConnSettings::new().set_starttls(config.wants_starttls(uri));
    if let Some(timeout) = config.connect_timeout {
        settings = settings.set_conn_timeout(timeout);
    }
    if config.tls_no_verify {
        settings = settings.set_no_tls_verify(true);
    }
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, uri).await?;
    ldap3::drive!(conn);
    if bind {
        let dn = config.bind_dn.as_deref().unwrap_or("");
        let pw = config.bind_password.as_deref().unwrap_or("");
        ldap.simple_bind(dn, pw).await?.success()?;
    }
    // Search options are attached per search in `search_opts`: ldap3's
    // handle clones (one per lease) carry no options, so anything set here
    // would only apply to the first search on this exact handle.
    Ok(ldap)
}

/// LDAP client for the helpers: a persistent, multiplexed search connection
/// (--non-persistent leases fresh ones) plus generic LDAP primitives. The
/// helpers' policies — which filter finds a user, how a password is
/// verified — live in the binaries, which pass plain arguments.
pub struct LdapClient {
    /// Kept for reconnects and per-search settings.
    config: LdapConfig,
    /// The persistent connection and its staleness stamp, guarded by one
    /// lock. Operations run on cloned handles outside the lock; the lock is
    /// held across a probe or renewal only while one is actually due, which
    /// also serializes a post-idle burst into a single probe.
    state: TokioMutex<ConnState>,
}

/// The persistent search connection; opened even in --non-persistent mode so
/// a broken configuration fails at startup (then immediately closed).
struct ConnState {
    conn: Ldap,
    last_used: Instant,
}

impl LdapClient {
    /// Concurrency is bounded by the caller's dispatcher (the number of
    /// requests in flight from squid), not here: every request runs at most
    /// one operation at a time, so the squid-side boundary is the LDAP-side
    /// boundary too.
    pub async fn connect(config: LdapConfig) -> Result<Self> {
        // Validate every URI's scheme up front (clear error before any
        // connection attempt) and warn for every plaintext one: failover
        // targets can have a different scheme than the primary.
        for uri in &config.uris {
            match config.transport_of(uri) {
                Ok(Transport::Plain) => tracing::warn!(
                    "connecting to {uri} without TLS; passwords are sent in cleartext \
                     (-z was given), prefer ldaps://"
                ),
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
        // An empty password with -D is an RFC 4513 unauthenticated
        // (anonymous) bind, not a credential-less error.
        if config.bind_dn.is_some()
            && config
                .bind_password
                .as_deref()
                .unwrap_or_default()
                .is_empty()
        {
            tracing::warn!("-D given with an empty password (-w); binding anonymously");
        }
        let mut conn = open_conn(&config, true).await?;
        if !config.persistent {
            // Non-persistent mode opens a fresh connection per request;
            // this one only proved the configuration works.
            let _ = conn.unbind().await;
        }
        tracing::debug!("connected to {}", config.uris[0]);
        Ok(Self {
            config,
            state: TokioMutex::new(ConnState {
                conn,
                last_used: Instant::now(),
            }),
        })
    }

    /// Search for DNs under `base` matching `filter`, renewing the
    /// connection and retrying once on broken connections; LDAP-level
    /// errors fail as-is.
    pub async fn search_dnames(&self, base: &str, filter: &str) -> Result<Vec<String>> {
        let mut conn = self.acquire().await?;
        match self.search_on(conn.get(), base, filter).await {
            Ok(dnames) => {
                self.note_used().await;
                return Ok(dnames);
            }
            Err(e) if e.conn_broken() => {
                tracing::warn!("search failed ({e}); reconnecting and retrying once");
                conn.renew(self).await?;
            }
            Err(e) => return Err(e),
        }
        let res = self.search_on(conn.get(), base, filter).await;
        self.note_used().await;
        res
    }

    /// Compare the value of `attr` on the entry `dn` with `value` (RFC 4511
    /// Compare operation, run on the search connection).
    pub async fn compare(&self, dn: &str, attr: &str, value: &str) -> Result<bool> {
        let mut conn = self.acquire().await?;
        let compared = conn.get().compare(dn, attr, value).await;
        self.note_used().await;
        Ok(compared.and_then(|r| r.equal())?)
    }

    /// Verify a password by binding as `dn` with it on a dedicated
    /// connection, so no connection is ever re-bound (native helpers' -O).
    pub async fn verify_password(&self, dn: &str, password: &str) -> Result<bool> {
        // An empty-password bind is anonymous in LDAP and always succeeds.
        if password.is_empty() {
            return Ok(false);
        }
        let mut ldap = open_conn(&self.config, false).await?;
        let bind = ldap.simple_bind(dn, password).await;
        let _ = ldap.unbind().await;
        match bind {
            Ok(res) => match res.success() {
                Ok(_) => Ok(true),
                Err(LdapError::LdapResult { result }) if result.rc == INVALID_CREDENTIALS => {
                    Ok(false)
                }
                Err(e) => Err(e.into()),
            },
            Err(e) => Err(e.into()),
        }
    }

    /// Lease a connection to search on. For the persistent connection this
    /// is also where the idle probe happens: the state lock serializes a
    /// post-idle burst into one probe, and any answer (even an LDAP-level
    /// error) proves the connection alive.
    async fn acquire(&self) -> Result<Conn> {
        if !self.config.persistent {
            return Ok(Conn::Owned(Some(open_conn(&self.config, true).await?)));
        }
        let mut state = self.state.lock().await;
        let idle = state.last_used.elapsed();
        if idle >= self.config.idle_probe_after
            && let Err(e) = state.conn.extended(WhoAmI).await
        {
            tracing::warn!(
                "connection idle for {}s, probe failed ({e}); reconnecting",
                idle.as_secs()
            );
            state.conn = open_conn(&self.config, true).await?;
        }
        state.last_used = Instant::now();
        Ok(Conn::Shared(state.conn.clone()))
    }

    /// Run one search on the given connection.
    async fn search_on(&self, conn: &mut Ldap, base: &str, filter: &str) -> Result<Vec<String>> {
        conn.with_search_options(self.search_opts());
        tracing::debug!(base, filter, "searching");
        let search = conn
            .search(base, self.config.scope, filter, vec!["dn"])
            .await?;
        let SearchResult(entries, res) = search;
        // With sizelimit 1 a filter matching more than one entry ends with
        // sizeLimitExceeded after the first entry, which is all any helper
        // consumes; accept it instead of failing the search.
        if res.rc != 0 && res.rc != SIZE_LIMIT_EXCEEDED {
            return Err(LdapError::from(res).into());
        }
        let dnames: Vec<String> = entries
            .into_iter()
            .map(|e| SearchEntry::construct(e).dn)
            .collect();
        tracing::debug!("search returned {} entries", dnames.len());
        Ok(dnames)
    }

    /// Record activity on the persistent connection, so a long operation
    /// does not make the next request look idle. Non-persistent mode never
    /// probes, so there is nothing to stamp.
    async fn note_used(&self) {
        if !self.config.persistent {
            return;
        }
        self.state.lock().await.last_used = Instant::now();
    }

    /// Search options for one search. A size limit of 1 covers every
    /// helper's consumption (first DN, or a non-empty result), capping
    /// server-side work when a filter matches a large subtree; a
    /// sizeLimitExceeded after that one entry is accepted as success. The
    /// deref default of Never matches RFC 4511 and the native helpers.
    fn search_opts(&self) -> SearchOptions {
        let mut opts = SearchOptions::new().sizelimit(1);
        if let Some(limit) = self.config.time_limit {
            // LDAP time limits are int32; clamp instead of wrapping huge -t.
            let secs = limit.as_secs().min(i32::MAX as u64) as i32;
            opts = opts.timelimit(secs);
        }
        if let Some(deref) = self.config.alias_deref {
            opts = opts.deref(deref);
        }
        opts
    }
}

/// Build a DN from a template attribute and login ("attr=login,base"), the
/// native helpers' `-u` fallback when no search filter is given. Helper
/// policies use this instead of the client searching for them.
pub fn dn_template(attr: &str, login: &str, base: &str) -> String {
    format!("{attr}={},{}", dn_escape(login), base)
}
