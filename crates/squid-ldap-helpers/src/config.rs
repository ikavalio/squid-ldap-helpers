use std::ffi::OsStr;
use std::time::Duration;

use getopts::Options;
use ldap3::{DerefAliases, Scope};

use crate::error::{Error, Result};

/// Transport selected by the URI scheme.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Transport {
    /// ldaps://: TLS from the first byte on the wire.
    Tls,
    /// ldap://: StartTLS upgrade required right after connecting.
    StartTls,
    /// ldap:// with -z: plaintext, no upgrade.
    Plain,
    /// ldapi://: unix domain socket.
    Ipc,
}

/// Probe the persistent connection with WhoAmI after this much idle time.
pub const IDLE_PROBE_AFTER: Duration = Duration::from_secs(30);

/// How to reach the directory and run searches against it; shared by every
/// helper. `LdapClient` holds this so it can re-open broken connections.
#[derive(Debug, Clone)]
pub struct LdapConfig {
    /// Server URIs: the first is primary, the rest are failover targets
    /// (repeated -H, legacy -h, or positional arguments).
    pub uris: Vec<String>,
    pub bind_dn: Option<String>,
    pub bind_password: Option<String>,
    pub start_tls: bool,
    /// Reuse one search connection across requests (the native helpers' -P).
    pub persistent: bool,
    /// -s: search scope.
    pub scope: Scope,
    /// -c: connect timeout in seconds.
    pub connect_timeout: Option<Duration>,
    /// -t: search time limit in seconds.
    pub time_limit: Option<Duration>,
    /// -a: alias dereferencing policy.
    pub alias_deref: Option<DerefAliases>,
    /// -R: do not follow referrals (accepted; the LDAP library's policy applies).
    pub no_referrals: bool,
    /// Skip TLS certificate verification (self-signed servers).
    pub tls_no_verify: bool,
    /// Idle time before the persistent connection is probed with WhoAmI.
    /// Not exposed on the CLI; tests shrink it to exercise the probe path.
    pub idle_probe_after: Duration,
}

/// The squid wire protocol and request pacing; shared by every helper.
/// Request concurrency is bounded by --concurrency alone: it is the exterior
/// boundary (requests in flight from squid) and therefore also the LDAP-side
/// one.
#[derive(Debug, Clone)]
pub struct RunnerArgs {
    /// squid protocol channel ID count (--concurrency= in squid.conf). 0 disables.
    pub concurrency: u32,
    /// -d: debug logging.
    pub debug: bool,
}

impl LdapConfig {
    /// Transport selected by the primary URI's scheme.
    pub fn transport(&self) -> Result<Transport> {
        self.transport_of(&self.uris[0])
    }

    /// Transport selected by a URI's scheme. Errors on schemes ldap3 would
    /// reject, so misconfiguration surfaces before connecting.
    pub fn transport_of(&self, uri: &str) -> Result<Transport> {
        match scheme_of(uri) {
            s if s.eq_ignore_ascii_case("ldaps") => Ok(Transport::Tls),
            s if s.eq_ignore_ascii_case("ldapi") => Ok(Transport::Ipc),
            s if s.eq_ignore_ascii_case("ldap") => Ok(if self.start_tls {
                Transport::StartTls
            } else {
                Transport::Plain
            }),
            _ => Err(Error::Args(format!(
                "unknown URI scheme in {uri} (expected ldap://, ldaps:// or ldapi://)"
            ))),
        }
    }

    /// StartTLS is required on ldap:// URIs; never for ldaps:// or ldapi://,
    /// which select their transport by scheme.
    pub fn wants_starttls(&self, uri: &str) -> bool {
        self.start_tls && scheme_of(uri).eq_ignore_ascii_case("ldap")
    }
}

/// Register the CLI options shared by every helper, modelled after squid's
/// native LDAP helpers so existing squid.conf helper arguments mostly carry
/// over. Helper-specific options (like -f) are added by each binary.
pub fn add_common_options(opts: &mut Options) {
    opts.optmulti(
        "H",
        "uri",
        "LDAP server URI: ldaps:// (default when scheme is omitted), \
         ldap:// with required StartTLS, ldapi:// for a unix socket. \
         Repeat for failover",
        "uri",
    );
    opts.optmulti(
        "h",
        "host",
        "LDAP server host[:port] (legacy, ldap:// semantics); \
         repeat or pass positionally for failover",
        "server",
    );
    opts.optopt("p", "port", "port for -h/positional servers", "port");
    opts.optopt("b", "base", "search base DN", "dn");
    opts.optopt("D", "bind-dn", "DN to bind as before searching", "dn");
    opts.optopt("w", "password", "password for -D", "password");
    opts.optopt(
        "W",
        "secret-file",
        "read the -D password from this file",
        "file",
    );
    opts.optopt(
        "s",
        "scope",
        "search scope: base, one or sub (default: sub)",
        "scope",
    );
    opts.optopt("c", "", "connect timeout in seconds", "seconds");
    opts.optopt("t", "time-limit", "search time limit in seconds", "seconds");
    opts.optopt(
        "a",
        "aliases",
        "alias dereferencing: never, always, search or find (default: never)",
        "mode",
    );
    opts.optflag("R", "", "do not follow referrals");
    opts.optflag("d", "debug", "enable debug logging");
    opts.optopt(
        "v",
        "",
        "LDAP protocol version, only 3 is supported",
        "version",
    );
    opts.optflag(
        "Z",
        "",
        "(StartTLS is required by default; kept for compatibility)",
    );
    opts.optflag("z", "", "allow plaintext ldap:// (no StartTLS)");
    opts.optflag(
        "P",
        "",
        "(the search connection is persistent by default; kept for compatibility)",
    );
    opts.optflag(
        "",
        "non-persistent",
        "open a fresh LDAP connection per request instead of reusing one",
    );
    opts.optopt(
        "",
        "concurrency",
        "squid protocol channel ID count (concurrency= in squid.conf)",
        "N",
    );
    opts.optflag(
        "",
        "no-tls-verify",
        "skip TLS certificate verification (for self-signed servers)",
    );
    opts.optflag("", "help", "show this help");
}

/// Extract the options shared by every helper: the LDAP settings, the squid
/// runner settings, and the -b base DN. Helper-specific options are read by
/// the binaries from the same matches.
pub fn common_args(matches: &getopts::Matches) -> Result<(LdapConfig, RunnerArgs, String)> {
    let mut config = LdapConfig {
        uris: collect_uris(matches)?,
        bind_dn: matches.opt_str("D"),
        bind_password: matches.opt_str("w"),
        start_tls: !matches.opt_present("z"),
        persistent: !matches.opt_present("non-persistent"),
        scope: match matches.opt_str("s").as_deref() {
            None => Scope::Subtree,
            Some("base") => Scope::Base,
            Some("one") => Scope::OneLevel,
            Some("sub") => Scope::Subtree,
            Some(s) => return Err(Error::Args(format!("unknown search scope '{s}'"))),
        },
        // Native -c 0 means "no connect timeout"; a zero Duration would arm
        // tokio's timeout for immediate expiry.
        connect_timeout: seconds(matches.opt_str("c"), "-c")?.filter(|d| !d.is_zero()),
        time_limit: seconds(matches.opt_str("t"), "-t")?,
        alias_deref: match matches.opt_str("a").as_deref() {
            None => None,
            Some("never") => Some(DerefAliases::Never),
            Some("always") => Some(DerefAliases::Always),
            Some("search") => Some(DerefAliases::Searching),
            Some("find") => Some(DerefAliases::Finding),
            Some(mode) => return Err(Error::Args(format!("unknown alias mode '{mode}'"))),
        },
        no_referrals: matches.opt_present("R"),
        tls_no_verify: matches.opt_present("no-tls-verify"),
        idle_probe_after: IDLE_PROBE_AFTER,
    };
    let runner = RunnerArgs {
        concurrency: matches
            .opt_str("concurrency")
            .map(|v| v.parse())
            .transpose()
            .map_err(|_| Error::Args("invalid --concurrency value".into()))?
            .unwrap_or(0),
        debug: matches.opt_present("d"),
    };
    let base = matches.opt_str("b").unwrap_or_default();
    // native -W: read the bind password from a file, one line.
    if let Some(path) = matches.opt_str("W") {
        config.bind_password = Some(
            std::fs::read_to_string(OsStr::new(&path))
                .map_err(|e| Error::Args(format!("-W {path}: {e}")))?
                .lines()
                .next()
                .unwrap_or_default()
                .trim_end_matches('\r')
                .to_string(),
        );
    }
    if config.uris.is_empty() {
        return Err(Error::Args("missing -H uri".into()));
    }
    if base.is_empty() {
        return Err(Error::Args("missing -b base".into()));
    }
    if matches.opt_str("v").is_some_and(|v| v != "3") {
        return Err(Error::Args(
            "only LDAP protocol version 3 is supported".into(),
        ));
    }
    Ok((config, runner, base))
}

/// One-pass placeholder substitution: a `%` followed by a key from the table
/// is replaced by its value; a lone `%` or unknown escape passes through.
/// Substituted values are never rescanned, so logins/DNs containing
/// placeholder-like text stay intact.
pub fn substitute(template: &str, table: &[(char, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let replacement = chars
            .peek()
            .copied()
            .and_then(|next| table.iter().find(|(key, _)| *key == next))
            .map(|(_, value)| *value);
        if let Some(value) = replacement {
            chars.next();
            out.push_str(value);
        } else {
            out.push('%');
        }
    }
    out
}

fn scheme_of(uri: &str) -> &str {
    uri.split("://").next().unwrap_or_default()
}

fn seconds(value: Option<String>, flag: &str) -> Result<Option<Duration>> {
    value
        .map(|v| {
            v.parse::<u64>()
                .map(Duration::from_secs)
                .map_err(|_| Error::Args(format!("invalid {flag} value")))
        })
        .transpose()
}

/// Build the server URI list: repeated -H (secure default scheme), legacy
/// -h and positional servers (native ldap:// semantics, with -p applied).
fn collect_uris(matches: &getopts::Matches) -> Result<Vec<String>> {
    let port = matches.opt_str("p");
    if port
        .as_ref()
        .is_some_and(|port| port.parse::<u16>().is_err())
    {
        return Err(Error::Args("invalid -p port".into()));
    }
    let mut uris: Vec<String> = matches
        .opt_strs("H")
        .iter()
        .map(|u| default_scheme(u, "ldaps"))
        .collect();
    let mut legacy = matches.opt_strs("h");
    legacy.extend(matches.free.iter().cloned());
    for host in legacy {
        let mut uri = default_scheme(&host, "ldap");
        if let Some(port) = &port
            && !host_has_port(&uri)
        {
            uri = format!("{uri}:{port}");
        }
        uris.push(uri);
    }
    Ok(uris)
}

fn default_scheme(uri: &str, scheme: &str) -> String {
    if uri.contains("://") {
        uri.to_string()
    } else {
        format!("{scheme}://{uri}")
    }
}

fn host_has_port(uri: &str) -> bool {
    uri.split_once("://")
        .is_some_and(|(_, host)| host.contains(':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    /// Parse only the common options, the way a binary without helper
    /// specific flags would.
    fn parse(args: &[&str]) -> (LdapConfig, RunnerArgs, String) {
        let mut opts = Options::new();
        add_common_options(&mut opts);
        let matches = opts.parse(argv(args)).unwrap();
        common_args(&matches).unwrap()
    }

    fn parse_config(args: &[&str]) -> LdapConfig {
        parse(args).0
    }

    #[test]
    fn parses_common_flags() {
        let (config, runner, base) = parse(&[
            "-H",
            "ldaps://dc.example.com",
            "-b",
            "dc=example,dc=com",
            "-D",
            "cn=proxy,dc=example,dc=com",
            "-w",
            "secret",
            "-s",
            "one",
            "-c",
            "5",
            "-t",
            "10",
            "-a",
            "always",
            "-R",
            "-d",
            "-v",
            "3",
            "--concurrency",
            "4",
        ]);
        assert_eq!(config.uris, ["ldaps://dc.example.com"]);
        assert_eq!(
            config.bind_dn.as_deref(),
            Some("cn=proxy,dc=example,dc=com")
        );
        assert_eq!(config.bind_password.as_deref(), Some("secret"));
        assert_eq!(config.scope, Scope::OneLevel);
        assert_eq!(config.connect_timeout, Some(Duration::from_secs(5)));
        assert_eq!(config.time_limit, Some(Duration::from_secs(10)));
        assert_eq!(config.alias_deref, Some(DerefAliases::Always));
        assert!(config.no_referrals);
        assert_eq!(base, "dc=example,dc=com");
        assert!(runner.debug);
        assert_eq!(runner.concurrency, 4);
        assert!(config.persistent);
    }

    #[test]
    fn defaults() {
        let (config, runner, base) = parse(&["-H", "ldap://dc", "-b", "dc=x"]);
        assert_eq!(base, "dc=x");
        assert_eq!(runner.concurrency, 0);
        assert_eq!(config.scope, Scope::Subtree);
        assert!(config.start_tls);
        assert!(config.connect_timeout.is_none());
        assert!(config.bind_dn.is_none());
    }

    #[test]
    fn getopts_semantics() {
        // Clustered short flags, as getopt users write them.
        let (config, _, _) = parse(&["-zH", "ldap://dc", "-b", "dc=x"]);
        assert!(!config.start_tls);
        assert_eq!(config.uris, ["ldap://dc"]);
        // Long option with =.
        let (_, _, base) = parse(&["-H", "ldap://dc", "--base=dc=x"]);
        assert_eq!(base, "dc=x");
        // -z disables StartTLS; -Z and -P are accepted no-ops.
        let (config, _, _) = parse(&["-H", "ldap://dc", "-b", "dc=x", "-z", "-Z", "-P"]);
        assert!(!config.start_tls);
        assert!(config.persistent);
        // --non-persistent disables persistence.
        let (config, _, _) = parse(&["-H", "ldap://dc", "-b", "dc=x", "--non-persistent"]);
        assert!(!config.persistent);
    }

    #[test]
    fn rejects_unknown_flags_and_missing_required() {
        let mut opts = Options::new();
        add_common_options(&mut opts);
        let p = |args: &[&str]| {
            opts.parse(argv(args))
                .map_err(|f| Error::Args(f.to_string()))
                .and_then(|m| common_args(&m))
        };
        assert!(p(&["-H", "ldap://dc", "-b", "dc=x", "--bogus"]).is_err());
        assert!(p(&["-H", "ldap://dc"]).is_err());
        assert!(p(&["-b", "dc=x"]).is_err());
        assert!(p(&["-H", "ldap://dc", "-b", "dc=x", "-v", "2"]).is_err());
        assert!(p(&["-H", "ldap://dc", "-b", "dc=x", "-v", "1"]).is_err());
        assert!(p(&["-H", "ldap://dc", "-b", "dc=x", "-a", "bogus"]).is_err());
    }

    #[test]
    fn help_is_a_flag_not_an_error() {
        // --help is an optflag, so parsing succeeds; the binary prints usage
        // before calling common_args.
        let mut opts = Options::new();
        add_common_options(&mut opts);
        assert!(opts.parse(argv(&["--help"])).is_ok());
    }

    #[test]
    fn substituted_values_are_not_rescanned() {
        // A login containing placeholder-like text must survive intact.
        assert_eq!(substitute("(uid=%s)", &[('s', "j%s")]), "(uid=j%s)");
        assert_eq!(
            substitute("(cn=%g)(x=%q)(y=%)", &[('g', "grp%u")]),
            "(cn=grp%u)(x=%q)(y=%)"
        );
    }

    #[test]
    fn zero_connect_timeout_means_unlimited() {
        // Native -c 0 semantics: no connect timeout, not an immediate one.
        let (config, _, _) = parse(&["-H", "ldap://dc", "-b", "dc=x", "-c", "0"]);
        assert!(config.connect_timeout.is_none());
    }

    #[test]
    fn server_list_and_legacy_hosts() {
        let (config, _, _) = parse(&[
            "-H",
            "ldaps://a",
            "-H",
            "ldaps://b",
            "-h",
            "c",
            "-p",
            "1389",
            "d",
            "-b",
            "dc=x",
        ]);
        assert_eq!(
            config.uris,
            ["ldaps://a", "ldaps://b", "ldap://c:1389", "ldap://d:1389"]
        );
        assert_eq!(config.transport().unwrap(), Transport::Tls);
        // Port is not appended when the host already carries one.
        let (config, _, _) = parse(&["-h", "c:1636", "-p", "1389", "-b", "dc=x"]);
        assert_eq!(config.uris, ["ldap://c:1636"]);
    }

    #[test]
    fn schemeless_uris_follow_flag_semantics() {
        assert_eq!(
            parse_config(&["-H", "dc1", "-b", "dc=x"]).uris[0],
            "ldaps://dc1"
        );
        assert_eq!(
            parse_config(&["-h", "dc1", "-b", "dc=x"]).uris[0],
            "ldap://dc1"
        );
    }

    #[test]
    fn transport_follows_scheme_and_flags() {
        assert_eq!(
            parse_config(&["-H", "ldaps://dc", "-b", "dc=x"])
                .transport()
                .unwrap(),
            Transport::Tls
        );
        assert_eq!(
            parse_config(&["-H", "ldap://dc", "-b", "dc=x"])
                .transport()
                .unwrap(),
            Transport::StartTls
        );
        assert_eq!(
            parse_config(&["-H", "ldap://dc", "-b", "dc=x", "-z"])
                .transport()
                .unwrap(),
            Transport::Plain
        );
        assert_eq!(
            parse_config(&["-H", "ldapi://%2Fvar%2Frun", "-b", "dc=x"])
                .transport()
                .unwrap(),
            Transport::Ipc
        );
        assert!(
            parse_config(&["-H", "ftp://dc", "-b", "dc=x"])
                .transport()
                .is_err()
        );
        // Transport is resolved per URI for failover targets.
        let config = parse_config(&["-H", "ldaps://a", "-h", "b", "-b", "dc=x"]);
        assert_eq!(
            config.transport_of("ldap://b").unwrap(),
            Transport::StartTls
        );
    }
}
