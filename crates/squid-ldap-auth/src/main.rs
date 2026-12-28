use std::sync::Arc;

use getopts::Options;
use ldap3::ldap_escape;

use squid_ldap_helpers::squid::{
    Reply, Request, run_fallible, split_payload, unescape_rfc1738, valid_username,
};
use squid_ldap_helpers::{LdapClient, add_common_options, common_args, dn_template, substitute};

/// How a login resolves to an entry DN.
#[derive(Debug, Clone)]
enum DnResolution {
    /// -f: search filter locating the user DN, %s/%u = login.
    Filter(String),
    /// -u: DN template attribute, resolved as "attr=login,base".
    Template(String),
}

/// basic_ldap_auth-only options.
#[derive(Debug, Clone)]
struct AuthOptions {
    resolution: DnResolution,
    /// -U: verify by comparing this password attribute instead of binding.
    passwd_attr: Option<String>,
}

/// Everything a request handler needs; shared across tasks behind an Arc.
struct AuthApp {
    client: Arc<LdapClient>,
    base: String,
    opts: AuthOptions,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = Options::new();
    add_common_options(&mut opts);
    opts.optopt("f", "filter", "search filter, %s/%u = login", "filter");
    opts.optopt(
        "u",
        "userattr",
        "DN template attribute used when no -f filter is given",
        "attr",
    );
    opts.optopt(
        "U",
        "passwdattr",
        "verify by comparing this password attribute instead of binding",
        "attr",
    );
    let matches = match opts.parse(&argv) {
        Ok(m) => m,
        Err(f) => return Err(anyhow::anyhow!(f.to_string())),
    };
    if matches.opt_present("help") {
        print!("{}", opts.usage("usage: basic_ldap_auth [options]"));
        return Ok(());
    }
    let (config, runner, base) = common_args(&matches)?;
    let opts = AuthOptions {
        resolution: match (matches.opt_str("f"), matches.opt_str("u")) {
            (Some(filter), _) => DnResolution::Filter(filter),
            (None, Some(attr)) => DnResolution::Template(attr),
            (None, None) => {
                anyhow::bail!("either -f filter or -u userattr is required (see --help)")
            }
        },
        passwd_attr: matches.opt_str("U"),
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(if runner.debug {
            tracing::Level::DEBUG
        } else {
            tracing::Level::INFO
        })
        .init();
    let app = Arc::new(AuthApp {
        client: Arc::new(LdapClient::connect(config).await?),
        base,
        opts,
    });

    run_fallible(
        runner.concurrency as usize,
        move |req: Request| {
            let app = app.clone();
            async move {
                let (user, password) = match split_payload(&req.payload) {
                    Some(parts) => parts,
                    None => return Ok(Reply::Err(Some("Invalid request".into()))),
                };
                let (user, password) = (unescape_rfc1738(user), unescape_rfc1738(password));
                if !valid_username(&user) {
                    return Ok(Reply::Err(Some("Invalid username".into())));
                }
                // An empty-password bind is anonymous in LDAP and always
                // succeeds; reject before any password check runs.
                if password.is_empty() {
                    return Ok(Reply::Err(Some("Invalid credentials".into())));
                }
                let Some(dn) = search_user_dn(&app, &user).await? else {
                    tracing::debug!("no entry found for {user}");
                    return Ok(Reply::Err(Some("Invalid credentials".into())));
                };
                let ok = match &app.opts.passwd_attr {
                    Some(attr) => app.client.compare(&dn, attr, &password).await?,
                    None => app.client.verify_password(&dn, &password).await?,
                };
                Ok(if ok {
                    Reply::Ok
                } else {
                    Reply::Err(Some("Invalid credentials".into()))
                })
            }
        },
        |e: &anyhow::Error| Reply::Broken(e.to_string()),
    )
    .await?;
    Ok(())
}

/// Resolve a user's DN: by -f filter search when given, otherwise as the DN
/// template "userattr=login,base" (-u). Returns None when the filter matched
/// no entry.
async fn search_user_dn(
    app: &AuthApp,
    username: &str,
) -> squid_ldap_helpers::Result<Option<String>> {
    match &app.opts.resolution {
        DnResolution::Filter(filter) => {
            let filter = expand_login_filter(filter, username);
            Ok(app
                .client
                .search_dnames(&app.base, &filter)
                .await?
                .into_iter()
                .next())
        }
        DnResolution::Template(attr) => Ok(Some(dn_template(attr, username, &app.base))),
    }
}

/// Substitute %s and %u with the (escaped) login.
fn expand_login_filter(template: &str, login: &str) -> String {
    let login = ldap_escape(login);
    substitute(template, &[('u', &login), ('s', &login)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_expansion_follows_native_placeholders() {
        assert_eq!(
            expand_login_filter("(uid=%u)(cn=%s)", "a*b(c)\\"),
            "(uid=a\\2ab\\28c\\29\\5c)(cn=a\\2ab\\28c\\29\\5c)"
        );
    }

    #[test]
    fn substituted_values_are_not_rescanned() {
        // A login containing placeholder-like text must survive intact.
        assert_eq!(expand_login_filter("(uid=%s)", "j%s"), "(uid=j%s)");
        assert_eq!(expand_login_filter("(uid=%u)", "a%ub"), "(uid=a%ub)");
        // Unknown escapes and a lone % pass through.
        assert_eq!(expand_login_filter("(uid=%q)(x=%)", "a"), "(uid=%q)(x=%)");
    }

    #[test]
    fn dn_template_escapes_the_login() {
        // RFC 4514 escaping: comma is special in a DN, asterisk is not.
        assert_eq!(dn_template("uid", "j*,doe", "dc=x"), "uid=j*\\2cdoe,dc=x");
    }
}
