use std::sync::Arc;

use getopts::Options;
use ldap3::ldap_escape;

use squid_ldap_helpers::squid::{
    Reply, Request, run_fallible, split3, unescape_rfc1738, valid_username,
};
use squid_ldap_helpers::{LdapClient, add_common_options, common_args, substitute};

/// ext_ldap_group_acl-only options.
#[derive(Debug, Clone)]
struct AclOptions {
    /// -f: group filter; %u = member DN (or login), %v/%g/%a = group.
    filter: String,
    /// -B: base DN for the -F user lookup (defaults to -b).
    user_base: Option<String>,
    /// -F: user filter (%s = login) resolving the member DN for %u.
    user_filter: Option<String>,
    /// -S: strip the NT domain ("DOMAIN\\user") from logins.
    strip_nt_domain: bool,
    /// -K: strip the Kerberos realm ("user@REALM") from logins.
    strip_kerberos_realm: bool,
    /// -g: the query carries a per-request base DN extension.
    extension_dn: bool,
}

/// Everything a request handler needs; shared across tasks behind an Arc.
struct AclApp {
    client: Arc<LdapClient>,
    base: String,
    opts: AclOptions,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = Options::new();
    add_common_options(&mut opts);
    opts.optopt(
        "f",
        "filter",
        "group filter, %u = member (DN with -F, else login), \
         %v/%g/%a = group",
        "filter",
    );
    opts.optopt(
        "B",
        "user-base",
        "base DN for the -F user lookup (defaults to -b)",
        "dn",
    );
    opts.optopt(
        "F",
        "user-filter",
        "user filter, %s = login; resolves the member DN used by %u",
        "filter",
    );
    opts.optflag("S", "strip-nt-domain", "strip the NT domain from logins");
    opts.optflag(
        "K",
        "strip-kerberos-realm",
        "strip the Kerberos realm from logins",
    );
    opts.optflag(
        "g",
        "extension-dn",
        "the query carries a third field used as base DN extension",
    );
    // Registered only to reject it with an explanation: this helper resolves
    // the member as the plain login unless -F is given.
    opts.optopt("u", "userattr", "no effect for group checks", "attr");
    let matches = match opts.parse(&argv) {
        Ok(m) => m,
        Err(f) => return Err(anyhow::anyhow!(f.to_string())),
    };
    if matches.opt_present("help") {
        print!("{}", opts.usage("usage: ext_ldap_group_acl [options]"));
        return Ok(());
    }
    let (config, runner, base) = common_args(&matches)?;
    let group_placeholder = |f: &str| f.contains("%g") || f.contains("%v") || f.contains("%a");
    let filter = match matches.opt_str("f") {
        Some(f) if group_placeholder(&f) => f,
        _ => anyhow::bail!("the group filter (-f) must contain %g, %v or %a (see --help)"),
    };
    if matches.opt_present("u") {
        anyhow::bail!(
            "-u has no effect for group checks: without -F the member is the plain \
             login (see --help)"
        );
    }
    if matches.opt_present("F") != matches.opt_present("B") {
        anyhow::bail!("-B and -F must be given together");
    }
    let opts = AclOptions {
        filter,
        user_base: matches.opt_str("B"),
        user_filter: matches.opt_str("F"),
        strip_nt_domain: matches.opt_present("S"),
        strip_kerberos_realm: matches.opt_present("K"),
        extension_dn: matches.opt_present("g"),
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(if runner.debug {
            tracing::Level::DEBUG
        } else {
            tracing::Level::INFO
        })
        .init();
    let app = Arc::new(AclApp {
        client: Arc::new(LdapClient::connect(config).await?),
        base,
        opts,
    });

    run_fallible(
        runner.concurrency as usize,
        move |req: Request| {
            let app = app.clone();
            async move {
                let (user, group, extension) = match split3(&req.payload) {
                    Some(parts) => parts,
                    None => return Ok(Reply::Err(Some("Invalid request".into()))),
                };
                let mut user = unescape_rfc1738(user);
                if app.opts.strip_nt_domain {
                    user = user.rsplit('\\').next().unwrap_or_default().to_string();
                }
                if app.opts.strip_kerberos_realm {
                    user = user.split('@').next().unwrap_or_default().to_string();
                }
                if !valid_username(&user) || !valid_username(group) {
                    return Ok(Reply::Err(Some("Invalid username".into())));
                }
                let extension = extension
                    .map(unescape_rfc1738)
                    .filter(|_| app.opts.extension_dn);
                if !check_group(&app, &user, &unescape_rfc1738(group), extension.as_deref()).await?
                {
                    return Ok(Reply::Err(Some("Group membership not found".into())));
                }
                Ok(Reply::Ok)
            }
        },
        |e: &anyhow::Error| Reply::Broken(e.to_string()),
    )
    .await?;
    Ok(())
}

/// Check group membership: resolve the member (%u = user DN when -F
/// resolves the user, plain login otherwise, native parity for posixGroup
/// memberUid filters), then run the group filter with -g's base extension.
async fn check_group(
    app: &AclApp,
    username: &str,
    group: &str,
    extension: Option<&str>,
) -> squid_ldap_helpers::Result<bool> {
    let Some(member) = resolve_member(app, username, extension).await? else {
        return Ok(false);
    };
    let filter = expand_group_filter(&app.opts.filter, &member, group);
    let base = search_base(&app.base, extension);
    let found = !app.client.search_dnames(&base, &filter).await?.is_empty();
    tracing::debug!(member, found, "check_group done");
    Ok(found)
}

/// Resolve the value the group filter's %u stands for.
async fn resolve_member(
    app: &AclApp,
    username: &str,
    extension: Option<&str>,
) -> squid_ldap_helpers::Result<Option<String>> {
    if let Some(user_filter) = &app.opts.user_filter {
        // The extension DN scopes the -F user lookup too (native parity):
        // the same login may exist in several subtrees.
        let base = app.opts.user_base.as_deref().unwrap_or(app.base.as_str());
        let base = search_base(base, extension);
        let filter = expand_login_filter(user_filter, username);
        return Ok(app
            .client
            .search_dnames(&base, &filter)
            .await?
            .into_iter()
            .next());
    }
    Ok(Some(username.to_string()))
}

/// Search base for a group query, prefixed by the extension DN when -g is
/// used and the query carries one.
fn search_base(base: &str, extension: Option<&str>) -> String {
    match extension {
        Some(ext) if !ext.is_empty() => format!("{ext},{base}"),
        _ => base.to_string(),
    }
}

/// Substitute %s with the (escaped) login; used for the -F user filter.
fn expand_login_filter(template: &str, login: &str) -> String {
    let login = ldap_escape(login);
    substitute(template, &[('u', &login), ('s', &login)])
}

/// Substitute %u with the (escaped) member DN or login and %v/%g/%a with
/// the group, following ext_ldap_group_acl semantics.
fn expand_group_filter(template: &str, member: &str, group: &str) -> String {
    let member = ldap_escape(member);
    let group = ldap_escape(group);
    substitute(
        template,
        &[('u', &member), ('v', &group), ('g', &group), ('a', &group)],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_expansion_follows_native_placeholders() {
        assert_eq!(
            expand_group_filter("(cn=%v)(member=%u)(x=%g)(y=%a)", "dn1", "grp"),
            "(cn=grp)(member=dn1)(x=grp)(y=grp)"
        );
        assert_eq!(
            expand_login_filter("(uid=%u)(cn=%s)", "a*b(c)\\"),
            "(uid=a\\2ab\\28c\\29\\5c)(cn=a\\2ab\\28c\\29\\5c)"
        );
    }

    #[test]
    fn substituted_values_are_not_rescanned() {
        // A member/group containing placeholder-like text must survive intact.
        assert_eq!(
            expand_group_filter("(member=%u)(cn=%g)", "dn%v", "grp%u"),
            "(member=dn%v)(cn=grp%u)"
        );
        assert_eq!(expand_login_filter("(uid=%s)", "j%s"), "(uid=j%s)");
    }

    #[test]
    fn search_base_prefixes_extension() {
        assert_eq!(search_base("dc=x", None), "dc=x");
        assert_eq!(search_base("dc=x", Some("ou=teams")), "ou=teams,dc=x");
        assert_eq!(search_base("dc=x", Some("")), "dc=x");
    }
}
