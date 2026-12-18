//! Sites: the name a person recognises for a host (`linkedin.com` for
//! `www.linkedin.com`), used when the policy does not list a host and the
//! daemon asks the person whether the sandbox may open it.
//!
//! exeat carries no public suffix list, so [`site_of`] is a heuristic that
//! errs toward a narrower site. A two-letter country code whose second label
//! is one of the usual public second-level names (`co.uk`, `com.au`,
//! `ne.jp`) keeps three labels, and a handful of shared hosting suffixes
//! (`github.io`, `vercel.app`) keep one label more than their own length.
//! A wrong guess that keeps too many labels only means the person is asked
//! again for a sibling host; it never widens what was allowed.

use crate::policy::is_ip_host;

/// Second-level labels that are public under a two-letter country code.
const CC_SECOND_LEVEL: &[&str] = &[
    "ac", "co", "com", "edu", "gov", "gob", "govt", "ltd", "mil", "net", "nhs", "nic", "nom", "or",
    "org", "plc", "sch", "ne", "go", "lg", "ed", "gr", "ad", "police", "res", "int", "firm",
];

/// Hosting suffixes where every customer gets a subdomain. A site under one
/// of these is the customer's name plus the suffix.
const SHARED_SUFFIXES: &[&str] = &[
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "netlify.com",
    "herokuapp.com",
    "fly.dev",
    "onrender.com",
    "web.app",
    "firebaseapp.com",
    "appspot.com",
    "blogspot.com",
    "azurewebsites.net",
    "cloudfront.net",
    "s3.amazonaws.com",
    "amazonaws.com",
    "glitch.me",
    "replit.app",
    "repl.co",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "duckdns.org",
    "wordpress.com",
    "tumblr.com",
    "substack.com",
    "notion.site",
    "framer.app",
    "webflow.io",
    "myshopify.com",
    "carrd.co",
    "surge.sh",
];

/// The site a host belongs to, lower case, or None for an IP literal, a
/// single label, or a name with characters a hostname cannot have.
pub fn site_of(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || is_ip_host(&host) || !valid_hostname(&host) {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let keep = if let Some(suffix) = SHARED_SUFFIXES
        .iter()
        .filter(|suffix| host == **suffix || host.ends_with(&format!(".{suffix}")))
        .max_by_key(|suffix| suffix.len())
    {
        suffix.split('.').count() + 1
    } else {
        let tld = labels[labels.len() - 1];
        let second = labels[labels.len() - 2];
        if tld.len() == 2 && CC_SECOND_LEVEL.contains(&second) {
            3
        } else {
            2
        }
    };
    if labels.len() < keep {
        // The host is itself a public suffix (`co.uk`, `github.io`).
        return None;
    }
    Some(labels[labels.len() - keep..].join("."))
}

/// True when `host` is `site` or one of its subdomains.
pub fn site_matches(site: &str, host: &str) -> bool {
    let site = site.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    !site.is_empty() && (host == site || host.ends_with(&format!(".{site}")))
}

/// A site as a person may hand it back (from a settings list): lower case,
/// no scheme, path or port, and equal to its own [`site_of`].
pub fn normalize_site(site: &str) -> Option<String> {
    let site = site.trim().trim_end_matches('.').to_ascii_lowercase();
    match site_of(&site) {
        Some(found) if found == site => Some(site),
        _ => None,
    }
}

fn valid_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_is_the_name_a_person_knows() {
        assert_eq!(site_of("www.linkedin.com").as_deref(), Some("linkedin.com"));
        assert_eq!(site_of("LinkedIn.com.").as_deref(), Some("linkedin.com"));
        assert_eq!(site_of("static.licdn.com").as_deref(), Some("licdn.com"));
        assert_eq!(site_of("news.bbc.co.uk").as_deref(), Some("bbc.co.uk"));
        assert_eq!(site_of("www.abc.net.au").as_deref(), Some("abc.net.au"));
        assert_eq!(site_of("example.de").as_deref(), Some("example.de"));
        assert_eq!(site_of("a.b.example.io").as_deref(), Some("example.io"));
        assert_eq!(site_of("api.x.ai").as_deref(), Some("x.ai"));
        assert_eq!(site_of("t.co").as_deref(), Some("t.co"));
    }

    #[test]
    fn shared_hosting_keeps_the_customer() {
        assert_eq!(site_of("todd.github.io").as_deref(), Some("todd.github.io"));
        assert_eq!(
            site_of("x.todd.github.io").as_deref(),
            Some("todd.github.io")
        );
        assert_eq!(
            site_of("bucket.s3.amazonaws.com").as_deref(),
            Some("bucket.s3.amazonaws.com")
        );
        assert_eq!(site_of("github.io"), None);
        assert_eq!(site_of("co.uk"), None);
    }

    #[test]
    fn no_site_for_addresses_or_odd_names() {
        assert_eq!(site_of("127.0.0.1"), None);
        assert_eq!(site_of("[::1]"), None);
        assert_eq!(site_of("localhost"), None);
        assert_eq!(site_of("bad host.com"), None);
        assert_eq!(site_of("-x.com"), None);
        assert_eq!(site_of(""), None);
    }

    #[test]
    fn a_site_covers_its_subdomains_only() {
        assert!(site_matches("linkedin.com", "linkedin.com"));
        assert!(site_matches("linkedin.com", "www.linkedin.com"));
        assert!(!site_matches("linkedin.com", "evillinkedin.com"));
        assert!(!site_matches("linkedin.com", "linkedin.com.evil.net"));
        assert!(!site_matches("", "linkedin.com"));
    }

    #[test]
    fn normalize_accepts_only_a_site() {
        assert_eq!(
            normalize_site(" LinkedIn.com ").as_deref(),
            Some("linkedin.com")
        );
        assert_eq!(normalize_site("www.linkedin.com"), None);
        assert_eq!(normalize_site("https://linkedin.com"), None);
        assert_eq!(normalize_site("co.uk"), None);
    }
}
