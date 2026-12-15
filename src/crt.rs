//! Certificate transparency names from crt.sh. The names in certificates
//! issued for a domain often include hosts that no wordlist would guess.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use crate::Error;

/// Where crt.sh lives.
pub const DEFAULT_URL: &str = "https://crt.sh";

/// The largest reply read from crt.sh: 64 MiB.
const MAX_BODY: u64 = 64 << 20;

/// The query URL for every certificate under `domain`.
pub fn query_url(base: &str, domain: &str) -> String {
    format!(
        "{}/?q=%25.{}&output=json",
        base.trim_end_matches('/'),
        domain.trim_end_matches('.')
    )
}

/// Fetches crt.sh's JSON for `domain` over HTTPS (rustls, with the Mozilla
/// roots built in).
pub fn fetch(base: &str, domain: &str, timeout: Duration) -> Result<String, Error> {
    // ring has no post-quantum key exchange yet, which a one-off lookup of
    // public certificate data can do without.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(provider)
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .user_agent(concat!("dnsrecon-rs/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let mut resp = agent
        .get(&query_url(base, domain))
        .call()
        .map_err(|e| Error::Http(e.to_string()))?;
    resp.body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .map_err(|e| Error::Http(e.to_string()))
}

/// The host names under `domain` in crt.sh's JSON, from the `name_value`
/// (one name per line) and `common_name` fields. Wildcard labels are
/// dropped, names are lower-cased, and the list is sorted without
/// duplicates.
pub fn parse(json: &str, domain: &str) -> Result<Vec<String>, Error> {
    let v: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| Error::Malformed(format!("crt.sh reply is not JSON: {e}")))?;
    let entries = v
        .as_array()
        .ok_or_else(|| Error::Malformed("crt.sh reply is not a list".into()))?;
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let suffix = format!(".{domain}");
    let mut names = BTreeSet::new();
    for e in entries {
        for key in ["name_value", "common_name"] {
            let Some(s) = e.get(key).and_then(|x| x.as_str()) else {
                continue;
            };
            for line in s.lines() {
                let mut n = line.trim().trim_end_matches('.').to_ascii_lowercase();
                while let Some(rest) = n.strip_prefix("*.") {
                    n = rest.to_string();
                }
                let valid = !n.is_empty()
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
                if valid && (n == domain || n.ends_with(&suffix)) {
                    names.insert(n);
                }
            }
        }
    }
    Ok(names.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            query_url("https://crt.sh/", "example.com."),
            "https://crt.sh/?q=%25.example.com&output=json"
        );
    }

    #[test]
    fn names_from_json() {
        let j = r#"[
            {"common_name": "example.test", "name_value": "example.test\nwww.example.test"},
            {"common_name": "*.dev.example.test", "name_value": "*.dev.example.test\nAPI.Example.Test"},
            {"common_name": "other.test", "name_value": "other.test\nnotexample.test"},
            {"common_name": "bad name.example.test", "name_value": "email@example.test"},
            {"id": 7}
        ]"#;
        let got = parse(j, "Example.Test.").unwrap();
        assert_eq!(
            got,
            vec![
                "api.example.test",
                "dev.example.test",
                "example.test",
                "www.example.test"
            ]
        );
        assert!(parse("[]", "example.test").unwrap().is_empty());
        assert!(parse("{}", "example.test").is_err());
        assert!(parse("<html>", "example.test").is_err());
    }

    #[test]
    fn fetch_errors_are_reported() {
        // Nothing listens on port 9 of loopback in the test environment.
        let e = fetch("http://127.0.0.1:9", "example.test", Duration::from_secs(2)).unwrap_err();
        assert!(matches!(e, Error::Http(_)));
    }
}
