//! Wildcard detection. A few random labels that cannot exist are looked up
//! under the domain; if any of them resolves, the domain has a wildcard and
//! the addresses they resolve to are the ones a brute force should not
//! count as hosts.

use std::collections::BTreeSet;

use crate::client::random_u64;
use crate::output::Found;

/// How many random names [`probe_names`] makes.
pub const PROBES: usize = 3;

/// A random label of `len` lowercase letters and digits.
pub fn random_label(len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut s = String::with_capacity(len);
    let mut x = random_u64();
    for i in 0..len {
        if i % 10 == 0 && i > 0 {
            x = random_u64();
        }
        s.push(CHARS[(x % CHARS.len() as u64) as usize] as char);
        x /= CHARS.len() as u64;
    }
    s
}

/// The names to probe under `domain`: [`PROBES`] random 12 to 15 character
/// labels.
pub fn probe_names(domain: &str) -> Vec<String> {
    let domain = domain.trim_end_matches('.');
    (0..PROBES)
        .map(|i| format!("{}.{domain}", random_label(12 + i)))
        .collect()
}

/// What the probes resolved to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wildcard {
    /// A and AAAA addresses.
    pub addresses: BTreeSet<String>,
    /// CNAME targets.
    pub targets: BTreeSet<String>,
}

impl Wildcard {
    /// Builds the wildcard set from the records each probe found. `None`
    /// when none of the probes resolved, which means there is no wildcard.
    pub fn from_probes(probes: &[Vec<Found>]) -> Option<Wildcard> {
        let mut w = Wildcard::default();
        for f in probes.iter().flatten() {
            match f.rtype() {
                "A" | "AAAA" => {
                    if let Some(a) = f.get("address") {
                        w.addresses.insert(a.to_string());
                    }
                }
                "CNAME" => {
                    if let Some(t) = f.get("target") {
                        w.targets.insert(t.to_ascii_lowercase());
                    }
                }
                _ => {}
            }
        }
        if w.addresses.is_empty() && w.targets.is_empty() {
            None
        } else {
            Some(w)
        }
    }

    /// True when `f` is what the wildcard answers with: an address record
    /// for one of the wildcard addresses, or a CNAME to a wildcard target.
    pub fn covers(&self, f: &Found) -> bool {
        match f.rtype() {
            "A" | "AAAA" => f.get("address").is_some_and(|a| self.addresses.contains(a)),
            "CNAME" => f
                .get("target")
                .is_some_and(|t| self.targets.contains(&t.to_ascii_lowercase())),
            _ => false,
        }
    }

    /// The addresses and targets, for the status lines.
    pub fn values(&self) -> Vec<String> {
        self.addresses
            .iter()
            .chain(self.targets.iter())
            .cloned()
            .collect()
    }
}

/// Drops the records `wildcard` covers. Without a wildcard nothing is
/// dropped.
pub fn filter(records: Vec<Found>, wildcard: Option<&Wildcard>) -> Vec<Found> {
    match wildcard {
        None => records,
        Some(w) => records.into_iter().filter(|f| !w.covers(f)).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(name: &str, addr: &str) -> Found {
        Found::new("A").with("name", name).with("address", addr)
    }

    #[test]
    fn labels_are_random() {
        let l = random_label(30);
        assert_eq!(l.len(), 30);
        assert!(
            l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        assert_ne!(random_label(12), random_label(12));
        let names = probe_names("example.test.");
        assert_eq!(names.len(), PROBES);
        assert!(names.iter().all(|n| n.ends_with(".example.test")));
        assert_eq!(names[0].len(), 12 + ".example.test".len());
    }

    #[test]
    fn no_wildcard_when_probes_fail() {
        assert_eq!(Wildcard::from_probes(&[vec![], vec![]]), None);
        assert_eq!(Wildcard::from_probes(&[]), None);
        let mx = Found::new("MX").with("exchange", "x");
        assert_eq!(Wildcard::from_probes(&[vec![mx]]), None);
    }

    #[test]
    fn wildcard_addresses_are_filtered() {
        let probes = vec![
            vec![a("r1.wild.test", "192.0.2.99")],
            vec![
                a("r2.wild.test", "192.0.2.99"),
                a("r2.wild.test", "192.0.2.98"),
            ],
            vec![
                Found::new("CNAME")
                    .with("name", "r3.wild.test")
                    .with("target", "Catch.Wild.Test"),
            ],
        ];
        let w = Wildcard::from_probes(&probes).unwrap();
        assert_eq!(
            w.values(),
            vec!["192.0.2.98", "192.0.2.99", "catch.wild.test"]
        );
        assert!(w.covers(&a("mail.wild.test", "192.0.2.99")));
        assert!(!w.covers(&a("www.wild.test", "192.0.2.21")));
        assert!(
            w.covers(
                &Found::new("CNAME")
                    .with("name", "x")
                    .with("target", "catch.wild.test")
            )
        );
        assert!(!w.covers(&Found::new("TXT").with("name", "x")));
        let kept = filter(
            vec![
                a("www.wild.test", "192.0.2.21"),
                a("mail.wild.test", "192.0.2.99"),
            ],
            Some(&w),
        );
        assert_eq!(kept, vec![a("www.wild.test", "192.0.2.21")]);
        assert_eq!(filter(vec![a("x", "1")], None).len(), 1);
    }
}
