//! DNSSEC zone walking. An NSEC record names the next owner name in the
//! zone, so asking for the NSEC record of each name in turn lists the whole
//! zone. NSEC3 records hold hashes of the names instead, so an NSEC3 zone
//! can't be walked; its hashes can only be collected and cracked offline.

use std::collections::HashSet;

use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::Error;

/// The most links [`walk`] follows before it gives up.
pub const MAX_STEPS: usize = 50_000;

/// One NSEC record: its owner, the next name and the types at the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub owner: Name,
    pub next: Name,
    pub types: Vec<RecordType>,
}

/// The NSEC records in a list of records.
pub fn nsec_links(records: &[Record]) -> Vec<Link> {
    records
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC(n)) => Some(Link {
                owner: r.name.clone(),
                next: n.next_domain_name().clone(),
                types: n.type_bit_maps().collect(),
            }),
            _ => None,
        })
        .collect()
}

/// The link that proves something about `name`: the NSEC at `name`, or the
/// one whose span covers it.
pub fn link_for<'a>(name: &Name, links: &'a [Link]) -> Option<&'a Link> {
    links
        .iter()
        .find(|l| l.owner.eq_ignore_root(name))
        .or_else(|| links.iter().find(|l| covers(l, name)))
}

/// True when `name` falls between the owner and the next name of `l`, the
/// last link of the chain (which points back to the apex) included.
pub fn covers(l: &Link, name: &Name) -> bool {
    if l.owner < l.next {
        l.owner < *name && *name < l.next
    } else {
        // The last link: everything after the owner, or a name before the
        // apex can't be in the zone anyway.
        l.owner < *name || *name < l.next
    }
}

/// The result of a walk.
#[derive(Debug, Default)]
pub struct Walk {
    /// Owner names in chain order, each with the types its NSEC lists.
    pub names: Vec<(Name, Vec<RecordType>)>,
    /// True when the chain led back to the apex.
    pub complete: bool,
    /// Why the walk stopped early.
    pub error: Option<String>,
}

/// Follows the NSEC chain from `apex`. `lookup` returns the NSEC record
/// for a name (or the one covering it), `Ok(None)` when the server gave
/// none.
pub fn walk(apex: &Name, mut lookup: impl FnMut(&Name) -> Result<Option<Link>, Error>) -> Walk {
    let mut w = Walk::default();
    let mut seen: HashSet<Name> = HashSet::new();
    let mut current = apex.clone();
    for _ in 0..MAX_STEPS {
        let link = match lookup(&current) {
            Ok(Some(l)) => l,
            Ok(None) => {
                w.error = Some(format!("no NSEC record for {}", current.to_ascii()));
                return w;
            }
            Err(e) => {
                w.error = Some(format!(
                    "{e} while asking for the NSEC record of {}",
                    current.to_ascii()
                ));
                return w;
            }
        };
        if seen.insert(link.owner.to_lowercase()) {
            w.names.push((link.owner.clone(), link.types.clone()));
        }
        if link.next.eq_ignore_root(apex) {
            w.complete = true;
            return w;
        }
        if !apex.zone_of(&link.next) {
            w.error = Some(format!(
                "the chain left the zone at {}",
                link.next.to_ascii()
            ));
            return w;
        }
        if link.next <= current || seen.contains(&link.next.to_lowercase()) {
            w.error = Some(format!(
                "the chain does not move forward at {}",
                link.owner.to_ascii()
            ));
            return w;
        }
        current = link.next;
    }
    w.error = Some(format!("stopped after {MAX_STEPS} names"));
    w
}

/// The parameters of an NSEC3 chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3Params {
    pub algorithm: u8,
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub opt_out: bool,
}

impl Nsec3Params {
    /// The salt as hex, or `-` when empty, as in zone files.
    pub fn salt_hex(&self) -> String {
        if self.salt.is_empty() {
            "-".into()
        } else {
            self.salt.iter().map(|b| format!("{b:02x}")).collect()
        }
    }
}

/// One NSEC3 record: the hashed owner and the next hash, both in base32hex.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nsec3Hash {
    pub owner: String,
    pub next: String,
}

/// The NSEC3 parameters and hashes in a list of records.
pub fn nsec3_records(records: &[Record]) -> Vec<(Nsec3Params, Nsec3Hash)> {
    records
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC3(n)) => {
                let owner = r
                    .name
                    .iter()
                    .next()
                    .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
                    .unwrap_or_default();
                Some((
                    Nsec3Params {
                        algorithm: u8::from(n.hash_algorithm()),
                        iterations: n.iterations(),
                        salt: n.salt().to_vec(),
                        opt_out: n.opt_out(),
                    },
                    Nsec3Hash {
                        owner,
                        next: base32hex(n.next_hashed_owner_name()),
                    },
                ))
            }
            _ => None,
        })
        .collect()
}

/// Base32 with the extended hex alphabet and no padding (RFC 4648), as
/// NSEC3 uses it, in lower case.
pub fn base32hex(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buf: u64 = 0;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::Nsec3HashAlgorithm;
    use hickory_proto::dnssec::rdata::{NSEC, NSEC3};

    fn n(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn chain(names: &[&str]) -> Vec<Link> {
        names
            .iter()
            .enumerate()
            .map(|(i, o)| Link {
                owner: n(o),
                next: n(names[(i + 1) % names.len()]),
                types: vec![RecordType::A, RecordType::NSEC],
            })
            .collect()
    }

    const ZONE: [&str; 5] = [
        "example.test.",
        "_sip._tcp.example.test.",
        "ftp.example.test.",
        "mail.example.test.",
        "www.example.test.",
    ];

    #[test]
    fn walks_a_whole_chain() {
        let links = chain(&ZONE);
        let mut asked = 0;
        let w = walk(&n("example.test."), |name| {
            asked += 1;
            Ok(link_for(name, &links).cloned())
        });
        assert!(w.complete, "{:?}", w.error);
        assert_eq!(asked, 5);
        let got: Vec<String> = w.names.iter().map(|(n, _)| n.to_ascii()).collect();
        assert_eq!(got, ZONE);
    }

    #[test]
    fn covering_links() {
        let links = chain(&ZONE);
        let l = link_for(&n("gopher.example.test."), &links).unwrap();
        assert_eq!(l.owner, n("ftp.example.test."));
        let last = link_for(&n("zzz.example.test."), &links).unwrap();
        assert_eq!(last.owner, n("www.example.test."));
        assert!(covers(&links[4], &n("zzz.example.test.")));
        assert!(!covers(&links[1], &n("www.example.test.")));
        assert!(link_for(&n("other.test."), &[]).is_none());
    }

    #[test]
    fn stops_on_broken_chains() {
        let w = walk(&n("example.test."), |_| Ok(None));
        assert!(!w.complete);
        assert!(
            w.error
                .unwrap()
                .contains("no NSEC record for example.test.")
        );

        let w = walk(&n("example.test."), |_| Err(Error::Timeout));
        assert!(w.error.unwrap().starts_with("timed out while asking"));

        // A chain that points backwards.
        let mut links = chain(&ZONE[..3]);
        links[2].next = n("_sip._tcp.example.test.");
        let w = walk(&n("example.test."), |name| {
            Ok(link_for(name, &links).cloned())
        });
        assert!(!w.complete);
        assert_eq!(w.names.len(), 3);
        assert!(w.error.unwrap().contains("does not move forward"));

        // A chain that leaves the zone.
        let mut links = chain(&ZONE[..2]);
        links[1].next = n("elsewhere.test.");
        let w = walk(&n("example.test."), |name| {
            Ok(link_for(name, &links).cloned())
        });
        assert!(w.error.unwrap().contains("left the zone"));
    }

    #[test]
    fn reads_nsec_and_nsec3_records() {
        let nsec = Record::from_rdata(
            n("a.example.test."),
            300,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                n("b.example.test."),
                [RecordType::A, RecordType::NSEC],
            ))),
        );
        let links = nsec_links(std::slice::from_ref(&nsec));
        assert_eq!(links[0].next, n("b.example.test."));
        assert_eq!(links[0].types, vec![RecordType::A, RecordType::NSEC]);

        let next: Vec<u8> = (1..21).collect();
        let n3 = NSEC3::try_new(
            Nsec3HashAlgorithm::SHA1,
            true,
            5,
            vec![0xab, 0xcd],
            next.clone(),
            [RecordType::A],
        )
        .unwrap();
        let r = Record::from_rdata(
            n("0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM.nsec3.test."),
            300,
            RData::DNSSEC(DNSSECRData::NSEC3(n3)),
        );
        let got = nsec3_records(&[r, nsec]);
        assert_eq!(got.len(), 1);
        let (p, h) = &got[0];
        assert_eq!(p.algorithm, 1);
        assert_eq!(p.iterations, 5);
        assert!(p.opt_out);
        assert_eq!(p.salt_hex(), "abcd");
        assert_eq!(h.owner, "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom");
        assert_eq!(h.next, base32hex(&next));
        assert_eq!(
            Nsec3Params {
                algorithm: 1,
                iterations: 0,
                salt: vec![],
                opt_out: false
            }
            .salt_hex(),
            "-"
        );
    }

    #[test]
    fn base32hex_vectors() {
        // RFC 4648 test vectors, lower case and unpadded.
        assert_eq!(base32hex(b""), "");
        assert_eq!(base32hex(b"f"), "co");
        assert_eq!(base32hex(b"fo"), "cpng");
        assert_eq!(base32hex(b"foo"), "cpnmu");
        assert_eq!(base32hex(b"foob"), "cpnmuog");
        assert_eq!(base32hex(b"fooba"), "cpnmuoj1");
        assert_eq!(base32hex(b"foobar"), "cpnmuoj1e8");
    }
}
