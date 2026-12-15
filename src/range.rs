//! Address ranges for reverse lookups: CIDR blocks, first-last ranges and
//! single addresses, and the ranges named in SPF records.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_proto::rr::Name;

/// The most addresses one reverse sweep will expand to. A /16 in IPv4.
pub const MAX_ADDRESSES: u128 = 65_536;

/// An inclusive range of addresses of one family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpRange {
    pub first: IpAddr,
    pub last: IpAddr,
}

fn to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    }
}

fn from_u128(v: u128, v4: bool) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(v as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(v))
    }
}

impl IpRange {
    /// Number of addresses in the range.
    pub fn len(&self) -> u128 {
        (to_u128(self.last) - to_u128(self.first)).saturating_add(1)
    }

    /// Always false: a range holds at least one address.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The addresses in order.
    pub fn iter(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let v4 = self.first.is_ipv4();
        (to_u128(self.first)..=to_u128(self.last)).map(move |v| from_u128(v, v4))
    }
}

/// Parses `a.b.c.d/nn`, `first-last` or a single address. A CIDR block
/// covers the whole network, network and broadcast addresses included, and
/// host bits in the address are ignored.
pub fn parse_one(s: &str) -> Result<IpRange, String> {
    let s = s.trim();
    let bad = || format!("Range: {s} provided is not valid");
    if let Some((addr, bits)) = s.split_once('/') {
        let ip: IpAddr = addr.trim().parse().map_err(|_| bad())?;
        let bits: u32 = bits.trim().parse().map_err(|_| bad())?;
        let width = if ip.is_ipv4() { 32 } else { 128 };
        if bits > width {
            return Err(bad());
        }
        let host_bits = width - bits;
        let mask: u128 = if host_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        };
        let base = to_u128(ip) & !mask;
        return Ok(IpRange {
            first: from_u128(base, ip.is_ipv4()),
            last: from_u128(base | mask, ip.is_ipv4()),
        });
    }
    if let Some((a, b)) = s.split_once('-') {
        let first: IpAddr = a.trim().parse().map_err(|_| bad())?;
        let last: IpAddr = b.trim().parse().map_err(|_| bad())?;
        if first.is_ipv4() != last.is_ipv4() || to_u128(first) > to_u128(last) {
            return Err(bad());
        }
        return Ok(IpRange { first, last });
    }
    let ip: IpAddr = s.parse().map_err(|_| bad())?;
    Ok(IpRange {
        first: ip,
        last: ip,
    })
}

/// Parses a comma separated list of ranges.
pub fn parse_ranges(s: &str) -> Result<Vec<IpRange>, String> {
    let ranges = s
        .split(',')
        .filter(|p| !p.trim().is_empty())
        .map(parse_one)
        .collect::<Result<Vec<_>, _>>()?;
    if ranges.is_empty() {
        return Err("Invalid Address/CIDR or Address Range provided.".into());
    }
    Ok(ranges)
}

/// All the addresses in `ranges`, without duplicates, in order. Fails when
/// there are more than [`MAX_ADDRESSES`].
pub fn expand(ranges: &[IpRange]) -> Result<Vec<IpAddr>, String> {
    let total: u128 = ranges
        .iter()
        .map(|r| r.len())
        .fold(0u128, |a, b| a.saturating_add(b));
    if total > MAX_ADDRESSES {
        return Err(format!(
            "The range holds {total} addresses; the limit for one sweep is {MAX_ADDRESSES}"
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for r in ranges {
        for ip in r.iter() {
            if seen.insert(ip) {
                out.push(ip);
            }
        }
    }
    Ok(out)
}

/// The in-addr.arpa or ip6.arpa name for an address.
pub fn reverse_name(ip: IpAddr) -> Name {
    let text = match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(a) => {
            let mut s = String::with_capacity(73);
            for b in a.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s.push_str("ip6.arpa.");
            s
        }
    };
    Name::from_ascii(text).expect("reverse names are valid")
}

/// What an SPF record names: address ranges and other domains to read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Spf {
    pub ranges: Vec<IpRange>,
    /// Domains from `include:` and `redirect=`.
    pub includes: Vec<String>,
}

/// Reads the `ip4:`, `ip6:`, `include:` and `redirect=` terms of an SPF
/// record. Text that is not an SPF record gives an empty result.
pub fn parse_spf(text: &str) -> Spf {
    let mut spf = Spf::default();
    if !text.trim_start().to_ascii_lowercase().starts_with("v=spf1") {
        return spf;
    }
    for term in text.split_whitespace() {
        // Qualifiers (+ - ~ ?) apply to the mechanism that follows.
        let term = term.trim_start_matches(['+', '-', '~', '?']);
        let lower = term.to_ascii_lowercase();
        if let Some(v) = lower
            .strip_prefix("ip4:")
            .or_else(|| lower.strip_prefix("ip6:"))
        {
            if let Ok(r) = parse_one(v) {
                spf.ranges.push(r);
            }
        } else if let Some(d) = lower
            .strip_prefix("include:")
            .or_else(|| lower.strip_prefix("redirect="))
            .filter(|d| !d.is_empty() && !d.contains('%'))
        {
            spf.includes.push(d.to_string());
        }
    }
    spf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_blocks() {
        let r = parse_one("192.0.2.5/30").unwrap();
        assert_eq!(r.first, ip("192.0.2.4"));
        assert_eq!(r.last, ip("192.0.2.7"));
        assert_eq!(r.len(), 4);
        assert!(!r.is_empty());
        let all = parse_one("0.0.0.0/0").unwrap();
        assert_eq!(all.len(), 1 << 32);
        let one = parse_one("192.0.2.9/32").unwrap();
        assert_eq!(one.len(), 1);
        let v6 = parse_one("2001:db8::/126").unwrap();
        assert_eq!(v6.iter().collect::<Vec<_>>().len(), 4);
        assert_eq!(v6.last, ip("2001:db8::3"));
        assert_eq!(parse_one("::/0").unwrap().len(), u128::MAX);
        assert!(parse_one("192.0.2.0/33").is_err());
        assert!(parse_one("192.0.2.0/x").is_err());
        assert!(parse_one("nope/24").is_err());
    }

    #[test]
    fn first_last_ranges() {
        let r = parse_one("192.0.2.250-192.0.3.2").unwrap();
        let v: Vec<IpAddr> = r.iter().collect();
        assert_eq!(v.len(), 9);
        assert_eq!(v[6], ip("192.0.3.0"));
        assert!(parse_one("192.0.2.9-192.0.2.1").is_err());
        assert!(parse_one("192.0.2.1-2001:db8::1").is_err());
        assert!(parse_one("192.0.2.1-x").is_err());
        assert_eq!(parse_one(" 192.0.2.1 ").unwrap().len(), 1);
        assert!(parse_one("host.example").is_err());
    }

    #[test]
    fn lists_and_expansion() {
        let rs = parse_ranges("192.0.2.0/31, 192.0.2.1-192.0.2.2,,192.0.2.10").unwrap();
        assert_eq!(rs.len(), 3);
        let all = expand(&rs).unwrap();
        assert_eq!(
            all,
            vec![
                ip("192.0.2.0"),
                ip("192.0.2.1"),
                ip("192.0.2.2"),
                ip("192.0.2.10")
            ]
        );
        assert!(parse_ranges(" , ").is_err());
        assert!(parse_ranges("192.0.2.0/24,bad").is_err());
        assert!(expand(&parse_ranges("10.0.0.0/16").unwrap()).is_ok());
        let e = expand(&parse_ranges("10.0.0.0/15").unwrap()).unwrap_err();
        assert!(e.contains("131072"), "{e}");
        assert!(expand(&parse_ranges("::/0,::/0").unwrap()).is_err());
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name(ip("192.0.2.1")).to_ascii(),
            "1.2.0.192.in-addr.arpa."
        );
        assert_eq!(
            reverse_name(ip("2001:db8::1")).to_ascii(),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );
    }

    #[test]
    fn spf_terms() {
        let s = parse_spf(
            "v=spf1 ip4:192.0.2.0/29 +ip4:198.51.100.7 IP6:2001:db8::/127 include:_spf.example.test redirect=other.test include:%{i}.x a mx -all",
        );
        assert_eq!(s.ranges.len(), 3);
        assert_eq!(s.ranges[0].len(), 8);
        assert_eq!(s.ranges[1].first, ip("198.51.100.7"));
        assert_eq!(s.includes, vec!["_spf.example.test", "other.test"]);
        assert_eq!(parse_spf("google-site-verification=abc"), Spf::default());
        assert!(parse_spf("v=spf1 ip4:bad -all").ranges.is_empty());
    }
}
