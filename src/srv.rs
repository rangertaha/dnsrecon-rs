//! The SRV names `srv` and `std` look for under a domain.

/// Common service and protocol labels, prepended to the domain. Covers
/// directory and Kerberos (including Active Directory's `_msdcs` names),
/// mail, chat and voice, calendars and certificates.
pub const SERVICES: &[&str] = &[
    "_gc._tcp",
    "_kerberos._tcp",
    "_kerberos._udp",
    "_kerberos-master._tcp",
    "_kerberos-master._udp",
    "_kpasswd._tcp",
    "_kpasswd._udp",
    "_ldap._tcp",
    "_ldaps._tcp",
    "_ldap._tcp.dc._msdcs",
    "_ldap._tcp.gc._msdcs",
    "_ldap._tcp.pdc._msdcs",
    "_ldap._tcp.ForestDNSZones",
    "_ldap._tcp.DomainDNSZones",
    "_kerberos._tcp.dc._msdcs",
    "_sip._tcp",
    "_sip._udp",
    "_sip._tls",
    "_sips._tcp",
    "_sipinternal._tcp",
    "_sipinternaltls._tcp",
    "_sipfederationtls._tcp",
    "_h323cs._tcp",
    "_h323cs._udp",
    "_h323ls._tcp",
    "_h323ls._udp",
    "_h323be._tcp",
    "_h323be._udp",
    "_stun._tcp",
    "_stun._udp",
    "_stuns._tcp",
    "_turn._tcp",
    "_turn._udp",
    "_turns._tcp",
    "_xmpp-client._tcp",
    "_xmpp-server._tcp",
    "_xmpps-client._tcp",
    "_xmpps-server._tcp",
    "_jabber._tcp",
    "_matrix._tcp",
    "_smtp._tcp",
    "_submission._tcp",
    "_submissions._tcp",
    "_imap._tcp",
    "_imaps._tcp",
    "_pop3._tcp",
    "_pop3s._tcp",
    "_autodiscover._tcp",
    "_caldav._tcp",
    "_caldavs._tcp",
    "_carddav._tcp",
    "_carddavs._tcp",
    "_http._tcp",
    "_https._tcp",
    "_ftp._tcp",
    "_ssh._tcp",
    "_telnet._tcp",
    "_nntp._tcp",
    "_finger._tcp",
    "_whois._tcp",
    "_ntp._udp",
    "_nfs._tcp",
    "_mysql._tcp",
    "_postgresql._tcp",
    "_hkp._tcp",
    "_hkps._tcp",
    "_pgpkeys._tcp",
    "_certificates._tcp",
    "_crls._tcp",
    "_ocsp._tcp",
    "_cmp._tcp",
    "_puppet._tcp",
    "_x-puppet._tcp",
    "_minecraft._tcp",
    "_ts3._udp",
    "_vlmcs._tcp",
    "_mongodb._tcp",
    "_jenkins._tcp",
];

/// The SRV names for `domain`.
pub fn names(domain: &str) -> Vec<String> {
    let d = domain.trim_end_matches('.');
    SERVICES.iter().map(|s| format!("{s}.{d}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_are_well_formed() {
        let mut seen = std::collections::HashSet::new();
        for s in SERVICES {
            assert!(s.starts_with('_'), "{s}");
            assert!(
                s.contains("._tcp") || s.contains("._udp") || s.contains("._tls"),
                "{s}"
            );
            assert!(seen.insert(s.to_ascii_lowercase()), "duplicate {s}");
        }
        let n = names("example.test.");
        assert_eq!(n.len(), SERVICES.len());
        assert_eq!(n[0], "_gc._tcp.example.test");
    }
}
