//! A small authoritative DNS server for the tests, over UDP and TCP on
//! loopback only. Its zones are fixed, so dnsrecon and dnsrecon-rs see the
//! same answers.
//!
//! It listens on one free port on 127.0.0.1 ("ns1") and, when the system
//! allows it, on the same port on 127.0.0.2 ("ns2"). Both are authoritative
//! for every zone below. They differ the way real servers do:
//!
//! * ns1 refuses zone transfers, has no recursion and answers version.bind.
//! * ns2 allows a zone transfer of example.test, answers a few names
//!   outside its zones as an open resolver would (RA set), and has a small
//!   "cache" of names it answers without RD, for cache snooping.
//!
//! Zones:
//!
//! * example.test: signed with an NSEC chain; SOA, NS, MX, TXT (SPF), CAA,
//!   DNSKEY, A/AAAA hosts, a CNAME, SRV records, DMARC and DKIM TXT.
//! * wild.test: a wildcard A record (*.wild.test) next to real hosts, and
//!   a null MX.
//! * nsec3.test: signed with NSEC3 (real SHA-1 hashes, no salt).
//! * 2.0.192.in-addr.arpa and an ip6.arpa name: PTR records.
//!
//! `timeout.example.test` never gets a reply.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC, NSEC3, NSEC3PARAM};
use hickory_proto::dnssec::{Algorithm, Nsec3HashAlgorithm, PublicKeyBuf};
use hickory_proto::op::{Edns, Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CAA, CNAME, MX, NS, PTR, SOA, SRV, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

pub const NS1: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
pub const NS2: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// What the BIND version query on ns1 returns.
pub const VERSION: &str = "9.18.24-mock";

/// Names ns2 has "cached" (answers without recursion).
pub const CACHED: &[(&str, Ipv4Addr)] = &[
    ("www.example.org.", Ipv4Addr::new(192, 0, 2, 251)),
    ("cdn.example.net.", Ipv4Addr::new(192, 0, 2, 252)),
];

/// Names outside the mock's zones that ns2 resolves when asked with RD.
pub const RESOLVES: &[&str] = &["www.example.com.", "www.google.com."];

fn n(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn rec(name: &str, rd: RData) -> Record {
    Record::from_rdata(n(name), 300, rd)
}

fn a(name: &str, ip: [u8; 4]) -> Record {
    rec(name, RData::A(A(Ipv4Addr::from(ip))))
}

fn aaaa(name: &str, ip: &str) -> Record {
    rec(name, RData::AAAA(AAAA(ip.parse::<Ipv6Addr>().unwrap())))
}

fn txt(name: &str, s: &str) -> Record {
    rec(
        name,
        RData::TXT(TXT::try_new(std::iter::once(s.as_bytes().to_vec())).unwrap()),
    )
}

fn soa(zone: &str) -> Record {
    Record::from_rdata(
        n(zone),
        3600,
        RData::SOA(SOA::new(
            n("ns1.example.test."),
            n("hostmaster.example.test."),
            2026121501,
            7200,
            3600,
            1209600,
            300,
        )),
    )
}

fn ns(zone: &str, target: &str) -> Record {
    Record::from_rdata(n(zone), 3600, RData::NS(NS(n(target))))
}

fn dnskey(zone: &str, flags: u16) -> Record {
    let key: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let k = DNSKEY::new(
        true,
        flags & 1 == 1,
        false,
        PublicKeyBuf::new(key, Algorithm::ECDSAP256SHA256),
    );
    rec(zone, RData::DNSSEC(DNSSECRData::DNSKEY(k)))
}

/// A zone: its apex, records, and how it denies names.
pub struct Zone {
    pub apex: Name,
    pub records: Vec<Record>,
    pub denial: Denial,
    /// Addresses that may transfer it.
    pub axfr_from: Vec<Ipv4Addr>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    None,
    Nsec,
    Nsec3,
}

fn example() -> Zone {
    let z = "example.test.";
    let mut v = vec![
        soa(z),
        ns(z, "ns1.example.test."),
        ns(z, "ns2.example.test."),
        a(z, [192, 0, 2, 10]),
        aaaa(z, "2001:db8::10"),
        rec(z, RData::MX(MX::new(10, n("mail.example.test.")))),
        txt(z, "v=spf1 ip4:192.0.2.0/29 include:_spf.example.test -all"),
        txt(z, "site-verification=mock"),
        rec(
            z,
            RData::CAA(CAA::new_issue(false, Some(n("letsencrypt.org")), vec![])),
        ),
        dnskey(z, 257),
        dnskey(z, 256),
        txt("_spf.example.test.", "v=spf1 ip4:192.0.2.32/30 -all"),
        txt(
            "_dmarc.example.test.",
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.test",
        ),
        txt(
            "default._domainkey.example.test.",
            "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC",
        ),
        a("ns1.example.test.", [127, 0, 0, 1]),
        a("ns2.example.test.", [127, 0, 0, 2]),
        a("www.example.test.", [192, 0, 2, 1]),
        aaaa("www.example.test.", "2001:db8::1"),
        a("mail.example.test.", [192, 0, 2, 2]),
        a("vpn.example.test.", [192, 0, 2, 3]),
        a("dev.example.test.", [192, 0, 2, 4]),
        a("sip.example.test.", [192, 0, 2, 5]),
        a("dc.example.test.", [192, 0, 2, 6]),
        rec(
            "ftp.example.test.",
            RData::CNAME(CNAME(n("www.example.test."))),
        ),
        rec(
            "_sip._tcp.example.test.",
            RData::SRV(SRV::new(0, 5, 5060, n("sip.example.test."))),
        ),
        rec(
            "_ldap._tcp.example.test.",
            RData::SRV(SRV::new(0, 0, 389, n("dc.example.test."))),
        ),
        rec(
            "_xmpp-server._tcp.example.test.",
            RData::SRV(SRV::new(5, 0, 5269, n("www.example.test."))),
        ),
    ];
    add_nsec(&mut v, z);
    Zone {
        apex: n(z),
        records: v,
        denial: Denial::Nsec,
        axfr_from: vec![NS2],
    }
}

fn wild() -> Zone {
    let z = "wild.test.";
    Zone {
        apex: n(z),
        records: vec![
            soa(z),
            ns(z, "ns1.example.test."),
            a(z, [192, 0, 2, 20]),
            rec(z, RData::MX(MX::new(0, Name::root()))),
            a("*.wild.test.", [192, 0, 2, 99]),
            a("www.wild.test.", [192, 0, 2, 21]),
            a("mail.wild.test.", [192, 0, 2, 99]),
        ],
        denial: Denial::None,
        axfr_from: vec![],
    }
}

fn nsec3() -> Zone {
    let z = "nsec3.test.";
    let mut v = vec![
        soa(z),
        ns(z, "ns1.example.test."),
        dnskey(z, 257),
        rec(
            z,
            RData::DNSSEC(DNSSECRData::NSEC3PARAM(
                NSEC3PARAM::try_new(Nsec3HashAlgorithm::SHA1, false, 0, vec![]).unwrap(),
            )),
        ),
        a("www.nsec3.test.", [192, 0, 2, 40]),
        a("mail.nsec3.test.", [192, 0, 2, 41]),
    ];
    // Real hashes, sorted, each pointing at the next.
    let owners: BTreeSet<Name> = v.iter().map(|r| r.name.to_lowercase()).collect();
    let mut hashed: Vec<(Vec<u8>, Vec<RecordType>)> = owners
        .iter()
        .map(|o| {
            let h = Nsec3HashAlgorithm::SHA1
                .hash(&[], o, 0)
                .unwrap()
                .as_ref()
                .to_vec();
            let mut types: Vec<RecordType> = v
                .iter()
                .filter(|r| r.name == *o)
                .map(|r| r.record_type())
                .collect();
            types.push(RecordType::RRSIG);
            types.sort();
            types.dedup();
            (h, types)
        })
        .collect();
    hashed.sort();
    let count = hashed.len();
    for i in 0..count {
        let next = hashed[(i + 1) % count].0.clone();
        let owner = format!("{}.{z}", dnsrecon_rs::zonewalk::base32hex(&hashed[i].0));
        let r = NSEC3::try_new(
            Nsec3HashAlgorithm::SHA1,
            false,
            0,
            vec![],
            next,
            hashed[i].1.clone(),
        )
        .unwrap();
        v.push(rec(&owner, RData::DNSSEC(DNSSECRData::NSEC3(r))));
    }
    Zone {
        apex: n(z),
        records: v,
        denial: Denial::Nsec3,
        axfr_from: vec![],
    }
}

fn reverse() -> Zone {
    let z = "2.0.192.in-addr.arpa.";
    let ptr = |o: &str, t: &str| rec(o, RData::PTR(PTR(n(t))));
    Zone {
        apex: n(z),
        records: vec![
            soa(z),
            ns(z, "ns1.example.test."),
            ptr("1.2.0.192.in-addr.arpa.", "www.example.test."),
            ptr("2.2.0.192.in-addr.arpa.", "mail.example.test."),
            ptr("3.2.0.192.in-addr.arpa.", "vpn.example.test."),
            ptr("10.2.0.192.in-addr.arpa.", "example.test."),
            ptr("33.2.0.192.in-addr.arpa.", "relay.example.test."),
        ],
        denial: Denial::None,
        axfr_from: vec![],
    }
}

fn reverse6() -> Zone {
    let z = "8.b.d.0.1.0.0.2.ip6.arpa.";
    Zone {
        apex: n(z),
        records: vec![
            soa(z),
            ns(z, "ns1.example.test."),
            rec(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
                RData::PTR(PTR(n("www.example.test."))),
            ),
        ],
        denial: Denial::None,
        axfr_from: vec![],
    }
}

/// Adds an NSEC record at every owner name, in canonical order.
fn add_nsec(v: &mut Vec<Record>, zone: &str) {
    let owners: BTreeSet<Name> = v.iter().map(|r| r.name.to_lowercase()).collect();
    let owners: Vec<Name> = owners.into_iter().collect();
    for (i, o) in owners.iter().enumerate() {
        let next = owners.get(i + 1).cloned().unwrap_or_else(|| n(zone));
        let mut types: Vec<RecordType> = v
            .iter()
            .filter(|r| r.name == *o)
            .map(|r| r.record_type())
            .collect();
        types.extend([RecordType::RRSIG, RecordType::NSEC]);
        types.sort();
        types.dedup();
        v.push(rec(
            &o.to_ascii(),
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, types))),
        ));
    }
}

/// Every zone the mock serves.
pub fn zones() -> Vec<Zone> {
    vec![example(), wild(), nsec3(), reverse(), reverse6()]
}

fn is_denial(r: &Record) -> bool {
    matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3)
}

/// The reply to `q` received on `local`. `None` for no reply.
pub fn answer(q: &Message, local: Ipv4Addr, tcp: bool) -> Option<Message> {
    let mut r = Message::new(q.metadata.id, MessageType::Response, q.metadata.op_code);
    r.metadata.recursion_desired = q.metadata.recursion_desired;
    r.queries = q.queries.clone();
    let dnssec = q.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    if q.edns.is_some() {
        let mut e = Edns::new();
        e.set_max_payload(1232);
        e.set_dnssec_ok(dnssec);
        r.edns = Some(e);
    }
    let Some(question) = q.queries.first() else {
        r.metadata.response_code = ResponseCode::FormErr;
        return Some(r);
    };
    let qname = question.name().to_lowercase();
    let qtype = question.query_type();

    if qname == n("timeout.example.test.") {
        return None;
    }

    if question.query_class() == DNSClass::CH {
        if qname == n("version.bind.") && qtype == RecordType::TXT && local == NS1 {
            let mut v = Record::from_rdata(
                qname,
                0,
                RData::TXT(TXT::try_new(std::iter::once(VERSION.as_bytes().to_vec())).unwrap()),
            );
            v.dns_class = DNSClass::CH;
            r.answers.push(v);
        } else {
            r.metadata.response_code = ResponseCode::Refused;
        }
        return Some(r);
    }

    let all = zones();
    let zone = all
        .iter()
        .filter(|z| z.apex.zone_of(&qname))
        .max_by_key(|z| z.apex.num_labels());

    let Some(zone) = zone else {
        // Outside our zones.
        if local == NS2 {
            r.metadata.recursion_available = true;
            if q.metadata.recursion_desired {
                // An open resolver: well-known names resolve, others don't.
                let known = CACHED.iter().any(|(c, _)| n(c) == qname)
                    || RESOLVES.iter().any(|c| n(c) == qname);
                if !known {
                    r.metadata.response_code = ResponseCode::NXDomain;
                } else if qtype == RecordType::A {
                    r.answers.push(Record::from_rdata(
                        qname,
                        60,
                        RData::A(A::new(192, 0, 2, 250)),
                    ));
                }
            } else if let Some((_, ip)) = CACHED.iter().find(|(c, _)| n(c) == qname)
                && qtype == RecordType::A
            {
                r.answers
                    .push(Record::from_rdata(qname, 42, RData::A(A(*ip))));
            }
        } else {
            r.metadata.response_code = ResponseCode::Refused;
        }
        return Some(r);
    };

    r.metadata.authoritative = true;

    if qtype == RecordType::AXFR {
        // Only over TCP, and only where allowed; handled by the caller.
        r.metadata.authoritative = false;
        r.metadata.response_code = ResponseCode::Refused;
        if tcp && zone.axfr_from.contains(&local) {
            return None;
        }
        return Some(r);
    }

    let here: Vec<&Record> = zone
        .records
        .iter()
        .filter(|x| x.name.to_lowercase() == qname)
        .collect();
    let hits: Vec<Record> = here
        .iter()
        .filter(|x| x.record_type() == qtype || qtype == RecordType::ANY)
        .filter(|x| !is_denial(x) || qtype == x.record_type() || qtype == RecordType::ANY)
        .map(|x| (*x).clone())
        .collect();
    if !hits.is_empty() {
        r.answers = hits;
    } else if let Some(c) = here.iter().find(|x| x.record_type() == RecordType::CNAME) {
        r.answers.push((*c).clone());
        if let RData::CNAME(t) = &c.data {
            let t = t.0.to_lowercase();
            r.answers.extend(
                zone.records
                    .iter()
                    .filter(|x| x.name.to_lowercase() == t && x.record_type() == qtype)
                    .cloned(),
            );
        }
    } else if !here.is_empty()
        || zone
            .records
            .iter()
            .any(|x| qname.zone_of(&x.name.to_lowercase()))
    {
        // The name exists (or is an empty non-terminal): no data.
        r.authorities.push(soa(&zone.apex.to_ascii()));
        if dnssec {
            r.authorities
                .extend(here.iter().filter(|x| is_denial(x)).map(|x| (*x).clone()));
        }
    } else if let Some(w) = wildcard_answer(zone, &qname, qtype) {
        r.answers = w;
    } else {
        r.metadata.response_code = ResponseCode::NXDomain;
        r.authorities.push(soa(&zone.apex.to_ascii()));
        if dnssec {
            match zone.denial {
                Denial::Nsec => r.authorities.extend(covering_nsec(zone, &qname)),
                Denial::Nsec3 => r.authorities.extend(
                    zone.records
                        .iter()
                        .filter(|x| x.record_type() == RecordType::NSEC3)
                        .cloned(),
                ),
                Denial::None => {}
            }
        }
    }
    let size = r.to_vec().map(|b| b.len()).unwrap_or(0);
    let limit = q
        .edns
        .as_ref()
        .map(|e| e.max_payload() as usize)
        .unwrap_or(512)
        .max(512);
    if !tcp && size > limit {
        r.metadata.truncation = true;
        r.answers.clear();
        r.authorities.clear();
    }
    Some(r)
}

fn wildcard_answer(zone: &Zone, qname: &Name, qtype: RecordType) -> Option<Vec<Record>> {
    let star = Name::from_ascii("*")
        .unwrap()
        .append_domain(&zone.apex)
        .ok()?;
    let w: Vec<&Record> = zone.records.iter().filter(|x| x.name == star).collect();
    if w.is_empty() {
        return None;
    }
    Some(
        w.into_iter()
            .filter(|x| x.record_type() == qtype)
            .map(|x| {
                let mut c = x.clone();
                c.name = qname.clone();
                c
            })
            .collect(),
    )
}

fn covering_nsec(zone: &Zone, qname: &Name) -> Vec<Record> {
    let links: Vec<&Record> = zone
        .records
        .iter()
        .filter(|x| x.record_type() == RecordType::NSEC)
        .collect();
    for l in &links {
        let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &l.data else {
            continue;
        };
        let owner = l.name.to_lowercase();
        let next = nsec.next_domain_name().to_lowercase();
        let inside = if owner < next {
            owner < *qname && *qname < next
        } else {
            owner < *qname || *qname < next
        };
        if inside {
            return vec![(*l).clone()];
        }
    }
    Vec::new()
}

/// The messages of a zone transfer: SOA, the records, SOA, split over two
/// messages.
pub fn axfr_messages(q: &Message, zone: &Zone) -> Vec<Message> {
    let mut body: Vec<Record> = zone
        .records
        .iter()
        .filter(|r| r.record_type() != RecordType::SOA)
        .cloned()
        .collect();
    let first_soa = zone
        .records
        .iter()
        .find(|r| r.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let half = body.len() / 2;
    let tail = body.split_off(half);
    let mk = |recs: Vec<Record>| {
        let mut m = Message::new(q.metadata.id, MessageType::Response, q.metadata.op_code);
        m.metadata.authoritative = true;
        m.queries = q.queries.clone();
        m.answers = recs;
        m
    };
    let mut one = vec![first_soa.clone()];
    one.extend(body);
    let mut two = tail;
    two.push(first_soa);
    vec![mk(one), mk(two)]
}

/// A running mock server. Stops when dropped.
pub struct Mock {
    pub port: u16,
    /// True when ns2 (127.0.0.2) is served too.
    pub two: bool,
    stop: Arc<AtomicBool>,
}

impl Mock {
    pub fn ns1(&self) -> SocketAddr {
        SocketAddr::from((NS1, self.port))
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn local_v4(a: SocketAddr) -> Ipv4Addr {
    match a.ip() {
        IpAddr::V4(v) => v,
        IpAddr::V6(_) => NS1,
    }
}

fn serve_udp(sock: UdpSocket, stop: Arc<AtomicBool>) {
    sock.set_read_timeout(Some(Duration::from_millis(100))).ok();
    let local = sock.local_addr().map(local_v4).unwrap_or(NS1);
    let mut buf = [0u8; 65535];
    while !stop.load(Ordering::SeqCst) {
        let Ok((len, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let Ok(q) = Message::from_vec(&buf[..len]) else {
            continue;
        };
        if let Some(r) = answer(&q, local, false)
            && let Ok(b) = r.to_vec()
        {
            let _ = sock.send_to(&b, from);
        }
    }
}

fn write_msg(s: &mut TcpStream, m: &Message) -> bool {
    let Ok(b) = m.to_vec() else { return false };
    let mut out = (b.len() as u16).to_be_bytes().to_vec();
    out.extend(b);
    s.write_all(&out).is_ok()
}

fn serve_tcp_conn(mut s: TcpStream, local: Ipv4Addr) {
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    loop {
        let mut len = [0u8; 2];
        if s.read_exact(&mut len).is_err() {
            return;
        }
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        if s.read_exact(&mut buf).is_err() {
            return;
        }
        let Ok(q) = Message::from_vec(&buf) else {
            return;
        };
        match answer(&q, local, true) {
            Some(r) => {
                if !write_msg(&mut s, &r) {
                    return;
                }
            }
            None if q
                .queries
                .first()
                .is_some_and(|x| x.query_type() == RecordType::AXFR) =>
            {
                let qn = q.queries[0].name().to_lowercase();
                let all = zones();
                let Some(z) = all.iter().find(|z| z.apex == qn) else {
                    return;
                };
                for m in axfr_messages(&q, z) {
                    if !write_msg(&mut s, &m) {
                        return;
                    }
                }
            }
            // Hold the connection open without answering.
            None => thread::sleep(Duration::from_secs(5)),
        }
    }
}

fn serve_tcp(l: TcpListener, stop: Arc<AtomicBool>) {
    l.set_nonblocking(true).ok();
    let local = l.local_addr().map(local_v4).unwrap_or(NS1);
    while !stop.load(Ordering::SeqCst) {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).ok();
                thread::spawn(move || serve_tcp_conn(s, local));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// Binds UDP and TCP on one port on 127.0.0.1, and on 127.0.0.2 when the
/// system allows it. `port` 0 picks a free one.
pub fn start_on(port: u16) -> Mock {
    for _ in 0..50 {
        let Ok(udp) = UdpSocket::bind(SocketAddr::from((NS1, port))) else {
            continue;
        };
        let port = udp.local_addr().unwrap().port();
        let Ok(tcp) = TcpListener::bind(SocketAddr::from((NS1, port))) else {
            continue;
        };
        let mut socks = vec![(udp, tcp)];
        let a2 = SocketAddr::from((NS2, port));
        if let (Ok(u), Ok(t)) = (UdpSocket::bind(a2), TcpListener::bind(a2)) {
            socks.push((u, t));
        }
        let two = socks.len() == 2;
        let stop = Arc::new(AtomicBool::new(false));
        for (u, t) in socks {
            let s1 = stop.clone();
            let s2 = stop.clone();
            thread::spawn(move || serve_udp(u, s1));
            thread::spawn(move || serve_tcp(t, s2));
        }
        return Mock { port, two, stop };
    }
    panic!("could not bind a mock DNS server on 127.0.0.1");
}

/// A mock on a free port.
pub fn start() -> Mock {
    start_on(0)
}
