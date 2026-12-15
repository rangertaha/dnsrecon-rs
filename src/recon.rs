//! The scan types and the order they run in.

use std::collections::{BTreeSet, HashSet};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

use crate::client::{self, Client, Response, build_query, host, name};
use crate::output::{Found, Level, Printer};
use crate::range::{self, IpRange};
use crate::wildcard::{self, Wildcard};
use crate::zonewalk::{self, Link, Nsec3Hash, Nsec3Params};
use crate::{Error, crt, parallel, srv};

/// A kind of scan, as given with `-t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanType {
    Std,
    Rvl,
    Brt,
    Srv,
    Axfr,
    Zonewalk,
    Crt,
    Snoop,
}

impl ScanType {
    pub fn name(self) -> &'static str {
        match self {
            ScanType::Std => "std",
            ScanType::Rvl => "rvl",
            ScanType::Brt => "brt",
            ScanType::Srv => "srv",
            ScanType::Axfr => "axfr",
            ScanType::Zonewalk => "zonewalk",
            ScanType::Crt => "crt",
            ScanType::Snoop => "snoop",
        }
    }

    /// True when the scan needs `-d`.
    pub fn needs_domain(self) -> bool {
        !matches!(self, ScanType::Rvl | ScanType::Snoop)
    }
}

/// Parses `-t`: scan names separated by commas. Duplicates are dropped and
/// the order is kept.
pub fn parse_types(s: &str) -> Result<Vec<ScanType>, String> {
    let mut out = Vec::new();
    let mut bad = Vec::new();
    for t in s
        .to_ascii_lowercase()
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let ty = match t {
            "std" => ScanType::Std,
            "rvl" => ScanType::Rvl,
            "brt" => ScanType::Brt,
            "srv" => ScanType::Srv,
            "axfr" => ScanType::Axfr,
            "zonewalk" => ScanType::Zonewalk,
            "crt" => ScanType::Crt,
            "snoop" => ScanType::Snoop,
            "tld" | "bing" | "yand" => {
                return Err(format!(
                    "The {t} scan type is not supported by dnsrecon-rs yet"
                ));
            }
            other => {
                bad.push(other.to_string());
                continue;
            }
        };
        if !out.contains(&ty) {
            out.push(ty);
        }
    }
    if !bad.is_empty() {
        return Err(format!(
            "This type of scan is not in the list: {}",
            bad.join(",")
        ));
    }
    if out.is_empty() {
        return Err("This type of scan is not valid".into());
    }
    Ok(out)
}

/// Where the brute force names came from.
#[derive(Clone, Debug, Default)]
pub struct Dictionary {
    /// The file, or `None` for the built-in list.
    pub path: Option<String>,
    /// True when the user named the file with `-D`.
    pub from_user: bool,
    pub words: Vec<String>,
}

/// The names in a wordlist: one per line, blank lines and `#` comments
/// skipped, duplicates dropped.
pub fn parse_wordlist(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    text.lines()
        .map(|l| l.trim().trim_end_matches('.'))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| seen.insert(l.to_ascii_lowercase()))
        .map(str::to_string)
        .collect()
}

/// Everything a run needs, taken from the command line.
#[derive(Clone, Debug)]
pub struct Settings {
    pub domain: Option<String>,
    pub types: Vec<ScanType>,
    pub ranges: Vec<IpRange>,
    pub dictionary: Option<Dictionary>,
    /// Port for the zone's own name servers (AXFR, version and recursion
    /// checks, zone walking).
    pub port: u16,
    pub filter_wildcard: bool,
    pub std_axfr: bool,
    pub std_spf: bool,
    pub std_zonewalk: bool,
    pub std_crt: bool,
    pub threads: usize,
    pub verbose: bool,
    pub check_recursion: bool,
    pub check_version: bool,
    pub nsec3_hashes: bool,
    pub crt_url: String,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            domain: None,
            types: vec![ScanType::Std],
            ranges: Vec::new(),
            dictionary: None,
            port: 53,
            filter_wildcard: false,
            std_axfr: false,
            std_spf: false,
            std_zonewalk: false,
            std_crt: false,
            threads: 10,
            verbose: false,
            check_recursion: true,
            check_version: true,
            nsec3_hashes: false,
            crt_url: crt::DEFAULT_URL.into(),
        }
    }
}

/// A scan that could not run. The message has already been printed.
#[derive(Debug, PartialEq, Eq)]
pub struct Failed;

/// DKIM selectors tried under `_domainkey` by `std`.
pub const DKIM_SELECTORS: &[&str] = &[
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "mail",
    "dkim",
];

/// Number of random names asked for when collecting NSEC3 hashes.
pub const NSEC3_PROBES: usize = 64;

// --- lookups that can run on worker threads --------------------------------

fn answers(c: &Client, qname: &Name, t: RecordType) -> Option<Vec<Record>> {
    match c.lookup(qname, t) {
        Ok(r) if r.rcode() == ResponseCode::NoError => Some(r.message.answers),
        _ => None,
    }
}

fn parse_name(s: &str) -> Option<Name> {
    name(s).ok()
}

/// A and AAAA records for `target`, with any CNAMEs on the way, the way
/// dnsrecon's `get_ip` reports them.
pub fn resolve_host(c: &Client, target: &str) -> Vec<Found> {
    let Some(qname) = parse_name(target) else {
        return Vec::new();
    };
    let mut out: Vec<Found> = Vec::new();
    for t in [RecordType::A, RecordType::AAAA] {
        for r in answers(c, &qname, t).unwrap_or_default() {
            let f = match &r.data {
                RData::CNAME(n) => Found::new("CNAME")
                    .with("name", host(&r.name))
                    .with("target", host(&n.0)),
                RData::A(a) => Found::new("A")
                    .with("name", host(&r.name))
                    .with("address", a.0.to_string()),
                RData::AAAA(a) => Found::new("AAAA")
                    .with("name", host(&r.name))
                    .with("address", a.0.to_string()),
                _ => continue,
            };
            if !out.contains(&f) {
                out.push(f);
            }
        }
    }
    out
}

/// The addresses `target` resolves to, A before AAAA.
pub fn addresses(c: &Client, target: &str) -> Vec<String> {
    resolve_host(c, target)
        .into_iter()
        .filter_map(|f| f.get("address").map(str::to_string))
        .collect()
}

fn txt_strings(r: &Record) -> Option<String> {
    match &r.data {
        RData::TXT(t) => Some(
            t.txt_data
                .iter()
                .map(|s| String::from_utf8_lossy(s))
                .collect::<String>(),
        ),
        _ => None,
    }
}

/// The TXT strings at `target`, each record's strings joined.
pub fn txt(c: &Client, target: &str) -> Vec<String> {
    let Some(qname) = parse_name(target) else {
        return Vec::new();
    };
    answers(c, &qname, RecordType::TXT)
        .unwrap_or_default()
        .iter()
        .filter(|r| r.name.eq_ignore_root(&qname))
        .filter_map(txt_strings)
        .collect()
}

/// The SRV records at `target`, one entry per target address (or `no_ip`).
pub fn srv_records(c: &Client, target: &str) -> Vec<Found> {
    let Some(qname) = parse_name(target) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in answers(c, &qname, RecordType::SRV).unwrap_or_default() {
        let RData::SRV(s) = &r.data else { continue };
        let tgt = host(&s.target);
        let mut addrs = if tgt == "." {
            Vec::new()
        } else {
            addresses(c, &tgt)
        };
        if addrs.is_empty() {
            addrs.push("no_ip".into());
        }
        for a in addrs {
            out.push(
                Found::new("SRV")
                    .with("name", host(&r.name))
                    .with("target", tgt.clone())
                    .with("address", a)
                    .with("port", s.port.to_string()),
            );
        }
    }
    out
}

/// PTR records for an address.
pub fn ptr(c: &Client, ip: IpAddr) -> Vec<Found> {
    answers(c, &range::reverse_name(ip), RecordType::PTR)
        .unwrap_or_default()
        .iter()
        .filter_map(|r| match &r.data {
            RData::PTR(p) => Some(
                Found::new("PTR")
                    .with("name", host(&p.0))
                    .with("address", ip.to_string()),
            ),
            _ => None,
        })
        .collect()
}

fn dnssec_algorithm(n: u8) -> String {
    match n {
        1 => "RSAMD5".into(),
        3 => "DSA".into(),
        5 => "RSASHA1".into(),
        6 => "DSANSEC3SHA1".into(),
        7 => "RSASHA1NSEC3SHA1".into(),
        8 => "RSASHA256".into(),
        10 => "RSASHA512".into(),
        12 => "ECCGOST".into(),
        13 => "ECDSAP256SHA256".into(),
        14 => "ECDSAP384SHA384".into(),
        15 => "ED25519".into(),
        16 => "ED448".into(),
        n => n.to_string(),
    }
}

/// How a zone denies names that do not exist.
#[derive(Debug, PartialEq, Eq)]
pub enum Denial {
    Nsec,
    Nsec3(Nsec3Params, Vec<Nsec3Hash>),
    None,
}

fn denial_from(resp: &Response) -> Denial {
    let auth = &resp.message.authorities;
    let n3 = zonewalk::nsec3_records(auth);
    if let Some((p, _)) = n3.first() {
        return Denial::Nsec3(p.clone(), n3.into_iter().map(|(_, h)| h).collect());
    }
    if !zonewalk::nsec_links(auth).is_empty() {
        return Denial::Nsec;
    }
    Denial::None
}

/// Asks for a name that cannot exist under `zone` with the DO bit set and
/// looks at what the denial carries.
pub fn denial_type(c: &Client, zone: &Name) -> Result<Denial, Error> {
    let probe = Name::from_ascii(format!(
        "{}.{}",
        wildcard::random_label(16),
        zone.to_ascii()
    ))
    .map_err(|e| Error::Malformed(e.to_string()))?;
    let r = c.lookup_dnssec(&probe, RecordType::A)?;
    Ok(denial_from(&r))
}

fn txt_found(domain: &str, name: &str, strings: String) -> Found {
    Found::new("TXT")
        .with("domain", domain)
        .with("name", name)
        .with("strings", strings)
}

// --- the runner -------------------------------------------------------------

/// Runs the scans in [`Settings`] and collects what they find.
pub struct Recon<'p, W: Write> {
    pub client: Client,
    pub settings: Settings,
    p: &'p mut Printer<W>,
    pub records: Vec<Found>,
    failed: bool,
}

impl<'p, W: Write> Recon<'p, W> {
    pub fn new(client: Client, settings: Settings, p: &'p mut Printer<W>) -> Recon<'p, W> {
        Recon {
            client,
            settings,
            p,
            records: Vec::new(),
            failed: false,
        }
    }

    fn timeout_secs(&self) -> String {
        let t = self.client.options.timeout.as_secs_f64();
        format!("{t}")
    }

    fn timeout_help(&mut self) {
        let t = self.timeout_secs();
        self.p.error(
            "A timeout error occurred. Make sure you can reach the target DNS servers directly",
        );
        self.p.error(&format!(
            "and requests are not being filtered. Increase the timeout from {t} seconds with --lifetime <time>."
        ));
    }

    fn domain(&self) -> String {
        self.settings
            .domain
            .clone()
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_string()
    }

    fn server(&self, ip: &str) -> Option<SocketAddr> {
        ip.parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.settings.port))
    }

    /// Runs every scan in order. `Err` when one of them could not run; the
    /// others still run and the records found so far are kept.
    pub fn run(&mut self) -> Result<(), Failed> {
        let types = self.settings.types.clone();
        for t in types {
            let r = match t {
                ScanType::Std => {
                    let d = self.domain();
                    self.p.status(&format!(
                        "std: Performing General Enumeration against: {d}..."
                    ));
                    self.std()
                }
                ScanType::Axfr => self.axfr().map(|n| {
                    if n == 0 {
                        self.p.error("axfr: No records were returned.");
                    }
                }),
                ScanType::Brt => self.brt(),
                ScanType::Srv => {
                    let d = self.domain();
                    self.p.status(&format!(
                        "srv: Enumerating Common SRV Records against {d}..."
                    ));
                    self.srv();
                    Ok(())
                }
                ScanType::Rvl => self.rvl(&self.settings.ranges.clone()),
                ScanType::Zonewalk => self.zonewalk(),
                ScanType::Crt => {
                    let d = self.domain();
                    self.p.status(&format!(
                        "crt: Performing Crt.sh Search Enumeration against {d}..."
                    ));
                    self.crt()
                }
                ScanType::Snoop => self.snoop(),
            };
            if r.is_err() {
                self.failed = true;
                if t == ScanType::Std {
                    // Nothing else can work if the domain doesn't resolve.
                    break;
                }
            }
        }
        if self.failed { Err(Failed) } else { Ok(()) }
    }

    /// Probes for a wildcard and reports it.
    pub fn check_wildcard(&mut self, domain: &str) -> Option<Wildcard> {
        let probes: Vec<Vec<Found>> = wildcard::probe_names(domain)
            .iter()
            .map(|n| resolve_host(&self.client, n))
            .collect();
        let w = Wildcard::from_probes(&probes)?;
        self.p.warn("Wildcard resolution is enabled on this domain");
        for v in w.values() {
            self.p.warn(&format!("It is resolving to {v}"));
        }
        self.p
            .warn("All queries will resolve to this list of addresses!!");
        Some(w)
    }

    // --- std ---

    fn std(&mut self) -> Result<(), Failed> {
        let d = self.domain();
        let Some(zone) = parse_name(&d) else {
            self.p.error(&format!("Could not resolve domain: {d}"));
            return Err(Failed);
        };
        // The SOA query first: it tells whether the domain exists and
        // whether any server answers at all.
        let soa = match self.client.lookup(&zone, RecordType::SOA) {
            Ok(r) if r.rcode() == ResponseCode::NXDomain => {
                self.p.error(&format!("Could not resolve domain: {d}"));
                return Err(Failed);
            }
            Ok(r) => r,
            Err(Error::Timeout) => {
                self.timeout_help();
                return Err(Failed);
            }
            Err(e) => {
                self.p.error(&format!(
                    "All nameservers failed to answer the SOA query for {d}: {e}"
                ));
                return Err(Failed);
            }
        };

        self.check_wildcard(&d);

        let mut failed = false;
        if self.settings.std_axfr && self.axfr().is_err() {
            failed = true;
        }

        self.dnssec_check(&zone);

        // SOA
        let mnames: Vec<String> = soa
            .message
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::SOA(s) => Some(host(&s.mname)),
                _ => None,
            })
            .collect();
        if mnames.is_empty() {
            self.p.error(&format!("No SOA records found for {d}"));
        }
        for m in mnames {
            for a in addresses(&self.client, &m) {
                let f = Found::new("SOA")
                    .with("domain", d.as_str())
                    .with("mname", m.as_str())
                    .with("address", a);
                self.p.record(Level::Status, &f);
                self.records.push(f);
            }
        }

        // NS, with version and recursion checks on each address.
        match self.client.lookup(&zone, RecordType::NS) {
            Ok(r) => {
                let targets: Vec<String> = r
                    .message
                    .answers
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::NS(n) => Some(host(&n.0)),
                        _ => None,
                    })
                    .collect();
                if targets.is_empty() {
                    self.p
                        .error(&format!("Could not Resolve NS Records for {d}"));
                }
                for t in targets {
                    for a in addresses(&self.client, &t) {
                        let f = Found::new("NS")
                            .with("domain", d.as_str())
                            .with("target", t.as_str())
                            .with("address", a.as_str());
                        self.p.record(Level::Status, &f);
                        let version = self.bind_version(&a);
                        let recursive = self.recursion(&a);
                        self.records.push(
                            f.with("recursive", if recursive { "True" } else { "False" })
                                .with("Version", version),
                        );
                    }
                }
            }
            Err(_) => self.p.error(&format!(
                "All nameservers failed to answer the NS query for {d}"
            )),
        }

        // MX
        let mx = answers(&self.client, &zone, RecordType::MX).unwrap_or_default();
        let mut exchanges: Vec<String> = mx
            .iter()
            .filter_map(|r| match &r.data {
                RData::MX(m) => Some(host(&m.exchange)),
                _ => None,
            })
            .collect();
        exchanges.dedup();
        if exchanges.is_empty() {
            self.p
                .error(&format!("Could not Resolve MX Records for {d}"));
        }
        for e in exchanges {
            if e == "." {
                self.p
                    .status(&format!("\t MX . (a null MX record: {d} accepts no mail)"));
                continue;
            }
            for a in addresses(&self.client, &e) {
                let f = Found::new("MX")
                    .with("domain", d.as_str())
                    .with("exchange", e.as_str())
                    .with("address", a);
                self.p.record(Level::Status, &f);
                self.records.push(f);
            }
        }

        // A and AAAA for the domain itself.
        for f in resolve_host(&self.client, &d) {
            let f = f.with("domain", d.as_str());
            self.p.record(Level::Status, &f);
            self.records.push(f);
        }

        // SPF, TXT, DMARC and DKIM.
        let mut spf_text = Vec::new();
        for r in answers(&self.client, &zone, RecordType::Unknown(99)).unwrap_or_default() {
            if let RData::Unknown { rdata, .. } = &r.data {
                let s = char_strings(&rdata.anything);
                let f = Found::new("SPF")
                    .with("domain", d.as_str())
                    .with("strings", s.as_str());
                self.p.record(Level::Status, &f);
                self.records.push(f);
                spf_text.push(s);
            }
        }
        let mut txt_names = vec![d.clone(), format!("_dmarc.{d}"), format!("_domainkey.{d}")];
        txt_names.extend(DKIM_SELECTORS.iter().map(|s| format!("{s}._domainkey.{d}")));
        for n in txt_names {
            for s in txt(&self.client, &n) {
                spf_text.push(s.clone());
                let f = txt_found(&d, &n, s);
                self.p.record(Level::Status, &f);
                self.records.push(f);
            }
        }

        // CAA
        for r in answers(&self.client, &zone, RecordType::CAA).unwrap_or_default() {
            if let RData::CAA(c) = &r.data {
                let f = Found::new("CAA")
                    .with("domain", d.as_str())
                    .with("name", host(&r.name))
                    .with("strings", c.to_string());
                self.p.record(Level::Status, &f);
                self.records.push(f);
            }
        }

        if self.settings.std_spf {
            self.spf_reverse(&spf_text);
        }

        self.p.status("Enumerating SRV Records");
        self.srv();

        if self.settings.std_crt {
            self.p.status("Performing Crt.sh Search Enumeration");
            if self.crt().is_err() {
                failed = true;
            }
        }
        if self.settings.std_zonewalk && self.zonewalk().is_err() {
            failed = true;
        }
        if failed { Err(Failed) } else { Ok(()) }
    }

    fn dnssec_check(&mut self, zone: &Name) {
        let d = self.domain();
        let keys: Vec<(u16, u8, Vec<u8>)> =
            match self.client.lookup_dnssec(zone, RecordType::DNSKEY) {
                Ok(r) => r
                    .message
                    .answers
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::DNSSEC(DNSSECRData::DNSKEY(k)) => {
                            use hickory_proto::dnssec::PublicKey;
                            let pk = k.public_key();
                            Some((
                                k.flags(),
                                u8::from(pk.algorithm()),
                                pk.public_bytes().to_vec(),
                            ))
                        }
                        _ => None,
                    })
                    .collect(),
                Err(_) => {
                    self.p.error(&format!(
                        "All nameservers failed to answer the DNSSEC query for {d}"
                    ));
                    return;
                }
            };
        if keys.is_empty() {
            self.p.error(&format!("DNSSEC is not configured for {d}"));
            return;
        }
        self.p.status(&format!("DNSSEC is configured for {d}"));
        let kind = match denial_type(&self.client, zone) {
            Ok(Denial::Nsec) => "NSEC",
            Ok(Denial::Nsec3(..)) => "NSEC3",
            _ => "",
        };
        self.p.status("DNSKEYs:");
        for (flags, alg, key) in keys {
            let role = if flags & 1 == 1 { "KSk" } else { "ZSK" };
            let hex = hex_chunks(&key);
            self.p
                .status(&format!("\t{kind} {role} {} {hex}", dnssec_algorithm(alg)));
        }
    }

    fn bind_version(&mut self, ip: &str) -> String {
        if !self.settings.check_version {
            return String::new();
        }
        let Some(server) = self.server(ip) else {
            return String::new();
        };
        let Ok(vb) = Name::from_ascii("version.bind.") else {
            return String::new();
        };
        let q = build_query(&vb, RecordType::TXT, DNSClass::CH, false, false);
        let Ok(r) = self.client.ask(server, &q) else {
            return String::new();
        };
        let Some(v) = r.message.answers.iter().find_map(txt_strings) else {
            return String::new();
        };
        let v = format!("\"{v}\"");
        self.p.status(&format!("\t Bind Version for {ip} {v}"));
        v
    }

    fn recursion(&mut self, ip: &str) -> bool {
        if !self.settings.check_recursion {
            return false;
        }
        let Some(server) = self.server(ip) else {
            return false;
        };
        let Ok(probe) = Name::from_ascii("www.example.com.") else {
            return false;
        };
        let q = build_query(&probe, RecordType::NS, DNSClass::IN, true, false);
        match self.client.ask(server, &q) {
            Ok(r) if r.message.metadata.recursion_available => {
                self.p
                    .error(&format!("\t Recursion enabled on NS Server {ip}"));
                true
            }
            _ => false,
        }
    }

    fn spf_reverse(&mut self, texts: &[String]) {
        self.p
            .status("Expanding IP ranges found in DNS and TXT records for Reverse Look-up");
        let mut ranges = Vec::new();
        let mut pending: Vec<String> = texts.to_vec();
        let mut lookups = 0;
        let mut seen = HashSet::new();
        while let Some(t) = pending.pop() {
            let spf = range::parse_spf(&t);
            ranges.extend(spf.ranges);
            for inc in spf.includes {
                // SPF itself allows ten DNS lookups.
                if lookups < 10 && seen.insert(inc.clone()) {
                    lookups += 1;
                    pending.extend(txt(&self.client, &inc));
                }
            }
        }
        if ranges.is_empty() {
            self.p
                .status("No IP Ranges were found in SPF and TXT Records");
            return;
        }
        self.p.status("Performing Reverse Look-up of SPF Ranges");
        let _ = self.rvl(&ranges);
    }

    // --- srv ---

    fn srv(&mut self) -> usize {
        let d = self.domain();
        let names = srv::names(&d);
        let client = self.client.clone();
        let verbose = self.settings.verbose;
        let mut found = Vec::new();
        let p = &mut *self.p;
        parallel::ordered(
            &names,
            self.settings.threads,
            |n| srv_records(&client, n),
            |i, recs| {
                if verbose {
                    p.status(&format!("Trying {}...", names[i]));
                }
                for f in recs {
                    let f = f.with("domain", d.as_str());
                    p.record(Level::Good, &f);
                    found.push(f);
                }
            },
        );
        let n = found.len();
        if n == 0 {
            self.p.error(&format!("No SRV Records Found for {d}"));
        } else {
            self.p.good(&format!("{n} Records Found"));
        }
        self.records.extend(found);
        n
    }

    // --- rvl ---

    fn rvl(&mut self, ranges: &[IpRange]) -> Result<(), Failed> {
        let mut found = Vec::new();
        for r in ranges {
            let ips = match range::expand(std::slice::from_ref(r)) {
                Ok(v) => v,
                Err(e) => {
                    self.p.error(&e);
                    return Err(Failed);
                }
            };
            self.p.status(&format!(
                "Performing Reverse Lookup from {} to {}",
                r.first, r.last
            ));
            let client = self.client.clone();
            let verbose = self.settings.verbose;
            let p = &mut *self.p;
            parallel::ordered(
                &ips,
                self.settings.threads,
                |ip| ptr(&client, *ip),
                |i, recs| {
                    if verbose {
                        p.status(&format!("Trying {}", ips[i]));
                    }
                    for f in recs {
                        p.record(Level::Good, &f);
                        found.push(f);
                    }
                },
            );
        }
        self.p.good(&format!("{} Records Found", found.len()));
        self.records.extend(found);
        Ok(())
    }

    // --- brt ---

    fn brt(&mut self) -> Result<(), Failed> {
        let d = self.domain();
        let Some(dict) = self.settings.dictionary.clone() else {
            self.p
                .error("No valid dictionary files have been specified or found within the tool");
            return Err(Failed);
        };
        self.p.status(&format!(
            "brt: Performing host and subdomain brute force against {d}..."
        ));
        let w = self.check_wildcard(&d);
        if w.is_some() && !self.settings.filter_wildcard {
            self.p.status(
                "Records that resolve to the wildcard addresses are kept; -f filters them out",
            );
        }
        let targets: Vec<String> = dict.words.iter().map(|w| format!("{w}.{d}")).collect();
        let client = self.client.clone();
        let verbose = self.settings.verbose;
        let filter = self.settings.filter_wildcard;
        let mut found = Vec::new();
        let p = &mut *self.p;
        parallel::ordered(
            &targets,
            self.settings.threads,
            |t| resolve_host(&client, t),
            |i, recs| {
                if verbose {
                    p.status(&format!("Trying {}", targets[i]));
                }
                let recs = if filter {
                    wildcard::filter(recs, w.as_ref())
                } else {
                    recs
                };
                for f in recs {
                    p.record(Level::Good, &f);
                    found.push(f);
                }
            },
        );
        self.p.good(&format!("{} Records Found", found.len()));
        self.records.extend(found);
        Ok(())
    }

    // --- axfr ---

    /// Tries a zone transfer from every name server of the domain and
    /// returns the number of records transferred.
    pub fn axfr(&mut self) -> Result<usize, Failed> {
        let d = self.domain();
        let Some(zone) = parse_name(&d) else {
            return Err(Failed);
        };
        self.p
            .status(&format!("Checking for Zone Transfer for {d} name servers"));
        self.p.status("Resolving SOA Record");
        let mut servers: Vec<(String, String)> = Vec::new();
        let soa = answers(&self.client, &zone, RecordType::SOA);
        match &soa {
            Some(recs) if !recs.is_empty() => {
                for r in recs {
                    if let RData::SOA(s) = &r.data {
                        let m = host(&s.mname);
                        for a in addresses(&self.client, &m) {
                            self.p.good(&format!("\t SOA {m} {a}"));
                            servers.push((m.clone(), a));
                        }
                    }
                }
            }
            _ => self.p.error("Could not obtain the domains SOA Record."),
        }
        self.p.status("Resolving NS Records");
        match answers(&self.client, &zone, RecordType::NS) {
            Some(recs) if !recs.is_empty() => {
                self.p.status("NS Servers found:");
                for r in &recs {
                    if let RData::NS(n) = &r.data {
                        let t = host(&n.0);
                        for a in addresses(&self.client, &t) {
                            self.p.good(&format!("\t NS {t} {a}"));
                            servers.push((t.clone(), a));
                        }
                    }
                }
            }
            _ => self.p.error("Could not Resolve NS Records"),
        }
        if servers.is_empty() {
            self.p
                .error(&format!("No name server addresses found for {d}"));
            return Err(Failed);
        }
        self.p
            .status("Removing any duplicate NS server IP Addresses...");
        let mut seen = HashSet::new();
        let ips: Vec<String> = servers
            .into_iter()
            .map(|(_, a)| a)
            .filter(|a| seen.insert(a.clone()))
            .collect();

        let port = self.settings.port;
        let timeout = self.client.options.timeout;
        let mut total = 0;
        for ip in ips {
            self.p.status(" ");
            self.p.status(&format!("Trying NS server {ip}"));
            let Some(server) = self.server(&ip) else {
                continue;
            };
            if let Some(l) = &self.client.options.limiter {
                l.wait();
            }
            let info = |ok: bool| {
                Found::new("info")
                    .with("ns_server", ip.as_str())
                    .with("zone_transfer", if ok { "success" } else { "failed" })
            };
            if !client::tcp_open(server, timeout) {
                self.p.error(&format!("Zone Transfer Failed for {ip}!"));
                self.p.error(&format!("Port {port} TCP is being filtered"));
                self.records.push(info(false));
                continue;
            }
            self.p.good(&format!("{ip} Has port {port} TCP Open"));
            if let Some(l) = &self.client.options.limiter {
                l.wait();
            }
            match client::axfr(&zone, server, timeout) {
                Ok(recs) => {
                    self.p.good("Zone Transfer was successful!!");
                    let found = self.zone_records(&recs, &ip);
                    total += found.len();
                    self.records.push(info(true));
                    self.records.extend(found);
                }
                Err(e) => {
                    let why = match e {
                        Error::Rcode(_) => format!("Zone transfer error: {e}"),
                        _ => e.to_string(),
                    };
                    self.p.error(&format!("Zone Transfer Failed ({why})"));
                    self.records.push(info(false));
                }
            }
        }
        Ok(total)
    }

    /// Turns transferred records into found records, printing each.
    fn zone_records(&mut self, recs: &[Record], server: &str) -> Vec<Found> {
        // Addresses from the zone itself, so targets need no extra queries.
        let mut addrs: Vec<(String, String)> = Vec::new();
        for r in recs {
            match &r.data {
                RData::A(a) => addrs.push((host(&r.name).to_ascii_lowercase(), a.0.to_string())),
                RData::AAAA(a) => addrs.push((host(&r.name).to_ascii_lowercase(), a.0.to_string())),
                _ => {}
            }
        }
        // Names outside the zone are looked up, once each.
        let mut cache: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let client = self.client.clone();
        let mut lookup = |n: &str| -> Vec<String> {
            let n = n.to_ascii_lowercase();
            let v: Vec<String> = addrs
                .iter()
                .filter(|(k, _)| *k == n)
                .map(|(_, a)| a.clone())
                .collect();
            if !v.is_empty() {
                return v;
            }
            let v = cache
                .entry(n.clone())
                .or_insert_with(|| {
                    if n == "." {
                        Vec::new()
                    } else {
                        addresses(&client, &n)
                    }
                })
                .clone();
            if v.is_empty() {
                vec!["no_ip".to_string()]
            } else {
                v
            }
        };
        let mut out = Vec::new();
        for r in recs {
            let owner = host(&r.name);
            let base = |t: &str| {
                Found::new(t)
                    .with("zone_server", server)
                    .with("name", owner.as_str())
            };
            let mut fs: Vec<Found> = Vec::new();
            match &r.data {
                RData::SOA(s) => {
                    let m = host(&s.mname);
                    for a in lookup(&m) {
                        fs.push(base("SOA").with("mname", m.as_str()).with("address", a));
                    }
                }
                RData::NS(n) => {
                    let t = host(&n.0);
                    for a in lookup(&t) {
                        fs.push(base("NS").with("target", t.as_str()).with("address", a));
                    }
                }
                RData::MX(m) => {
                    let e = host(&m.exchange);
                    for a in lookup(&e) {
                        fs.push(base("MX").with("exchange", e.as_str()).with("address", a));
                    }
                }
                RData::A(a) => fs.push(base("A").with("address", a.0.to_string())),
                RData::AAAA(a) => fs.push(base("AAAA").with("address", a.0.to_string())),
                RData::CNAME(c) => fs.push(base("CNAME").with("target", host(&c.0))),
                RData::PTR(p) => fs.push(base("PTR").with("target", host(&p.0))),
                RData::SRV(s) => {
                    let t = host(&s.target);
                    for a in lookup(&t) {
                        fs.push(
                            base("SRV")
                                .with("target", t.as_str())
                                .with("address", a)
                                .with("port", s.port.to_string()),
                        );
                    }
                }
                RData::TXT(_) => {
                    fs.push(base("TXT").with("strings", txt_strings(r).unwrap_or_default()));
                }
                other => {
                    let t = r.record_type().to_string();
                    fs.push(base(&t).with("strings", other.to_string()));
                }
            }
            for f in fs {
                self.p.record(Level::Status, &f);
                out.push(f);
            }
        }
        out
    }

    // --- zonewalk ---

    fn zonewalk(&mut self) -> Result<(), Failed> {
        let d = self.domain();
        let Some(zone) = parse_name(&d) else {
            return Err(Failed);
        };
        self.p.status(&format!("Performing NSEC Zone Walk for {d}"));
        self.p.status(&format!("Getting SOA record for {d}"));
        // Walk against the primary name server, as dnsrecon does.
        let mut walker = self.client.clone();
        let mname = answers(&self.client, &zone, RecordType::SOA)
            .unwrap_or_default()
            .iter()
            .find_map(|r| match &r.data {
                RData::SOA(s) => Some(host(&s.mname)),
                _ => None,
            });
        match mname
            .map(|m| addresses(&self.client, &m))
            .and_then(|a| a.into_iter().next())
        {
            Some(ip) => {
                self.p.status(&format!("Name Server {ip} will be used"));
                if let Some(s) = self.server(&ip) {
                    walker = self.client.with_servers(vec![s]);
                }
            }
            None => self
                .p
                .error("This zone appears to be misconfigured, no SOA record found."),
        }

        match denial_type(&walker, &zone) {
            Ok(Denial::Nsec3(params, hashes)) => {
                self.p.error(&format!(
                    "{d} uses NSEC3: names are hashed, so the zone is not walkable"
                ));
                self.p.status(&format!(
                    "NSEC3 parameters: algorithm {}, {} iterations, salt {}{}",
                    params.algorithm,
                    params.iterations,
                    params.salt_hex(),
                    if params.opt_out { ", opt-out" } else { "" }
                ));
                if self.settings.nsec3_hashes {
                    self.nsec3_hashes(&walker, &zone, params, hashes);
                } else {
                    self.p
                        .status("Use --nsec3-hashes to collect the hashes for offline cracking");
                }
                return Ok(());
            }
            Ok(_) => {}
            Err(Error::Timeout) => {
                self.timeout_help();
                return Err(Failed);
            }
            Err(e) => {
                self.p.error(&format!(
                    "SoA nameserver failed to answer the DNSSEC query for {d}: {e}"
                ));
                return Err(Failed);
            }
        }

        let w = zonewalk::walk(&zone, |n| nsec_for(&walker, n));
        let mut found = Vec::new();
        for (owner, types) in &w.names {
            let o = host(owner);
            let mut recs = Vec::new();
            if types.contains(&RecordType::SRV) {
                recs.extend(srv_records(&walker, &o));
            }
            if types
                .iter()
                .any(|t| matches!(t, RecordType::A | RecordType::AAAA | RecordType::CNAME))
            {
                recs.extend(resolve_host(&walker, &o));
            }
            if recs.is_empty() && types.contains(&RecordType::TXT) {
                recs.extend(txt(&walker, &o).into_iter().map(|s| txt_found(&d, &o, s)));
            }
            if recs.is_empty() {
                let list: Vec<String> = types
                    .iter()
                    .filter(|t| !matches!(t, RecordType::RRSIG | RecordType::NSEC))
                    .map(|t| t.to_string())
                    .collect();
                recs.push(
                    Found::new("NSEC")
                        .with("name", o.as_str())
                        .with("strings", list.join(" ")),
                );
            }
            for f in recs {
                self.p.record(Level::Status, &f);
                found.push(f);
            }
        }
        if let Some(e) = &w.error {
            self.p.error(&format!("Zone walk stopped: {e}"));
        }
        if w.names.is_empty() {
            self.p.error("Zone could not be walked");
        } else {
            self.p.good(&format!("{} records found", found.len()));
        }
        self.records.extend(found);
        Ok(())
    }

    fn nsec3_hashes(
        &mut self,
        walker: &Client,
        zone: &Name,
        params: Nsec3Params,
        first: Vec<Nsec3Hash>,
    ) {
        let mut hashes: BTreeSet<Nsec3Hash> = first.into_iter().collect();
        let probes: Vec<usize> = (0..NSEC3_PROBES).collect();
        let mut more = Vec::new();
        parallel::ordered(
            &probes,
            self.settings.threads,
            |_| denial_type(walker, zone),
            |_, r| {
                if let Ok(Denial::Nsec3(_, h)) = r {
                    more.extend(h);
                }
            },
        );
        hashes.extend(more);
        let z = host(zone);
        for h in &hashes {
            let f = Found::new("NSEC3")
                .with("name", format!("{}.{z}", h.owner))
                .with("next", h.next.as_str())
                .with("algorithm", params.algorithm.to_string())
                .with("iterations", params.iterations.to_string())
                .with("salt", params.salt_hex());
            self.p.good(&format!("\t NSEC3 {}.{z} {}", h.owner, h.next));
            self.records.push(f);
        }
        self.p
            .good(&format!("{} NSEC3 hashes collected", hashes.len()));
    }

    // --- crt ---

    fn crt(&mut self) -> Result<(), Failed> {
        let d = self.domain();
        let timeout = Duration::from_secs(30).max(self.client.options.timeout);
        let body = match crt::fetch(&self.settings.crt_url, &d, timeout) {
            Ok(b) => b,
            Err(e) => {
                self.p.error(&format!("crt.sh lookup failed: {e}"));
                return Err(Failed);
            }
        };
        let names = match crt::parse(&body, &d) {
            Ok(n) => n,
            Err(e) => {
                self.p.error(&format!("crt.sh lookup failed: {e}"));
                return Err(Failed);
            }
        };
        let client = self.client.clone();
        let mut found = Vec::new();
        let p = &mut *self.p;
        parallel::ordered(
            &names,
            self.settings.threads,
            |n| resolve_host(&client, n),
            |_, recs| {
                for f in recs {
                    p.record(Level::Status, &f);
                    found.push(f);
                }
            },
        );
        self.p.good(&format!("{} Records Found", found.len()));
        self.records.extend(found);
        Ok(())
    }

    // --- snoop ---

    fn snoop(&mut self) -> Result<(), Failed> {
        let (Some(dict), Some(&server)) = (
            self.settings.dictionary.clone(),
            self.client.servers.first(),
        ) else {
            self.p.error(
                "snoop: A dictionary file and at least one Name Server have to be specified!",
            );
            return Err(Failed);
        };
        if !dict.from_user {
            self.p.error(
                "snoop: A dictionary file and at least one Name Server have to be specified!",
            );
            return Err(Failed);
        }
        self.p.status(&format!(
            "snoop: Performing Cache Snooping against NS Server: {}...",
            server.ip()
        ));
        let client = self.client.clone();
        let mut found = Vec::new();
        let p = &mut *self.p;
        parallel::ordered(
            &dict.words,
            self.settings.threads,
            |w| {
                let Some(n) = parse_name(w) else {
                    return Vec::new();
                };
                let q = build_query(&n, RecordType::A, DNSClass::IN, false, false);
                client
                    .ask(server, &q)
                    .map(|r| r.message.answers)
                    .unwrap_or_default()
            },
            |_, recs| {
                for r in recs {
                    let owner = r.name.to_ascii();
                    let f = match &r.data {
                        RData::A(a) => Found::new("A")
                            .with("name", owner.as_str())
                            .with("ttl", r.ttl.to_string())
                            .with("address", a.0.to_string()),
                        RData::CNAME(c) => Found::new("CNAME")
                            .with("name", owner.as_str())
                            .with("ttl", r.ttl.to_string())
                            .with("target", c.0.to_ascii()),
                        _ => continue,
                    };
                    let detail = match f.get("address") {
                        Some(a) => format!("Address: {a} Type: A"),
                        None => format!("Target: {} Type: CNAME", f.get("target").unwrap_or("")),
                    };
                    p.status(&format!("\tName: {owner} TTL: {} {detail}", r.ttl));
                    found.push(f);
                }
            },
        );
        self.p.good(&format!("{} Records Found", found.len()));
        self.records.extend(found);
        Ok(())
    }
}

/// Hex in groups of 32 digits, the way dnsrecon prints DNSSEC keys.
pub fn hex_chunks(data: &[u8]) -> String {
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(32)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Joins the character-strings of TXT-like record data (such as type 99,
/// SPF, which hickory leaves undecoded).
pub fn char_strings(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < raw.len() {
        let len = raw[i] as usize;
        let end = (i + 1 + len).min(raw.len());
        out.push_str(&String::from_utf8_lossy(&raw[i + 1..end]));
        i = end;
    }
    out
}

/// The NSEC record for `n`: asked for directly, and if the answer has none
/// (some servers refuse NSEC queries), from the denial of a name just after
/// `n`.
pub fn nsec_for(c: &Client, n: &Name) -> Result<Option<Link>, Error> {
    let r = c.lookup_dnssec(n, RecordType::NSEC)?;
    let links = zonewalk::nsec_links(&r.message.answers);
    if let Some(l) = zonewalk::link_for(n, &links) {
        return Ok(Some(l.clone()));
    }
    let links = zonewalk::nsec_links(&r.message.authorities);
    if let Some(l) = zonewalk::link_for(n, &links) {
        return Ok(Some(l.clone()));
    }
    // \000.name sorts right after name.
    let next = n
        .prepend_label(
            hickory_proto::rr::Label::from_raw_bytes(&[0])
                .map_err(|e| Error::Malformed(e.to_string()))?,
        )
        .map_err(|e| Error::Malformed(e.to_string()))?;
    let r = c.lookup_dnssec(&next, RecordType::A)?;
    let links = zonewalk::nsec_links(&r.message.authorities);
    Ok(zonewalk::link_for(&next, &links).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_types() {
        assert_eq!(
            parse_types("std,AXFR, brt,std").unwrap(),
            vec![ScanType::Std, ScanType::Axfr, ScanType::Brt]
        );
        let all = parse_types("std,rvl,brt,srv,axfr,zonewalk,crt,snoop").unwrap();
        assert_eq!(all.len(), 8);
        for t in &all {
            assert_eq!(parse_types(t.name()).unwrap(), vec![*t]);
        }
        assert!(!ScanType::Rvl.needs_domain());
        assert!(!ScanType::Snoop.needs_domain());
        assert!(ScanType::Std.needs_domain());
        assert_eq!(
            parse_types("std,foo,bar").unwrap_err(),
            "This type of scan is not in the list: foo,bar"
        );
        assert!(parse_types("bing").unwrap_err().contains("not supported"));
        assert_eq!(
            parse_types(",").unwrap_err(),
            "This type of scan is not valid"
        );
    }

    #[test]
    fn wordlists() {
        let w = parse_wordlist("www\n# comment\n\n  mail \nWWW\nftp.\n");
        assert_eq!(w, vec!["www", "mail", "ftp"]);
    }

    #[test]
    fn character_strings() {
        assert_eq!(char_strings(b"\x05hello\x06 world"), "hello world");
        assert_eq!(char_strings(b"\x09short"), "short");
        assert_eq!(char_strings(b""), "");
    }

    #[test]
    fn hex_groups() {
        assert_eq!(hex_chunks(&[0xab; 17]), format!("{} ab", "ab".repeat(16)));
        assert_eq!(hex_chunks(&[]), "");
    }

    #[test]
    fn algorithms() {
        assert_eq!(dnssec_algorithm(8), "RSASHA256");
        assert_eq!(dnssec_algorithm(13), "ECDSAP256SHA256");
        assert_eq!(dnssec_algorithm(15), "ED25519");
        assert_eq!(dnssec_algorithm(200), "200");
        for n in [1, 3, 5, 6, 7, 10, 12, 14, 16] {
            assert!(
                dnssec_algorithm(n)
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric())
            );
        }
    }

    #[test]
    fn default_settings() {
        let s = Settings::default();
        assert_eq!(s.threads, 10);
        assert_eq!(s.port, 53);
        assert_eq!(s.types, vec![ScanType::Std]);
    }
}
