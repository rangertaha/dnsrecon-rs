//! Sending queries over UDP and TCP, and zone transfers.
//!
//! The shape follows dig-rs's client: [`exchange`] sends one message to one
//! server and waits for the matching reply, and [`Client`] adds several
//! servers, retries on timeout and the switch to TCP when a UDP reply comes
//! back truncated. On top of that every query waits for a slot from a shared
//! [`Limiter`], so a scan with many threads still keeps to a fixed rate.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, Record, RecordType};

use crate::Error;

/// How a message travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
        })
    }
}

/// A reply and where it came from.
#[derive(Clone, Debug)]
pub struct Response {
    pub message: Message,
    pub server: SocketAddr,
    pub transport: Transport,
    /// Time from sending the query to receiving the reply.
    pub elapsed: Duration,
}

impl Response {
    /// The reply's response code.
    pub fn rcode(&self) -> ResponseCode {
        self.message.metadata.response_code
    }
}

/// Spaces queries out to at most a given number per second, across all the
/// threads that share it.
#[derive(Debug)]
pub struct Limiter {
    interval: Duration,
    next: Mutex<Instant>,
}

impl Limiter {
    /// A limiter for `per_sec` queries a second, or `None` for no limit
    /// when `per_sec` is 0.
    pub fn new(per_sec: u32) -> Option<Arc<Limiter>> {
        if per_sec == 0 {
            return None;
        }
        Some(Arc::new(Limiter {
            interval: Duration::from_secs(1) / per_sec,
            next: Mutex::new(Instant::now()),
        }))
    }

    /// Blocks until the caller may send its next query.
    pub fn wait(&self) {
        let slot = {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let slot = (*next).max(now);
            *next = slot + self.interval;
            slot
        };
        let now = Instant::now();
        if slot > now {
            std::thread::sleep(slot - now);
        }
    }
}

/// Settings for a [`Client`].
#[derive(Clone, Debug)]
pub struct Options {
    /// Use TCP from the start.
    pub tcp: bool,
    /// Time to wait for each reply.
    pub timeout: Duration,
    /// Attempts per server (at least 1).
    pub tries: u32,
    /// Shared rate limit for every query this client (and its clones) sends.
    pub limiter: Option<Arc<Limiter>>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            tcp: false,
            timeout: Duration::from_secs(3),
            tries: 2,
            limiter: None,
        }
    }
}

/// A stub client for a list of servers.
#[derive(Clone, Debug)]
pub struct Client {
    pub servers: Vec<SocketAddr>,
    pub options: Options,
}

/// Parses a domain name and makes it absolute.
pub fn name(s: &str) -> Result<Name, Error> {
    let s = s.trim();
    let mut n = Name::from_ascii(s).map_err(|e| Error::Malformed(format!("bad name {s}: {e}")))?;
    n.set_fqdn(true);
    Ok(n)
}

/// A name the way dnsrecon prints it: without the trailing dot.
pub fn host(n: &Name) -> String {
    let s = n.to_ascii();
    match s.strip_suffix('.') {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => s,
    }
}

/// A query id or random number from the clock and a counter. Not
/// cryptographically strong, but different for every call.
pub fn random_u64() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let c = COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    let mut x = t ^ c ^ (u64::from(std::process::id()) << 32);
    // splitmix64
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// A query message. `rd` sets recursion desired and `dnssec` asks for
/// DNSSEC records (the DO bit).
pub fn build_query(
    qname: &Name,
    rtype: RecordType,
    class: DNSClass,
    rd: bool,
    dnssec: bool,
) -> Message {
    let mut m = Message::new(random_u64() as u16, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = rd;
    let mut q = Query::query(qname.clone(), rtype);
    q.set_query_class(class);
    m.add_query(q);
    if rtype != RecordType::AXFR {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.set_dnssec_ok(dnssec);
        m.set_edns(edns);
    }
    m
}

/// True when `reply` answers `query`: same id and the same question.
pub fn matches(query: &Message, reply: &Message) -> bool {
    if reply.metadata.id != query.metadata.id
        || reply.metadata.message_type != MessageType::Response
    {
        return false;
    }
    // Some servers leave the question out of error replies.
    if reply.queries.is_empty() {
        return true;
    }
    reply.queries.len() == query.queries.len()
        && reply.queries.iter().zip(&query.queries).all(|(a, b)| {
            a.query_type() == b.query_type()
                && a.query_class() == b.query_class()
                && a.name().eq_ignore_root(b.name())
        })
}

fn local_for(server: &SocketAddr) -> SocketAddr {
    // Ask loopback servers from a loopback address, everything else from the
    // unspecified address and an ephemeral port.
    let ip = match server.ip() {
        IpAddr::V4(a) if a.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(a) if a.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    SocketAddr::new(ip, 0)
}

fn encode(m: &Message) -> Result<Vec<u8>, Error> {
    m.to_vec()
        .map_err(|e| Error::Malformed(format!("could not encode the query: {e}")))
}

fn decode(raw: &[u8]) -> Result<Message, Error> {
    Message::from_vec(raw).map_err(|e| Error::Malformed(format!("malformed reply: {e}")))
}

/// Sends `query` to `server` once and waits up to `timeout` for the reply.
/// UDP replies with another id or question are skipped.
pub fn exchange(
    query: &Message,
    server: SocketAddr,
    transport: Transport,
    timeout: Duration,
) -> Result<Response, Error> {
    let wire = encode(query)?;
    let start = Instant::now();
    let message = match transport {
        Transport::Udp => udp(&wire, query, server, timeout, start)?,
        Transport::Tcp => {
            let mut s = tcp_connect(server, timeout)?;
            send_tcp(&mut s, &wire)?;
            let m = decode(&read_tcp_message(&mut s)?)?;
            if !matches(query, &m) {
                return Err(Error::Malformed("reply does not match the query".into()));
            }
            m
        }
    };
    Ok(Response {
        message,
        server,
        transport,
        elapsed: start.elapsed(),
    })
}

fn udp(
    wire: &[u8],
    query: &Message,
    server: SocketAddr,
    timeout: Duration,
    start: Instant,
) -> Result<Message, Error> {
    let sock = UdpSocket::bind(local_for(&server))?;
    sock.connect(server)?;
    sock.send(wire)?;
    let mut buf = vec![0u8; 65535];
    loop {
        let left = timeout
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(Error::Timeout)?;
        sock.set_read_timeout(Some(left))?;
        let n = sock.recv(&mut buf)?;
        match decode(&buf[..n]) {
            Ok(m) if matches(query, &m) => return Ok(m),
            _ => continue,
        }
    }
}

fn tcp_connect(server: SocketAddr, timeout: Duration) -> Result<TcpStream, Error> {
    let s = TcpStream::connect_timeout(&server, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(s)
}

fn send_tcp(s: &mut TcpStream, wire: &[u8]) -> Result<(), Error> {
    let mut out = (wire.len() as u16).to_be_bytes().to_vec();
    out.extend(wire);
    s.write_all(&out)?;
    Ok(())
}

/// Reads one length-prefixed message from a TCP stream.
pub fn read_tcp_message(stream: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

/// True when something accepts TCP connections on `server`.
pub fn tcp_open(server: SocketAddr, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&server, timeout).is_ok()
}

/// A short text for a response code, as dig prints it.
pub fn rcode_text(rc: ResponseCode) -> String {
    match rc {
        ResponseCode::NoError => "NOERROR".into(),
        ResponseCode::FormErr => "FORMERR".into(),
        ResponseCode::ServFail => "SERVFAIL".into(),
        ResponseCode::NXDomain => "NXDOMAIN".into(),
        ResponseCode::NotImp => "NOTIMP".into(),
        ResponseCode::Refused => "REFUSED".into(),
        ResponseCode::NotAuth => "NOTAUTH".into(),
        other => format!("RCODE{}", u16::from(other)),
    }
}

/// Asks `server` for a full zone transfer of `zone` over TCP and returns
/// the records, the closing SOA left out. A refusal comes back as
/// [`Error::Rcode`].
pub fn axfr(zone: &Name, server: SocketAddr, timeout: Duration) -> Result<Vec<Record>, Error> {
    let q = build_query(zone, RecordType::AXFR, DNSClass::IN, false, false);
    let mut s = tcp_connect(server, timeout)?;
    send_tcp(&mut s, &encode(&q)?)?;
    let mut records: Vec<Record> = Vec::new();
    let mut soas = 0;
    // A zone of a few hundred thousand records still fits easily.
    for _ in 0..100_000 {
        let m = decode(&read_tcp_message(&mut s)?)?;
        if m.metadata.id != q.metadata.id {
            return Err(Error::Malformed("reply does not match the query".into()));
        }
        let rc = m.metadata.response_code;
        if rc != ResponseCode::NoError {
            return Err(Error::Rcode(rcode_text(rc)));
        }
        if m.answers.is_empty() {
            return Err(Error::Rcode("empty reply".into()));
        }
        for r in m.answers {
            if records.is_empty() && r.record_type() != RecordType::SOA {
                return Err(Error::Malformed(
                    "zone transfer did not start with an SOA".into(),
                ));
            }
            if r.record_type() == RecordType::SOA {
                soas += 1;
                if soas == 2 {
                    return Ok(records);
                }
            }
            records.push(r);
        }
    }
    Err(Error::Malformed("zone transfer did not end".into()))
}

impl Client {
    /// A client for the given servers with default options.
    pub fn new(servers: Vec<SocketAddr>) -> Client {
        Client {
            servers,
            options: Options::default(),
        }
    }

    /// The same settings for a different list of servers.
    pub fn with_servers(&self, servers: Vec<SocketAddr>) -> Client {
        Client {
            servers,
            options: self.options.clone(),
        }
    }

    fn wait(&self) {
        if let Some(l) = &self.options.limiter {
            l.wait();
        }
    }

    /// Looks up `name` and `rtype` in class IN with recursion desired and
    /// returns the first reply.
    pub fn lookup(&self, qname: &Name, rtype: RecordType) -> Result<Response, Error> {
        self.query(&build_query(qname, rtype, DNSClass::IN, true, false))
    }

    /// Like [`Client::lookup`] with the DO bit set, for DNSSEC records.
    pub fn lookup_dnssec(&self, qname: &Name, rtype: RecordType) -> Result<Response, Error> {
        self.query(&build_query(qname, rtype, DNSClass::IN, true, true))
    }

    /// Sends `query` to each server in turn and returns the first reply.
    pub fn query(&self, query: &Message) -> Result<Response, Error> {
        let mut last = Error::NoServers;
        for &server in &self.servers {
            match self.ask(server, query) {
                Ok(r) => return Ok(r),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Sends `query` to one server, with retries on timeout and a TCP retry
    /// when the UDP reply is truncated.
    pub fn ask(&self, server: SocketAddr, query: &Message) -> Result<Response, Error> {
        let transport = if self.options.tcp {
            Transport::Tcp
        } else {
            Transport::Udp
        };
        let mut last = Error::NoServers;
        for _ in 0..self.options.tries.max(1) {
            self.wait();
            match exchange(query, server, transport, self.options.timeout) {
                Ok(r) if r.message.metadata.truncation && transport == Transport::Udp => {
                    self.wait();
                    return exchange(query, server, Transport::Tcp, self.options.timeout);
                }
                Ok(r) => return Ok(r),
                Err(e @ (Error::Timeout | Error::Io(_))) => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_hosts() {
        let n = name("Example.COM").unwrap();
        assert!(n.is_fqdn());
        assert_eq!(host(&n), "Example.COM");
        assert_eq!(host(&Name::root()), ".");
        assert!(name("bad..name").is_err());
    }

    #[test]
    fn matching_replies() {
        let q = build_query(
            &name("example.com").unwrap(),
            RecordType::A,
            DNSClass::IN,
            true,
            false,
        );
        let mut r = q.clone();
        assert!(!matches(&q, &r), "a query is not a reply");
        r.metadata.message_type = MessageType::Response;
        assert!(matches(&q, &r));
        r.queries[0].set_name(name("EXAMPLE.com").unwrap());
        assert!(matches(&q, &r));
        r.queries[0].set_query_type(RecordType::MX);
        assert!(!matches(&q, &r));
        r.queries.clear();
        assert!(matches(&q, &r));
        r.metadata.id = q.metadata.id.wrapping_add(1);
        assert!(!matches(&q, &r));
    }

    #[test]
    fn query_flags() {
        let q = build_query(
            &name("example.com").unwrap(),
            RecordType::NSEC,
            DNSClass::IN,
            false,
            true,
        );
        assert!(!q.metadata.recursion_desired);
        assert!(q.edns.as_ref().unwrap().flags().dnssec_ok);
        let a = build_query(
            &name("example.com").unwrap(),
            RecordType::AXFR,
            DNSClass::IN,
            false,
            false,
        );
        assert!(a.edns.is_none());
    }

    #[test]
    fn random_numbers_vary() {
        let ids: std::collections::HashSet<u64> = (0..64).map(|_| random_u64()).collect();
        assert_eq!(ids.len(), 64);
    }

    #[test]
    fn limiter_spaces_queries() {
        assert!(Limiter::new(0).is_none());
        let l = Limiter::new(200).unwrap();
        let start = Instant::now();
        for _ in 0..5 {
            l.wait();
        }
        // Four gaps of 5 ms.
        assert!(start.elapsed() >= Duration::from_millis(19));
    }

    #[test]
    fn rcode_texts() {
        assert_eq!(rcode_text(ResponseCode::Refused), "REFUSED");
        assert_eq!(rcode_text(ResponseCode::NXDomain), "NXDOMAIN");
        assert_eq!(rcode_text(ResponseCode::ServFail), "SERVFAIL");
        assert_eq!(rcode_text(ResponseCode::NotAuth), "NOTAUTH");
        assert_eq!(rcode_text(ResponseCode::NotImp), "NOTIMP");
        assert_eq!(rcode_text(ResponseCode::FormErr), "FORMERR");
        assert_eq!(rcode_text(ResponseCode::NoError), "NOERROR");
        assert_eq!(rcode_text(ResponseCode::BADVERS), "RCODE16");
        assert_eq!(Transport::Tcp.to_string(), "TCP");
        assert_eq!(Transport::Udp.to_string(), "UDP");
    }

    #[test]
    fn no_servers() {
        let c = Client::new(vec![]);
        assert!(matches!(
            c.lookup(&Name::root(), RecordType::NS),
            Err(Error::NoServers)
        ));
    }

    #[test]
    fn short_tcp_reads() {
        let mut short: &[u8] = &[0];
        assert!(read_tcp_message(&mut short).is_err());
        let mut ok: &[u8] = &[0, 2, 9, 9];
        assert_eq!(read_tcp_message(&mut ok).unwrap(), vec![9, 9]);
    }

    #[test]
    fn closed_port_is_an_error() {
        // Bind and drop to find a port nothing listens on.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let server = SocketAddr::from(([127, 0, 0, 1], port));
        assert!(!tcp_open(server, Duration::from_millis(200)));
        let zone = name("example.test").unwrap();
        assert!(axfr(&zone, server, Duration::from_millis(200)).is_err());
        let mut c = Client::new(vec![server]);
        c.options.tcp = true;
        c.options.timeout = Duration::from_millis(200);
        assert!(c.lookup(&zone, RecordType::A).is_err());
    }
}
