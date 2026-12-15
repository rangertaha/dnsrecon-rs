//! DNS enumeration in the style of dnsrecon, and the query layer behind the
//! `dnsrecon-rs` command.
//!
//! * [`client`] sends queries over UDP or TCP with retries, TCP fallback,
//!   a shared rate limit and zone transfers (AXFR).
//! * [`range`] expands CIDR blocks and address ranges for reverse lookups.
//! * [`wildcard`] detects wildcard records with random-label probes.
//! * [`zonewalk`] follows NSEC chains and recognises NSEC3 zones.
//! * [`output`] holds found records and writes them as text, JSON, XML and
//!   CSV.
//! * [`recon`] runs the scan types (`std`, `axfr`, `brt`, `srv`, `rvl`,
//!   `zonewalk`, `crt`, `snoop`).
//!
//! ```no_run
//! use dnsrecon_rs::client::Client;
//! use hickory_proto::rr::{Name, RecordType};
//!
//! let client = Client::new(vec!["192.0.2.53:53".parse().unwrap()]);
//! let reply = client.lookup(&Name::from_ascii("example.com.").unwrap(), RecordType::MX).unwrap();
//! for r in &reply.message.answers {
//!     println!("{} {}", r.name, r.data);
//! }
//! ```

pub mod cli;
pub mod client;
pub mod crt;
pub mod output;
pub mod parallel;
pub mod range;
pub mod recon;
pub mod srv;
pub mod wildcard;
pub mod zonewalk;

use std::fmt;
use std::io;

/// Errors from sending queries and reading replies.
#[derive(Debug)]
pub enum Error {
    /// A socket error.
    Io(io::Error),
    /// No reply within the timeout.
    Timeout,
    /// A reply that could not be decoded, or that does not match the query.
    Malformed(String),
    /// There was no server to ask.
    NoServers,
    /// The server answered with an error code, such as REFUSED for a zone
    /// transfer.
    Rcode(String),
    /// An HTTP or TLS error (crt.sh).
    Http(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => match e.kind() {
                io::ErrorKind::ConnectionRefused => f.write_str("connection refused"),
                io::ErrorKind::ConnectionReset => f.write_str("connection reset"),
                io::ErrorKind::UnexpectedEof => f.write_str("connection closed"),
                _ => write!(f, "{e}"),
            },
            Error::Timeout => f.write_str("timed out"),
            Error::Malformed(s) => write!(f, "{s}"),
            Error::NoServers => f.write_str("no name servers to ask"),
            Error::Rcode(s) => write!(f, "{s}"),
            Error::Http(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout,
            _ => Error::Io(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_texts() {
        let cases = [
            (io::ErrorKind::ConnectionRefused, "connection refused"),
            (io::ErrorKind::ConnectionReset, "connection reset"),
            (io::ErrorKind::UnexpectedEof, "connection closed"),
            (io::ErrorKind::TimedOut, "timed out"),
            (io::ErrorKind::WouldBlock, "timed out"),
        ];
        for (k, s) in cases {
            assert_eq!(Error::from(io::Error::from(k)).to_string(), s);
        }
        assert_eq!(Error::Io(io::Error::other("boom")).to_string(), "boom");
        assert_eq!(Error::Malformed("x".into()).to_string(), "x");
        assert_eq!(Error::NoServers.to_string(), "no name servers to ask");
        assert_eq!(Error::Rcode("REFUSED".into()).to_string(), "REFUSED");
        assert_eq!(Error::Http("tls".into()).to_string(), "tls");
    }
}
