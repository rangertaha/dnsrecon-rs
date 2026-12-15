//! The command line: dnsrecon's options, and the glue from them to a
//! [`Recon`] run and the output files.

use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{CommandFactory, Parser};

use crate::client::{Client, Limiter, Options};
use crate::output::{self, Printer, ScanInfo};
use crate::range;
use crate::recon::{self, Dictionary, Recon, ScanType, Settings};

pub const BIN: &str = "dnsrecon-rs";

/// Exit status when the scans ran.
pub const EXIT_OK: i32 = 0;
/// Exit status when a scan could not run: the domain does not resolve, no
/// server answers, crt.sh is unreachable or a file can't be written.
pub const EXIT_FAILED: i32 = 1;
/// Exit status for usage errors.
pub const EXIT_USAGE: i32 = 2;

/// Where the packages install the default wordlist.
pub const SHARED_WORDLIST: &str = "/usr/share/dnsrecon-rs/namelist.txt";

/// The default wordlist, built in for when it isn't installed.
pub const BUILTIN_WORDLIST: &str = include_str!("../data/namelist.txt");

const TYPES_HELP: &str = "Type of enumeration to perform, a comma separated list:
  std:      SOA, NS, A, AAAA, MX, TXT, SPF, DMARC, DKIM, CAA and SRV
  rvl:      Reverse lookup of a given CIDR or IP range
  brt:      Brute force domains and hosts using a given dictionary
  srv:      SRV records
  axfr:     Test all NS servers for a zone transfer
  zonewalk: Perform a DNSSEC zone walk using NSEC records
  crt:      Perform crt.sh search for subdomains and hosts
  snoop:    Perform cache snooping against the first name server given
            with -n, testing the names in the file given with -D";

const AFTER_HELP: &str =
    "Only use dnsrecon-rs on domains and name servers you own or are allowed to test.

Exit status: 0 when the scans ran (a refused zone transfer is a result, not an error),
1 when a scan could not run, 2 for usage errors.";

#[derive(Parser, Debug, Clone)]
#[command(
    name = "dnsrecon-rs",
    version,
    about = "DNS enumeration: standard records, zone transfers, brute force, reverse lookups and NSEC zone walking.",
    after_help = AFTER_HELP
)]
pub struct Args {
    /// Target domain
    #[arg(short = 'd', long = "domain", value_name = "DOMAIN")]
    pub domain: Option<String>,

    /// Name servers to use, a comma separated list of addresses or names, each with an optional :port. Default: the servers in /etc/resolv.conf
    #[arg(
        short = 'n',
        long = "name_server",
        visible_alias = "name-server",
        value_name = "NS_SERVER"
    )]
    pub name_server: Option<String>,

    /// IP range for reverse lookups: first-last, CIDR or single addresses, comma separated
    #[arg(short = 'r', long = "range", value_name = "RANGE")]
    pub range: Option<String>,

    /// Dictionary file of subdomain and host names for brute force (one per line)
    #[arg(short = 'D', long = "dictionary", value_name = "DICTIONARY")]
    pub dictionary: Option<String>,

    /// Filter out brute force records that resolve to the wildcard addresses
    #[arg(short = 'f')]
    pub filter_wildcard: bool,

    /// Perform AXFR with standard enumeration
    #[arg(short = 'a')]
    pub axfr: bool,

    /// Perform a reverse lookup of the IPv4 and IPv6 ranges in the SPF record with standard enumeration
    #[arg(short = 's')]
    pub spf: bool,

    /// Perform crt.sh enumeration with standard enumeration
    #[arg(short = 'k')]
    pub crt: bool,

    /// Perform a DNSSEC zone walk with standard enumeration
    #[arg(short = 'z')]
    pub zonewalk: bool,

    /// Number of threads for brute force, reverse and SRV lookups
    #[arg(long, value_name = "THREADS", default_value_t = 10, value_parser = clap::value_parser!(u16).range(1..=256))]
    pub threads: u16,

    /// Most queries to send per second, across all threads (0 for no limit)
    #[arg(long, value_name = "QPS", default_value_t = 50)]
    pub rate: u32,

    /// Time to wait for a server to respond to a query, in seconds
    #[arg(
        long,
        visible_alias = "timeout",
        value_name = "LIFETIME",
        default_value_t = 3.0
    )]
    pub lifetime: f64,

    /// Use TCP to make queries
    #[arg(long)]
    pub tcp: bool,

    /// Port for name servers given without one, and for the zone's own name servers
    #[arg(short = 'p', long, value_name = "PORT", default_value_t = 53)]
    pub port: u16,

    /// Save found records to an XML file (- for stdout)
    #[arg(short = 'x', long = "xml", value_name = "XML")]
    pub xml: Option<String>,

    /// Save found records to a comma separated value file (- for stdout)
    #[arg(short = 'c', long = "csv", value_name = "CSV")]
    pub csv: Option<String>,

    /// Save found records to a JSON file (- for stdout)
    #[arg(short = 'j', long = "json", value_name = "JSON")]
    pub json: Option<String>,

    /// Continue brute forcing a domain even if a wildcard record is found (always on; kept for dnsrecon command lines)
    #[arg(long = "iw")]
    pub ignore_wildcard: bool,

    /// Disables the check for recursion on name servers
    #[arg(
        long = "disable_check_recursion",
        visible_alias = "disable-check-recursion"
    )]
    pub disable_check_recursion: bool,

    /// Disables the check for the BIND version on name servers
    #[arg(
        long = "disable_check_bindversion",
        visible_alias = "disable-check-bindversion"
    )]
    pub disable_check_bindversion: bool,

    /// With zonewalk on an NSEC3 zone, collect the NSEC3 hashes for offline cracking
    #[arg(long = "nsec3-hashes")]
    pub nsec3_hashes: bool,

    /// Enable verbose output
    #[arg(short = 'v', long)]
    pub verbose: bool,

    #[arg(short = 't', long = "type", value_name = "TYPE", help = TYPES_HELP)]
    pub scan_type: Option<String>,

    /// Base URL of crt.sh (for testing against a local copy)
    #[arg(long, hide = true, default_value = crate::crt::DEFAULT_URL)]
    pub crt_url: String,

    /// Print the man page
    #[arg(long, hide = true)]
    pub man: bool,

    /// Print a completion script for a shell
    #[arg(long, hide = true, value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}

/// The clap command, for the man page and completions.
pub fn command() -> clap::Command {
    Args::command()
}

/// The name servers in resolv.conf text.
pub fn resolv_conf_servers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            match (it.next(), it.next()) {
                (Some("nameserver"), Some(a)) => a.split('%').next().and_then(|a| a.parse().ok()),
                _ => None,
            }
        })
        .collect()
}

/// Parses `-n`: addresses, `address:port`, `[v6]:port` or names, comma
/// separated. Names are looked up with the system resolver.
pub fn parse_servers(s: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::new();
    for entry in s.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let addr = if let Ok(ip) = entry.trim_matches(['[', ']']).parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else if let Ok(sa) = entry.parse::<SocketAddr>() {
            sa
        } else {
            let lookup = match entry.rsplit_once(':') {
                Some((h, p)) if p.parse::<u16>().is_ok() => {
                    (h, p.parse::<u16>().unwrap_or(port)).to_socket_addrs()
                }
                _ => (entry, port).to_socket_addrs(),
            };
            match lookup.ok().and_then(|mut it| it.next()) {
                Some(sa) => sa,
                None => {
                    return Err(format!(
                        "Could not resolve NS server provided and server doesn't appear to be an IP: {entry}"
                    ));
                }
            }
        };
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    if out.is_empty() {
        return Err("Please specify valid name servers.".into());
    }
    Ok(out)
}

/// A UTC time as `YYYY-MM-DD HH:MM:SS`.
pub fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// What [`prepare`] makes of the command line.
#[derive(Debug)]
pub struct Prepared {
    pub settings: Settings,
    pub servers: Vec<SocketAddr>,
    /// Status lines to print before the scans start.
    pub notes: Vec<String>,
}

fn load_dictionary(path: Option<&str>, notes: &mut Vec<String>) -> Result<Dictionary, String> {
    if let Some(p) = path {
        let p = p.trim();
        let text = std::fs::read_to_string(p)
            .map_err(|e| format!("Could not read the dictionary file {p}: {e}"))?;
        notes.push(format!("Using the dictionary file: {p} (provided by user)"));
        return Ok(Dictionary {
            path: Some(p.to_string()),
            from_user: true,
            words: recon::parse_wordlist(&text),
        });
    }
    notes.push("No dictionary file has been specified.".into());
    if let Ok(text) = std::fs::read_to_string(SHARED_WORDLIST) {
        notes.push(format!(
            "Using the dictionary file: {SHARED_WORDLIST} (provided by tool)"
        ));
        return Ok(Dictionary {
            path: Some(SHARED_WORDLIST.into()),
            from_user: false,
            words: recon::parse_wordlist(&text),
        });
    }
    let words = recon::parse_wordlist(BUILTIN_WORDLIST);
    notes.push(format!(
        "Using the built-in dictionary ({} names)",
        words.len()
    ));
    Ok(Dictionary {
        path: None,
        from_user: false,
        words,
    })
}

/// Checks the options and works out the scans, servers and wordlist.
pub fn prepare(args: &Args, resolv_conf: &str) -> Result<Prepared, String> {
    let mut types = match &args.scan_type {
        Some(t) => recon::parse_types(t)?,
        None => Vec::new(),
    };
    let mut ranges = Vec::new();
    if let Some(r) = &args.range {
        ranges = range::parse_ranges(r)
            .map_err(|_| "Invalid Address/CIDR or Address Range provided.".to_string())?;
        if !types.contains(&ScanType::Rvl) {
            types.push(ScanType::Rvl);
        }
    }
    let domain = args
        .domain
        .as_deref()
        .map(|d| d.trim().trim_end_matches('.').to_string())
        .filter(|d| !d.is_empty());
    if types.is_empty() {
        if domain.is_none() {
            return Err("A domain name is required".into());
        }
        types.push(ScanType::Std);
    }
    if types.iter().any(|t| t.needs_domain()) && domain.is_none() {
        return Err("A domain name is required".into());
    }
    if let Some(d) = &domain {
        crate::client::name(d).map_err(|_| format!("Not a valid domain name: {d}"))?;
    }
    if types.contains(&ScanType::Rvl) && ranges.is_empty() {
        return Err("rvl: Invalid Address/CIDR or Address Range provided.".into());
    }
    if !(args.lifetime.is_finite() && args.lifetime > 0.0 && args.lifetime <= 600.0) {
        return Err("--lifetime must be between 0 and 600 seconds".into());
    }

    let servers = match &args.name_server {
        Some(s) => parse_servers(s, args.port)?,
        None => {
            let v: Vec<SocketAddr> = resolv_conf_servers(resolv_conf)
                .into_iter()
                .map(|ip| SocketAddr::new(ip, args.port))
                .collect();
            if v.is_empty() {
                return Err("No name servers found in /etc/resolv.conf; give one with -n".into());
            }
            v
        }
    };

    let mut notes = Vec::new();
    let dictionary = if types.contains(&ScanType::Brt) || types.contains(&ScanType::Snoop) {
        Some(load_dictionary(args.dictionary.as_deref(), &mut notes)?)
    } else {
        None
    };

    let settings = Settings {
        domain,
        types,
        ranges,
        dictionary,
        port: args.port,
        filter_wildcard: args.filter_wildcard,
        std_axfr: args.axfr,
        std_spf: args.spf,
        std_zonewalk: args.zonewalk,
        std_crt: args.crt,
        threads: usize::from(args.threads),
        verbose: args.verbose,
        check_recursion: !args.disable_check_recursion,
        check_version: !args.disable_check_bindversion,
        nsec3_hashes: args.nsec3_hashes,
        crt_url: args.crt_url.clone(),
    };
    Ok(Prepared {
        settings,
        servers,
        notes,
    })
}

fn render_man() -> std::io::Result<Vec<u8>> {
    let man = clap_mangen::Man::new(command());
    let mut page = Vec::new();
    man.render(&mut page)?;
    Ok(page)
}

/// Runs the program: parses `argv` (without the program name), runs the
/// scans and writes the output files. Status lines go to `out`, or to
/// `err` when an output file is `-` and takes `out`. Returns the exit
/// status.
pub fn run(
    argv: &[String],
    resolv_conf: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
    color: bool,
) -> i32 {
    let args =
        match Args::try_parse_from(std::iter::once(BIN.to_string()).chain(argv.iter().cloned())) {
            Ok(a) => a,
            Err(e) => {
                let code = if e.use_stderr() { EXIT_USAGE } else { EXIT_OK };
                let text = if color {
                    e.render().ansi().to_string()
                } else {
                    e.render().to_string()
                };
                let _ = if e.use_stderr() {
                    write!(err, "{text}")
                } else {
                    write!(out, "{text}")
                };
                return code;
            }
        };
    if args.man {
        return match render_man().and_then(|p| out.write_all(&p)) {
            Ok(()) => EXIT_OK,
            Err(_) => EXIT_FAILED,
        };
    }
    if let Some(shell) = args.completions {
        clap_complete::generate(shell, &mut command(), BIN, out);
        return EXIT_OK;
    }

    let to_stdout = [&args.json, &args.xml, &args.csv]
        .iter()
        .filter(|o| o.as_deref() == Some("-"))
        .count();
    if to_stdout > 1 {
        let _ = writeln!(err, "{BIN}: only one of -j, -x and -c can write to stdout");
        return EXIT_USAGE;
    }
    let (status_out, file_out): (&mut dyn Write, &mut dyn Write) = if to_stdout == 1 {
        (err, out)
    } else {
        (out, err)
    };
    let mut p = Printer::new(status_out, color && to_stdout == 0);

    let prep = match prepare(&args, resolv_conf) {
        Ok(p) => p,
        Err(e) => {
            p.error(&e);
            return EXIT_USAGE;
        }
    };
    for n in &prep.notes {
        p.status(n);
    }

    let mut client = Client::new(prep.servers.clone());
    client.options = Options {
        tcp: args.tcp,
        timeout: Duration::from_secs_f64(args.lifetime),
        tries: 2,
        limiter: Limiter::new(args.rate),
    };
    let domain = prep.settings.domain.clone();
    let mut recon = Recon::new(client, prep.settings, &mut p);
    let mut code = if recon.run().is_ok() {
        EXIT_OK
    } else {
        EXIT_FAILED
    };
    let records = std::mem::take(&mut recon.records);
    drop(recon);

    let info = ScanInfo {
        arguments: std::iter::once(BIN.to_string())
            .chain(argv.iter().cloned())
            .collect::<Vec<_>>()
            .join(" "),
        date: format_utc(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        ),
    };
    let outputs = [
        (
            &args.xml,
            "XML",
            output::to_xml(&records, &info, domain.as_deref()),
        ),
        (&args.csv, "CSV", output::to_csv(&records)),
        (&args.json, "JSON", output::to_json(&records, &info)),
    ];
    for (target, kind, body) in outputs {
        let Some(path) = target else { continue };
        if path == "-" {
            if file_out.write_all(body.as_bytes()).is_err() {
                code = EXIT_FAILED;
            }
            continue;
        }
        p.status(&format!("Saving records to {kind} file: {path}"));
        if let Err(e) = std::fs::write(path, body) {
            p.error(&format!("Could not write {path}: {e}"));
            code = EXIT_FAILED;
        }
    }
    if let Some(e) = p.take_error()
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return EXIT_FAILED;
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Args {
        Args::try_parse_from(std::iter::once("dnsrecon-rs").chain(v.iter().copied())).unwrap()
    }

    #[test]
    fn resolv_conf() {
        let t = "# c\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nsearch x\nnameserver bad\n";
        assert_eq!(
            resolv_conf_servers(t),
            vec![
                "192.0.2.53".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap()
            ]
        );
    }

    #[test]
    fn server_lists() {
        let v = parse_servers("127.0.0.1, 127.0.0.2:5353,[::1]:54,::1,127.0.0.1", 53).unwrap();
        let want: Vec<SocketAddr> = ["127.0.0.1:53", "127.0.0.2:5353", "[::1]:54", "[::1]:53"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(v, want);
        assert_eq!(parse_servers("localhost:5300", 53).unwrap()[0].port(), 5300);
        assert_eq!(parse_servers("localhost", 99).unwrap()[0].port(), 99);
        assert!(
            parse_servers("no-such-host.invalid", 53)
                .unwrap_err()
                .contains("doesn't appear to be an IP")
        );
        assert_eq!(
            parse_servers(" , ", 53).unwrap_err(),
            "Please specify valid name servers."
        );
    }

    #[test]
    fn utc_dates() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(format_utc(1_797_244_245), "2026-12-14 10:30:45");
    }

    #[test]
    fn prepare_defaults_to_std() {
        let p = prepare(&args(&["-d", "example.test."]), "nameserver 192.0.2.53\n").unwrap();
        assert_eq!(p.settings.types, vec![ScanType::Std]);
        assert_eq!(p.settings.domain.as_deref(), Some("example.test"));
        assert_eq!(p.servers, vec!["192.0.2.53:53".parse().unwrap()]);
        assert!(p.settings.dictionary.is_none());
    }

    #[test]
    fn prepare_errors() {
        let rc = "nameserver 192.0.2.53\n";
        assert_eq!(
            prepare(&args(&[]), rc).unwrap_err(),
            "A domain name is required"
        );
        assert_eq!(
            prepare(&args(&["-t", "axfr"]), rc).unwrap_err(),
            "A domain name is required"
        );
        assert!(prepare(&args(&["-d", "x.test", "-t", "nope"]), rc).is_err());
        assert!(
            prepare(&args(&["-r", "nope"]), rc)
                .unwrap_err()
                .contains("Invalid Address")
        );
        assert!(
            prepare(&args(&["-t", "rvl"]), rc)
                .unwrap_err()
                .contains("rvl")
        );
        assert!(prepare(&args(&["-d", "x.test", "--lifetime", "0"]), rc).is_err());
        assert!(
            prepare(&args(&["-d", "a..b"]), rc)
                .unwrap_err()
                .contains("Not a valid domain")
        );
        assert!(
            prepare(&args(&["-d", "x.test"]), "")
                .unwrap_err()
                .contains("resolv.conf")
        );
        assert!(
            prepare(
                &args(&["-d", "x.test", "-t", "brt", "-D", "/nonexistent/words"]),
                rc
            )
            .unwrap_err()
            .contains("Could not read the dictionary file")
        );
    }

    #[test]
    fn prepare_range_and_dictionary() {
        let rc = "nameserver 192.0.2.53\n";
        let p = prepare(
            &args(&["-r", "192.0.2.0/30", "-n", "127.0.0.1", "-p", "5353"]),
            rc,
        )
        .unwrap();
        assert_eq!(p.settings.types, vec![ScanType::Rvl]);
        assert_eq!(p.settings.ranges[0].len(), 4);
        assert_eq!(p.servers, vec!["127.0.0.1:5353".parse().unwrap()]);
        let p = prepare(&args(&["-d", "x.test", "-t", "brt"]), rc).unwrap();
        let d = p.settings.dictionary.unwrap();
        assert!(!d.from_user);
        assert!(d.words.len() > 100);
        assert_eq!(p.notes[0], "No dictionary file has been specified.");
    }

    #[test]
    fn builtin_wordlist() {
        let words = recon::parse_wordlist(BUILTIN_WORDLIST);
        assert!(words.contains(&"www".to_string()));
        assert!(
            words
                .iter()
                .all(|w| crate::client::name(&format!("{w}.example.test")).is_ok())
        );
    }
}
