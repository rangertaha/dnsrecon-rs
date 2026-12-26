# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- dnsrecon's command line: -d, -n, -r, -D, -f, -a, -s, -k, -z, -t,
  --threads, --lifetime, --tcp, -j, -x, -c, --iw,
  --disable_check_recursion, --disable_check_bindversion and -v.
- Scan types std, axfr, brt, srv, rvl, zonewalk, crt and snoop, with
  dnsrecon's `[*]`, `[+]`, `[-]` and `[!]` status lines.
- std: SOA, NS with BIND version and recursion checks for each server, MX
  (null MX noted), A, AAAA, SPF, TXT, DMARC, DKIM for common selectors, CAA,
  DNSSEC keys and the SRV list; -a, -s (SPF ranges, following include: and
  redirect=), -z and -k add to it.
- Zone transfer attempts against every name server of a zone, reporting
  closed TCP ports, refusals and transferred records.
- Brute force with wildcard detection by random-label probes, and -f to
  leave wildcard answers out. A default wordlist of about 450 labels,
  written for this project, installed and built in.
- About 80 common SRV names.
- Reverse lookups over CIDR blocks, first-last ranges and single addresses,
  IPv4 and IPv6, up to 65536 addresses a sweep.
- NSEC zone walking against the primary name server, NSEC3 detection with
  the chain's parameters, and --nsec3-hashes to collect NSEC3 hashes.
- crt.sh lookups over HTTPS (rustls with the Mozilla roots built in).
- Cache snooping with non-recursive queries.
- JSON, XML and CSV output in dnsrecon's layout; - writes to stdout.
- A query layer over hickory-proto: UDP with retries and TCP fallback, TCP
  only with --tcp, zone transfers, and a rate limit shared by all threads
  (--rate, 50 queries a second by default). -p and -n address:port for
  servers on other ports.
- Results in input order whatever the thread count.
- Exit codes: 0 when the scans ran, 1 when one could not, 2 for usage
  errors.
- A mock authoritative DNS server for the tests (UDP and TCP on 127.0.0.1
  and 127.0.0.2) with zones for zone transfers, wildcards, NSEC, NSEC3, SRV
  and PTR records; e2e tests against it, a comparison with dnsrecon
  (scripts/compare.sh) and ignored live tests.
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page, bash, zsh and fish completions and the wordlist.

[Unreleased]: https://github.com/rangertaha/dnsrecon-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/dnsrecon-rs/releases/tag/v0.1.0
