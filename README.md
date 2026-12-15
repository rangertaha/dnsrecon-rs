# dnsrecon-rs

[![Build](https://github.com/rangertaha/dnsrecon-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/dnsrecon-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/dnsrecon-rs/coverage.json)](https://rangertaha.github.io/dnsrecon-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/dnsrecon-rs)](https://github.com/rangertaha/dnsrecon-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/dnsrecon-rs.svg)](https://crates.io/crates/dnsrecon-rs)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/dnsrecon-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/dnsrecon-rs/status.svg)](https://deps.rs/repo/github/rangertaha/dnsrecon-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/dnsrecon-rs/total)](https://github.com/rangertaha/dnsrecon-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/dnsrecon-rs)](https://github.com/rangertaha/dnsrecon-rs/stargazers)

A Rust rewrite of `dnsrecon`. It takes dnsrecon's options, prints the same `[*]`, `[+]` and `[-]` lines and saves the same JSON, XML and CSV files, so existing command lines and scripts carry over (see [Compared with dnsrecon](#compared-with-dnsrecon)). The release packages hold a single static binary with no Python behind it.

* `std`: SOA, NS (with the BIND version and an open recursion check for each server), MX, A, AAAA, TXT, SPF, DMARC, DKIM, CAA and common SRV records
* `axfr`: a zone transfer attempt against every name server of the zone, with the result for each
* `brt`: subdomain brute force from a wordlist, with wildcard detection by random-label probes and `-f` to filter wildcard answers
* `srv`: a built-in list of about 80 common service records (directory, Kerberos, SIP, XMPP, mail, calendar and others)
* `rvl`: reverse lookups over CIDR blocks, first-last ranges and single addresses, IPv4 and IPv6
* `zonewalk`: NSEC chain walking; NSEC3 zones are reported as hashed and not walkable, and `--nsec3-hashes` collects their hashes
* `crt`: names from crt.sh certificate transparency logs (HTTPS with rustls), resolved
* `snoop`: cache snooping against a name server
* `-a`, `-s`, `-z` and `-k` add a zone transfer, reverse lookups of the SPF ranges, a zone walk and crt.sh to `std`
* A shared rate limit (`--rate`, 50 queries a second by default) and 10 threads by default, UDP with TCP fallback or `--tcp`
* `-j`, `-x` and `-c` save JSON, XML and CSV; `-` writes the file to stdout

dnsrecon-rs is for auditing DNS you own or are allowed to test: finding records you did not mean to publish, name servers that hand out the zone or recurse for anyone, and zones whose NSEC chain lists every name. Do not point it at domains or name servers you have no permission to test.

![dnsrecon-rs -n 127.0.0.1 -p 5300 -d example.test](docs/images/usage.png)

## Requirements

* Linux (other Unix systems should work but are not tested)
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024) to build it

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/dnsrecon-rs/releases) page. All of
them hold a static binary, so they install on any distribution release. They
include the man page, bash, zsh and fish completions, and the default
wordlist in `/usr/share/dnsrecon-rs/namelist.txt`.

```bash
sudo dpkg -i dnsrecon-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i dnsrecon-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install dnsrecon-rs
```

From source:

```bash
git clone https://github.com/rangertaha/dnsrecon-rs
cd dnsrecon-rs
cargo build --release
make deb rpm        # packages, needs cargo-deb and cargo-generate-rpm
```

## Usage

The examples below were run against the test suite's mock DNS server
(`cargo run --example mockdns 5300`), which serves a few zones under `.test`
on 127.0.0.1 and 127.0.0.2. `-n` names the server to ask and `-p` the port
for it and for the zone's own name servers; against real servers leave `-p`
out. Without `-n`, the servers in `/etc/resolv.conf` are used.

Without `-t`, `-d` runs the standard enumeration (the screenshot above).
`-a` adds a zone transfer attempt against each name server:

```
$ dnsrecon-rs -n 127.0.0.1 -p 5300 -t axfr -d example.test
[*] Checking for Zone Transfer for example.test name servers
[*] Resolving SOA Record
[+] 	 SOA ns1.example.test 127.0.0.1
[*] Resolving NS Records
[*] NS Servers found:
[+] 	 NS ns1.example.test 127.0.0.1
[+] 	 NS ns2.example.test 127.0.0.2
[*] Removing any duplicate NS server IP Addresses...
[*]  
[*] Trying NS server 127.0.0.1
[+] 127.0.0.1 Has port 5300 TCP Open
[-] Zone Transfer Failed (Zone transfer error: REFUSED)
[*]  
[*] Trying NS server 127.0.0.2
[+] 127.0.0.2 Has port 5300 TCP Open
[+] Zone Transfer was successful!!
[*] 	 SOA ns1.example.test 127.0.0.1
[*] 	 NS ns1.example.test 127.0.0.1
[*] 	 NS ns2.example.test 127.0.0.2
[*] 	 A example.test 192.0.2.10
[*] 	 AAAA example.test 2001:db8::10
[*] 	 MX mail.example.test 192.0.2.2
[*] 	 TXT example.test v=spf1 ip4:192.0.2.0/29 include:_spf.example.test -all
...
```

Brute force against a zone with a wildcard record. Three random names are
looked up first; whatever they resolve to is the wildcard, and `-f` leaves
those answers out:

```
$ dnsrecon-rs -n 127.0.0.1 -p 5300 -t brt -d wild.test -D words.txt
[*] Using the dictionary file: words.txt (provided by user)
[*] brt: Performing host and subdomain brute force against wild.test...
[!] Wildcard resolution is enabled on this domain
[!] It is resolving to 192.0.2.99
[!] All queries will resolve to this list of addresses!!
[*] Records that resolve to the wildcard addresses are kept; -f filters them out
[+] 	 A www.wild.test 192.0.2.21
[+] 	 A mail.wild.test 192.0.2.99
[+] 	 A shop.wild.test 192.0.2.99
[+] 	 A vpn.wild.test 192.0.2.99
[+] 4 Records Found
$ dnsrecon-rs -n 127.0.0.1 -p 5300 -t brt -d wild.test -D words.txt -f | tail -2
[+] 	 A www.wild.test 192.0.2.21
[+] 1 Records Found
```

Without `-D`, brute force uses `/usr/share/dnsrecon-rs/namelist.txt`, or the
same list built into the binary when it isn't installed. The list is about
450 common host labels written for this project (MIT, like the code).

Reverse lookups over a range; `-r` alone implies `-t rvl`:

```
$ dnsrecon-rs -n 127.0.0.1 -p 5300 -r 192.0.2.0/28
[*] Performing Reverse Lookup from 192.0.2.0 to 192.0.2.15
[+] 	 PTR www.example.test 192.0.2.1
[+] 	 PTR mail.example.test 192.0.2.2
[+] 	 PTR vpn.example.test 192.0.2.3
[+] 	 PTR example.test 192.0.2.10
[+] 4 Records Found
```

Walking an NSEC chain lists every name in the zone:

![dnsrecon-rs -t zonewalk](docs/images/zonewalk.png)

An NSEC3 zone can't be walked. `--nsec3-hashes` sends 64 lookups for random
names and keeps the hashes the denials carry, for offline cracking:

```
$ dnsrecon-rs -n 127.0.0.1 -p 5300 -t zonewalk -d nsec3.test --nsec3-hashes
[*] Performing NSEC Zone Walk for nsec3.test
[*] Getting SOA record for nsec3.test
[*] Name Server 127.0.0.1 will be used
[-] nsec3.test uses NSEC3: names are hashed, so the zone is not walkable
[*] NSEC3 parameters: algorithm 1, 0 iterations, salt -
[+] 	 NSEC3 0madr2c2o78cqsoquiejtbeh6gfgb0ff.nsec3.test 35jtmrqeffgoh561ojgvun7v8epbqv8b
[+] 	 NSEC3 35jtmrqeffgoh561ojgvun7v8epbqv8b.nsec3.test su5rh8qfcdj8mu0dpc77702pvh9md992
[+] 	 NSEC3 su5rh8qfcdj8mu0dpc77702pvh9md992.nsec3.test 0madr2c2o78cqsoquiejtbeh6gfgb0ff
[+] 3 NSEC3 hashes collected
```

Several types at once, and JSON to stdout (the status lines move to stderr):

```
$ dnsrecon-rs -n 127.0.0.1 -p 5300 -t srv -d example.test -j - 2>/dev/null
[
  {
    "arguments": "dnsrecon-rs -n 127.0.0.1 -p 5300 -t srv -d example.test -j -",
    "date": "2026-12-15 15:06:31",
    "type": "ScanInfo"
  },
  {
    "address": "192.0.2.6",
    "domain": "example.test",
    "name": "_ldap._tcp.example.test",
    "port": "389",
    "target": "dc.example.test",
    "type": "SRV"
  },
  ...
```

A real zone kept open for practice:

```bash
dnsrecon-rs -d zonetransfer.me -t axfr
```

The exit status is 0 when the scans ran (a refused zone transfer is a
result, not an error), 1 when a scan could not run (the domain doesn't
resolve, no server answers, crt.sh fails, a file can't be written) and 2 for
usage errors. `dnsrecon-rs -h` lists every option and `man dnsrecon-rs`
describes them.

## Compared with dnsrecon

The comparison script starts the mock DNS server on loopback, runs
dnsrecon 1.2.0 and dnsrecon-rs with the same arguments against it, and
compares the records each one saves with `-j` as sorted sets, plus the exit
status. dnsrecon always uses port 53, so the script loads a small
`sitecustomize.py` into its Python that sends port 53 traffic for 127.0.0.0/8
to the mock's port (it also switches off two imports that keep dnsrecon 1.2.0
from starting on Python 3.13 and later):

```bash
make compare
```

Last run: 6 of 14 cases the same (`std` on a wildcard zone, a refused zone
transfer, `brt`, `brt -f` on a wildcard zone, `srv` and `rvl` over a CIDR
block). In the other 8, dnsrecon-rs finds everything dnsrecon finds; the
records only dnsrecon has are the same data written differently (no owner
name, unresolved targets, `no_ip` placeholders):

* `std`: dnsrecon-rs also reports CAA records and TXT records for a few
  common DKIM selectors (2 more records).
* `axfr`: dnsrecon 1.2.0 leaves the SOA, MX and CNAME records out of its
  file, saves TXT, NS, NSEC and DNSKEY records without their owner names and
  doesn't resolve SRV targets. dnsrecon-rs keeps every record with its owner
  and resolves targets from the zone itself.
* `rvl` over a first-last range: dnsrecon skips the last address.
* `zonewalk`: dnsrecon's walk stops at names with more than one label below
  the zone (here `default._domainkey`) and saves TXT-only names as
  `A name no_ip`. dnsrecon-rs walks the whole chain (19 records against 4).
* `zonewalk` on an NSEC3 zone: dnsrecon tries to walk it and saves
  `A nsec3.test no_ip`; dnsrecon-rs says the zone uses NSEC3 and saves
  nothing unless `--nsec3-hashes` is given.
* `snoop`: both print the same two cached names, but dnsrecon 1.2.0 fails
  while writing its JSON file and exits 1.
* Usage errors (no domain, an unknown `-t`) exit 2 instead of 1.

The same refused zone transfer with each tool:

| dnsrecon-rs | dnsrecon |
|---|---|
| ![dnsrecon-rs](docs/images/compare-dnsrecon-rs.png) | ![dnsrecon](docs/images/compare-dnsrecon.png) |

Other differences:

* Results come back in input order whatever the thread count, so two runs
  print the same thing.
* dnsrecon asks whether to go on when brute forcing a wildcard zone;
  dnsrecon-rs goes on and says so (`--iw` is accepted and changes nothing).
* `-p` sets the port for `-n` servers and for the zone's name servers, and
  `-n` takes `address:port`. `--rate` is new.
* The recursion check asks each name server for `www.example.com` and looks
  at the RA flag; the BIND version check asks for `version.bind` in class CH.
* Zone walking asks each name for its NSEC record directly, falling back to
  the denial of the name just after it.
* `-b`, `-y`, `-w`, `--db`, and the `tld`, `bing` and `yand` types are not
  supported (see TODO).

## Documentation

The docs site at https://rangertaha.github.io/dnsrecon-rs/ goes live once
Pages publishes from a version tag. The library API (the query layer, range
parsing, wildcard detection and zone walking) is documented on
[docs.rs](https://docs.rs/dnsrecon-rs) once the crate is published. See also
[CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and the
[CHANGELOG](CHANGELOG.md).

## TODO

* Switch to the dig-rs library once it's published
* `tld`, `bing` and `yand` scan types
* Whois lookups (`-w`) and reverse sweeps of the ranges they return
* SQLite output (`--db`)
* NXDOMAIN hijacking check on the servers given with `-n`
* Cracking collected NSEC3 hashes against a wordlist
* IXFR and TSIG-signed zone transfers
* DNS over TLS and HTTPS

## License

MIT, see [LICENSE](LICENSE).
