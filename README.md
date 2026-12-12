# dnsrecon-rs

A Rust rewrite of dnsrecon, dnsenum, fierce and dnsmap in one tool. Active DNS recon for domains you're assessing.

This is a placeholder. Nothing works yet.

Only use it on networks and systems you own or have permission to test.

## Build

```
cargo build --release
```

## TODO

* Standard record enumeration
* Zone transfer checks
* Subdomain brute force with wildcard detection
* Reverse lookups over IP ranges
* DNSSEC zone walking
* Share the resolver code with dig-rs
* JSON output
