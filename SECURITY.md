# Security

## Intended use

dnsrecon-rs is for auditing DNS you own or are allowed to test: finding
records you did not mean to publish, name servers that allow zone transfers
or recursion for anyone, and zones whose NSEC chain lists every name. Do not
point it at domains or name servers you have no permission to test. Brute
force, reverse sweeps and cache snooping send many queries; the default
rate limit (50 queries a second) and thread count (10) are kept low on
purpose.

## Reporting a vulnerability

Please report security issues privately. Do not open a public issue.

Use GitHub's private vulnerability reporting on this repository: go to the
Security tab and choose "Report a vulnerability". That opens a private advisory
only the maintainer can see.

I will look at the report and reply as soon as I can. Once a fix is out I will
credit you in the advisory if you want.

## Supported versions

Only the latest release gets fixes.
