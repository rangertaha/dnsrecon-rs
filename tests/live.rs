//! Queries over the internet through the system's resolver. Ignored by
//! default; run sparingly with: cargo test --test live -- --ignored
//!
//! zonetransfer.me is a zone kept open for zone transfer practice.

use std::process::Command;

use assert_cmd::cargo::cargo_bin;

fn recon(args: &[&str]) -> (i32, String) {
    let o = Command::new(cargo_bin("dnsrecon-rs"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

#[test]
#[ignore]
fn standard_example_com() {
    let (code, out) = recon(&["-d", "example.com"]);
    assert_eq!(code, 0);
    assert!(out.contains("[*] \t SOA "));
    assert!(out.contains("[*] \t NS "));
    assert!(out.contains("[*] \t A example.com "));
}

#[test]
#[ignore]
fn zone_transfer_zonetransfer_me() {
    let (code, out) = recon(&["-d", "zonetransfer.me", "-t", "axfr"]);
    assert_eq!(code, 0);
    assert!(out.contains("[+] Zone Transfer was successful!!"));
}
