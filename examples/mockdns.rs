//! Runs the test suite's mock DNS server on loopback and prints its port,
//! for scripts/compare.sh and for trying dnsrecon-rs by hand. An optional
//! argument picks the port. Stops on stdin EOF or after an hour.

#[path = "../tests/common/mock.rs"]
mod mock;

use std::io::Read;

fn main() {
    let port = std::env::args()
        .nth(1)
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    let m = mock::start_on(port);
    println!("{}", m.port);
    if !m.two {
        eprintln!("mockdns: 127.0.0.2 could not be bound; ns2 is not served");
    }
    let _ = std::thread::spawn(|| {
        let mut b = [0u8; 1];
        while std::io::stdin()
            .read(&mut b)
            .map(|n| n > 0)
            .unwrap_or(false)
        {}
        std::process::exit(0);
    });
    std::thread::sleep(std::time::Duration::from_secs(3600));
}
