//! End-to-end tests: every scan type against the mock DNS server on
//! loopback, through the same entry point the binary uses, plus a few runs
//! of the binary itself for exit codes and stdout handling.

mod common;

use std::process::Command;

use assert_cmd::cargo::cargo_bin;
use common::{http, mock};
use dnsrecon_rs::cli;

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> Out {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = cli::run(&argv, "", &mut out, &mut err, false);
    Out {
        code,
        stdout: String::from_utf8(out).unwrap(),
        stderr: String::from_utf8(err).unwrap(),
    }
}

/// Runs against the mock with fast settings and no rate limit.
fn scan(m: &mock::Mock, args: &[&str]) -> Out {
    let port = m.port.to_string();
    let mut v = vec![
        "-n",
        "127.0.0.1",
        "-p",
        &port,
        "--lifetime",
        "1",
        "--rate",
        "0",
    ];
    v.extend_from_slice(args);
    run(&v)
}

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("dnsrecon-rs-e2e-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn wordlist(name: &str, words: &str) -> String {
    let p = tmpdir(name).join("words.txt");
    std::fs::write(&p, words).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn standard_enumeration() {
    let m = mock::start();
    let o = scan(&m, &["-d", "example.test"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let s = &o.stdout;
    for line in [
        "[*] std: Performing General Enumeration against: example.test...\n",
        "[*] DNSSEC is configured for example.test\n",
        "[*] DNSKEYs:\n",
        "[*] \tNSEC KSk ECDSAP256SHA256 ",
        "[*] \t SOA ns1.example.test 127.0.0.1\n",
        "[*] \t NS ns1.example.test 127.0.0.1\n",
        "[*] \t Bind Version for 127.0.0.1 \"9.18.24-mock\"\n",
        "[*] \t MX mail.example.test 192.0.2.2\n",
        "[*] \t A example.test 192.0.2.10\n",
        "[*] \t AAAA example.test 2001:db8::10\n",
        "[*] \t TXT example.test v=spf1 ip4:192.0.2.0/29 include:_spf.example.test -all\n",
        "[*] \t TXT _dmarc.example.test v=DMARC1; p=reject; rua=mailto:dmarc@example.test\n",
        "[*] \t TXT default._domainkey.example.test v=DKIM1; k=rsa;",
        "[*] \t CAA example.test 0 issue \"letsencrypt.org\"\n",
        "[*] Enumerating SRV Records\n",
        "[+] \t SRV _sip._tcp.example.test sip.example.test 192.0.2.5 5060\n",
        "[+] 4 Records Found\n",
    ] {
        assert!(s.contains(line), "missing {line:?} in\n{s}");
    }
    assert!(!s.contains("Wildcard"));
    if m.two {
        assert!(s.contains("[*] \t NS ns2.example.test 127.0.0.2\n"));
        assert!(s.contains("[-] \t Recursion enabled on NS Server 127.0.0.2\n"));
    }
    assert!(!s.contains("Recursion enabled on NS Server 127.0.0.1"));
}

#[test]
fn standard_with_axfr_spf_and_zonewalk() {
    let m = mock::start();
    let o = scan(&m, &["-d", "example.test", "-a", "-s", "-z", "--tcp"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains("[*] Checking for Zone Transfer for example.test name servers\n"));
    assert!(s.contains("[-] Zone Transfer Failed (Zone transfer error: REFUSED)\n"));
    assert!(s.contains("[*] Performing Reverse Look-up of SPF Ranges\n"));
    // The include: is followed to 192.0.2.32/30.
    assert!(s.contains("[*] Performing Reverse Lookup from 192.0.2.32 to 192.0.2.35\n"));
    assert!(s.contains("[+] \t PTR relay.example.test 192.0.2.33\n"));
    assert!(s.contains("[*] Performing NSEC Zone Walk for example.test\n"));
    if m.two {
        assert!(s.contains("[+] Zone Transfer was successful!!\n"));
    }
}

#[test]
fn standard_without_checks() {
    let m = mock::start();
    let o = scan(
        &m,
        &[
            "-d",
            "example.test.",
            "--disable_check_recursion",
            "--disable-check-bindversion",
        ],
    );
    assert_eq!(o.code, 0);
    assert!(!o.stdout.contains("Bind Version"));
    assert!(!o.stdout.contains("Recursion enabled"));
}

#[test]
fn standard_on_a_wildcard_zone() {
    let m = mock::start();
    let o = scan(&m, &["-d", "wild.test"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains("[!] Wildcard resolution is enabled on this domain\n"));
    assert!(s.contains("[!] It is resolving to 192.0.2.99\n"));
    assert!(s.contains("[-] DNSSEC is not configured for wild.test\n"));
    assert!(s.contains("[*] \t MX . (a null MX record: wild.test accepts no mail)\n"));
    assert!(s.contains("[-] No SRV Records Found for wild.test\n"));
}

#[test]
fn missing_domain_and_timeouts() {
    let m = mock::start();
    let o = scan(&m, &["-d", "nope.example.test"]);
    assert_eq!(o.code, 1);
    assert!(
        o.stdout
            .contains("[-] Could not resolve domain: nope.example.test\n")
    );

    let port = m.port.to_string();
    let o = run(&[
        "-n",
        "127.0.0.1",
        "-p",
        &port,
        "-d",
        "timeout.example.test",
        "--lifetime",
        "0.3",
    ]);
    assert_eq!(o.code, 1);
    assert!(o.stdout.contains("[-] A timeout error occurred."));
    assert!(o.stdout.contains("from 0.3 seconds"));

    // Outside the mock's zones ns1 answers REFUSED.
    let o = scan(&m, &["-d", "elsewhere.test", "-t", "std"]);
    assert_eq!(o.code, 0);
    assert!(
        o.stdout
            .contains("[-] No SOA records found for elsewhere.test\n")
    );
}

#[test]
fn no_server_answers() {
    // A UDP port nobody listens on: the queries are refused at once.
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port().to_string();
    drop(sock);
    let o = run(&[
        "-d",
        "example.test",
        "-n",
        "127.0.0.1",
        "-p",
        &port,
        "--lifetime",
        "0.5",
    ]);
    assert_eq!(o.code, 1);
    assert!(
        o.stdout
            .contains("[-] All nameservers failed to answer the SOA query for example.test")
    );
}

#[test]
fn zone_transfers() {
    let m = mock::start();
    let o = scan(&m, &["-t", "axfr", "-d", "example.test"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains("[*] Resolving SOA Record\n[+] \t SOA ns1.example.test 127.0.0.1\n"));
    assert!(s.contains("[*] NS Servers found:\n[+] \t NS ns1.example.test 127.0.0.1\n"));
    assert!(s.contains("[*] Trying NS server 127.0.0.1\n"));
    assert!(s.contains(&format!("[+] 127.0.0.1 Has port {} TCP Open\n", m.port)));
    assert!(s.contains("[-] Zone Transfer Failed (Zone transfer error: REFUSED)\n"));
    if m.two {
        assert!(s.contains("[+] Zone Transfer was successful!!\n"));
        for line in [
            "[*] \t SOA ns1.example.test 127.0.0.1\n",
            "[*] \t MX mail.example.test 192.0.2.2\n",
            "[*] \t CNAME ftp.example.test www.example.test\n",
            "[*] \t SRV _ldap._tcp.example.test dc.example.test 192.0.2.6 389\n",
            "[*] \t TXT _dmarc.example.test v=DMARC1; p=reject; rua=mailto:dmarc@example.test\n",
            "[*] \t A vpn.example.test 192.0.2.3\n",
            "[*] \t NSEC www.example.test example.test. A AAAA RRSIG NSEC\n",
        ] {
            assert!(s.contains(line), "missing {line:?} in\n{s}");
        }
        assert!(!s.contains("axfr: No records were returned."));
    }

    // nsec3.test is only on ns1, which refuses.
    let o = scan(&m, &["-t", "axfr", "-d", "nsec3.test"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("[-] axfr: No records were returned.\n"));
}

#[test]
fn zone_transfer_with_tcp_closed() {
    let m = mock::start();
    // The zone's servers are asked on a port where nothing listens over TCP:
    // send the queries to the mock on its port, but -p to a closed one.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = l.local_addr().unwrap().port().to_string();
    drop(l);
    let ns = format!("127.0.0.1:{}", m.port);
    let o = run(&[
        "-n",
        &ns,
        "-p",
        &closed,
        "--lifetime",
        "0.5",
        "--rate",
        "0",
        "-t",
        "axfr",
        "-d",
        "nsec3.test",
    ]);
    assert_eq!(o.code, 0);
    assert!(
        o.stdout
            .contains("[-] Zone Transfer Failed for 127.0.0.1!\n")
    );
    assert!(
        o.stdout
            .contains(&format!("[-] Port {closed} TCP is being filtered\n"))
    );
}

#[test]
fn brute_force() {
    let m = mock::start();
    let words = wordlist(
        "brt",
        "www\nftp\nmail\nnothere\n# comment\nvpn\n_sip._tcp\n",
    );
    let o = scan(&m, &["-t", "brt", "-d", "example.test", "-D", &words, "-v"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains(&format!(
        "[*] Using the dictionary file: {words} (provided by user)\n"
    )));
    assert!(
        s.contains("[*] brt: Performing host and subdomain brute force against example.test...\n")
    );
    assert!(s.contains("[*] Trying nothere.example.test\n"));
    let found: Vec<&str> = s.lines().filter(|l| l.starts_with("[+] \t")).collect();
    assert_eq!(
        found,
        vec![
            "[+] \t A www.example.test 192.0.2.1",
            "[+] \t AAAA www.example.test 2001:db8::1",
            "[+] \t CNAME ftp.example.test www.example.test",
            "[+] \t A www.example.test 192.0.2.1",
            "[+] \t AAAA www.example.test 2001:db8::1",
            "[+] \t A mail.example.test 192.0.2.2",
            "[+] \t A vpn.example.test 192.0.2.3",
        ]
    );
    assert!(s.contains("[+] 7 Records Found\n"));
}

#[test]
fn brute_force_with_builtin_list() {
    let m = mock::start();
    let o = scan(&m, &["-t", "brt", "-d", "example.test", "--threads", "20"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains("[*] No dictionary file has been specified.\n"));
    assert!(s.contains("[+] \t A dev.example.test 192.0.2.4\n"));
    assert!(s.contains("[+] \t A dc.example.test 192.0.2.6\n"));
}

#[test]
fn brute_force_wildcards() {
    let m = mock::start();
    let words = wordlist("wild", "www\nmail\nrandom-name\n");
    let o = scan(&m, &["-t", "brt", "-d", "wild.test", "-D", &words, "--iw"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains("[!] Wildcard resolution is enabled on this domain\n"));
    assert!(s.contains("[!] It is resolving to 192.0.2.99\n"));
    assert!(s.contains("-f filters them out"));
    assert!(s.contains("[+] \t A mail.wild.test 192.0.2.99\n"));
    assert!(s.contains("[+] \t A random-name.wild.test 192.0.2.99\n"));
    assert!(s.contains("[+] 3 Records Found\n"));

    let o = scan(&m, &["-t", "brt", "-d", "wild.test", "-D", &words, "-f"]);
    let found: Vec<&str> = o
        .stdout
        .lines()
        .filter(|l| l.starts_with("[+] \t"))
        .collect();
    assert_eq!(found, vec!["[+] \t A www.wild.test 192.0.2.21"]);
    assert!(o.stdout.contains("[+] 1 Records Found\n"));
}

#[test]
fn srv_records() {
    let m = mock::start();
    let o = scan(&m, &["-t", "srv", "-d", "example.test", "-v"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains("[*] srv: Enumerating Common SRV Records against example.test...\n"));
    assert!(s.contains("[*] Trying _gc._tcp.example.test...\n"));
    let found: Vec<&str> = s.lines().filter(|l| l.starts_with("[+] \t")).collect();
    assert_eq!(
        found,
        vec![
            "[+] \t SRV _ldap._tcp.example.test dc.example.test 192.0.2.6 389",
            "[+] \t SRV _sip._tcp.example.test sip.example.test 192.0.2.5 5060",
            "[+] \t SRV _xmpp-server._tcp.example.test www.example.test 192.0.2.1 5269",
            "[+] \t SRV _xmpp-server._tcp.example.test www.example.test 2001:db8::1 5269",
        ]
    );
}

#[test]
fn reverse_lookups() {
    let m = mock::start();
    let o = scan(&m, &["-r", "192.0.2.0/28,2001:db8::1", "-v"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains("[*] Performing Reverse Lookup from 192.0.2.0 to 192.0.2.15\n"));
    assert!(s.contains("[*] Trying 192.0.2.7\n"));
    assert!(s.contains("[*] Performing Reverse Lookup from 2001:db8::1 to 2001:db8::1\n"));
    let found: Vec<&str> = s.lines().filter(|l| l.starts_with("[+] \t")).collect();
    assert_eq!(
        found,
        vec![
            "[+] \t PTR www.example.test 192.0.2.1",
            "[+] \t PTR mail.example.test 192.0.2.2",
            "[+] \t PTR vpn.example.test 192.0.2.3",
            "[+] \t PTR example.test 192.0.2.10",
            "[+] \t PTR www.example.test 2001:db8::1",
        ]
    );
    assert!(s.contains("[+] 5 Records Found\n"));

    let o = scan(&m, &["-r", "10.0.0.0/8"]);
    assert_eq!(o.code, 1);
    assert!(o.stdout.contains("the limit for one sweep is 65536"));
}

#[test]
fn nsec_zone_walk() {
    let m = mock::start();
    let o = scan(&m, &["-t", "zonewalk", "-d", "example.test"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains(
        "[*] Getting SOA record for example.test\n[*] Name Server 127.0.0.1 will be used\n"
    ));
    for line in [
        "[*] \t A example.test 192.0.2.10\n",
        "[*] \t TXT _dmarc.example.test v=DMARC1; p=reject; rua=mailto:dmarc@example.test\n",
        "[*] \t SRV _sip._tcp.example.test sip.example.test 192.0.2.5 5060\n",
        "[*] \t CNAME ftp.example.test www.example.test\n",
        "[*] \t A vpn.example.test 192.0.2.3\n",
        "[*] \t AAAA www.example.test 2001:db8::1\n",
    ] {
        assert!(s.contains(line), "missing {line:?} in\n{s}");
    }
    assert!(s.contains("[+] 21 records found\n"), "{s}");
    assert!(!s.contains("Zone walk stopped"));
}

#[test]
fn zone_walk_without_dnssec() {
    let m = mock::start();
    let o = scan(&m, &["-t", "zonewalk", "-d", "wild.test"]);
    assert_eq!(o.code, 0);
    assert!(
        o.stdout
            .contains("[-] Zone walk stopped: no NSEC record for wild.test.\n")
    );
    assert!(o.stdout.contains("[-] Zone could not be walked\n"));
}

#[test]
fn nsec3_zone() {
    let m = mock::start();
    let o = scan(&m, &["-t", "zonewalk", "-d", "nsec3.test"]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(
        s.contains("[-] nsec3.test uses NSEC3: names are hashed, so the zone is not walkable\n")
    );
    assert!(s.contains("[*] NSEC3 parameters: algorithm 1, 0 iterations, salt -\n"));
    assert!(s.contains("--nsec3-hashes"));

    let dir = tmpdir("nsec3");
    let json = dir.join("out.json");
    let o = scan(
        &m,
        &[
            "-t",
            "zonewalk",
            "-d",
            "nsec3.test",
            "--nsec3-hashes",
            "-j",
            json.to_str().unwrap(),
        ],
    );
    assert_eq!(o.code, 0);
    assert!(
        o.stdout.contains("[+] 3 NSEC3 hashes collected\n"),
        "{}",
        o.stdout
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    let hashes: Vec<&serde_json::Value> = v
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["type"] == "NSEC3")
        .collect();
    assert_eq!(hashes.len(), 3);
    assert_eq!(hashes[0]["salt"], "-");
    assert!(hashes[0]["name"].as_str().unwrap().ends_with(".nsec3.test"));
}

#[test]
fn certificate_transparency() {
    let m = mock::start();
    let url = http::serve(
        200,
        r#"[{"common_name":"example.test","name_value":"example.test\n*.example.test\nwww.example.test"},
            {"common_name":"vpn.example.test","name_value":"vpn.example.test\ngone.example.test"}]"#,
    );
    let o = scan(&m, &["-t", "crt", "-d", "example.test", "--crt-url", &url]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let s = &o.stdout;
    assert!(s.contains("[*] crt: Performing Crt.sh Search Enumeration against example.test...\n"));
    assert!(s.contains("[*] \t A vpn.example.test 192.0.2.3\n"));
    assert!(s.contains("[*] \t A www.example.test 192.0.2.1\n"));
    assert!(s.contains("[+] 5 Records Found\n"));

    // With std, through -k.
    let o = scan(&m, &["-d", "example.test", "-k", "--crt-url", &url]);
    assert_eq!(o.code, 0);
    assert!(
        o.stdout
            .contains("[*] Performing Crt.sh Search Enumeration\n")
    );

    let bad = http::serve(503, "busy");
    let o = scan(&m, &["-t", "crt", "-d", "example.test", "--crt-url", &bad]);
    assert_eq!(o.code, 1);
    assert!(o.stdout.contains("[-] crt.sh lookup failed: "));
    let notjson = http::serve(200, "<html>");
    let o = scan(
        &m,
        &["-t", "crt", "-d", "example.test", "--crt-url", &notjson],
    );
    assert_eq!(o.code, 1);
    assert!(o.stdout.contains("crt.sh reply is not JSON"));
}

#[test]
fn cache_snooping() {
    let m = mock::start();
    if !m.two {
        return;
    }
    let words = wordlist(
        "snoop",
        "www.example.org\ncdn.example.net\nnot-cached.example.com\n",
    );
    let port = m.port.to_string();
    let o = run(&[
        "-t",
        "snoop",
        "-n",
        "127.0.0.2",
        "-p",
        &port,
        "-D",
        &words,
        "--rate",
        "0",
    ]);
    assert_eq!(o.code, 0);
    let s = &o.stdout;
    assert!(s.contains("[*] snoop: Performing Cache Snooping against NS Server: 127.0.0.2...\n"));
    assert!(s.contains("[*] \tName: www.example.org. TTL: 42 Address: 192.0.2.251 Type: A\n"));
    assert!(s.contains("[*] \tName: cdn.example.net. TTL: 42 Address: 192.0.2.252 Type: A\n"));
    assert!(s.contains("[+] 2 Records Found\n"));

    // snoop needs a wordlist of its own.
    let o = run(&["-t", "snoop", "-n", "127.0.0.2", "-p", &port]);
    assert_eq!(o.code, 1);
    assert!(
        o.stdout
            .contains("A dictionary file and at least one Name Server have to be specified!")
    );
}

#[test]
fn output_files() {
    let m = mock::start();
    let dir = tmpdir("files");
    let (j, x, c) = (dir.join("o.json"), dir.join("o.xml"), dir.join("o.csv"));
    let o = scan(
        &m,
        &[
            "-t",
            "srv,brt",
            "-d",
            "example.test",
            "-D",
            &wordlist("files", "www\nftp\n"),
            "-j",
            j.to_str().unwrap(),
            "-x",
            x.to_str().unwrap(),
            "-c",
            c.to_str().unwrap(),
        ],
    );
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains(&format!(
        "[*] Saving records to JSON file: {}\n",
        j.display()
    )));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&j).unwrap()).unwrap();
    let a = v.as_array().unwrap();
    assert_eq!(a[0]["type"], "ScanInfo");
    assert!(
        a[0]["arguments"]
            .as_str()
            .unwrap()
            .starts_with("dnsrecon-rs -n 127.0.0.1")
    );
    assert_eq!(a[1]["type"], "SRV");
    assert_eq!(a[1]["port"], "389");
    assert_eq!(a.len(), 1 + 4 + 5);
    let xml = std::fs::read_to_string(&x).unwrap();
    assert!(xml.contains("<record address=\"192.0.2.1\" name=\"www.example.test\" type=\"A\"/>"));
    assert!(xml.contains("<domain domain_name=\"example.test\"/>"));
    let csv = std::fs::read_to_string(&c).unwrap();
    assert!(csv.starts_with("Type,Name,Address,Target,Port,String\nSRV,_ldap._tcp.example.test,192.0.2.6,dc.example.test,389,\n"));
    assert!(csv.contains("CNAME,ftp.example.test,,www.example.test,,\n"));

    // An output file that can't be written.
    let o = scan(
        &m,
        &[
            "-t",
            "srv",
            "-d",
            "example.test",
            "-j",
            "/nonexistent/dir/o.json",
        ],
    );
    assert_eq!(o.code, 1);
    assert!(
        o.stdout
            .contains("[-] Could not write /nonexistent/dir/o.json")
    );
}

#[test]
fn json_to_stdout() {
    let m = mock::start();
    let o = scan(&m, &["-t", "srv", "-d", "example.test", "-j", "-"]);
    assert_eq!(o.code, 0);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 5);
    assert!(o.stderr.contains("[+] 4 Records Found\n"));
    let o = scan(
        &m,
        &["-t", "srv", "-d", "example.test", "-j", "-", "-c", "-"],
    );
    assert_eq!(o.code, 2);
    assert!(
        o.stderr
            .contains("only one of -j, -x and -c can write to stdout")
    );
}

#[test]
fn usage_errors() {
    let o = run(&[]);
    assert_eq!(o.code, 2);
    assert_eq!(o.stdout, "[-] A domain name is required\n");
    let o = run(&["-d", "example.test", "-t", "nope", "-n", "127.0.0.1"]);
    assert_eq!(o.code, 2);
    assert_eq!(o.stdout, "[-] This type of scan is not in the list: nope\n");
    let o = run(&["-d", "example.test", "-t", "tld", "-n", "127.0.0.1"]);
    assert_eq!(o.code, 2);
    assert!(o.stdout.contains("not supported by dnsrecon-rs yet"));
    let o = run(&["--bogus"]);
    assert_eq!(o.code, 2);
    assert!(o.stderr.contains("--bogus"));
    let o = run(&["--threads", "0", "-d", "x.test"]);
    assert_eq!(o.code, 2);
}

#[test]
fn help_version_man_and_completions() {
    let o = run(&["-h"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("Usage: dnsrecon-rs [OPTIONS]"));
    assert!(o.stdout.contains("zonewalk: Perform a DNSSEC zone walk"));
    assert!(
        o.stdout
            .contains("Only use dnsrecon-rs on domains and name servers you own")
    );
    let o = run(&["-V"]);
    assert_eq!(
        o.stdout,
        format!("dnsrecon-rs {}\n", env!("CARGO_PKG_VERSION"))
    );
    let o = run(&["--man"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.starts_with(".ie \\n(.g .ds Aq \\(aq"));
    assert!(o.stdout.contains(".TH dnsrecon-rs 1"));
    for sh in ["bash", "zsh", "fish"] {
        let o = run(&["--completions", sh]);
        assert_eq!(o.code, 0);
        assert!(o.stdout.contains("dnsrecon-rs"));
    }
}

#[test]
fn binary_exit_codes() {
    let m = mock::start();
    let bin = cargo_bin("dnsrecon-rs");
    let port = m.port.to_string();
    let o = Command::new(&bin)
        .args([
            "-n",
            "127.0.0.1",
            "-p",
            &port,
            "--rate",
            "0",
            "-t",
            "srv",
            "-d",
            "example.test",
        ])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(s.contains("[+] 4 Records Found"));
    let o = Command::new(&bin).arg("-t").arg("nope").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    let o = Command::new(&bin).arg("-V").output().unwrap();
    assert_eq!(o.status.code(), Some(0));
}
