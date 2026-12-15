//! Found records and how they are written: dnsrecon's status lines on the
//! terminal, and JSON, XML and CSV files.

use std::collections::BTreeMap;
use std::io::{self, Write};

/// One thing a scan found. The fields are strings keyed the way dnsrecon
/// names them in its JSON output: `type`, `name`, `address`, `target`,
/// `port`, `strings`, `mname`, `exchange` and so on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub fields: BTreeMap<String, String>,
}

impl Found {
    /// A record of the given type with no other fields yet.
    pub fn new(rtype: &str) -> Found {
        let mut fields = BTreeMap::new();
        fields.insert("type".to_string(), rtype.to_string());
        Found { fields }
    }

    /// Adds or replaces a field.
    pub fn with(mut self, key: &str, value: impl Into<String>) -> Found {
        self.fields.insert(key.to_string(), value.into());
        self
    }

    /// A field's value.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }

    /// The record type.
    pub fn rtype(&self) -> &str {
        self.get("type").unwrap_or("")
    }

    fn f(&self, key: &str) -> &str {
        self.get(key).unwrap_or("")
    }

    /// The record as dnsrecon prints it after the tab, such as
    /// `A www.example.com 192.0.2.1` or `NS ns1.example.com 192.0.2.53`.
    pub fn summary(&self) -> String {
        let t = self.rtype();
        match t {
            "SOA" => format!("SOA {} {}", self.f("mname"), self.f("address")),
            "NS" => format!("NS {} {}", self.f("target"), self.f("address")),
            "MX" => format!("MX {} {}", self.f("exchange"), self.f("address")),
            "A" | "AAAA" => format!("{t} {} {}", self.f("name"), self.f("address")),
            "PTR" => format!(
                "PTR {} {}",
                self.f("name"),
                self.get("address").or(self.get("target")).unwrap_or("")
            ),
            "CNAME" => format!("CNAME {} {}", self.f("name"), self.f("target")),
            "SPF" => format!("SPF {}", self.f("strings")),
            "SRV" => format!(
                "SRV {} {} {} {}",
                self.f("name"),
                self.f("target"),
                self.f("address"),
                self.f("port")
            ),
            _ => {
                let mut s = format!("{t} {}", self.f("name"));
                for key in ["target", "address", "strings"] {
                    if let Some(v) = self.get(key) {
                        s.push(' ');
                        s.push_str(v);
                    }
                }
                s
            }
        }
    }
}

/// The kind of a status line, shown by its prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// `[*]` progress and information.
    Status,
    /// `[+]` something found.
    Good,
    /// `[-]` a failure or a finding worth attention.
    Error,
    /// `[!]` a warning, such as wildcard resolution.
    Warn,
}

impl Level {
    fn prefix(self) -> &'static str {
        match self {
            Level::Status => "[*]",
            Level::Good => "[+]",
            Level::Error => "[-]",
            Level::Warn => "[!]",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Level::Status => "\x1b[1;34m",
            Level::Good => "\x1b[1;32m",
            Level::Error | Level::Warn => "\x1b[1;31m",
        }
    }
}

/// Writes status lines in dnsrecon's format, with a coloured prefix on a
/// terminal.
pub struct Printer<W: Write> {
    out: W,
    color: bool,
    error: Option<io::Error>,
}

impl<W: Write> Printer<W> {
    pub fn new(out: W, color: bool) -> Printer<W> {
        Printer {
            out,
            color,
            error: None,
        }
    }

    /// Writes one line with the prefix for `level`.
    pub fn line(&mut self, level: Level, msg: &str) {
        if self.error.is_some() {
            return;
        }
        let r = if self.color {
            writeln!(self.out, "{}{}\x1b[0m {msg}", level.color(), level.prefix())
        } else {
            writeln!(self.out, "{} {msg}", level.prefix())
        };
        if let Err(e) = r.and_then(|_| self.out.flush()) {
            self.error = Some(e);
        }
    }

    pub fn status(&mut self, msg: &str) {
        self.line(Level::Status, msg);
    }

    pub fn good(&mut self, msg: &str) {
        self.line(Level::Good, msg);
    }

    pub fn error(&mut self, msg: &str) {
        self.line(Level::Error, msg);
    }

    pub fn warn(&mut self, msg: &str) {
        self.line(Level::Warn, msg);
    }

    /// A found record, indented the way dnsrecon indents it.
    pub fn record(&mut self, level: Level, f: &Found) {
        self.line(level, &format!("\t {}", f.summary()));
    }

    /// The first write error, if any.
    pub fn take_error(&mut self) -> Option<io::Error> {
        self.error.take()
    }

    /// The writer, for tests.
    pub fn into_inner(self) -> W {
        self.out
    }
}

/// What the scan was run with, saved at the top of the output files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanInfo {
    pub arguments: String,
    pub date: String,
}

/// The records as a JSON array: a `ScanInfo` object first, then one object
/// per record with its fields sorted by name, as dnsrecon writes them.
pub fn to_json(records: &[Found], info: &ScanInfo) -> String {
    let mut all = Vec::with_capacity(records.len() + 1);
    let mut si = serde_json::Map::new();
    si.insert("arguments".into(), info.arguments.clone().into());
    si.insert("date".into(), info.date.clone().into());
    si.insert("type".into(), "ScanInfo".into());
    all.push(serde_json::Value::Object(si));
    for r in records {
        let m: serde_json::Map<String, serde_json::Value> = r
            .fields
            .iter()
            .map(|(k, v)| (k.clone(), v.clone().into()))
            .collect();
        all.push(serde_json::Value::Object(m));
    }
    let mut s = serde_json::to_string_pretty(&serde_json::Value::Array(all)).unwrap_or_default();
    s.push('\n');
    s
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\n' => out.push_str("&#10;"),
            '\t' => out.push_str("&#9;"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// The records as dnsrecon's XML: a `record` element per record with the
/// fields as attributes, then `scaninfo` and `domain`.
pub fn to_xml(records: &[Found], info: &ScanInfo, domain: Option<&str>) -> String {
    let mut s = String::from("<?xml version=\"1.0\" ?>\n<records>\n");
    for r in records {
        s.push_str("    <record");
        for (k, v) in &r.fields {
            s.push_str(&format!(" {k}=\"{}\"", xml_escape(v)));
        }
        s.push_str("/>\n");
    }
    s.push_str(&format!(
        "    <scaninfo arguments=\"{}\" time=\"{}\"/>\n",
        xml_escape(&info.arguments),
        xml_escape(&info.date)
    ));
    if let Some(d) = domain {
        s.push_str(&format!(
            "    <domain domain_name=\"{}\"/>\n",
            xml_escape(d)
        ));
    }
    s.push_str("</records>\n");
    s
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// The records as CSV with dnsrecon's columns: Type, Name, Address, Target,
/// Port and String.
pub fn to_csv(records: &[Found]) -> String {
    let mut s = String::from("Type,Name,Address,Target,Port,String\n");
    for r in records {
        let t = r.rtype().to_ascii_uppercase();
        let g = |k: &str| r.get(k).unwrap_or("").to_string();
        let row: [String; 6] = match t.as_str() {
            "A" | "AAAA" | "PTR" => [
                t.clone(),
                g("name"),
                g("address"),
                String::new(),
                String::new(),
                String::new(),
            ],
            "NS" => [
                t.clone(),
                g("target"),
                g("address"),
                String::new(),
                String::new(),
                String::new(),
            ],
            "SOA" => [
                t.clone(),
                g("mname"),
                g("address"),
                String::new(),
                String::new(),
                String::new(),
            ],
            "MX" => [
                t.clone(),
                g("exchange"),
                g("address"),
                String::new(),
                String::new(),
                String::new(),
            ],
            "TXT" | "SPF" => {
                let name = r.get("name").or(r.get("domain")).unwrap_or("").to_string();
                [
                    t.clone(),
                    name,
                    String::new(),
                    String::new(),
                    String::new(),
                    g("strings"),
                ]
            }
            "SRV" => [
                t.clone(),
                g("name"),
                g("address"),
                g("target"),
                g("port"),
                String::new(),
            ],
            "CNAME" => [
                t.clone(),
                g("name"),
                String::new(),
                g("target"),
                String::new(),
                String::new(),
            ],
            _ => {
                let rest: Vec<String> = r
                    .fields
                    .iter()
                    .filter(|(k, _)| k.as_str() != "type" && k.as_str() != "name")
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                [
                    t.clone(),
                    g("name"),
                    g("address"),
                    g("target"),
                    String::new(),
                    rest.join("; "),
                ]
            }
        };
        let cells: Vec<String> = row.iter().map(|c| csv_field(c)).collect();
        s.push_str(&cells.join(","));
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a() -> Found {
        Found::new("A")
            .with("domain", "example.test")
            .with("name", "www.example.test")
            .with("address", "192.0.2.1")
    }

    #[test]
    fn summaries() {
        assert_eq!(a().summary(), "A www.example.test 192.0.2.1");
        let soa = Found::new("SOA")
            .with("mname", "ns1.example.test")
            .with("address", "192.0.2.53");
        assert_eq!(soa.summary(), "SOA ns1.example.test 192.0.2.53");
        let ns = Found::new("NS")
            .with("target", "ns1.example.test")
            .with("address", "192.0.2.53");
        assert_eq!(ns.summary(), "NS ns1.example.test 192.0.2.53");
        let mx = Found::new("MX")
            .with("exchange", "mail.example.test")
            .with("address", "192.0.2.2");
        assert_eq!(mx.summary(), "MX mail.example.test 192.0.2.2");
        let c = Found::new("CNAME")
            .with("name", "ftp.example.test")
            .with("target", "www.example.test");
        assert_eq!(c.summary(), "CNAME ftp.example.test www.example.test");
        let spf = Found::new("SPF").with("strings", "v=spf1 -all");
        assert_eq!(spf.summary(), "SPF v=spf1 -all");
        let srv = Found::new("SRV")
            .with("name", "_sip._tcp.example.test")
            .with("target", "sip.example.test")
            .with("address", "192.0.2.5")
            .with("port", "5060");
        assert_eq!(
            srv.summary(),
            "SRV _sip._tcp.example.test sip.example.test 192.0.2.5 5060"
        );
        let txt = Found::new("TXT")
            .with("name", "example.test")
            .with("strings", "hello world");
        assert_eq!(txt.summary(), "TXT example.test hello world");
        let ptr = Found::new("PTR")
            .with("name", "www.example.test")
            .with("address", "192.0.2.1");
        assert_eq!(ptr.summary(), "PTR www.example.test 192.0.2.1");
        let zptr = Found::new("PTR")
            .with("name", "1.2.0.192.in-addr.arpa")
            .with("target", "www.example.test");
        assert_eq!(
            zptr.summary(),
            "PTR 1.2.0.192.in-addr.arpa www.example.test"
        );
        assert_eq!(Found::default().rtype(), "");
    }

    #[test]
    fn printer_prefixes() {
        let mut p = Printer::new(Vec::new(), false);
        p.status("one");
        p.good("two");
        p.error("three");
        p.warn("four");
        p.record(Level::Good, &a());
        assert!(p.take_error().is_none());
        let s = String::from_utf8(p.into_inner()).unwrap();
        assert_eq!(
            s,
            "[*] one\n[+] two\n[-] three\n[!] four\n[+] \t A www.example.test 192.0.2.1\n"
        );
        let mut c = Printer::new(Vec::new(), true);
        c.good("x");
        c.status("y");
        c.error("z");
        let s = String::from_utf8(c.into_inner()).unwrap();
        assert_eq!(
            s,
            "\x1b[1;32m[+]\x1b[0m x\n\x1b[1;34m[*]\x1b[0m y\n\x1b[1;31m[-]\x1b[0m z\n"
        );
    }

    #[test]
    fn printer_keeps_first_error() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut p = Printer::new(Broken, false);
        p.status("a");
        p.status("b");
        assert_eq!(p.take_error().unwrap().kind(), io::ErrorKind::BrokenPipe);
    }

    fn info() -> ScanInfo {
        ScanInfo {
            arguments: "dnsrecon-rs -d example.test".into(),
            date: "2026-12-15 10:00:00".into(),
        }
    }

    #[test]
    fn json_output() {
        let j = to_json(&[a()], &info());
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v[0]["type"], "ScanInfo");
        assert_eq!(v[0]["arguments"], "dnsrecon-rs -d example.test");
        assert_eq!(v[1]["address"], "192.0.2.1");
        assert_eq!(v[1]["type"], "A");
        // Keys sorted, as in dnsrecon's files.
        let addr = j.find("\"address\"").unwrap();
        let ty = j.rfind("\"type\": \"A\"").unwrap();
        assert!(addr < ty);
    }

    #[test]
    fn xml_output() {
        let txt = Found::new("TXT")
            .with("name", "e.test")
            .with("strings", "a \"b\" <c> & d\n\t\u{1}");
        let x = to_xml(&[a(), txt], &info(), Some("example.test"));
        assert!(x.starts_with("<?xml version=\"1.0\" ?>\n<records>\n"));
        assert!(x.contains(
            "    <record address=\"192.0.2.1\" domain=\"example.test\" name=\"www.example.test\" type=\"A\"/>\n"
        ));
        assert!(x.contains("strings=\"a &quot;b&quot; &lt;c&gt; &amp; d&#10;&#9;\""));
        assert!(x.contains(
            "<scaninfo arguments=\"dnsrecon-rs -d example.test\" time=\"2026-12-15 10:00:00\"/>"
        ));
        assert!(x.contains("<domain domain_name=\"example.test\"/>"));
        assert!(x.ends_with("</records>\n"));
        assert!(!to_xml(&[], &info(), None).contains("<domain"));
    }

    #[test]
    fn csv_output() {
        let rows = [
            a(),
            Found::new("NS")
                .with("target", "ns1.e.test")
                .with("address", "192.0.2.53"),
            Found::new("SOA")
                .with("mname", "ns1.e.test")
                .with("address", "192.0.2.53"),
            Found::new("MX")
                .with("exchange", "mx.e.test")
                .with("address", "192.0.2.25"),
            Found::new("TXT")
                .with("name", "e.test")
                .with("strings", "v=spf1 a, \"mx\""),
            Found::new("SPF")
                .with("domain", "e.test")
                .with("strings", "v=spf1 -all"),
            Found::new("SRV")
                .with("name", "_sip._tcp.e.test")
                .with("target", "sip.e.test")
                .with("address", "192.0.2.5")
                .with("port", "5060"),
            Found::new("CNAME")
                .with("name", "ftp.e.test")
                .with("target", "www.e.test"),
            Found::new("CAA")
                .with("name", "e.test")
                .with("strings", "0 issue \"ca.test\""),
        ];
        let c = to_csv(&rows);
        let lines: Vec<&str> = c.lines().collect();
        assert_eq!(lines[0], "Type,Name,Address,Target,Port,String");
        assert_eq!(lines[1], "A,www.example.test,192.0.2.1,,,");
        assert_eq!(lines[2], "NS,ns1.e.test,192.0.2.53,,,");
        assert_eq!(lines[3], "SOA,ns1.e.test,192.0.2.53,,,");
        assert_eq!(lines[4], "MX,mx.e.test,192.0.2.25,,,");
        assert_eq!(lines[5], "TXT,e.test,,,,\"v=spf1 a, \"\"mx\"\"\"");
        assert_eq!(lines[6], "SPF,e.test,,,,v=spf1 -all");
        assert_eq!(lines[7], "SRV,_sip._tcp.e.test,192.0.2.5,sip.e.test,5060,");
        assert_eq!(lines[8], "CNAME,ftp.e.test,,www.e.test,,");
        assert_eq!(
            lines[9],
            "CAA,e.test,,,,\"strings=0 issue \"\"ca.test\"\"\""
        );
    }
}
