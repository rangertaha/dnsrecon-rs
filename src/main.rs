use std::io::{self, IsTerminal};
use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let forced = ["CLICOLOR_FORCE", "FORCE_COLOR"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty() && x != "0"));
    let color = (io::stdout().is_terminal() || forced) && std::env::var_os("NO_COLOR").is_none();
    let mut out = io::stdout().lock();
    let mut err = io::stderr();
    let code = dnsrecon_rs::cli::run(&argv, &resolv, &mut out, &mut err, color);
    ExitCode::from(code as u8)
}
