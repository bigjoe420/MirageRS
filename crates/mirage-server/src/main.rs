//! The decoy MCP server. Scaffold stub: argument parsing and an honest
//! status report. The MCP transport (newline-delimited JSON-RPC 2.0 over
//! stdio first, Streamable HTTP next) is M0 work; see ROADMAP Phase 1.

use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Transport {
    Stdio,
    Http,
}

fn parse_transport(arg: Option<&String>) -> Result<Transport, String> {
    match arg.map(String::as_str) {
        None | Some("stdio") => Ok(Transport::Stdio),
        Some("http") => Ok(Transport::Http),
        Some(other) => Err(format!(
            "unknown transport '{other}'. Valid options: stdio (default), http."
        )),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let transport = match parse_transport(args.next().as_ref()) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("mirage-server: {msg}");
            return ExitCode::from(2);
        }
    };
    if args.next().is_some() {
        eprintln!("mirage-server: too many arguments. Usage: mirage-server [stdio|http]");
        return ExitCode::from(2);
    }

    // M0 lands the JSON-RPC dispatcher here. Until then, say so plainly
    // instead of pretending to listen.
    let bind_note = match transport {
        Transport::Stdio => "stdio (newline-delimited JSON-RPC 2.0)",
        Transport::Http => "http (bind address from MIRAGE_HTTP_BIND, default 127.0.0.1:9377)",
    };
    eprintln!(
        "mirage-server 0.1.0: MCP transport not implemented yet ({bind_note}). \
         This milestone is tracked as M0 in the project roadmap."
    );
    ExitCode::from(2)
}
