//! The native side of `rdpweb`: a [`wasihost`] host with the page and the module, and `tcp.connect` for the targets
//! given on the command line. It holds no RDP code and sees only TLS records after the X.224 negotiation.

use wasihost::{Host, TcpConnect};

const PAGE: &str = include_str!("../../web/index.html");
const SCRIPT: &str = include_str!("../../web/app.js");
const STYLE: &str = include_str!("../../web/style.css");

/// What the command line said.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cli {
    /// The `host:port` targets that may be connected to.
    pub targets: Vec<String>,
    /// The loopback port; 0 for any.
    pub port: u16,
    /// Where the module is, when not the default.
    pub wasm: Option<String>,
}

/// The help text.
pub const USAGE: &str =
    "rdpweb-host --target HOST:PORT [--target HOST:PORT]... [--port N] [--wasm FILE]";

/// Reads the arguments. `Ok(None)` is a request for help.
///
/// # Errors
/// A description of the argument that is wrong, or that no target was given.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Cli>, String> {
    let mut cli = Cli::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--help" | "-h" => return Ok(None),
            "--target" => {
                let t = value()?;
                let port = t
                    .rsplit_once(':')
                    .filter(|(host, _)| !host.is_empty())
                    .and_then(|(_, p)| p.parse::<u16>().ok())
                    .filter(|p| *p != 0);
                if port.is_none() || t.len() > 255 || !t.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err("--target is HOST:PORT".into());
                }
                cli.targets.push(t);
            }
            "--port" => cli.port = value()?.parse().map_err(|_| "--port is a number")?,
            "--wasm" => cli.wasm = Some(value()?),
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    if cli.targets.is_empty() || cli.targets.len() > 32 {
        return Err("give 1 to 32 --target".into());
    }
    Ok(Some(cli))
}

/// The host: the page, the module and the one capability.
#[must_use]
pub fn host(token: [u8; 16], targets: Vec<String>, wasm: Vec<u8>) -> Host {
    Host::new(token)
        .file("index.html", "text/html; charset=utf-8", PAGE.into())
        .file("app.js", "text/javascript; charset=utf-8", SCRIPT.into())
        .file("style.css", "text/css; charset=utf-8", STYLE.into())
        .file("client.wasm", "application/wasm", wasm)
        .capability(TcpConnect::new(targets))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<Option<Cli>, String> {
        parse(args.iter().map(|s| (*s).to_string()))
    }

    // A browser found this: a header that grows with its notice resizes the desktop for ever (style.css).
    #[test]
    fn the_state_line_cannot_change_the_height_of_the_header() {
        let rule = STYLE.lines().find(|l| l.starts_with("#state ")).unwrap();
        for needed in [
            "flex: 1 1 12em;",
            "min-width: 0;",
            "overflow: hidden;",
            "white-space: nowrap;",
        ] {
            assert!(rule.contains(needed), "{needed}");
        }
    }

    #[test]
    fn a_target_is_required_and_must_name_a_port() {
        assert!(run(&[]).is_err());
        for bad in ["host", ":3389", "host:0", "host:x", "a b:1", "host:70000"] {
            assert!(run(&["--target", bad]).is_err(), "{bad}");
        }
        let cli = run(&["--target", "a:1", "--target", "[::1]:2", "--port", "9"])
            .unwrap()
            .unwrap();
        assert_eq!(cli.targets, ["a:1", "[::1]:2"]);
        assert_eq!(cli.port, 9);
        assert_eq!(run(&["--help"]), Ok(None));
        assert!(run(&["--target", "a:1", "--listen", "0.0.0.0"]).is_err());
    }
}
