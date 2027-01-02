//! The command line program, as a function, so that a program with a smart card backend (`tools/rdpconnect-pcsc`) runs
//! exactly what `rdpconnect` runs. The account comes from the environment (`RDP_USER`, `RDP_DOMAIN`, `RDP_PASSWORD`) or
//! from standard input, never from an argument. The server's certificate is refused unless `--trust-fingerprint` or
//! `--insecure-trust-any` says otherwise; a refused run prints the fingerprint it saw.

use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::time::Duration;

use crate::card::CardSource;
use crate::cli::{self, CredentialSource};
use crate::devices::NO_CARD_SOURCE;
use crate::driver::PROTOCOL_SSL;
use crate::{
    Credentials, Options, SharedRng, TrustPolicy, fingerprint_report, inside_git_repo,
    monotonic_ms, run, write_outputs,
};

/// Run the program on `args` (without the program name). `cards` is the backend `--host-smartcard` uses; without that
/// option it is dropped unused.
pub fn main(args: impl Iterator<Item = String>, cards: Option<CardSource>) -> ExitCode {
    match real_main(args, cards) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("rdpconnect: {msg}");
            ExitCode::from(2)
        }
    }
}

type Script = Option<(Vec<crate::script::Step>, std::path::PathBuf)>;

/// Reads `--script`; a resize step needs the Display Control endpoint on drdynvc, which this asks for.
fn load_script(cli: &mut cli::Cli) -> Result<Script, String> {
    let Some(path) = &cli.script else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("--script: cannot read the file: {}", e.kind()))?;
    let steps = crate::script::parse(&text).map_err(|e| format!("--script: {e}"))?;
    cli.channels.disp = steps
        .iter()
        .any(|s| matches!(s, crate::script::Step::Resize(..)));
    Ok(Some((steps, cli.out.clone())))
}

/// Starts the `--view` server and prints its URL. Without a way to trust the certificate the run only fetches the
/// fingerprint, so no viewer is started for it.
fn start_viewer(
    view: Option<cli::ViewOptions>,
    opts: &mut Options,
) -> Result<Option<crate::view::Server>, String> {
    let Some(view) = view else {
        return Ok(None);
    };
    if matches!(opts.trust, TrustPolicy::Refuse) && !opts.standard_security {
        println!("no viewer: pin the certificate first (--trust-fingerprint)");
        return Ok(None);
    }
    let hub = crate::view::Hub::new(view.view_only, opts.channels.view_clipboard);
    hub.set_resize_offered(view.resize);
    let server = crate::view::Server::start(view.port, std::sync::Arc::clone(&hub))
        .map_err(|e| format!("--view: {}", e.kind()))?;
    println!(
        "viewer (this machine only; the URL is a key to the session): {}",
        server.url()
    );
    opts.view = Some(hub);
    Ok(Some(server))
}

/// What to tell the user when the options chosen let an interceptor reach this computer's smart cards. It refuses
/// nothing: which server to trust, and how it must prove itself, is the caller's choice.
///
/// With any certificate accepted, what still identifies the server is `CredSSP`: the server proves, with a key from the
/// sign-in, which TLS public key is its own (MS-CSSP 3.1.5). An interceptor does not meet that requirement, but does
/// not need to when the options let the server choose TLS alone or Standard RDP Security.
fn card_warning(cli: &cli::Cli) -> Option<&'static str> {
    let sign_in_required = cli.vmconnect.is_some()
        || (!cli.standard_security && cli.protocols != 0 && cli.protocols & PROTOCOL_SSL == 0);
    (cli.channels.devices.host_smartcard
        && cli.trust == TrustPolicy::InsecureAny
        && !sign_in_required)
        .then_some(
            "rdpconnect: warning: --host-smartcard with --insecure-trust-any: whoever intercepts this connection can \
             pose as the server and use your cards; --security nla or --trust-fingerprint prevents that",
        )
}

#[allow(clippy::too_many_lines)] // one flat pass over the options
fn real_main(
    args: impl Iterator<Item = String>,
    cards: Option<CardSource>,
) -> Result<ExitCode, String> {
    let mut cli = cli::parse(args)?;
    // Refused before the account is read or anything is sent.
    if cli.channels.devices.host_smartcard {
        cli.channels.devices.card_source = Some(cards.ok_or(NO_CARD_SOURCE)?);
        eprintln!(
            "rdpconnect: --host-smartcard: the server can use the cards in this computer's smart card readers"
        );
    }
    let credentials = match cli.credentials {
        CredentialSource::Env => Credentials::from_env(&cli.password_env)?,
        CredentialSource::Prompt => {
            let stdin = std::io::stdin();
            Credentials::from_prompt(&mut stdin.lock(), &mut std::io::stderr())
                .map_err(|e| format!("reading the account: {}", e.kind()))?
        }
    };
    // With --view and no --out nothing is written.
    let writes = !cli.out.as_os_str().is_empty();
    if writes {
        std::fs::create_dir_all(&cli.out).map_err(|e| format!("output directory: {}", e.kind()))?;
    }
    if writes && !cli.allow_inside_repo && inside_git_repo(&cli.out) {
        return Err(
            "the output directory is inside a git repository; choose one outside it \
                    (or pass --allow-inside-repo for a throwaway)"
                .into(),
        );
    }
    if let Some(f) = &cli.channels.clipboard_out {
        // Clipboard text may be private: the file gets the same guard as the output directory.
        let dir = f.parent().filter(|p| !p.as_os_str().is_empty());
        let dir = dir.unwrap_or_else(|| std::path::Path::new("."));
        if !cli.allow_inside_repo && inside_git_repo(dir) {
            return Err(
                "the --clipboard-out file would be inside a git repository; choose a place outside it                  (or pass --allow-inside-repo for a throwaway)"
                    .into(),
            );
        }
    }
    if let Some(dir) = &cli.channels.avc420_record {
        // Screen content: the same guard. The directory is made first so that the check sees where it really is.
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("--avc420-record directory: {}", e.kind()))?;
        if !cli.allow_inside_repo && inside_git_repo(dir) {
            return Err(
                "the --avc420-record directory is inside a git repository; choose one outside it \
                        (or pass --allow-inside-repo for a throwaway)"
                    .into(),
            );
        }
        eprintln!("rdpconnect: --avc420-record: the files written hold screen content");
    }
    if cli.trust == TrustPolicy::InsecureAny {
        eprintln!("rdpconnect: --insecure-trust-any: the server's identity is NOT checked");
    }
    if let Some(warning) = card_warning(&cli) {
        eprintln!("{warning}");
    }

    let target = cli.target();
    let addr = target
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {}", e.kind()))?
        .next()
        .ok_or("the host did not resolve")?;
    let stream =
        TcpStream::connect_timeout(&addr, cli.connect_timeout.min(Duration::from_secs(30)))
            .map_err(|e| format!("connect: {}", e.kind()))?;

    let rng = SharedRng::os();
    let script = load_script(&mut cli)?;

    let mut opts = Options::new(credentials);
    opts.width = cli.width;
    opts.height = cli.height;
    opts.connect_timeout = cli.connect_timeout;
    opts.hold = cli.hold;
    opts.protocols = cli.protocols;
    opts.trust = cli.trust;
    opts.server_name = cli.server_name;
    opts.credssp_version = cli.credssp_version;
    opts.kerberos = cli.kerberos;
    opts.spnego = cli.spnego;
    opts.strict_ntlm = cli.strict_ntlm;
    opts.allow_no_extended_main_secret = cli.allow_no_ems;
    opts.channels = cli.channels.clone();
    opts.wire_trace = cli.wire_trace;
    opts.tls12_only = cli.tls12_only;
    opts.tls_compat = cli.tls_compat;
    opts.request_tickets = cli.request_tickets;
    opts.standard_security = cli.standard_security;
    opts.encryption_methods = cli.encryption_methods;
    opts.allow_weak_keys = cli.allow_weak_keys;
    opts.allow_no_encryption = cli.allow_no_encryption;
    opts.churn = cli.churn;
    opts.refreshes = cli.refreshes;
    opts.script = script;
    opts.large_pointer = cli.large_pointer;
    opts.gfx = cli.gfx.clone();
    opts.vmconnect.clone_from(&cli.vmconnect);
    if let Some(m) = &cli.multitransport {
        let mut o = crate::multitransport::MtOptions::new(m.flags, m.version, &rng)?;
        o.udp_only = m.udp_only;
        o.tls12_only = m.tls12_only;
        o.drop_rx.clone_from(&m.drop_rx);
        opts.multitransport = Some(o);
    }

    let mut now = monotonic_ms();
    if let Some(plan) = &cli.reconnect {
        // The connection opened above is the first one; the second is opened by the same closure.
        let mut spare = Some(stream);
        let mut connect = || -> Result<TcpStream, String> {
            match spare.take() {
                Some(s) => Ok(s),
                None => TcpStream::connect_timeout(
                    &addr,
                    cli.connect_timeout.min(Duration::from_secs(30)),
                )
                .map_err(|e| format!("connect: {}", e.kind())),
            }
        };
        let r = crate::reconnect::run_plan(&mut connect, &opts, plan, &rng, &mut now)?;
        return crate::reconnect::report(&r, &cli.out, cli.screen);
    }
    let viewer = start_viewer(cli.view, &mut opts)?;
    let outcome = run(stream, &opts, &rng, &mut now);
    if let Some(server) = viewer {
        server.finish(Duration::from_secs(3));
    }
    let files = if writes {
        write_outputs(&outcome, &cli.out, cli.screen)
            .map_err(|e| format!("writing output: {}", e.kind()))?
    } else {
        Vec::new()
    };
    for f in &files {
        println!("wrote {}", f.display());
    }
    if let Some(stats) = outcome.update_stats.as_ref().filter(|_| writes) {
        let path = cli.out.join("update-stats.txt");
        std::fs::write(&path, stats.render())
            .map_err(|e| format!("writing update-stats.txt: {}", e.kind()))?;
        println!("wrote {}", path.display());
    }
    if let Some(report) = fingerprint_report(&outcome.observed) {
        println!("{report}");
    }
    for line in &outcome.multitransport_summary {
        println!("{line}");
    }
    if !outcome.channels.requested.is_empty() {
        print!("{}", crate::output::channel_lines(&outcome.channels));
    }
    println!(
        "final state {:?}, active {}",
        outcome.final_state, outcome.reached_active
    );
    if let Some(e) = &outcome.error {
        println!("stopped early: {e}");
        if matches!(opts.trust, TrustPolicy::Refuse) && outcome.observed.leaf().is_some() {
            println!(
                "to trust this server, check the fingerprint above and run again with --trust-fingerprint HEX"
            );
        }
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warns(extra: &[&str]) -> bool {
        let args = ["--host", "h", "--out", "o"].iter().chain(extra);
        let cli = cli::parse(args.map(|a| (*a).to_owned())).unwrap();
        card_warning(&cli).is_some()
    }

    #[test]
    fn the_card_warning_follows_what_an_interceptor_can_reach() {
        let open = ["--host-smartcard", "--insecure-trust-any"];
        assert!(
            warns(&open),
            "by default the server may pick TLS without a sign-in"
        );
        assert!(warns(&[&open[..], &["--security", "tls"]].concat()));
        assert!(warns(&[&open[..], &["--security", "rdp"]].concat()));
        assert!(!warns(&[&open[..], &["--security", "nla"]].concat()));
        assert!(!warns(&["--insecure-trust-any"]), "no cards");
        let pin = "0".repeat(64);
        assert!(!warns(&["--host-smartcard", "--trust-fingerprint", &pin]));
    }
}
