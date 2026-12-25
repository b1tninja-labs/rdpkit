//! `rdpserve`: a LAB RDP server. See `README.md` and `docs/`.
//!
//! The account comes from the environment, never from an argument. Unauthenticated modes need `--allow-unauthenticated`.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::TcpListener;
use std::process::ExitCode;

use rdpserve::cert::{self, GenerateParams};
use rdpserve::cli::{self, IdentitySource};
use rdpserve::{Account, Identity, Log, Security, ServeOptions, serve_connection};
use tlskit_io::random::OsRandom;
use tlskit_pki::spki::colon_hex;

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("rdpserve: {msg}");
            ExitCode::from(2)
        }
    }
}

fn save(path: &str, text: &str) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| {
        format!(
            "cannot create {path}: {} (an existing file is never overwritten)",
            e.kind()
        )
    })?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("writing {path}: {}", e.kind()))
}

#[allow(clippy::too_many_lines)]
fn real_main() -> Result<(), String> {
    let Some(cli) = cli::parse(std::env::args().skip(1))? else {
        print!("{}", cli::USAGE);
        return Ok(());
    };
    let log = Log::new(cli.quiet);

    let security = match &cli.identity {
        IdentitySource::None => Security::NoTls,
        source => {
            let identity: Identity = match source {
                IdentitySource::Files { cert, key } => Identity::load(cert, key)?,
                IdentitySource::Generate {
                    names,
                    save_cert,
                    save_key,
                } => {
                    let params = GenerateParams::now(&names[0], names.clone());
                    let g = cert::generate(&params, &mut OsRandom)?;
                    if let (Some(c), Some(k)) = (save_cert, save_key) {
                        save(k, &g.key_pem)?;
                        save(c, &g.cert_pem)?;
                        log.line("certificate and key saved");
                    }
                    g.identity
                }
                IdentitySource::None => unreachable!("handled above"),
            };
            log.line(&format!(
                "certificate SHA-256 {}",
                colon_hex(&identity.fingerprint())
            ));
            // The leaf must be usable for the CredSSP binding before anyone connects.
            identity.credssp_public_key()?;
            let account = if cli.allow_unauthenticated {
                None
            } else {
                Some(Account::from_env(
                    cli.user_literal.as_deref(),
                    &cli.user_var,
                    &cli.domain_var,
                    &cli.password_var,
                )?)
            };
            Security::Tls {
                identity,
                versions: cli.versions,
                account,
            }
        }
    };
    let mut opts = ServeOptions::new(security);
    opts.width = cli.width;
    opts.height = cli.height;
    opts.depth = cli.depth;
    opts.fps = cli.fps;
    opts.frames = cli.frames;
    opts.egfx = cli.egfx;
    opts.disp = cli.disp;
    opts.egfx_codec = cli.egfx_codec;
    opts.egfx_version = cli.egfx_version;
    opts.clipboard = cli.clipboard;
    opts.audio_tone = cli.audio_tone;
    opts.share = cli.share;
    opts.share_read.clone_from(&cli.share_read);
    opts.computer_name.clone_from(&cli.computer_name);
    opts.trace = cli.trace;
    opts.freeze_at = cli.freeze_at;
    opts.screen_png.clone_from(&cli.screen_png);
    opts.linger = cli.linger;

    let listener =
        TcpListener::bind(&cli.listen).map_err(|e| format!("cannot listen: {}", e.kind()))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("socket: {}", e.kind()))?;
    log.line(&format!(
        "listening on {local} (LAB USE ONLY; nothing here has met a real Windows client)"
    ));
    match &opts.security {
        Security::NoTls => log.line("WARNING: --no-tls: no encryption and no authentication"),
        Security::Tls { account: None, .. } => {
            log.line(
                "WARNING: --allow-unauthenticated: anyone who can reach this port gets the desktop",
            );
        }
        Security::Tls { .. } => {}
    }
    if !local.ip().is_loopback() {
        log.line("WARNING: listening on a non-loopback address");
    }
    loop {
        let (stream, peer) = match listener.accept() {
            Ok(x) => x,
            Err(e) => {
                log.line(&format!("accept failed: {}", e.kind()));
                continue;
            }
        };
        log.line(&format!("connection from {peer}"));
        let report = serve_connection(stream, &opts, &log);
        log.line(&format!(
            "done: active {}, {} frame(s) ({} by graphics pipeline, {} acknowledged), input {} key / {} pointer / {} other, error: {}",
            report.active,
            report.frames,
            report.egfx_frames,
            report.egfx_acked,
            report.input.keys,
            report.input.mouse,
            report.input.other,
            report.error.as_deref().unwrap_or("none")
        ));
        if cli.share {
            // The summary goes to standard output: drive names, a length and a checksum, never file contents.
            println!("share: {} drive(s) announced", report.share.drives.len());
            for d in &report.share.drives {
                println!("share: drive {d}");
            }
            if let Some(r) = &report.share.read {
                println!(
                    "share: read {} octet(s), fnv1a {:016x}, {}{}",
                    r.len,
                    r.fnv1a,
                    if r.complete {
                        "to the end"
                    } else {
                        "incomplete"
                    },
                    r.failed_status
                        .map_or_else(String::new, |s| format!(", status {s:#010x}"))
                );
            }
        }
        if cli.audio_tone {
            println!(
                "audio: {} block(s) sent, {} octet(s), {} confirmed",
                report.audio.samples_sent, report.audio.bytes_sent, report.audio.confirmed
            );
        }
        if cli.once {
            return report.error.map_or(Ok(()), |e| {
                Err(format!("the connection ended with an error: {e}"))
            });
        }
    }
}
