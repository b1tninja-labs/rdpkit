//! `labrun`: connect to a lab host with Standard RDP Security and write a redacted trace and a screen to a directory
//! outside the repository. See `docs/notes/lab-runner.md`.
//!
//! Credentials come from the environment only: `RDP_USER`, `RDP_PASSWORD`, and optionally `RDP_DOMAIN`.

use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use labrun::{Options, inside_git_repo, os_random32, run, write_outputs};

const USAGE: &str = "usage: labrun --host HOST[:PORT] --out DIR [--width N] [--height N] \
[--connect-timeout-s N] [--hold-s N] [--allow-no-encryption] [--accept-unverified-x509] [--allow-inside-repo]\n\
environment: RDP_USER, RDP_PASSWORD, RDP_DOMAIN (optional)";

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("labrun: {msg}");
            ExitCode::from(2)
        }
    }
}

fn real_main() -> Result<ExitCode, String> {
    let mut host = None;
    let mut out_dir = None;
    let (mut width, mut height, mut connect_s, mut hold_s) = (1024u16, 768u16, 30u64, 5u64);
    let (mut no_enc, mut x509, mut inside) = (false, false, false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| format!("{name} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--host" => host = Some(value("--host")?),
            "--out" => out_dir = Some(PathBuf::from(value("--out")?)),
            "--width" => width = value("--width")?.parse().map_err(|_| "bad --width")?,
            "--height" => height = value("--height")?.parse().map_err(|_| "bad --height")?,
            "--connect-timeout-s" => {
                connect_s = value("--connect-timeout-s")?
                    .parse()
                    .map_err(|_| "bad --connect-timeout-s")?;
            }
            "--hold-s" => hold_s = value("--hold-s")?.parse().map_err(|_| "bad --hold-s")?,
            "--allow-no-encryption" => no_enc = true,
            "--accept-unverified-x509" => x509 = true,
            "--allow-inside-repo" => inside = true,
            _ => return Err(format!("unknown argument\n{USAGE}")),
        }
    }
    let host = host.ok_or_else(|| format!("--host is required\n{USAGE}"))?;
    let out_dir = out_dir.ok_or_else(|| format!("--out is required\n{USAGE}"))?;
    let user = std::env::var("RDP_USER").map_err(|_| "RDP_USER is not set")?;
    let password = std::env::var("RDP_PASSWORD").map_err(|_| "RDP_PASSWORD is not set")?;
    let domain = std::env::var("RDP_DOMAIN").unwrap_or_default();
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("output directory: {}", e.kind()))?;
    if !inside && inside_git_repo(&out_dir) {
        return Err(
            "the output directory is inside a git repository; choose one outside it \
                    (or pass --allow-inside-repo for a throwaway)"
                .into(),
        );
    }

    let target = if host.contains(':') {
        host
    } else {
        format!("{host}:3389")
    };
    let addr = target
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {}", e.kind()))?
        .next()
        .ok_or("the host did not resolve")?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(connect_s))
        .map_err(|e| format!("connect: {}", e.kind()))?;

    let mut opts = Options::new(&user, &password, &domain);
    opts.width = width;
    opts.height = height;
    opts.connect_timeout = Duration::from_secs(connect_s);
    opts.hold = Duration::from_secs(hold_s);
    opts.allow_no_encryption = no_enc;
    opts.accept_unverified_x509 = x509;

    let random = os_random32().map_err(|e| format!("randomness: {}", e.kind()))?;
    let t0 = Instant::now();
    let mut now = move || u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let outcome = run(stream, &opts, random, &mut now);
    let files =
        write_outputs(&outcome, &out_dir).map_err(|e| format!("writing output: {}", e.kind()))?;
    for f in &files {
        println!("wrote {}", f.display());
    }
    println!(
        "final state {:?}, active {}",
        outcome.final_state, outcome.reached_active
    );
    if let Some(e) = &outcome.error {
        println!("stopped early: {e}");
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}
