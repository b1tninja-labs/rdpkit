//! `rdgprobe`: connect to an RD Gateway over the HTTP transport and write what it said (see `rdpconnect::gateway`).
//!
//! Usage: `rdgprobe --gateway HOST[:PORT] --target HOST[:PORT] --out DIR [--trust-fingerprint HEX | --insecure-trust-any]
//! [--ntlm-extended] [--no-rdp] [--path /remoteDesktopGateway/]`. The account comes from `RDP_USER`, `RDP_DOMAIN`
//! (optional) and `RDP_PASSWORD`, never from an argument.

#![allow(clippy::too_many_lines, clippy::semicolon_if_nothing_returned)]

use std::process::ExitCode;

use rdpconnect::gateway::{GatewayOptions, render, run};
use rdpconnect::{Credentials, Fingerprint, SharedRng, TrustPolicy, inside_git_repo};

fn split_host(s: &str, default_port: u16) -> (String, u16) {
    match s.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => {
            (h.to_string(), p.parse().unwrap_or(default_port))
        }
        _ => (s.to_string(), default_port),
    }
}

fn real_main() -> Result<ExitCode, String> {
    let mut args = std::env::args().skip(1);
    let (mut gateway, mut target, mut out) = (None, None, None);
    let (mut ntlm_extended, mut rdp) = (false, true);
    let mut pins = Vec::new();
    let mut insecure = false;
    let mut path = None;
    let mut query_only = false;
    let mut udp = false;
    let (mut udp_mtu, mut udp_lossy) = (None::<u16>, true);
    let (mut ext_auth, mut paa, mut reauth) = (None::<u16>, None::<Vec<u8>>, None::<u64>);
    let (mut name, mut caps) = (None::<String>, None::<u32>);
    while let Some(a) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "--gateway" => gateway = Some(value("--gateway")?),
            "--target" => target = Some(value("--target")?),
            "--out" => out = Some(value("--out")?),
            "--path" => path = Some(value("--path")?),
            "--trust-fingerprint" => pins.push(Fingerprint::parse(&value("--trust-fingerprint")?)?),
            "--insecure-trust-any" => insecure = true,
            "--ntlm-extended" => ntlm_extended = true,
            "--ntlm-query-only" => query_only = true,
            "--udp" => udp = true,
            "--udp-mtu" => {
                udp_mtu = Some(
                    value("--udp-mtu")?
                        .parse::<u16>()
                        .map_err(|_| "--udp-mtu takes a number")?,
                )
            }
            "--udp-reliable" => udp_lossy = false,
            "--no-rdp" => rdp = false,
            "--client-name" => name = Some(value("--client-name")?),
            "--ext-auth" => {
                ext_auth = Some(
                    value("--ext-auth")?
                        .parse::<u16>()
                        .map_err(|_| "--ext-auth takes a number")?,
                )
            }
            "--paa-cookie" => paa = Some(value("--paa-cookie")?.into_bytes()),
            "--reauth" => {
                reauth = Some(
                    value("--reauth")?
                        .parse::<u64>()
                        .map_err(|_| "--reauth takes a number")?,
                )
            }
            "--caps" => {
                caps = Some(
                    u32::from_str_radix(value("--caps")?.trim_start_matches("0x"), 16)
                        .map_err(|_| "--caps takes hex")?,
                )
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let gateway = gateway.ok_or("--gateway is required")?;
    let target = target.ok_or("--target is required")?;
    let out = std::path::PathBuf::from(out.ok_or("--out is required")?);
    std::fs::create_dir_all(&out).map_err(|e| format!("output directory: {}", e.kind()))?;
    if inside_git_repo(&out) {
        return Err(
            "the output directory is inside a git repository; choose one outside it".into(),
        );
    }
    let creds = Credentials::from_env("RDP_PASSWORD")?;
    let (ghost, gport) = split_host(&gateway, 443);
    let (thost, tport) = split_host(&target, 3389);
    let mut opts = GatewayOptions::new(&ghost, &thost);
    opts.extended_auth = ext_auth;
    opts.paa_cookie = paa;
    opts.reauth_context = reauth;
    opts.query_only = query_only;
    opts.udp = udp;
    opts.udp_lossy = udp_lossy;
    if let Some(m) = udp_mtu {
        opts.udp_mtu = m;
    }
    opts.port = gport;
    opts.target_port = tport;
    opts.ntlm_extended = ntlm_extended;
    opts.rdp_probe = rdp;
    if let Some(n) = name {
        opts.client_name = n;
    }
    if let Some(c) = caps {
        opts.caps_flags = c;
    }
    if let Some(p) = path {
        opts.path = p;
    }
    opts.trust = if insecure {
        TrustPolicy::InsecureAny
    } else if pins.is_empty() {
        TrustPolicy::Refuse
    } else {
        TrustPolicy::Pin(pins)
    };
    let report = run(&opts, &creds, &SharedRng::os());
    let text = render(&report);
    let file = out.join("gateway-trace.txt");
    std::fs::write(&file, &text).map_err(|e| format!("writing the trace: {}", e.kind()))?;
    print!("{text}");
    println!("wrote {}", file.display());
    Ok(if report.error.is_some() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    match real_main() {
        Ok(c) => c,
        Err(m) => {
            eprintln!("rdgprobe: {m}");
            ExitCode::from(2)
        }
    }
}
