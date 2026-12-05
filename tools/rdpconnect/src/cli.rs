//! The command line. There is deliberately no option that takes a credential: the account comes from the
//! environment or a prompt (`--credentials env|prompt`), so it never lands in a process listing or a shell history.

use std::path::PathBuf;
use std::time::Duration;

use crate::channels::ChannelOptions;
use crate::driver::{METHODS_ALL, PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX, PROTOCOL_SSL};
use crate::output::ScreenFormat;
use crate::trust::{Fingerprint, TrustPolicy};

/// The usage text.
pub const USAGE: &str = "\
usage: rdpconnect --host HOST[:PORT] --out DIR [options]

trust (one is needed to get past the certificate; with neither, the run prints the fingerprint and stops):
  --trust-fingerprint HEX   accept a leaf certificate with this SHA-256 fingerprint (repeatable)
  --insecure-trust-any      accept any certificate (lab hosts only; the signature is still verified)

credentials (never on the command line):
  --credentials env         RDP_USER, RDP_DOMAIN (optional) and the password variable (default)
  --credentials prompt      read user, domain and password as three lines from standard input
  --password-env NAME       the environment variable holding the password (default RDP_PASSWORD)

options:
  --protocols LIST          comma list of ssl, hybrid, hybrid-ex (default ssl,hybrid)
  --security rdp|tls|nla    rdp: Standard RDP Security (no TLS; with --insecure-trust-any an X.509 certificate chain is
                            used unvalidated); tls: ssl only; nla: hybrid only (default: --protocols)
  --encryption LIST         with --security rdp, the methods offered: comma list of 40, 56, 128, fips, or one of
                            low (40,56), compat (40,56,128), high (128), all (default all)
  --allow-weak-keys         with --security rdp, accept a server that selects 40-bit or 56-bit keys
  --churn N                 once active, send N fast-path mouse-move PDUs (client-to-server traffic)
  --refresh N               then send N Refresh Rect PDUs for the whole desktop (server-to-client traffic); the
                            4,096-packet key update of Standard RDP Security needs both
  --server-name NAME        TLS server_name (SNI) to send (none for an IP literal)
  --credssp-version N       CredSSP version to offer, 2 to 6 (default 6)
  --no-spnego               send NTLM bare in negoTokens instead of inside SPNEGO
  --lenient-ntlm            do not require sealing, 128-bit keys, key exchange and extended session security
  --allow-no-ems            accept a TLS 1.2 server without the extended main secret
  --screen FORMAT           none, png, ppm or both (default none)
  --width N --height N      desktop size (default 1024x768)
  --connect-timeout-s N     time to reach the active state (default 30)
  --hold-s N                time to keep reading once active (default 5)
  --wire-trace              also write wire-trace.txt: TLS record framing and CredSSP structure, contents elided
  --tls-max 1.2             offer TLS 1.2 at most (default: 1.3)
  --tls-compat              TLS 1.3 middlebox compatibility mode (legacy session id, dummy ChangeCipherSpec)
  --no-tls-tickets          do not ask for session tickets (no psk_key_exchange_modes; Windows Server 2025 refuses that)
  --large-pointer 96|384    advertise large pointer shapes (Large Pointer capability set) so the server may send them
  --script FILE             run scripted input, resize and disconnect steps once active (see src/script.rs); writes events.txt
  --allow-inside-repo       permit an output directory (and a --clipboard-out file) inside a git repository

channels (each is off unless its flag is given; none of them is logged beyond counts and lengths):
  --clipboard-out FILE      host the clipboard; write the text the server copies to FILE (never overwrites a file)
  --clipboard-in FILE       host the clipboard; announce the UTF-8 text of FILE as the clipboard and serve it
  --share-dir DIR           redirect DIR as one read-only drive (paths that leave it are refused)
  --audio                   host audio output: accept, count, confirm and drop the samples
  --egfx                    open the graphics pipeline and paint its output on the screen
  --geometry                host the geometry tracking channel and count what the server maps (probe)
  --video                   host the video optimized remoting channels, answer a presentation request, count samples (probe)
  --echo                    host the ECHO channel: return every request (probe)
  --early-flags HEX         OR extra bits into the Client Core Data earlyCapabilityFlags (diagnostics)
  --dvc-trace               list each server drdynvc message (command, channel name, lengths; no content)
  --channel-trace           also write channel-trace.txt: the header words of the static channel messages, no payload";

/// Where the account comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialSource {
    /// Environment variables.
    Env,
    /// Standard input.
    Prompt,
}

/// A parsed command line.
#[allow(clippy::struct_excessive_bools)] // independent command line switches
#[derive(Debug, Clone)]
pub struct Cli {
    /// `HOST` or `HOST:PORT`.
    pub host: String,
    /// The output directory.
    pub out: PathBuf,
    /// The certificate policy.
    pub trust: TrustPolicy,
    /// Where the account comes from.
    pub credentials: CredentialSource,
    /// The name of the password variable.
    pub password_env: String,
    /// The `requestedProtocols`.
    pub protocols: u32,
    /// The TLS server name.
    pub server_name: Option<String>,
    /// The `CredSSP` version.
    pub credssp_version: u32,
    /// SPNEGO on or off.
    pub spnego: bool,
    /// Strict NTLM on or off.
    pub strict_ntlm: bool,
    /// Tolerate a missing extended main secret.
    pub allow_no_ems: bool,
    /// The picture to write.
    pub screen: ScreenFormat,
    /// Desktop width.
    pub width: u16,
    /// Desktop height.
    pub height: u16,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Hold time.
    pub hold: Duration,
    /// Permit an output directory inside a repository.
    pub allow_inside_repo: bool,
    /// Write the redacted wire trace.
    pub wire_trace: bool,
    /// Offer TLS 1.2 at most.
    pub tls12_only: bool,
    /// TLS 1.3 middlebox compatibility mode.
    pub tls_compat: bool,
    /// Ask for session tickets (the default).
    pub request_tickets: bool,
    /// The channels to host; the default hosts none.
    pub channels: ChannelOptions,
    /// Standard RDP Security (`--security rdp`).
    pub standard_security: bool,
    /// The `encryptionMethods` offered under Standard RDP Security.
    pub encryption_methods: u32,
    /// Accept a 40-bit or 56-bit server (`--allow-weak-keys`).
    pub allow_weak_keys: bool,
    /// Fast-path input PDUs to send once active (`--churn`).
    pub churn: u32,
    /// Refresh Rect PDUs to send once active (`--refresh`).
    pub refreshes: u32,
    /// The script file (`--script`).
    pub script: Option<PathBuf>,
    /// `--large-pointer`.
    pub large_pointer: Option<rdpkit::session::LargePointerSize>,
}

fn parse_encryption(list: &str) -> Result<u32, String> {
    let mut bits = 0;
    for item in list.split(',') {
        bits |= match item.trim() {
            "40" => 0x01,
            "128" | "high" => 0x02,
            "56" => 0x08,
            "fips" => 0x10,
            "low" => 0x09,
            "compat" => 0x0b,
            "all" => METHODS_ALL,
            _ => {
                return Err(
                    "--encryption takes 40, 56, 128, fips, low, compat, high or all".into(),
                );
            }
        };
    }
    Ok(bits)
}

fn parse_protocols(list: &str) -> Result<u32, String> {
    let mut bits = 0;
    for item in list.split(',') {
        bits |= match item.trim() {
            "ssl" | "tls" => PROTOCOL_SSL,
            "hybrid" => PROTOCOL_HYBRID,
            "hybrid-ex" => PROTOCOL_HYBRID_EX,
            _ => return Err("--protocols takes ssl, hybrid and hybrid-ex".into()),
        };
    }
    if bits == 0 {
        return Err("--protocols needs at least one protocol".into());
    }
    Ok(bits)
}

/// Parses `args` (without the program name).
///
/// # Errors
/// A message naming the problem, followed by the usage text for a missing or unknown option.
#[allow(clippy::too_many_lines)] // one arm per option
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Cli, String> {
    let mut args = args.into_iter();
    let mut host = None;
    let mut out = None;
    let mut pins: Vec<Fingerprint> = Vec::new();
    let mut insecure = false;
    let mut cli = Cli {
        host: String::new(),
        out: PathBuf::new(),
        trust: TrustPolicy::Refuse,
        credentials: CredentialSource::Env,
        password_env: "RDP_PASSWORD".into(),
        protocols: PROTOCOL_SSL | PROTOCOL_HYBRID,
        server_name: None,
        credssp_version: 6,
        spnego: true,
        strict_ntlm: true,
        allow_no_ems: false,
        screen: ScreenFormat::None,
        width: 1024,
        height: 768,
        connect_timeout: Duration::from_secs(30),
        hold: Duration::from_secs(5),
        allow_inside_repo: false,
        wire_trace: false,
        tls12_only: false,
        tls_compat: false,
        request_tickets: true,
        channels: ChannelOptions::default(),
        standard_security: false,
        encryption_methods: METHODS_ALL,
        allow_weak_keys: false,
        churn: 0,
        refreshes: 0,
        script: None,
        large_pointer: None,
    };
    while let Some(a) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| format!("{name} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--host" => host = Some(value("--host")?),
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--trust-fingerprint" => pins.push(Fingerprint::parse(&value("--trust-fingerprint")?)?),
            "--insecure-trust-any" => insecure = true,
            "--credentials" => {
                cli.credentials = match value("--credentials")?.as_str() {
                    "env" => CredentialSource::Env,
                    "prompt" => CredentialSource::Prompt,
                    _ => return Err("--credentials takes env or prompt".into()),
                };
            }
            "--password-env" => cli.password_env = value("--password-env")?,
            "--protocols" => cli.protocols = parse_protocols(&value("--protocols")?)?,
            "--security" => match value("--security")?.as_str() {
                "rdp" => {
                    cli.standard_security = true;
                    cli.protocols = 0;
                }
                "tls" => cli.protocols = PROTOCOL_SSL,
                "nla" => cli.protocols = PROTOCOL_HYBRID,
                _ => return Err("--security takes rdp, tls or nla".into()),
            },
            "--churn" => cli.churn = value("--churn")?.parse().map_err(|_| "bad --churn")?,
            "--refresh" => {
                cli.refreshes = value("--refresh")?.parse().map_err(|_| "bad --refresh")?;
            }
            "--allow-weak-keys" => cli.allow_weak_keys = true,
            "--encryption" => cli.encryption_methods = parse_encryption(&value("--encryption")?)?,
            "--server-name" => cli.server_name = Some(value("--server-name")?),
            "--credssp-version" => {
                cli.credssp_version = value("--credssp-version")?
                    .parse()
                    .ok()
                    .filter(|v| (2..=6).contains(v))
                    .ok_or("--credssp-version takes 2 to 6")?;
            }
            "--no-spnego" => cli.spnego = false,
            "--lenient-ntlm" => cli.strict_ntlm = false,
            "--allow-no-ems" => cli.allow_no_ems = true,
            "--screen" => cli.screen = ScreenFormat::parse(&value("--screen")?)?,
            "--width" => cli.width = value("--width")?.parse().map_err(|_| "bad --width")?,
            "--height" => cli.height = value("--height")?.parse().map_err(|_| "bad --height")?,
            "--connect-timeout-s" => {
                cli.connect_timeout = Duration::from_secs(
                    value("--connect-timeout-s")?
                        .parse()
                        .map_err(|_| "bad --connect-timeout-s")?,
                );
            }
            "--hold-s" => {
                cli.hold =
                    Duration::from_secs(value("--hold-s")?.parse().map_err(|_| "bad --hold-s")?);
            }
            "--large-pointer" => {
                cli.large_pointer = Some(match value("--large-pointer")?.as_str() {
                    "96" => rdpkit::session::LargePointerSize::Up96,
                    "384" => rdpkit::session::LargePointerSize::Up384,
                    _ => return Err("--large-pointer takes 96 or 384".into()),
                });
            }
            "--script" => cli.script = Some(PathBuf::from(value("--script")?)),
            "--allow-inside-repo" => cli.allow_inside_repo = true,
            "--wire-trace" => cli.wire_trace = true,
            "--tls-max" => match value("--tls-max")?.as_str() {
                "1.2" => cli.tls12_only = true,
                "1.3" => cli.tls12_only = false,
                _ => return Err("--tls-max takes 1.2 or 1.3".into()),
            },
            "--tls-compat" => cli.tls_compat = true,
            "--no-tls-tickets" => cli.request_tickets = false,
            "--clipboard-out" => {
                cli.channels.clipboard_out = Some(PathBuf::from(value("--clipboard-out")?));
            }
            "--clipboard-in" => {
                cli.channels.clipboard_in = Some(PathBuf::from(value("--clipboard-in")?));
            }
            "--share-dir" => cli.channels.share_dir = Some(PathBuf::from(value("--share-dir")?)),
            "--audio" => cli.channels.audio = true,
            "--egfx" => cli.channels.egfx = true,
            "--dvc-trace" => cli.channels.dvc_trace = true,
            "--geometry" => cli.channels.live.geometry = true,
            "--video" => cli.channels.live.video = true,
            "--echo" => cli.channels.live.echo = true,
            "--early-flags" => {
                let v = value("--early-flags")?;
                cli.channels.early_flags = u16::from_str_radix(v.trim_start_matches("0x"), 16)
                    .map_err(|_| "bad --early-flags (hex)")?;
            }
            "--channel-trace" => cli.channels.trace = true,
            _ => return Err(format!("unknown argument\n{USAGE}")),
        }
    }
    cli.host = host.ok_or_else(|| format!("--host is required\n{USAGE}"))?;
    cli.out = out.ok_or_else(|| format!("--out is required\n{USAGE}"))?;
    if insecure && !pins.is_empty() {
        return Err("--insecure-trust-any and --trust-fingerprint exclude each other".into());
    }
    cli.trust = if insecure {
        TrustPolicy::InsecureAny
    } else if pins.is_empty() {
        TrustPolicy::Refuse
    } else {
        TrustPolicy::Pin(pins)
    };
    Ok(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Cli, String> {
        parse(args.iter().map(|s| (*s).to_string()))
    }

    const FP: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn the_default_trusts_nothing() {
        let c = p(&["--host", "h", "--out", "o"]).unwrap();
        assert_eq!(c.trust, TrustPolicy::Refuse);
        assert_eq!(c.protocols, PROTOCOL_SSL | PROTOCOL_HYBRID);
        assert!(c.strict_ntlm && c.spnego);
    }

    #[test]
    fn a_pin_and_the_insecure_flag_exclude_each_other() {
        assert!(
            p(&[
                "--host",
                "h",
                "--out",
                "o",
                "--trust-fingerprint",
                FP,
                "--insecure-trust-any"
            ])
            .is_err()
        );
        let c = p(&["--host", "h", "--out", "o", "--trust-fingerprint", FP]).unwrap();
        assert!(matches!(c.trust, TrustPolicy::Pin(ref v) if v.len() == 1));
        let c = p(&["--host", "h", "--out", "o", "--insecure-trust-any"]).unwrap();
        assert_eq!(c.trust, TrustPolicy::InsecureAny);
    }

    #[test]
    fn a_bad_fingerprint_is_refused_at_parse_time() {
        assert!(p(&["--host", "h", "--out", "o", "--trust-fingerprint", "abcd"]).is_err());
    }

    #[test]
    fn no_option_takes_a_credential() {
        for flag in ["--password", "--user", "--domain", "--pass"] {
            assert!(
                p(&["--host", "h", "--out", "o", flag, "x"]).is_err(),
                "{flag}"
            );
        }
    }

    #[test]
    fn protocols_and_versions_are_checked() {
        let c = p(&["--host", "h", "--out", "o", "--protocols", "ssl,hybrid-ex"]).unwrap();
        assert_eq!(c.protocols, PROTOCOL_SSL | PROTOCOL_HYBRID_EX);
        assert!(p(&["--host", "h", "--out", "o", "--protocols", "rdp"]).is_err());
        assert!(p(&["--host", "h", "--out", "o", "--credssp-version", "7"]).is_err());
        assert!(p(&["--host", "h", "--out", "o", "--credssp-version", "1"]).is_err());
    }

    #[test]
    fn security_rdp_asks_for_standard_security_and_encryption_picks_the_offer() {
        let c = p(&["--host", "h", "--out", "o"]).unwrap();
        assert!(!c.standard_security && c.encryption_methods == 0x1b && !c.allow_weak_keys);
        let c = p(&["--host", "h", "--out", "o", "--security", "rdp"]).unwrap();
        assert!(c.standard_security);
        assert_eq!(c.protocols, 0);
        let c = p(&["--host", "h", "--out", "o", "--security", "nla"]).unwrap();
        assert!(!c.standard_security);
        assert_eq!(c.protocols, PROTOCOL_HYBRID);
        let enc = |v: &str| {
            p(&["--host", "h", "--out", "o", "--encryption", v])
                .unwrap()
                .encryption_methods
        };
        assert_eq!(enc("low"), 0x09);
        assert_eq!(enc("compat"), 0x0b);
        assert_eq!(enc("high"), 0x02);
        assert_eq!(enc("fips"), 0x10);
        assert_eq!(enc("40,fips"), 0x11);
        assert!(p(&["--host", "h", "--out", "o", "--encryption", "des"]).is_err());
        assert!(p(&["--host", "h", "--out", "o", "--security", "plain"]).is_err());
    }

    #[test]
    fn no_channel_is_hosted_by_default() {
        let c = p(&["--host", "h", "--out", "o"]).unwrap();
        assert_eq!(c.channels, ChannelOptions::default());
        assert!(!c.channels.any());
    }

    #[test]
    fn each_channel_flag_turns_on_its_channel_only() {
        let on = |flag: &[&str]| {
            let mut a = vec!["--host", "h", "--out", "o"];
            a.extend_from_slice(flag);
            p(&a).unwrap().channels
        };
        let c = on(&["--audio"]);
        assert!(c.audio && !c.egfx && c.clipboard_out.is_none() && c.share_dir.is_none());
        let c = on(&["--egfx"]);
        assert!(c.egfx && !c.audio);
        let c = on(&["--clipboard-out", "f"]);
        assert_eq!(c.clipboard_out.as_deref(), Some(std::path::Path::new("f")));
        assert!(c.clipboard_in.is_none() && !c.audio);
        let c = on(&["--clipboard-in", "g"]);
        assert_eq!(c.clipboard_in.as_deref(), Some(std::path::Path::new("g")));
        assert!(c.clipboard_out.is_none());
        let c = on(&["--share-dir", "d"]);
        assert_eq!(c.share_dir.as_deref(), Some(std::path::Path::new("d")));
        assert!(!c.egfx);
        assert!(p(&["--host", "h", "--out", "o", "--share-dir"]).is_err());
    }

    #[test]
    fn the_dvc_diagnostics_are_opt_in_and_checked() {
        let on = |flag: &[&str]| {
            let mut a = vec!["--host", "h", "--out", "o"];
            a.extend_from_slice(flag);
            p(&a)
        };
        let c = on(&[]).unwrap().channels;
        assert!(!c.dvc_trace && c.early_flags == 0);
        let c = on(&["--dvc-trace", "--early-flags", "0x1c0"])
            .unwrap()
            .channels;
        assert!(c.dvc_trace && c.early_flags == 0x1c0);
        assert_eq!(
            on(&["--early-flags", "80"]).unwrap().channels.early_flags,
            0x80
        );
        assert!(on(&["--early-flags", "zz"]).is_err());
        assert!(on(&["--early-flags", "0x10000"]).is_err());
    }

    #[test]
    fn host_and_out_are_required() {
        assert!(p(&["--out", "o"]).is_err());
        assert!(p(&["--host", "h"]).is_err());
    }
}
