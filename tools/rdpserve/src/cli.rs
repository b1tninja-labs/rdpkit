//! The command line. No argument-parsing crate: flags are `--name value` or bare `--name`.
//!
//! No option takes a password. The account is read from the environment when the server starts
//! (`RDPSERVE_USER`, `RDPSERVE_DOMAIN`, `RDPSERVE_PASSWORD`; `--user-env`, `--domain-env` and `--password-env` rename
//! the variables). `--user NAME` gives the user name itself, which is not a secret but is visible in the process list.

use std::time::Duration;

use crate::auth::{DEFAULT_DOMAIN_VAR, DEFAULT_PASSWORD_VAR, DEFAULT_USER_VAR};
use crate::display::EgfxCodec;
use crate::tlsserver::Versions;

/// The usage text.
pub const USAGE: &str = "\
rdpserve: a LAB RDP server serving a synthetic desktop. Not for any network you do not control.
Nothing here has been tried against a real Windows client.

usage: rdpserve [options]
  --listen ADDR            address to listen on (default 127.0.0.1:3389)
  --cert FILE --key FILE   certificate chain (PEM, leaf first) and the leaf's private key (PEM, not encrypted)
  --generate-cert          make a self-signed P-256 certificate at start (its SHA-256 fingerprint is printed)
  --save-cert FILE --save-key FILE
                           with --generate-cert: write the certificate and key (refuses to overwrite)
  --cert-name NAME[,NAME]  common name and DNS names of a generated certificate (default rdpserve)
  --user NAME              the account's user name (visible in the process list; or set RDPSERVE_USER)
  --user-env VAR           environment variable holding the user name (default RDPSERVE_USER)
  --domain-env VAR         environment variable holding the domain, optional (default RDPSERVE_DOMAIN)
  --password-env VAR       environment variable holding the password (default RDPSERVE_PASSWORD)
  --allow-unauthenticated  serve without CredSSP: any client that reaches the port gets the desktop
  --no-tls                 no TLS and no encryption at all (loopback tests only); needs --allow-unauthenticated
  --tls-min 1.2|1.3        lowest TLS version served (default 1.2)
  --tls-max 1.2|1.3        highest TLS version served (default 1.3)
  --size WxH               desktop size, 64x64 to 4096x4096 (default 1024x768)
  --depth 16|24            Bitmap Update colour depth with --no-egfx (default 24); 32 whenever the graphics pipeline is offered
  --fps N                  frames a second, 1 to 60 (default 10)
  --frames N               stop after N frames and disconnect (default 0: until the client leaves)
  --no-egfx                never offer the graphics pipeline
  --disp                   serve Display Control on drdynvc: resize the desktop to a valid layout the client sends (bitmap
                           pipeline only: with the graphics pipeline in use the layout is counted, not applied; use --no-egfx)
  --egfx-codec uncompressed|clear
                           wire-to-surface coding of graphics pipeline frames (default clear)
  --egfx-version V         confirm only graphics capability set V (8.0, 8.1, 10.0 to 10.7); default the highest the client lists
  --no-clipboard           do not serve the clipboard channel
  --audio-tone             send a generated 440 Hz tone (five 100 ms blocks) on the audio output channel (off by default)
  --share                  list the drives the client redirects (off by default; names only)
  --share-read PATH        implies --share: read PATH on the first drive and print its length and checksum, never its contents
  --computer-name NAME     computer name in the NTLM challenge (default RDPSERVE)
  --once                   serve one connection, then exit
  --freeze-at N            stop the picture at frame N (the client keeps showing that frame)
  --screen-png FILE        with --freeze-at: write that frame as a PNG when it is sent (to compare with a client's screen)
  --trace                  log the size and the first 14 octets of every PDU read or written (headers only, never a payload)
  --quiet                  no log lines on standard error
  --help                   this text
";

/// Where the certificate comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentitySource {
    /// PEM files.
    Files {
        /// The certificate chain.
        cert: String,
        /// The private key.
        key: String,
    },
    /// Generate at start; optionally save.
    Generate {
        /// Subject common name and DNS names.
        names: Vec<String>,
        /// Where to write the certificate.
        save_cert: Option<String>,
        /// Where to write the key.
        save_key: Option<String>,
    },
    /// None (`--no-tls`).
    None,
}

/// A parsed command line.
#[derive(Clone, Debug)]
pub struct Cli {
    /// Address to listen on.
    pub listen: String,
    /// The certificate.
    pub identity: IdentitySource,
    /// `--user`.
    pub user_literal: Option<String>,
    /// Variable names.
    pub user_var: String,
    /// Variable name of the domain.
    pub domain_var: String,
    /// Variable name of the password.
    pub password_var: String,
    /// `--allow-unauthenticated`.
    pub allow_unauthenticated: bool,
    /// `--no-tls`.
    pub no_tls: bool,
    /// TLS versions.
    pub versions: Versions,
    /// Desktop width.
    pub width: u16,
    /// Desktop height.
    pub height: u16,
    /// Colour depth.
    pub depth: u16,
    /// Frames a second.
    pub fps: u32,
    /// Frame limit.
    pub frames: u32,
    /// Offer EGFX.
    pub egfx: bool,
    /// Serve Display Control.
    pub disp: bool,
    /// EGFX coding.
    pub egfx_codec: EgfxCodec,
    /// Confirm only this graphics capability set version.
    pub egfx_version: Option<u32>,
    /// Serve the clipboard.
    pub clipboard: bool,
    /// Send the tone.
    pub audio_tone: bool,
    /// List the client's drives.
    pub share: bool,
    /// Read this file of the first drive.
    pub share_read: Option<String>,
    /// Computer name.
    pub computer_name: String,
    /// One connection only.
    pub once: bool,
    /// No log.
    pub quiet: bool,
    /// Log a header-only trace of every PDU.
    pub trace: bool,
    /// Stop the picture at this frame.
    pub freeze_at: Option<u32>,
    /// Write the frozen frame as a PNG.
    pub screen_png: Option<String>,
    /// Linger after the last frame.
    pub linger: Duration,
}

fn parse_size(s: &str) -> Result<(u16, u16), String> {
    let (w, h) = s
        .split_once(['x', 'X'])
        .ok_or("--size takes WxH, for example 1024x768")?;
    let w: u16 = w.parse().map_err(|_| "--size: the width is not a number")?;
    let h: u16 = h
        .parse()
        .map_err(|_| "--size: the height is not a number")?;
    if !(64..=4096).contains(&w) || !(64..=4096).contains(&h) {
        return Err("--size: both sides must be 64 to 4096".into());
    }
    Ok((w, h))
}

fn parse_version(flag: &str, s: &str) -> Result<bool, String> {
    match s {
        "1.2" => Ok(false),
        "1.3" => Ok(true),
        _ => Err(format!("{flag} takes 1.2 or 1.3")),
    }
}

/// Parses the arguments after the program name. `Ok(None)` means `--help` was asked for.
///
/// # Errors
/// A message naming the option that is wrong. Nothing in it is a value the person typed except a flag name.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Cli>, String> {
    let mut it = args.into_iter();
    let mut cli = Cli {
        listen: "127.0.0.1:3389".into(),
        identity: IdentitySource::None,
        user_literal: None,
        user_var: DEFAULT_USER_VAR.into(),
        domain_var: DEFAULT_DOMAIN_VAR.into(),
        password_var: DEFAULT_PASSWORD_VAR.into(),
        allow_unauthenticated: false,
        no_tls: false,
        versions: Versions::default(),
        width: 1024,
        height: 768,
        depth: 24,
        fps: 10,
        frames: 0,
        egfx: true,
        disp: false,
        egfx_codec: EgfxCodec::Clear,
        egfx_version: None,
        clipboard: true,
        audio_tone: false,
        share: false,
        share_read: None,
        computer_name: "RDPSERVE".into(),
        once: false,
        quiet: false,
        trace: false,
        freeze_at: None,
        screen_png: None,
        linger: Duration::from_millis(600),
    };
    let (mut cert, mut key, mut generate) = (None, None, false);
    let (mut save_cert, mut save_key, mut names) = (None, None, None::<Vec<String>>);
    let (mut tls_min, mut tls_max) = (false, true);
    while let Some(a) = it.next() {
        let mut value = |flag: &str| -> Result<String, String> {
            it.next().ok_or_else(|| format!("{flag} needs a value"))
        };
        match a.as_str() {
            "--help" | "-h" => return Ok(None),
            "--listen" => cli.listen = value("--listen")?,
            "--cert" => cert = Some(value("--cert")?),
            "--key" => key = Some(value("--key")?),
            "--generate-cert" => generate = true,
            "--save-cert" => save_cert = Some(value("--save-cert")?),
            "--save-key" => save_key = Some(value("--save-key")?),
            "--cert-name" => {
                names = Some(
                    value("--cert-name")?
                        .split(',')
                        .map(str::to_string)
                        .collect(),
                );
            }
            "--user" => cli.user_literal = Some(value("--user")?),
            "--user-env" => cli.user_var = value("--user-env")?,
            "--domain-env" => cli.domain_var = value("--domain-env")?,
            "--password-env" => cli.password_var = value("--password-env")?,
            "--allow-unauthenticated" => cli.allow_unauthenticated = true,
            "--no-tls" => cli.no_tls = true,
            "--tls-min" => tls_min = parse_version("--tls-min", &value("--tls-min")?)?,
            "--tls-max" => tls_max = parse_version("--tls-max", &value("--tls-max")?)?,
            "--size" => (cli.width, cli.height) = parse_size(&value("--size")?)?,
            "--depth" => {
                cli.depth = match value("--depth")?.as_str() {
                    "16" => 16,
                    "24" => 24,
                    _ => return Err("--depth takes 16 or 24".into()),
                };
            }
            "--fps" => {
                cli.fps = value("--fps")?
                    .parse()
                    .ok()
                    .filter(|n| (1..=60).contains(n))
                    .ok_or("--fps takes a number from 1 to 60")?;
            }
            "--frames" => {
                cli.frames = value("--frames")?
                    .parse()
                    .map_err(|_| "--frames takes a number")?;
            }
            "--no-egfx" => cli.egfx = false,
            "--disp" => cli.disp = true,
            "--egfx-codec" => {
                cli.egfx_codec = match value("--egfx-codec")?.as_str() {
                    "uncompressed" => EgfxCodec::Uncompressed,
                    "clear" => EgfxCodec::Clear,
                    _ => return Err("--egfx-codec takes uncompressed or clear".into()),
                };
            }
            "--egfx-version" => {
                cli.egfx_version = Some(match value("--egfx-version")?.as_str() {
                    "8.0" => 0x0008_0004,
                    "8.1" => 0x0008_0105,
                    "10.0" => 0x000A_0002,
                    "10.1" => 0x000A_0100,
                    "10.2" => 0x000A_0200,
                    "10.3" => 0x000A_0301,
                    "10.4" => 0x000A_0400,
                    "10.5" => 0x000A_0502,
                    "10.6" => 0x000A_0600,
                    "10.7" => 0x000A_0701,
                    _ => return Err("--egfx-version takes 8.0, 8.1 or 10.0 to 10.7".into()),
                });
            }
            "--no-clipboard" => cli.clipboard = false,
            "--audio-tone" => cli.audio_tone = true,
            "--share" => cli.share = true,
            "--share-read" => {
                cli.share_read = Some(value("--share-read")?);
                cli.share = true;
            }
            "--computer-name" => cli.computer_name = value("--computer-name")?,
            "--once" => cli.once = true,
            "--quiet" => cli.quiet = true,
            "--trace" => cli.trace = true,
            "--freeze-at" => {
                cli.freeze_at = Some(
                    value("--freeze-at")?
                        .parse()
                        .map_err(|_| "--freeze-at takes a frame number")?,
                );
            }
            "--screen-png" => cli.screen_png = Some(value("--screen-png")?),
            other => return Err(format!("unknown option {other}")),
        }
    }
    if cli.screen_png.is_some() && cli.freeze_at.is_none() {
        return Err(
            "--screen-png needs --freeze-at: the picture it writes is the frozen one".into(),
        );
    }
    if tls_min && !tls_max {
        return Err("--tls-min 1.3 with --tls-max 1.2 serves nothing".into());
    }
    cli.versions = Versions {
        tls12: !tls_min,
        tls13: tls_max,
    };
    if cli.no_tls {
        if cert.is_some() || key.is_some() || generate {
            return Err("--no-tls takes no certificate".into());
        }
        if cli.user_literal.is_some() {
            return Err("--no-tls has no authentication: CredSSP needs TLS".into());
        }
        if !cli.allow_unauthenticated {
            return Err("--no-tls serves anyone who connects: add --allow-unauthenticated to say you mean it".into());
        }
        if save_cert.is_some() || save_key.is_some() {
            return Err("--save-cert and --save-key need --generate-cert".into());
        }
        cli.identity = IdentitySource::None;
        return Ok(Some(cli));
    }
    cli.identity = match (cert, key, generate) {
        (Some(cert), Some(key), false) => {
            if save_cert.is_some() || save_key.is_some() || names.is_some() {
                return Err(
                    "--save-cert, --save-key and --cert-name belong to --generate-cert".into(),
                );
            }
            IdentitySource::Files { cert, key }
        }
        (None, None, true) => {
            if save_cert.is_some() != save_key.is_some() {
                return Err("--save-cert and --save-key go together".into());
            }
            IdentitySource::Generate {
                names: names.unwrap_or_else(|| vec!["rdpserve".to_string()]),
                save_cert,
                save_key,
            }
        }
        (None, None, false) => {
            return Err(
                "give --cert and --key, or --generate-cert (or --no-tls --allow-unauthenticated)"
                    .into(),
            );
        }
        (Some(_), None, _) | (None, Some(_), _) => {
            return Err("--cert and --key go together".into());
        }
        (Some(_), Some(_), true) => {
            return Err(
                "--generate-cert replaces --cert and --key: use --save-cert to keep the result"
                    .into(),
            );
        }
    };
    Ok(Some(cli))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Option<Cli>, String> {
        parse(args.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn a_generated_certificate_run() {
        let c = p(&[
            "--generate-cert",
            "--cert-name",
            "lab,lab.example",
            "--frames",
            "5",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            c.identity,
            IdentitySource::Generate {
                names: vec!["lab".into(), "lab.example".into()],
                save_cert: None,
                save_key: None
            }
        );
        assert_eq!(c.frames, 5);
        assert_eq!(c.listen, "127.0.0.1:3389");
        assert!(c.versions.tls12 && c.versions.tls13);
    }

    #[test]
    fn identity_options_must_be_consistent() {
        assert!(p(&[]).is_err());
        assert!(p(&["--cert", "a"]).is_err());
        assert!(p(&["--key", "a"]).is_err());
        assert!(p(&["--cert", "a", "--key", "b", "--generate-cert"]).is_err());
        assert!(
            p(&[
                "--cert",
                "a",
                "--key",
                "b",
                "--save-cert",
                "c",
                "--save-key",
                "d"
            ])
            .is_err()
        );
        assert!(p(&["--generate-cert", "--save-cert", "c"]).is_err());
        assert!(p(&["--cert", "a", "--key", "b"]).is_ok());
    }

    #[test]
    fn no_tls_needs_the_explicit_opt_in_and_refuses_an_account() {
        assert!(p(&["--no-tls"]).is_err());
        assert!(p(&["--no-tls", "--allow-unauthenticated"]).is_ok());
        assert!(p(&["--no-tls", "--allow-unauthenticated", "--user", "x"]).is_err());
        assert!(p(&["--no-tls", "--allow-unauthenticated", "--generate-cert"]).is_err());
    }

    #[test]
    fn versions_sizes_and_numbers() {
        let c = p(&[
            "--generate-cert",
            "--tls-max",
            "1.2",
            "--size",
            "320x200",
            "--depth",
            "16",
        ])
        .unwrap()
        .unwrap();
        assert!(c.versions.tls12 && !c.versions.tls13);
        assert_eq!((c.width, c.height, c.depth), (320, 200, 16));
        assert!(p(&["--generate-cert", "--tls-min", "1.3", "--tls-max", "1.2"]).is_err());
        assert!(p(&["--generate-cert", "--size", "63x200"]).is_err());
        assert!(p(&["--generate-cert", "--fps", "0"]).is_err());
        assert!(p(&["--generate-cert", "--fps", "61"]).is_err());
        assert!(p(&["--generate-cert", "--depth", "32"]).is_err());
        assert!(p(&["--generate-cert", "--frobnicate"]).is_err());
        assert!(p(&["--generate-cert", "--frames"]).is_err());
        assert!(p(&["--help"]).unwrap().is_none());
    }

    #[test]
    fn disp_is_off_unless_asked_for() {
        assert!(!p(&["--generate-cert"]).unwrap().unwrap().disp);
        assert!(p(&["--generate-cert", "--disp"]).unwrap().unwrap().disp);
    }

    #[test]
    fn lab_aids_are_parsed_and_consistent() {
        let c = p(&["--generate-cert", "--trace"]).unwrap().unwrap();
        assert!(c.trace && c.freeze_at.is_none() && c.egfx_version.is_none());
        let c = p(&[
            "--generate-cert",
            "--freeze-at",
            "30",
            "--screen-png",
            "x.png",
            "--egfx-version",
            "10.6",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.freeze_at, Some(30));
        assert_eq!(c.screen_png.as_deref(), Some("x.png"));
        assert_eq!(c.egfx_version, Some(0x000A_0600));
        assert!(p(&["--generate-cert", "--screen-png", "x.png"]).is_err());
        assert!(p(&["--generate-cert", "--egfx-version", "11"]).is_err());
        assert!(p(&["--generate-cert", "--freeze-at", "soon"]).is_err());
    }

    #[test]
    fn the_new_channels_are_off_by_default_and_each_flag_turns_on_its_own() {
        let c = p(&["--generate-cert"]).unwrap().unwrap();
        assert!(!c.audio_tone && !c.share && c.share_read.is_none());
        let c = p(&["--generate-cert", "--audio-tone"]).unwrap().unwrap();
        assert!(c.audio_tone && !c.share);
        let c = p(&["--generate-cert", "--share"]).unwrap().unwrap();
        assert!(c.share && c.share_read.is_none() && !c.audio_tone);
        let c = p(&["--generate-cert", "--share-read", "a.txt"])
            .unwrap()
            .unwrap();
        assert!(c.share && c.share_read.as_deref() == Some("a.txt"));
        assert!(p(&["--generate-cert", "--share-read"]).is_err());
    }

    #[test]
    fn there_is_no_password_option() {
        assert!(!USAGE.contains("--password "));
        assert!(p(&["--generate-cert", "--password", "x"]).is_err());
        let c = p(&["--generate-cert", "--password-env", "MY_PW"])
            .unwrap()
            .unwrap();
        assert_eq!(c.password_var, "MY_PW");
    }
}
