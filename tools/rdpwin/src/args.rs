//! The command line. No option takes an account name or a password.

use std::path::PathBuf;

use rdpconnect::{Credentials, Fingerprint, TrustPolicy};

use crate::profiles::{self, Profile};

/// The usage text.
pub const USAGE: &str = "\
rdpwin: a native window for an RDP session with a server you own or are authorised to test.

usage: rdpwin [options]
  --host HOST[:PORT]        the server (port 3389 by default); asked for in a window when absent
  --trust-fingerprint HEX   accept a leaf certificate with this SHA-256 fingerprint (repeatable)
  --insecure-trust-any      accept any certificate (lab hosts only)
                            with neither, the fingerprint is shown and you are asked
  --credentials env         RDP_USER, RDP_DOMAIN (optional) and the password variable (default);
                            a connect window opens when they are not all there
  --credentials prompt      read user, domain and password as three lines from standard input
  --password-env NAME       the environment variable holding the password (default RDP_PASSWORD)
  --size WxH                requested desktop size, 200x200 to 8192x8192 (default 1280x800)
  --clipboard               share clipboard text with the server, both ways (off by default)
  --view-only               send no keyboard, mouse or clipboard
  --reconnect               when a live session is lost to a network error, try again up to 5 times with the same
                            certificate (off by default)
  --resize                  resize the remote desktop to the window through Display Control (off by default;
                            not with --view-only)
  --weston                  for a Weston (FreeRDP) server: the graphics pipeline, RemoteFX surface commands at 32 bpp,
                            and the clipboard and audio channels joined. Server audio is not played, and the
                            clipboard is still shared only with --clipboard (off by default)
  --profile NAME            fill host, user, domain, pinned certificate, size and clipboard from a saved profile;
                            an option given here wins over the profile (a password is never stored)
  --list-profiles           print the saved profiles (name, host, user) and exit
  --profiles-file PATH      the profiles file (default %APPDATA%\\rdpwin\\profiles.txt)
  --help                    this text
";

/// Where the account comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CredentialSource {
    /// The environment, or the connect window.
    #[default]
    Env,
    /// Three lines of standard input.
    Prompt,
}

/// A parsed command line.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // one switch per option
pub struct Args {
    /// `--host`.
    pub host: Option<String>,
    /// From `--trust-fingerprint` and `--insecure-trust-any`.
    pub trust: TrustPolicy,
    /// `--credentials`.
    pub credentials: CredentialSource,
    /// `--password-env`.
    pub password_env: String,
    /// Desktop width.
    pub width: u16,
    /// Desktop height.
    pub height: u16,
    /// `--clipboard`.
    pub clipboard: bool,
    /// `--view-only`.
    pub view_only: bool,
    /// `--resize`.
    pub resize: bool,
    /// `--reconnect`.
    pub reconnect: bool,
    /// `--weston`.
    pub weston: bool,
    /// `--profile`.
    pub profile: Option<String>,
    /// `--list-profiles`.
    pub list_profiles: bool,
    /// `--profiles-file`.
    pub profiles_file: Option<PathBuf>,
    /// `--size` was given, so a profile does not change it.
    pub size_set: bool,
    /// The account name of the profile in use; fills the connect window, never a credential.
    pub user: String,
    /// The domain of the profile in use.
    pub domain: String,
    /// The certificate pinned by the profile in use. Only used when no trust option was given.
    pub pin: Option<Fingerprint>,
}

impl Args {
    /// Fills what the command line left open from `p`. An explicit `--host` and `--size` win; `--clipboard` can
    /// only turn sharing on, so a profile that has it on keeps it. The trust option is never changed here: the
    /// profile's pin is carried in [`Args::pin`] and applied only when none was given. A pin belongs to the
    /// profile's server: an explicit `--host` for another server drops it and detaches the run from the profile,
    /// so nothing is written back into it.
    pub fn apply(&mut self, p: &Profile) {
        let other = self
            .host
            .as_deref()
            .is_some_and(|h| !profiles::same_host(h, &p.host));
        self.host.get_or_insert_with(|| p.host.clone());
        if !self.size_set {
            (self.width, self.height) = (p.width, p.height);
        }
        self.clipboard |= p.clipboard;
        self.user.clone_from(&p.user);
        self.domain.clone_from(&p.domain);
        if other {
            self.pin = None;
            self.profile = None;
        } else {
            self.pin = p.fingerprint;
        }
    }

    /// Where the profiles file is.
    #[must_use]
    pub fn store(&self) -> Option<PathBuf> {
        self.profiles_file.clone().or_else(profiles::path)
    }
}

/// Overwrites a secret with zeros where it lies (the same buffer, the same length). Best effort: see
/// [`Credentials`]'s own wiping.
pub fn wipe(secret: &mut String) {
    let mut bytes = std::mem::take(secret).into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
    // Zeros are UTF-8, so the buffer goes back and a test can see it.
    *secret = String::from_utf8(bytes).unwrap_or_default();
}

/// `named` (the account of `RDP_USER`) when there is one; otherwise the user and domain of the profile in use with
/// `password`. `password` is wiped before this returns, whichever it was.
///
/// # Errors
/// The error of `named`, when there is no profile user or no password either.
pub fn account_or_profile(
    args: &Args,
    named: Result<Credentials, String>,
    password: &mut String,
) -> Result<Credentials, String> {
    let account = named.or_else(|e| {
        if args.user.is_empty() || password.is_empty() {
            Err(e)
        } else {
            Ok(Credentials::new(&args.domain, &args.user, password))
        }
    });
    wipe(password);
    account
}

fn size(s: &str) -> Result<(u16, u16), String> {
    let bad = || "--size takes WxH, each side 200 to 8192".to_string();
    let (w, h) = s.split_once(['x', 'X']).ok_or_else(bad)?;
    let edge = |t: &str| profiles::edge(t).ok_or_else(bad);
    Ok((edge(w)?, edge(h)?))
}

/// Parses the arguments after the program name. `Ok(None)` is `--help`.
///
/// # Errors
/// A message naming the wrong option. It never repeats an unknown argument: it may be a secret typed by mistake.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Args>, String> {
    let mut out = Args {
        host: None,
        trust: TrustPolicy::Refuse,
        credentials: CredentialSource::Env,
        password_env: "RDP_PASSWORD".into(),
        width: 1280,
        height: 800,
        clipboard: false,
        view_only: false,
        resize: false,
        reconnect: false,
        weston: false,
        profile: None,
        list_profiles: false,
        profiles_file: None,
        size_set: false,
        user: String::new(),
        domain: String::new(),
        pin: None,
    };
    let mut pins = Vec::new();
    let mut insecure = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "--help" | "-h" => return Ok(None),
            "--host" => out.host = Some(value("--host")?),
            "--trust-fingerprint" => {
                pins.push(Fingerprint::parse(&value("--trust-fingerprint")?)?);
            }
            "--insecure-trust-any" => insecure = true,
            "--credentials" => {
                out.credentials = match value("--credentials")?.as_str() {
                    "env" => CredentialSource::Env,
                    "prompt" => CredentialSource::Prompt,
                    _ => return Err("--credentials takes env or prompt".into()),
                }
            }
            "--password-env" => out.password_env = value("--password-env")?,
            "--size" => {
                (out.width, out.height) = size(&value("--size")?)?;
                out.size_set = true;
            }
            "--clipboard" => out.clipboard = true,
            "--view-only" => out.view_only = true,
            "--resize" => out.resize = true,
            "--reconnect" => out.reconnect = true,
            "--weston" => out.weston = true,
            "--profile" => out.profile = Some(value("--profile")?),
            "--list-profiles" => out.list_profiles = true,
            "--profiles-file" => out.profiles_file = Some(PathBuf::from(value("--profiles-file")?)),
            _ => return Err("unknown option (see --help)".into()),
        }
    }
    if insecure && !pins.is_empty() {
        return Err("--insecure-trust-any and --trust-fingerprint exclude each other".into());
    }
    if out.resize && out.view_only {
        return Err("--resize and --view-only exclude each other".into());
    }
    if insecure {
        out.trust = TrustPolicy::InsecureAny;
    } else if !pins.is_empty() {
        out.trust = TrustPolicy::Pin(pins);
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> Profile {
        Profile {
            name: "lab".into(),
            host: "192.0.2.1:3390".into(),
            user: "alice".into(),
            domain: "LAB".into(),
            fingerprint: Some(Fingerprint([7; 32])),
            width: 1024,
            height: 768,
            clipboard: true,
        }
    }

    fn p(args: &[&str]) -> Result<Option<Args>, String> {
        parse(args.iter().map(ToString::to_string))
    }

    #[test]
    fn a_pin_does_not_follow_an_explicit_other_host() {
        // Both orders of the flags parse to the same thing; the host is explicit either way.
        for flags in [
            ["--profile", "lab", "--host", "192.0.2.99"],
            ["--host", "192.0.2.99", "--profile", "lab"],
        ] {
            let mut a = p(&flags).unwrap().unwrap();
            a.apply(&profile());
            assert_eq!(a.host.as_deref(), Some("192.0.2.99"));
            assert_eq!(a.pin, None);
            assert_eq!(a.profile, None, "nothing is written back to the profile");
        }
        // The same server keeps the pin and the profile.
        let mut a = p(&["--profile", "lab", "--host", "192.0.2.1:3390"])
            .unwrap()
            .unwrap();
        a.apply(&profile());
        assert_eq!(a.pin, Some(Fingerprint([7; 32])));
        assert_eq!(a.profile.as_deref(), Some("lab"));
        let mut a = p(&["--profile", "lab"]).unwrap().unwrap();
        a.apply(&profile());
        assert_eq!(a.pin, Some(Fingerprint([7; 32])));
    }

    #[test]
    fn the_password_is_wiped_on_every_path() {
        let mut a = p(&[]).unwrap().unwrap();
        a.apply(&profile());
        let named = || Ok(Credentials::new("", "bob", "other"));
        let unset = || Err("RDP_USER is not set".to_string());
        let run = |args: &Args, given: Result<Credentials, String>, text: &str| {
            let mut password = text.to_string();
            let out = account_or_profile(args, given, &mut password);
            assert_eq!(password.as_bytes(), vec![0; text.len()], "not wiped");
            out
        };
        // RDP_USER wins; the profile's account is the fallback.
        assert_eq!(run(&a, named(), "hunter2").unwrap().user(), "bob");
        let got = run(&a, unset(), "hunter2").unwrap();
        assert_eq!(
            (got.user(), got.domain(), got.expose_password()),
            ("alice", "LAB", "hunter2")
        );
        // No password, or no profile user: the first error stands.
        assert_eq!(run(&a, unset(), "").unwrap_err(), "RDP_USER is not set");
        a.user.clear();
        assert_eq!(
            run(&a, unset(), "hunter2").unwrap_err(),
            "RDP_USER is not set"
        );
    }

    #[test]
    fn trust_is_refused_unless_said_otherwise() {
        let fp = "ab".repeat(32);
        assert_eq!(p(&[]).unwrap().unwrap().trust, TrustPolicy::Refuse);
        let a = p(&["--trust-fingerprint", &fp]).unwrap().unwrap();
        assert!(matches!(a.trust, TrustPolicy::Pin(ref v) if v.len() == 1));
        let a = p(&["--insecure-trust-any"]).unwrap().unwrap();
        assert_eq!(a.trust, TrustPolicy::InsecureAny);
        assert!(p(&["--insecure-trust-any", "--trust-fingerprint", &fp]).is_err());
        assert!(p(&["--trust-fingerprint", "abcd"]).is_err());
    }

    #[test]
    fn no_option_takes_a_credential_and_the_error_does_not_repeat_it() {
        for flag in ["--password", "--user", "--domain", "--pass", "/p:hunter2"] {
            let e = p(&[flag, "hunter2"]).unwrap_err();
            assert!(!e.contains("hunter2"), "{e}");
        }
    }

    #[test]
    fn size_and_switches() {
        let a = p(&["--size", "800x600", "--clipboard", "--view-only"])
            .unwrap()
            .unwrap();
        assert_eq!((a.width, a.height), (800, 600));
        assert!(a.clipboard && a.view_only);
        for bad in ["800", "1x1", "9000x600", "ax600"] {
            assert!(p(&["--size", bad]).is_err(), "{bad}");
        }
        assert!(p(&["--help"]).unwrap().is_none());
    }

    #[test]
    fn resize_is_off_by_default_and_excludes_view_only() {
        assert!(!p(&[]).unwrap().unwrap().resize);
        assert!(p(&["--resize"]).unwrap().unwrap().resize);
        assert!(p(&["--resize", "--view-only"]).is_err());
        assert!(p(&["--view-only", "--resize"]).is_err());
        // A profile has no resize key and leaves the switch as given.
        let mut a = p(&["--resize"]).unwrap().unwrap();
        a.apply(&profile());
        assert!(a.resize);
        assert!(USAGE.contains("--resize"));
    }

    #[test]
    fn reconnect_is_off_by_default() {
        assert!(!p(&[]).unwrap().unwrap().reconnect);
        assert!(p(&["--reconnect"]).unwrap().unwrap().reconnect);
        assert!(USAGE.contains("--reconnect"));
    }

    #[test]
    fn the_profile_options_parse() {
        let a = p(&["--profile", "lab", "--profiles-file", "C:/x/p.txt"])
            .unwrap()
            .unwrap();
        assert_eq!(a.profile.as_deref(), Some("lab"));
        assert_eq!(a.profiles_file, Some(PathBuf::from("C:/x/p.txt")));
        assert!(!a.list_profiles);
        assert!(p(&["--list-profiles"]).unwrap().unwrap().list_profiles);
        assert_eq!(a.store(), Some(PathBuf::from("C:/x/p.txt")));
        for flag in ["--profile", "--profiles-file"] {
            assert!(p(&[flag]).is_err(), "{flag} needs a value");
        }
    }

    #[test]
    fn a_profile_fills_what_was_left_open() {
        let mut a = p(&[]).unwrap().unwrap();
        a.apply(&profile());
        assert_eq!(a.host.as_deref(), Some("192.0.2.1:3390"));
        assert_eq!((a.width, a.height), (1024, 768));
        assert!(a.clipboard);
        assert_eq!((a.user.as_str(), a.domain.as_str()), ("alice", "LAB"));
        assert_eq!(a.pin, Some(Fingerprint([7; 32])));
        // The pin does not change the trust option by itself.
        assert_eq!(a.trust, TrustPolicy::Refuse);
    }

    #[test]
    fn explicit_options_override_the_profile() {
        let mut a = p(&["--host", "other", "--size", "800x600"])
            .unwrap()
            .unwrap();
        a.apply(&profile());
        assert_eq!(a.host.as_deref(), Some("other"));
        assert_eq!((a.width, a.height), (800, 600));
        // `--size` equal to the default still counts as given.
        let mut a = p(&["--size", "1280x800"]).unwrap().unwrap();
        a.apply(&profile());
        assert_eq!((a.width, a.height), (1280, 800));
        // `--clipboard` turns sharing on for a profile that has it off.
        let mut off = profile();
        off.clipboard = false;
        let mut a = p(&["--clipboard"]).unwrap().unwrap();
        a.apply(&off);
        assert!(a.clipboard);
        let mut a = p(&[]).unwrap().unwrap();
        a.apply(&off);
        assert!(!a.clipboard);
        // An explicit trust option stays.
        let mut a = p(&["--insecure-trust-any"]).unwrap().unwrap();
        a.apply(&profile());
        assert_eq!(a.trust, TrustPolicy::InsecureAny);
    }

    #[test]
    fn an_unknown_option_and_the_profile_options_never_echo_their_argument() {
        for flag in ["--profil", "--profile-password", "--profiles", "-p"] {
            let e = p(&[flag, "SECRET-xyz"]).unwrap_err();
            assert!(!e.contains("SECRET-xyz") && !e.contains(flag), "{e}");
        }
        let e = p(&["--size", "SECRET-xyz"]).unwrap_err();
        assert!(!e.contains("SECRET-xyz"), "{e}");
    }
}
