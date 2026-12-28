//! Saved server profiles: a small text file of `[name]` sections, and the pinned certificate that goes with each.
//!
//! There is **no password field** in [`Profile`], in the file or anywhere else here; a `password` line in a file is an
//! unknown key like any other and is refused without being echoed. Errors carry a line number and fixed text, never
//! the text of the line, because a value on a refused line may be something that must not be repeated.
//!
//! This is application policy, not protocol: no specification defines the file.
//!
//! The format, one rule per line:
//!
//! ```text
//! rdpwin-profiles 1
//! [lab]
//! host = 192.0.2.10:3389
//! user = alice
//! fingerprint = 00ff...   (64 hex digits, optional)
//! width = 1280
//! height = 800
//! clipboard = false
//! ```
//!
//! A leading byte order mark is stripped (Notepad adds one; one anywhere else is refused); `\r\n` line ends are accepted; blank lines and lines that
//! start with `#` are skipped (and are not written back). A name is compared without regard to ASCII case.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use rdpconnect::trust::Fingerprint;

/// The first line of a file.
pub const HEADER: &str = "rdpwin-profiles 1";
/// The largest file read or written.
pub const MAX_FILE: usize = 64 * 1024;
/// The smallest and largest desktop edge (the rule `--size` uses too).
pub const EDGE: std::ops::RangeInclusive<u16> = 200..=8192;
/// The size used when a file names none.
pub const DEFAULT_SIZE: (u16, u16) = (1280, 800);
/// The longest profile name, in characters.
pub const MAX_NAME: usize = 64;

/// One saved server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// What the person calls it.
    pub name: String,
    /// `host[:port]`; an IPv6 address is in brackets.
    pub host: String,
    /// The account name; may be empty.
    pub user: String,
    /// The domain; may be empty.
    pub domain: String,
    /// The pinned leaf certificate, once one was accepted and a session reached the desktop.
    pub fingerprint: Option<Fingerprint>,
    /// Requested desktop width.
    pub width: u16,
    /// Requested desktop height.
    pub height: u16,
    /// Share clipboard text.
    pub clipboard: bool,
}

/// Why a file was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// More than [`MAX_FILE`] bytes.
    TooLarge,
    /// The bytes are not UTF-8.
    NotText,
    /// The first line is not the header.
    NoHeader,
    /// The header names a version this program does not read.
    Version,
    /// A line that is neither a section, a `key = value` pair, blank nor a comment.
    Syntax,
    /// A pair before the first section.
    NoSection,
    /// A section name that is empty, too long or holds a bracket.
    BadName,
    /// A name used twice.
    DuplicateName,
    /// A key this program does not know.
    UnknownKey,
    /// A key used twice in one section.
    DuplicateKey,
    /// A control character in the line.
    Control,
    /// A section without `host`.
    MissingHost,
    /// A host that is empty, holds a space, or has a port that is not 1 to 65535.
    BadHost,
    /// A fingerprint that is not 64 hex digits.
    BadFingerprint,
    /// A width or height outside 200 to 8192.
    BadSize,
    /// A `clipboard` value other than `true` or `false`.
    BadFlag,
}

impl Reason {
    const fn text(self) -> &'static str {
        match self {
            Self::TooLarge => "the file is larger than 64 KiB",
            Self::NotText => "the file is not UTF-8 text",
            Self::NoHeader => "the first line is not the profiles header",
            Self::Version => "the file is of a version this program does not read",
            Self::Syntax => "the line is not a section, a key = value pair or a comment",
            Self::NoSection => "a setting comes before the first [name] section",
            Self::BadName => "a profile name is empty, too long or holds a bracket",
            Self::DuplicateName => "a profile name is used twice",
            Self::UnknownKey => "the key is not one this program knows",
            Self::DuplicateKey => "the key is used twice in one profile",
            Self::Control => "the line holds a control character",
            Self::MissingHost => "the profile has no host",
            Self::BadHost => "the host is empty, holds a space, or its port is not 1 to 65535",
            Self::BadFingerprint => "the fingerprint is not 64 hex digits",
            Self::BadSize => "a desktop edge is outside 200 to 8192",
            Self::BadFlag => "the value is not true or false",
        }
    }
}

/// A refused file: the line (1-based; 0 for the file as a whole) and fixed text. Never the offending value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// The line, counted from 1; 0 when the whole file is at fault.
    pub line: usize,
    /// What is wrong.
    pub reason: Reason,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "profiles file: {}", self.reason.text())
        } else {
            write!(
                f,
                "profiles file, line {}: {}",
                self.line,
                self.reason.text()
            )
        }
    }
}

impl std::error::Error for ParseError {}

const fn fail(line: usize, reason: Reason) -> ParseError {
    ParseError { line, reason }
}

/// A desktop edge: digits only, 200 to 8192. The rule `--size` and the file share.
#[must_use]
pub fn edge(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|v| EDGE.contains(v))
}

/// A control character, or one that hides or reorders text (the byte order mark inside a line, zero-width and
/// direction marks). None may appear in a file.
#[must_use]
pub fn bad_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{feff}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Whether `name` can head a section.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    let n = name.chars().count();
    (1..=MAX_NAME).contains(&n)
        && name.trim() == name
        && !name.chars().any(|c| bad_char(c) || matches!(c, '[' | ']'))
}

/// `host`, `host:port` or `[v6]:port`: no space or control character, a port of 1 to 65535 when one is given.
#[must_use]
pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.chars().any(|c| bad_char(c) || c.is_whitespace()) {
        return false;
    }
    let port_ok =
        |p: &str| p.parse::<u16>().is_ok_and(|v| v != 0) && p.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = host.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return false;
        };
        return !inner.is_empty()
            && inner.contains(':')
            && (after.is_empty() || after.strip_prefix(':').is_some_and(port_ok));
    }
    match host.split_once(':') {
        None => !host.contains(['[', ']']),
        // A second colon is a bare IPv6 address, which has no way to carry a port.
        Some((name, port)) => !name.is_empty() && !name.contains(['[', ']']) && port_ok(port),
    }
}

/// Whether two `host[:port]` texts name the same server: the default port (3389) is filled in and the case of a
/// name is ignored. A pin belongs to one server, so this is the test before one is carried or written.
#[must_use]
pub fn same_host(a: &str, b: &str) -> bool {
    crate::session::target(a).eq_ignore_ascii_case(&crate::session::target(b))
}

/// Whether a pin taken from a connection to `host` may be written into `p`: only when `p` is that server's profile.
#[must_use]
pub fn may_pin(p: &Profile, host: &str) -> bool {
    same_host(&p.host, host)
}

/// The same name, ignoring ASCII case.
fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The profile called `name`.
#[must_use]
pub fn find<'a>(list: &'a [Profile], name: &str) -> Option<&'a Profile> {
    list.iter().find(|p| same(&p.name, name))
}

/// Replaces the profile of the same name, or appends.
pub fn upsert(list: &mut Vec<Profile>, profile: Profile) {
    match list.iter_mut().find(|p| same(&p.name, &profile.name)) {
        Some(slot) => *slot = profile,
        None => list.push(profile),
    }
}

#[derive(Default)]
struct Draft {
    line: usize,
    name: String,
    host: Option<String>,
    user: Option<String>,
    domain: Option<String>,
    fingerprint: Option<Fingerprint>,
    width: Option<u16>,
    height: Option<u16>,
    clipboard: Option<bool>,
}

impl Draft {
    fn finish(self) -> Result<Profile, ParseError> {
        let host = self.host.ok_or(fail(self.line, Reason::MissingHost))?;
        Ok(Profile {
            name: self.name,
            host,
            user: self.user.unwrap_or_default(),
            domain: self.domain.unwrap_or_default(),
            fingerprint: self.fingerprint,
            width: self.width.unwrap_or(DEFAULT_SIZE.0),
            height: self.height.unwrap_or(DEFAULT_SIZE.1),
            clipboard: self.clipboard.unwrap_or(false),
        })
    }

    fn set(&mut self, n: usize, key: &str, value: &str) -> Result<(), ParseError> {
        fn once<T>(slot: &mut Option<T>, n: usize, v: T) -> Result<(), ParseError> {
            if slot.replace(v).is_some() {
                return Err(fail(n, Reason::DuplicateKey));
            }
            Ok(())
        }
        match key {
            "host" => {
                if !valid_host(value) {
                    return Err(fail(n, Reason::BadHost));
                }
                once(&mut self.host, n, value.to_string())
            }
            "user" => once(&mut self.user, n, value.to_string()),
            "domain" => once(&mut self.domain, n, value.to_string()),
            "fingerprint" => {
                let fp = Fingerprint::parse(value).map_err(|_| fail(n, Reason::BadFingerprint))?;
                once(&mut self.fingerprint, n, fp)
            }
            "width" => once(
                &mut self.width,
                n,
                edge(value).ok_or(fail(n, Reason::BadSize))?,
            ),
            "height" => once(
                &mut self.height,
                n,
                edge(value).ok_or(fail(n, Reason::BadSize))?,
            ),
            "clipboard" => {
                let flag = match value {
                    "true" => true,
                    "false" => false,
                    _ => return Err(fail(n, Reason::BadFlag)),
                };
                once(&mut self.clipboard, n, flag)
            }
            _ => Err(fail(n, Reason::UnknownKey)),
        }
    }
}

/// Reads a profiles file.
///
/// # Errors
/// The first line that breaks the format, by number and with fixed text.
pub fn parse(text: &str) -> Result<Vec<Profile>, ParseError> {
    if text.len() > MAX_FILE {
        return Err(fail(0, Reason::TooLarge));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines().enumerate().map(|(i, l)| (i + 1, l));
    match lines.next() {
        Some((_, HEADER)) => {}
        Some((n, l)) if l.starts_with("rdpwin-profiles ") => return Err(fail(n, Reason::Version)),
        _ => return Err(fail(1, Reason::NoHeader)),
    }
    let mut out: Vec<Profile> = Vec::new();
    let mut open: Option<Draft> = None;
    for (n, raw) in lines {
        if raw.chars().any(bad_char) {
            return Err(fail(n, Reason::Control));
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if let Some(done) = open.take() {
                out.push(done.finish()?);
            }
            if !valid_name(inner) {
                return Err(fail(n, Reason::BadName));
            }
            if find(&out, inner).is_some() {
                return Err(fail(n, Reason::DuplicateName));
            }
            open = Some(Draft {
                line: n,
                name: inner.to_string(),
                ..Draft::default()
            });
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(fail(n, Reason::Syntax));
        };
        let Some(draft) = open.as_mut() else {
            return Err(fail(n, Reason::NoSection));
        };
        draft.set(n, key.trim(), value.trim())?;
    }
    if let Some(done) = open {
        out.push(done.finish()?);
    }
    Ok(out)
}

/// Writes the file text. The caller keeps the list valid; [`save`] checks it by reading the text back.
#[must_use]
pub fn render(list: &[Profile]) -> String {
    use std::fmt::Write as _;

    let mut s = format!("{HEADER}\n");
    for p in list {
        let _ = write!(s, "\n[{}]\nhost = {}\n", p.name, p.host);
        if !p.user.is_empty() {
            let _ = writeln!(s, "user = {}", p.user);
        }
        if !p.domain.is_empty() {
            let _ = writeln!(s, "domain = {}", p.domain);
        }
        if let Some(fp) = &p.fingerprint {
            let _ = writeln!(s, "fingerprint = {}", fp.hex());
        }
        let _ = write!(
            s,
            "width = {}\nheight = {}\nclipboard = {}\n",
            p.width, p.height, p.clipboard
        );
    }
    s
}

/// Why the store could not be read or written. No path and no file content.
#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The file exists and is malformed; it was not touched.
    Malformed(ParseError),
    /// The list to write would not read back (a bad name or host) or is too large; nothing was written.
    Invalid(ParseError),
    /// The operating system refused.
    Io(io::ErrorKind),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(e) => write!(f, "{e}; the file was left as it is"),
            Self::Invalid(e) => write!(f, "not saved: {e}"),
            Self::Io(k) => write!(f, "profiles file: {k}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// `%APPDATA%\rdpwin\profiles.txt`, or `%USERPROFILE%\.rdpwin\profiles.txt` when there is no `APPDATA`.
#[must_use]
pub fn path_in(
    appdata: Option<std::ffi::OsString>,
    userprofile: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let some = |v: Option<std::ffi::OsString>| v.filter(|s| !s.is_empty()).map(PathBuf::from);
    if let Some(dir) = some(appdata) {
        return Some(dir.join("rdpwin").join("profiles.txt"));
    }
    some(userprofile).map(|dir| dir.join(".rdpwin").join("profiles.txt"))
}

/// The default location, from the environment.
#[must_use]
pub fn path() -> Option<PathBuf> {
    path_in(std::env::var_os("APPDATA"), std::env::var_os("USERPROFILE"))
}

/// Reads the store. A missing file is an empty list; a malformed one is an error and is left as it is.
///
/// # Errors
/// [`StoreError`].
pub fn load(path: &Path) -> Result<Vec<Profile>, StoreError> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(StoreError::Io(e.kind())),
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| StoreError::Io(e.kind()))?;
    let text =
        String::from_utf8(bytes).map_err(|_| StoreError::Malformed(fail(0, Reason::NotText)))?;
    parse(&text).map_err(StoreError::Malformed)
}

/// Writes the store: a temporary file beside it, then a rename over it, so a failure leaves the old file whole.
///
/// # Errors
/// [`StoreError`]; the temporary file is removed.
pub fn save(path: &Path, list: &[Profile]) -> Result<(), StoreError> {
    let text = render(list);
    // What cannot be read back is not written.
    let back = parse(&text).map_err(StoreError::Invalid)?;
    if back != list {
        return Err(StoreError::Invalid(fail(0, Reason::Syntax)));
    }
    let io_err = |e: io::Error| StoreError::Io(e.kind());
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    if let Some(dir) = dir {
        fs::create_dir_all(dir).map_err(io_err)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let written = fs::File::create(&tmp).and_then(|mut f| {
        f.write_all(text.as_bytes())?;
        f.sync_all()
    });
    let renamed = written.and_then(|()| fs::rename(&tmp, path));
    if let Err(e) = renamed {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY: &str = "CANARY-7f3a9";

    fn fp(byte: u8) -> Fingerprint {
        Fingerprint([byte; 32])
    }

    fn sample() -> Vec<Profile> {
        let base = Profile {
            name: "lab".into(),
            host: "192.0.2.10".into(),
            user: "alice".into(),
            domain: "LAB".into(),
            fingerprint: Some(fp(0xab)),
            width: 1600,
            height: 900,
            clipboard: true,
        };
        vec![
            base.clone(),
            Profile {
                name: "v6 box".into(),
                host: "[2001:db8::1]:3390".into(),
                fingerprint: None,
                clipboard: false,
                ..base.clone()
            },
            Profile {
                name: "port".into(),
                host: "server.example:33900".into(),
                user: String::new(),
                domain: String::new(),
                width: 200,
                height: 8192,
                ..base
            },
        ]
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rdpwin-profiles-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn round_trip_keeps_every_field() {
        let v = sample();
        assert_eq!(parse(&render(&v)).unwrap(), v);
        assert_eq!(parse(&render(&[])).unwrap(), vec![]);
    }

    #[test]
    fn a_pin_is_written_only_for_the_same_server() {
        let p = Profile {
            name: "lab".into(),
            host: "Host-A".into(),
            user: String::new(),
            domain: String::new(),
            fingerprint: None,
            width: 800,
            height: 600,
            clipboard: false,
        };
        assert!(may_pin(&p, "host-a:3389"));
        assert!(may_pin(&p, "HOST-A"));
        assert!(!may_pin(&p, "host-b"));
        assert!(!may_pin(&p, "host-a:3390"));
        assert!(same_host("[::1]", "[::1]:3389"));
        assert!(!same_host("[::1]", "[::1]:3390"));
    }

    #[test]
    fn a_fingerprint_is_normalised_to_lowercase_hex() {
        let upper = "AB".repeat(32);
        let colons = vec!["AB"; 32].join(":");
        for form in [upper, colons, format!("sha256:{}", "ab".repeat(32))] {
            let text = format!("{HEADER}\n[a]\nhost = h\nfingerprint = {form}\n");
            let got = parse(&text).unwrap();
            assert_eq!(got[0].fingerprint, Some(fp(0xab)));
            assert!(render(&got).contains(&format!("fingerprint = {}\n", "ab".repeat(32))));
        }
    }

    #[test]
    fn missing_keys_take_defaults() {
        let got = parse(&format!("{HEADER}\n[a]\nhost = h\n")).unwrap();
        assert_eq!((got[0].width, got[0].height), DEFAULT_SIZE);
        assert!(!got[0].clipboard && got[0].fingerprint.is_none() && got[0].user.is_empty());
    }

    fn body(lines: &str) -> String {
        format!("{HEADER}\n[a]\n{lines}")
    }

    #[test]
    fn strictness_every_bad_file_is_refused() {
        let long = "x".repeat(MAX_FILE);
        let cases: Vec<(String, Reason)> = vec![
            (
                body(&format!("host = h\ncolour = {CANARY}\n")),
                Reason::UnknownKey,
            ),
            (
                body(&format!("host = h\npassword = {CANARY}\n")),
                Reason::UnknownKey,
            ),
            (
                body(&format!("host = h\nuser = {CANARY}\nuser = b\n")),
                Reason::DuplicateKey,
            ),
            (
                format!("{HEADER}\n[a]\nhost = h\n[A]\nhost = {CANARY}\n"),
                Reason::DuplicateName,
            ),
            (body(&format!("user = {CANARY}\n")), Reason::MissingHost),
            (body(&format!("host = {CANARY}:70000\n")), Reason::BadHost),
            (body(&format!("host = {CANARY}:0\n")), Reason::BadHost),
            (body(&format!("host = {CANARY}:x\n")), Reason::BadHost),
            (body(&format!("host = {CANARY} b\n")), Reason::BadHost),
            (body(&format!("host = ::1{CANARY}\n")), Reason::BadHost),
            (
                body(&format!("host = h\nfingerprint = {CANARY}\n")),
                Reason::BadFingerprint,
            ),
            (
                body(&format!(
                    "host = h\nfingerprint = {}{CANARY}\n",
                    "ab".repeat(31)
                )),
                Reason::BadFingerprint,
            ),
            (body("host = h\nwidth = 199\n"), Reason::BadSize),
            (body("host = h\nheight = 8193\n"), Reason::BadSize),
            (
                body(&format!("host = h\nwidth = -{CANARY}\n")),
                Reason::BadSize,
            ),
            (
                body(&format!("host = h\nclipboard = {CANARY}\n")),
                Reason::BadFlag,
            ),
            (
                body(&format!("host = h\nuser = a\0{CANARY}\n")),
                Reason::Control,
            ),
            (
                body(&format!("host = h\nuser = a\x07{CANARY}\n")),
                Reason::Control,
            ),
            (
                body(&format!("host = h\nuser = a\r{CANARY}\n")),
                Reason::Control,
            ),
            (format!("{HEADER}\nhost = {CANARY}\n"), Reason::NoSection),
            (format!("{HEADER}\n[{CANARY}\n"), Reason::Syntax),
            (format!("{HEADER}\n[a]\nhost {CANARY}\n"), Reason::Syntax),
            (
                format!("{HEADER}\n[a[b]\nhost = {CANARY}\n"),
                Reason::BadName,
            ),
            (format!("{HEADER}\n[]\nhost = {CANARY}\n"), Reason::BadName),
            (
                format!("{HEADER}\n[{}]\nhost = h\n", "n".repeat(MAX_NAME + 1)),
                Reason::BadName,
            ),
            (format!("[a]\nhost = {CANARY}\n"), Reason::NoHeader),
            (String::new(), Reason::NoHeader),
            (
                format!("rdpwin-profiles 2\n[a]\nhost = {CANARY}\n"),
                Reason::Version,
            ),
            (
                format!("{HEADER}\n[a]\nhost = h\n# {long}\n"),
                Reason::TooLarge,
            ),
        ];
        for (text, reason) in cases {
            let e = parse(&text).expect_err(&text[..text.len().min(80)]);
            assert_eq!(e.reason, reason, "{e}");
            let shown = format!("{e} {e:?}");
            assert!(
                !shown.contains(CANARY) && !shown.contains("hunter"),
                "{shown}"
            );
        }
    }

    #[test]
    fn the_error_names_the_line() {
        let e = parse(&body("host = h\nbogus = 1\n")).unwrap_err();
        assert_eq!(e.line, 4);
        assert!(e.to_string().contains("line 4"));
    }

    #[test]
    fn crlf_is_accepted_and_a_bom_is_stripped() {
        let want = sample();
        let crlf = render(&want).replace('\n', "\r\n");
        assert_eq!(parse(&crlf).unwrap(), want);
        let bom = format!("\u{feff}{crlf}");
        assert_eq!(parse(&bom).unwrap(), want);
        // Only one, and only at the start.
        assert!(parse(&format!("\u{feff}\u{feff}{}", render(&want))).is_err());
        assert!(parse(&render(&want).replace("lab", "l\u{feff}ab")).is_err());
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let t = format!("{HEADER}\n# mine\n\n[a]\n  # note\nhost = h\n\n");
        assert_eq!(parse(&t).unwrap().len(), 1);
    }

    #[test]
    fn no_password_in_the_type_or_the_text() {
        // The struct has exactly these fields: this does not compile if one is added without being named here.
        let Profile {
            name: _,
            host: _,
            user: _,
            domain: _,
            fingerprint: _,
            width: _,
            height: _,
            clipboard: _,
        } = sample().remove(0);
        let text = render(&sample()).to_lowercase();
        assert!(!text.contains("password") && !text.contains("secret"));
    }

    #[test]
    fn missing_file_is_empty_and_save_then_load_round_trips() {
        let d = dir("rt");
        let f = d.join("sub").join("profiles.txt");
        assert_eq!(load(&f).unwrap(), vec![]);
        save(&f, &sample()).unwrap();
        assert_eq!(load(&f).unwrap(), sample());
        // Again over the existing file.
        let mut more = sample();
        more.pop();
        save(&f, &more).unwrap();
        assert_eq!(load(&f).unwrap(), more);
        let names: Vec<_> = fs::read_dir(f.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["profiles.txt"], "no temporary file is left");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_corrupt_file_is_reported_and_left_byte_identical() {
        let d = dir("bad");
        fs::create_dir_all(&d).unwrap();
        let f = d.join("profiles.txt");
        let bad = format!("{HEADER}\n[a]\nhost = h\npassword = {CANARY}\n");
        fs::write(&f, &bad).unwrap();
        let e = load(&f).unwrap_err();
        assert!(matches!(e, StoreError::Malformed(p) if p.reason == Reason::UnknownKey));
        assert!(!format!("{e} {e:?}").contains(CANARY));
        assert_eq!(fs::read(&f).unwrap(), bad.as_bytes());
        fs::write(&f, [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(load(&f), Err(StoreError::Malformed(p)) if p.reason == Reason::NotText));
        fs::write(&f, vec![b'#'; MAX_FILE + 1]).unwrap();
        assert!(load(&f).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_list_that_would_not_read_back_is_not_written() {
        let d = dir("inv");
        let f = d.join("profiles.txt");
        let mut v = sample();
        v[0].name = "a]b".into();
        assert!(matches!(save(&f, &v), Err(StoreError::Invalid(_))));
        let mut v = sample();
        v[0].user = "a\nb".into();
        assert!(matches!(save(&f, &v), Err(StoreError::Invalid(_))));
        assert!(!f.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_rename_leaves_no_temporary_file() {
        let d = dir("ren");
        fs::create_dir_all(&d).unwrap();
        // A directory where the file belongs: the rename cannot replace it.
        let f = d.join("profiles.txt");
        fs::create_dir(&f).unwrap();
        assert!(matches!(save(&f, &sample()), Err(StoreError::Io(_))));
        let names: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["profiles.txt"]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_default_path_prefers_appdata() {
        let p = |a: Option<&str>, u: Option<&str>| path_in(a.map(Into::into), u.map(Into::into));
        assert_eq!(
            p(Some("A"), Some("U")),
            Some(PathBuf::from("A").join("rdpwin").join("profiles.txt"))
        );
        assert_eq!(
            p(None, Some("U")),
            Some(PathBuf::from("U").join(".rdpwin").join("profiles.txt"))
        );
        assert_eq!(p(Some(""), Some("U")), p(None, Some("U")));
        assert_eq!(p(None, None), None);
    }

    #[test]
    fn names_hosts_and_edges() {
        assert!(valid_name("lab 1") && !valid_name(" lab") && !valid_name("a]") && !valid_name(""));
        for ok in [
            "h",
            "h:1",
            "h:65535",
            "[::1]",
            "[::1]:3389",
            "10.0.0.1:3389",
        ] {
            assert!(valid_host(ok), "{ok}");
        }
        for bad in [
            "", ":1", "h:", "h:0", "h:65536", "::1", "[::1", "[]", "[h]:1", "a b", "[::1]x", "h:+1",
        ] {
            assert!(!valid_host(bad), "{bad}");
        }
        assert_eq!((edge("200"), edge("8192")), (Some(200), Some(8192)));
        assert_eq!(
            (edge("199"), edge("8193"), edge(""), edge("+300")),
            (None, None, None, None)
        );
    }

    #[test]
    fn upsert_replaces_by_name_without_regard_to_case() {
        let mut v = sample();
        let mut p = v[0].clone();
        p.name = "LAB".into();
        p.user = "bob".into();
        upsert(&mut v, p);
        assert_eq!(v.len(), 3);
        assert_eq!(find(&v, "lab").unwrap().user, "bob");
        assert!(find(&v, "nope").is_none());
    }
}
