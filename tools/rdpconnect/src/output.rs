//! The files a run leaves behind, and the guard that keeps them out of a repository.
//!
//! `trace.txt` and `trace.json` are the redacted [`rdpkit::trace::Trace`] renderings, `summary.txt` the facts of the
//! run, and, on request, `screen.png` or `screen.ppm` the framebuffer. No file holds a credential, a host name or
//! an address; the summary holds the certificate fingerprints, which are public values.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use rdpkit::screen::Screen;
use tlskit::tls::ProtocolVersion;

use crate::driver::Outcome;
use crate::png;
use crate::tlschan::alert_text;

/// Which picture of the screen to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenFormat {
    /// No picture.
    None,
    /// `screen.png`.
    Png,
    /// `screen.ppm`.
    Ppm,
    /// Both.
    Both,
}

impl ScreenFormat {
    /// Parses `none`, `png`, `ppm` or `both`.
    ///
    /// # Errors
    /// A message naming the choices.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "none" => Ok(Self::None),
            "png" => Ok(Self::Png),
            "ppm" => Ok(Self::Ppm),
            "both" => Ok(Self::Both),
            _ => Err("--screen takes none, png, ppm or both".into()),
        }
    }
}

/// The screen as RGBA octets with its size, or `None` when no canvas was ever created.
fn pixels(screen: &Screen) -> Option<(usize, usize, Vec<u8>)> {
    let (w, h) = screen.size()?;
    Some((w, h, screen.rgba8888()?))
}

/// The screen as a PNG, or `None` when there is no canvas.
#[must_use]
pub fn screen_png(screen: &Screen) -> Option<Vec<u8>> {
    let (w, h, rgba) = pixels(screen)?;
    png::encode_rgb_from_rgba(w, h, &rgba)
}

/// The screen as a binary PPM, or `None` when there is no canvas.
#[must_use]
pub fn screen_ppm(screen: &Screen) -> Option<Vec<u8>> {
    let (w, h, rgba) = pixels(screen)?;
    png::encode_ppm_from_rgba(w, h, &rgba)
}

fn tls_version_name(v: Option<ProtocolVersion>) -> &'static str {
    match v {
        Some(ProtocolVersion::Tls12) => "TLS 1.2",
        Some(ProtocolVersion::Tls13) => "TLS 1.3",
        None => "none",
    }
}

/// The summary file: facts about the run that hold no credential, address or host name.
#[must_use]
pub fn summary(out: &Outcome) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "final_state: {:?}", out.final_state);
    let _ = writeln!(s, "reached_active: {}", out.reached_active);
    let _ = writeln!(s, "closed_by_peer: {}", out.closed_by_peer);
    let _ = writeln!(s, "license_pdu_seen: {}", out.license_pdu_seen);
    let _ = writeln!(s, "screen_errors: {}", out.screen_errors);
    let _ = writeln!(s, "error: {}", out.error.as_deref().unwrap_or("none"));
    match out.selected_protocol {
        Some(p) => {
            let _ = writeln!(s, "selected_protocol: {p:#x}");
        }
        None => {
            let _ = writeln!(s, "selected_protocol: none");
        }
    }
    match out.tls {
        Some(t) => {
            let _ = writeln!(s, "tls_version: {}", tls_version_name(t.version));
            match t.cipher_suite {
                Some(c) => {
                    let _ = writeln!(s, "tls_cipher_suite: {c:#06x}");
                }
                None => {
                    let _ = writeln!(s, "tls_cipher_suite: none");
                }
            }
        }
        None => {
            let _ = writeln!(s, "tls_version: none");
        }
    }
    for (label, alert) in [
        ("tls_alert_received", out.tls_alerts.received),
        ("tls_alert_sent", out.tls_alerts.sent),
    ] {
        match alert {
            Some(x) => {
                let _ = writeln!(s, "{label}: {}", alert_text(x));
            }
            None => {
                let _ = writeln!(s, "{label}: none");
            }
        }
    }
    let _ = writeln!(s, "certificate_accepted: {}", out.observed.accepted);
    if let Some(why) = out.observed.refusal {
        let _ = writeln!(s, "certificate_refusal: {why}");
    }
    for (i, fp) in out.observed.chain.iter().enumerate() {
        let _ = writeln!(s, "certificate_sha256[{i}]: {fp}");
    }
    match out.credssp_version {
        Some(v) => {
            let _ = writeln!(s, "credssp_version: {v}");
        }
        None => {
            let _ = writeln!(s, "credssp_version: none");
        }
    }
    match out.screen.size() {
        Some((w, h)) => {
            let _ = writeln!(s, "screen: {w}x{h}");
        }
        None => {
            let _ = writeln!(s, "screen: none");
        }
    }
    let _ = writeln!(s, "checkpoint: {}", out.trace.checkpoint());
    for (kind, n) in out.screen.unsupported() {
        let _ = writeln!(s, "unsupported: {kind:?} {n}");
    }
    s
}

/// Whether `dir` or one of its ancestors holds a `.git` entry.
#[must_use]
pub fn inside_git_repo(dir: &Path) -> bool {
    let abs = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    abs.ancestors().any(|a| a.join(".git").exists())
}

/// Write `trace.txt`, `trace.json`, `summary.txt` and, as asked and when there is a canvas, `screen.png` and
/// `screen.ppm` into `dir`, which is created if missing. A file that already exists is an error: two runs never
/// overwrite each other.
///
/// # Errors
/// The I/O error of creating the directory or a file.
pub fn write_outputs(out: &Outcome, dir: &Path, format: ScreenFormat) -> io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    let mut files: Vec<(&str, Vec<u8>)> = vec![
        ("trace.txt", out.trace.render().into_bytes()),
        ("trace.json", out.trace.render_json().into_bytes()),
        ("summary.txt", summary(out).into_bytes()),
    ];
    if matches!(format, ScreenFormat::Png | ScreenFormat::Both) {
        if let Some(bytes) = screen_png(&out.screen) {
            files.push(("screen.png", bytes));
        }
    }
    if matches!(format, ScreenFormat::Ppm | ScreenFormat::Both) {
        if let Some(bytes) = screen_ppm(&out.screen) {
            files.push(("screen.ppm", bytes));
        }
    }
    let mut written = Vec::new();
    for (name, bytes) in files {
        let path = dir.join(name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        f.write_all(&bytes)?;
        written.push(path);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_formats_parse() {
        assert_eq!(ScreenFormat::parse("png"), Ok(ScreenFormat::Png));
        assert_eq!(ScreenFormat::parse("both"), Ok(ScreenFormat::Both));
        assert!(ScreenFormat::parse("gif").is_err());
    }

    #[test]
    fn an_empty_screen_writes_no_picture() {
        let screen = Screen::new();
        assert!(screen_png(&screen).is_none());
        assert!(screen_ppm(&screen).is_none());
    }
}
