//! A line log on standard error, with an optional capture for tests.
//!
//! The server logs events and counts, never payloads: no credential, no key or clipboard octet, no typed character and no
//! pixel reaches a line. The capture exists so a test can search everything that was logged for a secret.

use std::sync::Mutex;

/// Where log lines go.
#[derive(Debug, Default)]
pub struct Log {
    quiet: bool,
    capture: Option<Mutex<Vec<String>>>,
}

impl Log {
    /// Lines to standard error.
    #[must_use]
    pub fn stderr() -> Self {
        Self::default()
    }

    /// Lines to standard error unless `quiet`.
    #[must_use]
    pub fn new(quiet: bool) -> Self {
        Self {
            quiet,
            capture: None,
        }
    }

    /// Lines kept in memory and not printed (tests).
    #[must_use]
    pub fn capturing() -> Self {
        Self {
            quiet: true,
            capture: Some(Mutex::new(Vec::new())),
        }
    }

    /// Writes one line.
    pub fn line(&self, text: &str) {
        if !self.quiet {
            eprintln!("rdpserve: {text}");
        }
        if let Some(c) = &self.capture {
            if let Ok(mut v) = c.lock() {
                v.push(text.to_string());
            }
        }
    }

    /// Everything captured so far.
    #[must_use]
    pub fn captured(&self) -> Vec<String> {
        self.capture
            .as_ref()
            .and_then(|c| c.lock().ok().map(|v| v.clone()))
            .unwrap_or_default()
    }
}
