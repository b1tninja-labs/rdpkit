//! A tlskit client over a byte stream.
//!
//! tlskit is sans-I/O: it takes octets in and queues octets out. [`TlsChannel`] is the loop that moves them
//! between a blocking `std` stream and the engine, and keeps the decrypted application data in a buffer from
//! which the callers (the `CredSSP` step and then the session) take what they need.
//!
//! The stream is expected to have a short read timeout (the tool sets 100 ms) so that the loop can look at its
//! deadline between reads; a timeout is "no data yet", never an error.

use std::io::{self, Read, Write};

use tlskit::Alert;
use tlskit::Error as TlsError;
use tlskit::auth::Verdict;
use tlskit::tls::{Client, Config, Event, ProtocolVersion, Random};

use crate::trust::PinAuthenticator;
use crate::wiretrace::WireLog;

/// What one read of the stream produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Octets arrived and were processed.
    Progress,
    /// The read timed out: nothing arrived.
    Idle,
    /// The peer ended the connection (with or without a `close_notify`).
    Ended,
}

/// The negotiated parameters, for the summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsInfo {
    /// The version, once chosen.
    pub version: Option<ProtocolVersion>,
    /// The cipher suite code point, once chosen.
    pub cipher_suite: Option<u16>,
}

/// The alerts that crossed the connection, typed. tlskit reports a received alert as an event (and as the error of
/// `handle_input`, which is also what a locally detected fault looks like, so the event is what tells them apart).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsAlerts {
    /// The fatal alert the server sent, if any.
    pub received: Option<Alert>,
    /// The alert this client sent, if any (a refused certificate, a protocol fault).
    pub sent: Option<Alert>,
}

/// `BadCertificate (42)`: the typed name and the wire code, for output that must not guess.
#[must_use]
pub fn alert_text(a: Alert) -> String {
    format!("{a:?} ({})", a.to_u8())
}

/// A TLS client connection over `S`.
pub struct TlsChannel<S: Read + Write> {
    stream: S,
    client: Client<PinAuthenticator>,
    plain: Vec<u8>,
    established: bool,
    ended: bool,
    /// The peer's `close_notify` arrived.
    notified: bool,
    scratch: Vec<u8>,
    alerts: TlsAlerts,
    wire: Option<WireLog>,
}

/// The kind of a socket error and, when the system gave one, its code: several Windows codes share the kind
/// "uncategorized error", which on its own says nothing.
fn io_text(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(code) => format!("{} (os error {code})", e.kind()),
        None => e.kind().to_string(),
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

impl<S: Read + Write> TlsChannel<S> {
    /// Starts the handshake: the `ClientHello` is written to `stream` before this returns.
    ///
    /// # Errors
    /// A description (no certificate content, no secret) when the engine refuses its configuration or the write
    /// fails.
    pub fn start(
        stream: S,
        config: Config,
        rng: Box<dyn Random + Send>,
        auth: PinAuthenticator,
    ) -> Result<Self, String> {
        let client = Client::new_at(config, rng, auth, 0).map_err(|e| format!("TLS start: {e}"))?;
        let mut me = Self {
            stream,
            client,
            plain: Vec::new(),
            established: false,
            ended: false,
            notified: false,
            scratch: vec![0u8; 16 * 1024],
            alerts: TlsAlerts::default(),
            wire: None,
        };
        me.flush_out()?;
        Ok(me)
    }

    fn flush_out(&mut self) -> Result<(), String> {
        let out = self.client.take_output();
        if out.is_empty() {
            return Ok(());
        }
        if let Some(w) = self.wire.as_mut() {
            w.bytes(false, &out);
        }
        self.stream
            .write_all(&out)
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("write failed: {}", io_text(&e)))
    }

    #[allow(clippy::match_wildcard_for_single_variants)] // the wildcard arm is for a newer `tlskit`'s variants
    fn drain_events(&mut self) -> Result<(), String> {
        while let Some(ev) = self.client.poll_event() {
            match ev {
                Event::HandshakeComplete => self.established = true,
                Event::ApplicationData(d) => self.plain.extend_from_slice(&d),
                Event::PeerClosed => (self.ended, self.notified) = (true, true),
                Event::TruncatedClose => self.ended = true,
                // This tool never allows TLS 1.0 or 1.1 (RFC 8996), so the engine does not report it; refuse if it does.
                Event::LegacyProtocol(_) => {
                    return Err(
                        "the server negotiated a TLS version the tool does not allow".into(),
                    );
                }
                Event::AlertReceived(a) => {
                    self.alerts.received = Some(a);
                    if let Some(w) = self.wire.as_mut() {
                        w.note(&format!("<- TLS alert event {}", alert_text(a)));
                    }
                    return Err(format!("the server sent the TLS alert {}", alert_text(a)));
                }
                Event::AuthenticationNeeded => {
                    // The authenticator never defers; if the engine asks anyway, refuse rather than wait.
                    let _ = self
                        .client
                        .resolve_authentication(Verdict::Reject(tlskit::Alert::AccessDenied));
                    return Err("the engine asked for a deferred authentication".into());
                }
                Event::AlertSent(a) => self.alerts.sent = Some(a),
                // Never requested by this tool (`request_certificate_status` is not set), so never reported.
                Event::CertificateStatus { .. } => {}
                // A newer `tlskit` may report more; what this tool does not know ends the connection.
                _ => return Err("the TLS engine reported an event this tool does not know".into()),
            }
        }
        Ok(())
    }

    /// Reads the stream once and feeds the engine.
    ///
    /// # Errors
    /// A description of a protocol failure (the alert, if any, was written first), a received fatal alert or a
    /// socket error.
    pub fn step(&mut self) -> Result<Step, String> {
        self.flush_out()?;
        match self.stream.read(&mut self.scratch) {
            Ok(0) => {
                if let Some(w) = self.wire.as_mut() {
                    w.note("<- socket closed by the peer");
                }
                self.client.transport_closed();
                self.drain_events()?;
                self.ended = true;
                Ok(Step::Ended)
            }
            Ok(n) => {
                if let Some(w) = self.wire.as_mut() {
                    w.bytes(true, &self.scratch[..n]);
                }
                let r = self.client.handle_input(&self.scratch[..n]);
                // A fatal alert queued by the engine goes out before the error is reported.
                let wrote = self.flush_out();
                if let Err(e) = r {
                    return Err(self.protocol_failure(e));
                }
                self.drain_events()?;
                // Where the input ended the connection, what failed to go out was the answer to the server's
                // `close_notify` (TLS 1.2 queues one at once): what the server sent counts, not the answer.
                if !self.ended {
                    wrote?;
                }
                Ok(if self.ended {
                    Step::Ended
                } else {
                    Step::Progress
                })
            }
            Err(e) if is_timeout(&e) => Ok(Step::Idle),
            Err(e) => Err(format!("read failed: {}", io_text(&e))),
        }
    }

    /// The message for a `handle_input` failure. The events queued with it say whether the server sent the alert or
    /// this side did; `Error::Alert` alone cannot (it also carries the alert the engine must send).
    fn protocol_failure(&mut self, e: TlsError) -> String {
        // The only error the loop can return is the received-alert report, which the field below already holds.
        let _ = self.drain_events();
        if let Some(a) = self.alerts.received {
            return format!("the server sent the TLS alert {}", alert_text(a));
        }
        match self.alerts.sent {
            Some(a) => format!("TLS: {e}; this side sent the alert {}", alert_text(a)),
            None => format!("TLS: {e}"),
        }
    }

    /// Starts recording the redacted wire trace (`--wire-trace`); see [`crate::wiretrace`].
    pub fn enable_wire_log(&mut self) {
        self.wire.get_or_insert_with(WireLog::new);
    }

    /// Whether the wire trace is being recorded.
    #[must_use]
    pub fn wire_log_enabled(&self) -> bool {
        self.wire.is_some()
    }

    /// Adds a `TSRequest` skeleton to the wire trace, if one is being recorded.
    pub fn wire_ts_request(&mut self, sent: bool, der: &[u8]) {
        if let Some(w) = self.wire.as_mut() {
            w.ts_request(sent, der);
        }
    }

    /// Adds a line to the wire trace, if one is being recorded.
    pub fn wire_note(&mut self, text: &str) {
        if let Some(w) = self.wire.as_mut() {
            w.note(text);
        }
    }

    /// The wire trace lines so far (empty when it is off).
    #[must_use]
    pub fn wire_lines(&self) -> Vec<String> {
        self.wire
            .as_ref()
            .map_or_else(Vec::new, |w| w.lines().to_vec())
    }

    /// The alerts seen so far.
    #[must_use]
    pub fn alerts(&self) -> TlsAlerts {
        self.alerts
    }

    /// The server's certificate chain as tlskit's engine holds it (DER, leaf first); empty until the server's
    /// `Certificate` was accepted, and, after a refused handshake, possibly cleared by the engine (tlskit clears it
    /// in TLS 1.3), which is why the authenticator still records what it judged.
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        self.client.peer_certificates()
    }

    /// Whether the handshake is complete.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.established
    }

    /// Whether the connection has ended.
    #[must_use]
    pub fn has_ended(&self) -> bool {
        self.ended
    }

    /// The decrypted octets received and not yet taken.
    #[must_use]
    pub fn plain(&self) -> &[u8] {
        &self.plain
    }

    /// Whether the peer closed TLS in order (`close_notify`): a choice of the server's, not a lost link.
    #[must_use]
    pub fn peer_said_goodbye(&self) -> bool {
        self.notified
    }

    /// Takes the first `n` decrypted octets.
    pub fn consume(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.plain.len());
        self.plain.drain(..n).collect()
    }

    /// Takes every decrypted octet received so far.
    pub fn take_plain(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.plain)
    }

    /// Sends `data` as application data, in one write (one record when it fits).
    ///
    /// # Errors
    /// A description when the handshake is not complete, the connection is over or the socket fails.
    pub fn send(&mut self, data: &[u8]) -> Result<(), String> {
        self.client
            .send_application_data(data)
            .map_err(|e| format!("TLS send: {e}"))?;
        self.flush_out()
    }

    /// Sends `close_notify`, best effort.
    pub fn close(&mut self) {
        if self.client.close().is_ok() {
            let _ = self.flush_out();
        }
    }

    /// The version and suite.
    #[must_use]
    pub fn info(&self) -> TlsInfo {
        TlsInfo {
            version: self.client.version(),
            cipher_suite: self.client.cipher_suite(),
        }
    }

    /// Runs the handshake to completion, or until `expired` says the time is up.
    ///
    /// # Errors
    /// Whatever [`TlsChannel::step`] reports; a description when the peer ends first or time runs out.
    pub fn establish(&mut self, expired: &mut dyn FnMut() -> bool) -> Result<(), String> {
        while !self.established {
            if expired() {
                return Err("timed out in the TLS handshake".into());
            }
            if self.step()? == Step::Ended && !self.established {
                return Err("the server ended the connection during the TLS handshake".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_are_named_with_their_wire_code() {
        assert_eq!(alert_text(Alert::BadCertificate), "BadCertificate (42)");
        assert_eq!(alert_text(Alert::Unknown(21)), "Unknown(21) (21)");
    }

    #[test]
    fn a_socket_error_keeps_the_systems_code() {
        let text = io_text(&io::Error::from_raw_os_error(997));
        assert!(text.ends_with("(os error 997)"), "{text}");
        let text = io_text(&io::Error::from(io::ErrorKind::UnexpectedEof));
        assert_eq!(text, io::ErrorKind::UnexpectedEof.to_string());
    }

    #[test]
    fn timeouts_are_not_errors() {
        assert!(is_timeout(&io::Error::from(io::ErrorKind::WouldBlock)));
        assert!(is_timeout(&io::Error::from(io::ErrorKind::TimedOut)));
        assert!(!is_timeout(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
    }
}
