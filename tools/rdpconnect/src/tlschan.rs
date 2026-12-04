//! A tlskit client over a byte stream.
//!
//! tlskit is sans-I/O: it takes octets in and queues octets out. [`TlsChannel`] is the loop that moves them
//! between a blocking `std` stream and the engine, and keeps the decrypted application data in a buffer from
//! which the callers (the `CredSSP` step and then the session) take what they need.
//!
//! The stream is expected to have a short read timeout (the tool sets 100 ms) so that the loop can look at its
//! deadline between reads; a timeout is "no data yet", never an error.

use std::io::{self, Read, Write};

use tlskit::auth::Verdict;
use tlskit::tls::{Client, Config, Event, ProtocolVersion, Random};

use crate::trust::PinAuthenticator;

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

/// A TLS client connection over `S`.
pub struct TlsChannel<S: Read + Write> {
    stream: S,
    client: Client<PinAuthenticator>,
    plain: Vec<u8>,
    established: bool,
    ended: bool,
    scratch: Vec<u8>,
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
        rng: Box<dyn Random>,
        auth: PinAuthenticator,
    ) -> Result<Self, String> {
        let client = Client::new(config, rng, auth).map_err(|e| format!("TLS start: {e}"))?;
        let mut me = Self {
            stream,
            client,
            plain: Vec::new(),
            established: false,
            ended: false,
            scratch: vec![0u8; 16 * 1024],
        };
        me.flush_out()?;
        Ok(me)
    }

    fn flush_out(&mut self) -> Result<(), String> {
        let out = self.client.take_output();
        if out.is_empty() {
            return Ok(());
        }
        self.stream
            .write_all(&out)
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("write failed: {}", e.kind()))
    }

    fn drain_events(&mut self) -> Result<(), String> {
        while let Some(ev) = self.client.poll_event() {
            match ev {
                Event::HandshakeComplete => self.established = true,
                Event::ApplicationData(d) => self.plain.extend_from_slice(&d),
                Event::PeerClosed | Event::TruncatedClose => self.ended = true,
                Event::AlertReceived(a) => return Err(format!("the server sent the alert {a:?}")),
                Event::AuthenticationNeeded => {
                    // The authenticator never defers; if the engine asks anyway, refuse rather than wait.
                    let _ = self
                        .client
                        .resolve_authentication(Verdict::Reject(tlskit::Alert::AccessDenied));
                    return Err("the engine asked for a deferred authentication".into());
                }
                Event::AlertSent(_) => {}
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
                self.client.transport_closed();
                self.drain_events()?;
                self.ended = true;
                Ok(Step::Ended)
            }
            Ok(n) => {
                let r = self.client.handle_input(&self.scratch[..n]);
                // A fatal alert queued by the engine goes out before the error is reported.
                let wrote = self.flush_out();
                if let Err(e) = r {
                    return Err(format!("TLS: {e}"));
                }
                wrote?;
                self.drain_events()?;
                Ok(if self.ended {
                    Step::Ended
                } else {
                    Step::Progress
                })
            }
            Err(e) if is_timeout(&e) => Ok(Step::Idle),
            Err(e) => Err(format!("read failed: {}", e.kind())),
        }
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
    fn timeouts_are_not_errors() {
        assert!(is_timeout(&io::Error::from(io::ErrorKind::WouldBlock)));
        assert!(is_timeout(&io::Error::from(io::ErrorKind::TimedOut)));
        assert!(!is_timeout(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
    }
}
