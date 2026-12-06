//! The TLS upgrade: tlskit's server roles over a `TcpStream`, TLS 1.3 or TLS 1.2 by what the client offers.
//!
//! tlskit's server roles are two types (`tls13_server::Server`, `tls12_server::Server`) which its documentation calls
//! test peers, "not hardened for internet exposure". The choice between them is made here by reading the
//! `supported_versions` extension of the `ClientHello` (the same way tlskit's own `listen` command does); [`Engine`]
//! gives the pair one face for `tlskit-io`'s blocking driver. The signing key is the identity's: RSA (PSS for TLS 1.3,
//! PKCS#1 v1.5 for TLS 1.2) or ECDSA.
//!
//! Nothing secret reaches an error string: errors are static text and tlskit's own error text, which carries no input.

use std::io::Read;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use tlskit::auth::SignatureScheme;
use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer, RsaPssSigner};
use tlskit::tls::{Event, RandomFailure};
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as Config12};
use tlskit::tls13_server::{
    Server as Server13, ServerConfig as Config13, ServerInputs, Signer as Signer13,
};
use tlskit::wire::Reader;
use tlskit_io::DriveError;
use tlskit_io::clock::MonotonicClock;
use tlskit_io::engine::StreamEngine;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;
use tlskit_pki::key::PrivateKey;

use crate::cert::Identity;

/// `supported_versions` (RFC 9846 4.2.1).
const SUPPORTED_VERSIONS: u16 = 43;
/// The most `ClientHello` octets read before giving up.
const MAX_HELLO: usize = 70_000;

/// Which TLS versions the server speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    /// Serve TLS 1.2 to a client that does not offer 1.3.
    pub tls12: bool,
    /// Serve TLS 1.3 to a client that offers it.
    pub tls13: bool,
}

impl Default for Versions {
    fn default() -> Self {
        Self {
            tls12: true,
            tls13: true,
        }
    }
}

/// What a connection needs besides the stream.
pub struct TlsSetup<'a> {
    /// The certificate chain and key.
    pub identity: &'a Identity,
    /// The versions to serve.
    pub versions: Versions,
}

/// The TLS 1.3 signing key of the identity: RSA-PSS or ECDSA.
pub enum Signer13Any {
    /// RSA-PSS.
    Pss(RsaPssSigner),
    /// ECDSA.
    Ec(EcdsaSigner),
}

impl Signer13 for Signer13Any {
    fn scheme(&self) -> SignatureScheme {
        match self {
            Self::Pss(s) => Signer13::scheme(s),
            Self::Ec(s) => Signer13::scheme(s),
        }
    }
    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        match self {
            Self::Pss(s) => Signer13::sign(s, content),
            Self::Ec(s) => Signer13::sign(s, content),
        }
    }
}

/// One of the two server engines.
pub enum Engine {
    /// TLS 1.3.
    V13(Box<Server13<Signer13Any>>),
    /// TLS 1.2, with the handle that says whether the random source ever failed.
    V12(Box<Server12>, RandomFailure),
}

impl Engine {
    /// The version in use, for the log.
    #[must_use]
    pub fn version_name(&self) -> &'static str {
        match self {
            Self::V13(_) => "TLS 1.3",
            Self::V12(..) => "TLS 1.2",
        }
    }
}

impl StreamEngine for Engine {
    fn handle_input(&mut self, data: &[u8], now_ms: u64) -> tlskit::Result<()> {
        match self {
            Self::V13(s) => StreamEngine::handle_input(&mut **s, data, now_ms),
            Self::V12(s, failure) => {
                let r = StreamEngine::handle_input(&mut **s, data, now_ms);
                // tlskit documents that a failed draw makes the TLS 1.2 engine hand out zeroes from then on:
                // the connection must end, whatever `r` says.
                if failure.has_failed() {
                    return Err(tlskit::Error::Invalid("the random source failed"));
                }
                r
            }
        }
    }
    fn take_output(&mut self) -> Vec<u8> {
        match self {
            Self::V13(s) => StreamEngine::take_output(&mut **s),
            Self::V12(s, _) => StreamEngine::take_output(&mut **s),
        }
    }
    fn poll_event(&mut self) -> Option<Event> {
        match self {
            Self::V13(s) => StreamEngine::poll_event(&mut **s),
            Self::V12(s, _) => StreamEngine::poll_event(&mut **s),
        }
    }
    fn send_application_data(&mut self, data: &[u8]) -> tlskit::Result<()> {
        match self {
            Self::V13(s) => StreamEngine::send_application_data(&mut **s, data),
            Self::V12(s, _) => StreamEngine::send_application_data(&mut **s, data),
        }
    }
    fn close(&mut self) -> tlskit::Result<()> {
        match self {
            Self::V13(s) => StreamEngine::close(&mut **s),
            Self::V12(s, _) => StreamEngine::close(&mut **s),
        }
    }
    fn is_established(&self) -> bool {
        match self {
            Self::V13(s) => StreamEngine::is_established(&**s),
            Self::V12(s, _) => StreamEngine::is_established(&**s),
        }
    }
}

/// What the first octets of the stream say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peek {
    /// More octets are needed.
    NeedMore,
    /// A `ClientHello` that offers TLS 1.3.
    Tls13,
    /// A `ClientHello` that does not.
    Tls12,
    /// Not a `ClientHello`, or one that does not parse.
    NotHello,
}

fn offers_tls13(body: &[u8]) -> Option<bool> {
    let mut r = Reader::new(body);
    r.u16().ok()?;
    r.take(32).ok()?;
    r.vec8().ok()?;
    r.vec16().ok()?;
    r.vec8().ok()?;
    if r.is_empty() {
        return Some(false);
    }
    let mut list = r.vec16().ok()?;
    while !list.is_empty() {
        let t = list.u16().ok()?;
        let mut data = list.vec16().ok()?;
        if t == SUPPORTED_VERSIONS {
            let mut versions = data.vec8().ok()?;
            while !versions.is_empty() {
                if versions.u16().ok()? == 0x0304 {
                    return Some(true);
                }
            }
            return Some(false);
        }
    }
    Some(false)
}

/// Reads the first handshake message of a TLS stream (it may span records) and says whether it is a `ClientHello` that
/// offers TLS 1.3.
#[must_use]
pub fn peek_client_hello(stream: &[u8]) -> Peek {
    let mut pos = 0;
    let mut hs: Vec<u8> = Vec::new();
    loop {
        let rest = &stream[pos..];
        let Some(h) = rest.get(..5) else {
            return Peek::NeedMore;
        };
        let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
        if h[0] != 22 || h[1] != 3 || len > 16384 + 256 {
            return Peek::NotHello;
        }
        if rest.len() < 5 + len {
            return Peek::NeedMore;
        }
        hs.extend_from_slice(&rest[5..5 + len]);
        pos += 5 + len;
        if hs.len() >= 4 {
            if hs[0] != 1 {
                return Peek::NotHello;
            }
            let need =
                4 + ((usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]));
            if need > 1 << 16 {
                return Peek::NotHello;
            }
            if hs.len() >= need {
                return match offers_tls13(&hs[4..need]) {
                    Some(true) => Peek::Tls13,
                    Some(false) => Peek::Tls12,
                    None => Peek::NotHello,
                };
            }
        }
    }
}

fn build13(identity: &Identity) -> Result<Server13<Signer13Any>, String> {
    let signer = match identity.private_key()? {
        PrivateKey::Rsa(k) => Signer13Any::Pss(RsaPssSigner::new(k, random::boxed())),
        PrivateKey::P256(k) => Signer13Any::Ec(EcdsaSigner::p256(k)),
        PrivateKey::P384(k) => Signer13Any::Ec(EcdsaSigner::p384(k)),
        // A newer `tlskit-pki` knows key types this lab server has no signer for.
        #[allow(unreachable_patterns)]
        _ => return Err("the private key type is not supported".into()),
    };
    let cfg = Config13 {
        certificate_chain: identity.chain().to_vec(),
        ..Config13::default()
    };
    let inputs: ServerInputs = random::server_inputs(&cfg.groups)
        .map_err(|e| format!("drawing the TLS secrets: {e:?}"))?;
    Server13::new(cfg, inputs, signer).map_err(|e| format!("TLS 1.3 server: {e:?}"))
}

fn build12(identity: &Identity, tls13_capable: bool) -> Result<(Server12, RandomFailure), String> {
    let signer: Box<dyn tlskit::tls12_server::Signer + Send> = match identity.private_key()? {
        PrivateKey::Rsa(k) => Box::new(RsaPkcs1Signer::new(k)),
        PrivateKey::P256(k) => Box::new(EcdsaSigner::p256(k)),
        PrivateKey::P384(k) => Box::new(EcdsaSigner::p384(k)),
        #[allow(unreachable_patterns)]
        _ => return Err("the private key type is not supported".into()),
    };
    let mut cfg = Config12::new(vec![Credential::ecdhe(identity.chain().to_vec(), signer)]);
    cfg.tls13_capable = tls13_capable;
    let (rng, failure) = random::fail_closed();
    let server = Server12::new(cfg, Box::new(rng)).map_err(|e| format!("TLS 1.2 server: {e:?}"))?;
    Ok((server, failure))
}

/// The client offered no version this server serves: a fatal `protocol_version` alert in a plaintext record.
fn protocol_version_alert() -> [u8; 7] {
    [21, 3, 3, 0, 2, 2, tlskit::Alert::ProtocolVersion.to_u8()]
}

/// Reads the `ClientHello`, picks the engine, runs the handshake to completion and returns the driver.
///
/// `first` holds octets already read from the stream that belong to TLS (normally none: the client waits for the
/// Connection Confirm).
///
/// # Errors
/// A description when the client is not speaking TLS, offers no version served, the handshake fails or `timeout` runs
/// out. When the engine refuses the hello, the alert it queued is written before this returns.
pub fn accept(
    mut stream: TcpStream,
    first: &[u8],
    setup: &TlsSetup<'_>,
    timeout: Duration,
) -> Result<TcpDriver<Engine>, String> {
    let deadline = Instant::now() + timeout;
    let mut hello = first.to_vec();
    let mut chunk = [0u8; 4096];
    let which = loop {
        match peek_client_hello(&hello) {
            Peek::NeedMore => {}
            p => break p,
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out waiting for the TLS ClientHello".into());
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| format!("socket: {}", e.kind()))?;
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("reading the ClientHello: {}", e.kind()))?;
        if n == 0 {
            return Err("the client closed before a TLS ClientHello".into());
        }
        hello.extend_from_slice(&chunk[..n]);
        if hello.len() > MAX_HELLO {
            return Err("the ClientHello is too large".into());
        }
    };
    let v = setup.versions;
    let use13 = match which {
        Peek::Tls13 if v.tls13 => true,
        Peek::Tls13 | Peek::Tls12 if v.tls12 => false,
        Peek::NotHello => return Err("the first TLS message is not a ClientHello".into()),
        _ => {
            use std::io::Write;
            let _ = stream.write_all(&protocol_version_alert());
            return Err("the client offers no TLS version this server serves".into());
        }
    };
    let mut engine = if use13 {
        Engine::V13(Box::new(build13(setup.identity)?))
    } else {
        let (s, failure) = build12(setup.identity, v.tls13)?;
        Engine::V12(Box::new(s), failure)
    };
    let clock = MonotonicClock::new();
    let early = engine.handle_input(&hello, clock.now_ms());
    let mut driver =
        TcpDriver::new(engine, stream, clock).map_err(|e| format!("socket: {}", e.kind()))?;
    if let Err(e) = early {
        // The alert the engine queued is written by the next driver call.
        let _ = driver.next_event(Duration::from_millis(1));
        return Err(format!("the TLS handshake was refused: {e:?}"));
    }
    let left = deadline.saturating_duration_since(Instant::now());
    driver.handshake(left).map_err(|e| match e {
        DriveError::Io(io) => format!("the TLS handshake failed: socket error {}", io.kind()),
        other => format!("the TLS handshake failed: {other}"),
    })?;
    Ok(driver)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal `ClientHello` record with the given extensions block.
    fn hello_record(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.push(0); // session id
        body.extend([0, 2, 0x13, 0x01]); // one suite
        body.extend([1, 0]); // null compression
        body.extend(u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend(extensions);
        let mut hs = vec![1, 0];
        hs.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        hs.extend(body);
        let mut rec = vec![22, 3, 1];
        rec.extend(u16::try_from(hs.len()).unwrap().to_be_bytes());
        rec.extend(hs);
        rec
    }

    fn supported_versions(list: &[u16]) -> Vec<u8> {
        let mut data = vec![u8::try_from(list.len() * 2).unwrap()];
        for v in list {
            data.extend(v.to_be_bytes());
        }
        let mut ext = vec![0, 43];
        ext.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        ext.extend(data);
        ext
    }

    #[test]
    fn the_choice_follows_supported_versions() {
        assert_eq!(
            peek_client_hello(&hello_record(&supported_versions(&[0x0304, 0x0303]))),
            Peek::Tls13
        );
        assert_eq!(
            peek_client_hello(&hello_record(&supported_versions(&[0x0303]))),
            Peek::Tls12
        );
        assert_eq!(peek_client_hello(&hello_record(&[])), Peek::Tls12);
    }

    #[test]
    fn a_partial_hello_needs_more_and_garbage_is_refused() {
        let rec = hello_record(&supported_versions(&[0x0304]));
        for n in 0..rec.len() {
            assert_eq!(peek_client_hello(&rec[..n]), Peek::NeedMore, "{n} octets");
        }
        assert_eq!(peek_client_hello(b"GET / HTTP/1.1\r\n"), Peek::NotHello);
        let mut not_hello = rec.clone();
        not_hello[5] = 2;
        assert_eq!(peek_client_hello(&not_hello), Peek::NotHello);
    }
}
