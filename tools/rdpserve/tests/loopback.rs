//! The server against `rdpconnect`'s client driver, in one process, over a real TCP socket: TLS 1.3 and TLS 1.2, `CredSSP`
//! with NTLM, and a frame the client rendered compared with the pattern.
//!
//! What this proves: the two tools in this repository agree with each other and with tlskit's and rdpkit's own server and
//! client code, and the refusals hold (an unknown user, a wrong password, a client that skips `CredSSP`, a client that
//! does not trust the certificate). What it does not prove: anything about a Windows client. Every layer has this
//! portfolio on both ends, so a shared misreading would pass. See `docs/unverified.md`.

#![allow(
    clippy::too_many_lines,
    clippy::clone_on_copy,
    clippy::semicolon_if_nothing_returned
)]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rdpconnect::trust::Fingerprint;
use rdpconnect::{
    Credentials, Entropy, Options, Outcome, SharedRng, TrustPolicy, monotonic_ms, run,
};
use rdpserve::cert::{self, GenerateParams};
use rdpserve::{Account, Log, Report, Security, ServeOptions, pattern, serve_connection};
use tlskit::tls::ProtocolVersion;
use tlskit_io::random::OsRandom;

const USER: &str = "lab-user-xyz";
const DOMAIN: &str = "LABDOM";
const PASSWORD: &str = "rdpserve-test-password-not-real";
const W: u16 = 192;
const H: u16 = 128;

struct Served {
    addr: SocketAddr,
    fingerprint: Fingerprint,
    handle: JoinHandle<(Report, Vec<String>)>,
}

impl Served {
    fn finish(self) -> (Report, Vec<String>) {
        self.handle.join().expect("the server thread did not panic")
    }
}

/// `tweak` adjusts the options after the defaults of these tests (small desktop, three fast frames).
fn serve_with(
    account: Option<Account>,
    versions: rdpserve::tlsserver::Versions,
    tweak: impl FnOnce(&mut ServeOptions) + Send + 'static,
) -> Served {
    let generated = cert::generate(
        &GenerateParams::now("rdpserve loopback", vec![]),
        &mut OsRandom,
    )
    .unwrap();
    let fingerprint = Fingerprint(generated.identity.fingerprint());
    let mut opts = ServeOptions::new(Security::Tls {
        identity: generated.identity,
        versions,
        account,
    });
    opts.width = W;
    opts.height = H;
    opts.fps = 30;
    opts.frames = 3;
    opts.connect_timeout = Duration::from_secs(40);
    tweak(&mut opts);
    spawn(opts, fingerprint)
}

fn spawn(opts: ServeOptions, fingerprint: Fingerprint) -> Served {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let log = Log::capturing();
        let report = serve_connection(stream, &opts, &log);
        (report, log.captured())
    });
    Served {
        addr,
        fingerprint,
        handle,
    }
}

fn account() -> Account {
    Account::new(USER, DOMAIN, PASSWORD)
}

fn client(addr: SocketAddr, tweak: impl FnOnce(&mut Options)) -> Outcome {
    let mut opts = Options::new(Credentials::new(DOMAIN, USER, PASSWORD));
    opts.hold = Duration::from_secs(8);
    opts.connect_timeout = Duration::from_secs(40);
    tweak(&mut opts);
    let rng = SharedRng::new(Entropy::os());
    let stream = TcpStream::connect(addr).unwrap();
    let mut now = monotonic_ms();
    run(stream, &opts, &rng, &mut now)
}

fn pinned(fp: &Fingerprint) -> TrustPolicy {
    TrustPolicy::Pin(vec![fp.clone()])
}

fn assert_shows_frame(out: &Outcome, frame: u32) {
    assert_eq!(out.screen.size(), Some((usize::from(W), usize::from(H))));
    let got = out.screen.bgra().expect("a picture");
    let want = pattern::render(W, H, frame);
    if got != &want[..] {
        let first = got.iter().zip(&want).position(|(a, b)| a != b).unwrap();
        panic!(
            "frame {frame} differs from the pattern, first at octet {first} (pixel {})",
            first / 4
        );
    }
}

/// Nothing the server logged holds the account or the password.
fn assert_log_clean(log: &[String]) {
    for line in log {
        for secret in [PASSWORD, USER, "LABDOM"] {
            assert!(!line.contains(secret), "a log line holds a secret: {line}");
        }
    }
}

#[test]
fn tls13_credssp_and_a_rendered_frame_matching_the_pattern() {
    let s = serve_with(
        Some(account()),
        rdpserve::tlsserver::Versions::default(),
        |_| {},
    );
    let fp = s.fingerprint.clone();
    let out = client(s.addr, |o| o.trust = pinned(&fp));
    let (report, log) = s.finish();
    assert_eq!(out.error, None, "client: {:?}", out.error);
    assert!(out.reached_active);
    assert_eq!(out.tls.unwrap().version, Some(ProtocolVersion::Tls13));
    assert_eq!(out.credssp_version, Some(6));
    assert_shows_frame(&out, 2);
    assert_eq!(report.error, None);
    assert_eq!(report.tls_version, Some("TLS 1.3"));
    assert!(report.credssp_complete && report.client_info && report.active);
    assert_eq!(report.frames, 3);
    assert!(
        report.bitmap_updates >= 3,
        "bitmap updates: {}",
        report.bitmap_updates
    );
    assert_eq!(report.egfx_frames, 0, "this client has no drdynvc channel");
    assert_log_clean(&log);
}

#[test]
fn tls12_credssp_and_a_rendered_frame_matching_the_pattern() {
    let versions = rdpserve::tlsserver::Versions {
        tls12: true,
        tls13: false,
    };
    let s = serve_with(Some(account()), versions, |_| {});
    let fp = s.fingerprint.clone();
    let out = client(s.addr, |o| o.trust = pinned(&fp));
    let (report, log) = s.finish();
    assert_eq!(out.error, None, "client: {:?}", out.error);
    assert_eq!(out.tls.unwrap().version, Some(ProtocolVersion::Tls12));
    assert_shows_frame(&out, 2);
    assert_eq!(report.tls_version, Some("TLS 1.2"));
    assert!(report.credssp_complete);
    assert_log_clean(&log);
}

#[test]
fn sixteen_bit_frames_are_rgb565_of_the_pattern() {
    let s = serve_with(
        Some(account()),
        rdpserve::tlsserver::Versions::default(),
        |o| o.depth = 16,
    );
    let fp = s.fingerprint.clone();
    let out = client(s.addr, |o| o.trust = pinned(&fp));
    let (report, _) = s.finish();
    assert_eq!(out.error, None);
    let got = out.screen.bgra().unwrap();
    let want = pattern::render(W, H, 2);
    // The client expands 5 and 6 bits to 8; compare the bits the wire kept.
    for (g, w) in got.chunks_exact(4).zip(want.chunks_exact(4)) {
        assert_eq!(
            [g[0] >> 3, g[1] >> 2, g[2] >> 3],
            [w[0] >> 3, w[1] >> 2, w[2] >> 3]
        );
    }
    assert_eq!(report.frames, 3);
}

#[test]
fn a_wrong_password_is_refused_and_no_desktop_is_sent() {
    let s = serve_with(
        Some(account()),
        rdpserve::tlsserver::Versions::default(),
        |_| {},
    );
    let fp = s.fingerprint.clone();
    let out = client(s.addr, |o| {
        o.trust = pinned(&fp);
        o.credentials = Credentials::new(DOMAIN, USER, "not-the-password-at-all");
    });
    let (report, log) = s.finish();
    assert!(out.error.is_some(), "the client must not get in");
    assert!(!out.reached_active);
    assert!(!report.credssp_complete && !report.active);
    assert_eq!(report.frames, 0);
    assert!(
        report.error.as_deref().unwrap().contains("CredSSP"),
        "{:?}",
        report.error
    );
    assert_log_clean(&log);
    assert!(!log.iter().any(|l| l.contains("not-the-password")));
}

#[test]
fn an_unknown_user_is_refused_and_a_wrong_domain_too() {
    for (user, domain) in [("somebody-else", DOMAIN), (USER, "OTHERDOM")] {
        let s = serve_with(
            Some(account()),
            rdpserve::tlsserver::Versions::default(),
            |_| {},
        );
        let fp = s.fingerprint.clone();
        let out = client(s.addr, |o| {
            o.trust = pinned(&fp);
            o.credentials = Credentials::new(domain, user, PASSWORD);
        });
        let (report, _) = s.finish();
        assert!(
            out.error.is_some() && !out.reached_active,
            "{user}/{domain}"
        );
        assert!(
            !report.credssp_complete && !report.active && report.frames == 0,
            "{user}/{domain}"
        );
    }
}

#[test]
fn a_client_that_asks_for_tls_only_is_refused_when_an_account_is_configured() {
    let s = serve_with(
        Some(account()),
        rdpserve::tlsserver::Versions::default(),
        |_| {},
    );
    let fp = s.fingerprint.clone();
    let out = client(s.addr, |o| {
        o.trust = pinned(&fp);
        o.protocols = rdpconnect::driver::PROTOCOL_SSL;
    });
    let (report, _) = s.finish();
    assert!(out.error.is_some() && !out.reached_active);
    assert_eq!(
        report.tls_version, None,
        "no TLS handshake for a client the server will not serve"
    );
    assert!(!report.active && report.frames == 0);
    assert!(
        report
            .error
            .as_deref()
            .unwrap()
            .contains("negotiation failed"),
        "{:?}",
        report.error
    );
}

#[test]
fn a_client_that_does_not_trust_the_certificate_never_reaches_credssp() {
    let s = serve_with(
        Some(account()),
        rdpserve::tlsserver::Versions::default(),
        |_| {},
    );
    // The default policy refuses every certificate.
    let out = client(s.addr, |_| {});
    let (report, _) = s.finish();
    assert!(out.error.is_some() && !out.reached_active);
    assert!(
        out.observed.leaf().is_some(),
        "the client saw the certificate"
    );
    assert!(!report.credssp_complete && !report.active);
    assert_eq!(report.frames, 0);
}

#[test]
fn a_pin_for_another_certificate_is_refused() {
    let s = serve_with(
        Some(account()),
        rdpserve::tlsserver::Versions::default(),
        |_| {},
    );
    let out = client(s.addr, |o| {
        o.trust = TrustPolicy::Pin(vec![Fingerprint([7; 32])])
    });
    let (report, _) = s.finish();
    assert!(out.error.is_some() && !out.reached_active);
    assert!(!report.credssp_complete && !report.active);
}

#[test]
fn unauthenticated_tls_serves_the_desktop_without_credssp_when_opted_in() {
    let s = serve_with(None, rdpserve::tlsserver::Versions::default(), |_| {});
    let fp = s.fingerprint.clone();
    let out = client(s.addr, |o| {
        o.trust = pinned(&fp);
        o.protocols = rdpconnect::driver::PROTOCOL_SSL;
    });
    let (report, _) = s.finish();
    assert_eq!(out.error, None, "client: {:?}", out.error);
    assert_shows_frame(&out, 2);
    assert!(report.active && !report.credssp_complete);
    assert_eq!(report.selected_protocol, Some(1));
}

#[test]
fn a_server_limited_to_tls12_serves_a_client_that_offers_both() {
    // The client offers 1.2 and 1.3; the server's range decides.
    let versions = rdpserve::tlsserver::Versions {
        tls12: true,
        tls13: false,
    };
    let s = serve_with(None, versions, |_| {});
    let fp = s.fingerprint.clone();
    let out = client(s.addr, |o| {
        o.trust = pinned(&fp);
        o.protocols = rdpconnect::driver::PROTOCOL_SSL;
    });
    let (report, _) = s.finish();
    assert_eq!(out.error, None);
    assert_eq!(report.tls_version, Some("TLS 1.2"));
}

#[test]
fn the_server_log_and_report_debug_hold_no_secret() {
    let s = serve_with(
        Some(account()),
        rdpserve::tlsserver::Versions::default(),
        |_| {},
    );
    let fp = s.fingerprint.clone();
    let _ = client(s.addr, |o| o.trust = pinned(&fp));
    let (report, log) = s.finish();
    assert_log_clean(&log);
    let text = format!("{report:?}");
    assert!(!text.contains(PASSWORD) && !text.contains(USER));
    assert_log_clean(&[format!("{:?}", account())]);
}

/// Certificates and keys written by other tools, read from tlskit's own test data (no copy is kept here): an RSA pair
/// and a P-384 pair. The RSA pair is the case a Windows server's certificate is, and the one a generated certificate
/// cannot be (tlskit has no RSA key generation).
fn tlskit_data(name: &str) -> String {
    format!("../../../tlskit/tlskit-der/tests/data/{name}")
}

#[test]
fn rsa_and_p384_certificates_from_pem_serve_both_tls_versions() {
    for (cert, key) in [
        ("rsa.crt.pem", "rsa.pk8.pem"),
        ("rsa.crt.pem", "rsa.pk1.pem"),
        ("p384.crt.pem", "p384.pk8.pem"),
    ] {
        for (tls12, tls13, name) in [(false, true, "TLS 1.3"), (true, false, "TLS 1.2")] {
            let id = rdpserve::Identity::load(&tlskit_data(cert), &tlskit_data(key))
                .unwrap_or_else(|e| {
                    panic!(
                        "{cert} / {key}: {e} (tlskit must be a sibling checkout, see the README)"
                    )
                });
            let fingerprint = Fingerprint(id.fingerprint());
            let mut opts = ServeOptions::new(Security::Tls {
                identity: id,
                versions: rdpserve::tlsserver::Versions { tls12, tls13 },
                account: Some(account()),
            });
            opts.width = W;
            opts.height = H;
            opts.fps = 30;
            opts.frames = 2;
            opts.connect_timeout = Duration::from_secs(40);
            let s = spawn(opts, fingerprint.clone());
            let out = client(s.addr, |o| o.trust = pinned(&fingerprint));
            let (report, _) = s.finish();
            assert_eq!(
                out.error, None,
                "{cert} / {key} over {name}: {:?}",
                out.error
            );
            assert_eq!(report.tls_version, Some(name));
            assert_shows_frame(&out, 1);
        }
    }
}
