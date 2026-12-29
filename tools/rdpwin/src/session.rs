//! One connection attempt: a thread that runs `rdpconnect`, and a thread that takes what the Hub publishes into
//! [`Remote`] for the window.

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use rdpconnect::trust::Refusal;
use rdpconnect::view::{Connection, Hub, Seen};
use rdpconnect::{Fingerprint, Options, SharedRng, monotonic_ms, run};
use rdpkit::update::ArcScPrivatePacket;

use crate::framebuf::FrameBuf;

/// How long one wait on the Hub lasts. Under the Hub's 15 seconds after which held keys count as abandoned.
const WAIT: Duration = Duration::from_millis(500);

/// How the attempt ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ended {
    /// Why it stopped early, in words that hold no credential.
    pub error: Option<String>,
    /// The server's leaf certificate, when it presented one.
    pub fingerprint: Option<Fingerprint>,
    /// Whether the desktop was ever live.
    pub reached_active: bool,
    /// The connection was lost without a word from the server (`rdpconnect::Outcome::link_lost`, or no TCP
    /// connection at all).
    pub link_lost: bool,
    /// The server's auto-reconnect cookie, when it sent one. A secret: `Debug` does not print its random.
    pub cookie: Option<ArcScPrivatePacket>,
    /// The server said automatic reconnection failed: a cookie held from before is no longer to be sent.
    pub cookie_refused: bool,
    /// Why the certificate was refused, when it was: `NoPolicy` is "nothing was pinned", `FingerprintMismatch` is "a
    /// different certificate than the pin". `None` when it was accepted or never judged.
    pub refusal: Option<Refusal>,
}

/// What the window reads.
#[derive(Default)]
pub struct Remote {
    /// The picture.
    pub picture: FrameBuf,
    /// The desktop is live.
    pub active: bool,
    /// A pointer message not yet taken (see `Hub::pointer`).
    pub pointer: Option<Vec<u8>>,
    /// Text the server copied, not yet taken.
    pub clip: Option<String>,
    /// Why the last size asked for was not sent to the server (`--resize`), until one is.
    pub resize_refusal: Option<String>,
    /// Set once, when the connection thread is done.
    pub ended: Option<Ended>,
}

/// A running attempt.
pub struct Session {
    /// Input and requests go here.
    pub hub: Arc<Hub>,
    remote: Arc<Mutex<Remote>>,
}

fn lock(remote: &Mutex<Remote>) -> MutexGuard<'_, Remote> {
    remote.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `host` with the default port when it names none. A bare IPv6 address needs brackets.
#[must_use]
pub fn target(host: &str) -> String {
    let bare_brackets = host.starts_with('[') && host.ends_with(']');
    if host.contains(':') && !bare_brackets {
        host.to_string()
    } else {
        format!("{host}:3389")
    }
}

fn connect(host: &str, opts: &Options) -> Result<TcpStream, String> {
    let addr = target(host)
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {}", e.kind()))?
        .next()
        .ok_or("the host did not resolve")?;
    TcpStream::connect_timeout(&addr, opts.connect_timeout)
        .map_err(|e| format!("connect: {}", e.kind()))
}

impl Session {
    /// A session with no connection behind it, for the window's tests.
    #[cfg(test)]
    pub(crate) fn idle(hub: Arc<Hub>) -> Self {
        Self {
            hub,
            remote: Arc::default(),
        }
    }

    /// The shared state.
    pub fn remote(&self) -> MutexGuard<'_, Remote> {
        lock(&self.remote)
    }

    /// Starts connecting. `notify` is called from the other threads whenever [`Remote`] has news; it must only wake
    /// the window.
    #[must_use]
    pub fn start(
        host: String,
        mut opts: Options,
        view_only: bool,
        notify: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        let hub = Hub::new(view_only, opts.channels.view_clipboard);
        // As `rdpconnect --resize`: offered exactly when the Display Control endpoint is.
        hub.set_resize_offered(opts.channels.disp);
        opts.view = Some(Arc::clone(&hub));
        let remote = Arc::new(Mutex::new(Remote::default()));

        {
            let (hub, remote, notify) =
                (Arc::clone(&hub), Arc::clone(&remote), Arc::clone(&notify));
            thread::spawn(move || {
                let ended = match connect(&host, &opts) {
                    Ok(stream) => {
                        let mut now = monotonic_ms();
                        let out = run(stream, &opts, &SharedRng::os(), &mut now);
                        Ended {
                            error: out.error,
                            fingerprint: out.observed.leaf(),
                            reached_active: out.reached_active,
                            link_lost: out.link_lost,
                            cookie: out.cookie,
                            cookie_refused: out.cookie_refused,
                            refusal: out.observed.refusal,
                        }
                    }
                    Err(e) => Ended {
                        error: Some(e),
                        link_lost: true,
                        ..Ended::default()
                    },
                };
                // `run` has said so already; a failed TCP connect has not.
                hub.set_connection(Connection::Ended);
                lock(&remote).ended = Some(ended);
                notify();
            });
        }
        {
            let (hub, remote) = (Arc::clone(&hub), Arc::clone(&remote));
            thread::spawn(move || pump(&hub, &remote, notify.as_ref()));
        }
        Self { hub, remote }
    }
}

fn pump(hub: &Hub, remote: &Mutex<Remote>, notify: &(dyn Fn() + Send + Sync)) {
    let mut seen = Seen::default();
    loop {
        let message = hub.frame(seen, WAIT);
        // Not part of the frame message, so it is seen at the latest one `WAIT` later.
        let refusal = hub.resize_refusal();
        let mut r = lock(remote);
        let Some(head) = r.picture.apply(&message) else {
            return;
        };
        let news = r.resize_refusal != refusal
            || head.frame != seen.frame
            || head.state != seen.state
            || head.pointer != seen.pointer
            || head.clip != seen.clip;
        r.active = head.state == Connection::Active as u8;
        r.resize_refusal = refusal;
        if head.pointer != seen.pointer {
            r.pointer = Some(hub.pointer());
        }
        if head.clip != seen.clip {
            r.clip = Some(hub.clipboard_text());
        }
        drop(r);
        seen = Seen {
            frame: head.frame,
            pointer: head.pointer,
            clip: head.clip,
            state: head.state,
        };
        if news {
            notify();
        }
        // The window lost interest (the session was dropped) or the connection is over.
        if head.state == Connection::Ended as u8 {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use rdpconnect::Credentials;

    use super::*;

    #[test]
    fn the_default_port_is_added_only_when_none_is_named() {
        assert_eq!(target("host"), "host:3389");
        assert_eq!(target("127.0.0.1:33900"), "127.0.0.1:33900");
        assert_eq!(target("[::1]:3389"), "[::1]:3389");
        assert_eq!(target("[::1]"), "[::1]:3389");
    }

    #[test]
    fn a_refused_connection_ends_with_a_reason_and_no_secret() {
        // A port that was just free.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let notify = Arc::new(move || {
            let _ = tx.lock().unwrap().send(());
        });
        let mut opts = Options::new(Credentials::new("", "user", "not-a-real-password"));
        opts.connect_timeout = Duration::from_secs(5);
        let s = Session::start(format!("127.0.0.1:{port}"), opts, false, notify);
        let ended = loop {
            rx.recv_timeout(Duration::from_secs(20)).unwrap();
            if let Some(e) = s.remote().ended.clone() {
                break e;
            }
        };
        assert!(!ended.reached_active && ended.fingerprint.is_none() && ended.refusal.is_none());
        assert!(ended.link_lost);
        let why = ended.error.unwrap();
        assert!(why.starts_with("connect:"), "{why}");
        assert!(!why.contains("password"));
    }

    #[test]
    fn a_refused_resize_wakes_the_window_when_nothing_else_changes() {
        let hub = Hub::new(false, false);
        let remote = Arc::new(Mutex::new(Remote::default()));
        let (tx, rx) = mpsc::channel();
        let thread = {
            let (hub, remote) = (Arc::clone(&hub), Arc::clone(&remote));
            thread::spawn(move || {
                pump(&hub, &remote, &move || {
                    let _ = tx.send(());
                });
            })
        };
        // Whatever the first look reports has passed once nothing arrives for longer than two looks.
        while rx.recv_timeout(WAIT * 3).is_ok() {}

        hub.set_resize_refusal(Some("8192x8192".to_owned()));
        rx.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(lock(&remote).resize_refusal.as_deref(), Some("8192x8192"));

        hub.set_connection(Connection::Ended);
        thread.join().unwrap();
    }
}
