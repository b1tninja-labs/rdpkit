//! The application in the module: one [`Rdp`] connection over a `wasihost` `tcp.connect` channel, driven by the
//! page. No I/O: messages from the host go in ([`App::receive`]) and messages for it come out
//! ([`App::next_message`]).
//!
//! Credentials are taken only for the target and certificate fingerprint of the last completed probe, so the
//! fingerprint has been shown before the password reaches the module.

use std::fmt::Write as _;

use wasihost_client::{Client as Bridge, Event};

use crate::input;
use crate::rdp::{Clock, Credentials, Phase, Pool, Rdp};
use crate::trust::Fingerprint;

const CAPABILITY: &str = "tcp.connect";

enum Wanted {
    Probe,
    SignIn {
        pin: Fingerprint,
        credentials: Credentials,
        width: u16,
        height: u16,
        resize: bool,
    },
}

struct Link {
    channel: u32,
    probe: bool,
    target: String,
    /// What to start when the channel opens.
    wanted: Option<Wanted>,
    rdp: Option<Rdp>,
}

/// The application.
#[derive(Default)]
pub struct App {
    bridge: Option<Bridge>,
    pool: Pool,
    clock: Clock,
    targets: Vec<String>,
    link: Option<Link>,
    /// Target and fingerprint of the last completed probe.
    probed: Option<(String, Fingerprint)>,
    error: String,
    notice: &'static str,
}

impl std::fmt::Debug for App {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "App({})", self.phase())
    }
}

impl App {
    /// Random octets the page handed in.
    #[must_use]
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// The WebSocket is open.
    pub fn start(&mut self) {
        self.bridge = Some(Bridge::new());
    }

    /// The WebSocket is gone.
    pub fn closed(&mut self) {
        self.bridge = None;
        self.link = None;
        self.targets.clear();
        if self.error.is_empty() {
            self.error = "the connection to the host is gone".into();
        }
    }

    /// The next message for the host.
    pub fn next_message(&mut self) -> Option<Vec<u8>> {
        self.bridge.as_mut()?.next_message()
    }

    /// The clocks, and whatever is due.
    pub fn tick(&mut self, clock: Clock) {
        self.clock = clock;
        let Some(rdp) = self.link.as_mut().and_then(|l| l.rdp.as_mut()) else {
            return;
        };
        let r = rdp.tick(clock);
        self.after(r);
    }

    /// One message from the host.
    pub fn receive(&mut self, message: &[u8]) {
        let Some(bridge) = self.bridge.as_mut() else {
            return;
        };
        let event = match bridge.receive(message) {
            Ok(Some(event)) => event,
            Ok(None) => return,
            Err(fatal) => {
                self.error = format!("the host broke the protocol: {}", fatal.0);
                self.closed();
                return;
            }
        };
        let ours = self.link.as_ref().map(|l| l.channel);
        match event {
            Event::Welcome(offers) => {
                self.targets = offers
                    .into_iter()
                    .filter(|o| o.name == CAPABILITY && o.version == 1)
                    .flat_map(|o| o.grants)
                    .collect();
            }
            Event::Opened(channel) if ours == Some(channel) => self.opened(),
            Event::Data(channel, data) if ours == Some(channel) => {
                let clock = self.clock;
                let r = self
                    .link
                    .as_mut()
                    .and_then(|l| l.rdp.as_mut())
                    .map_or(Ok(()), |rdp| rdp.receive(&data, clock));
                if let Some(bridge) = self.bridge.as_mut() {
                    bridge.consumed(channel, data.len());
                }
                self.after(r);
            }
            Event::Failed { channel, text, .. } if ours == Some(channel) => {
                self.error = format!("host: {text}");
            }
            Event::Closed(channel) if ours == Some(channel) => {
                let ended = self
                    .link
                    .take()
                    .and_then(|l| l.rdp)
                    .is_some_and(|r| r.phase() == Phase::Ended);
                if !ended && self.error.is_empty() {
                    self.error = "the server closed the connection".into();
                }
            }
            _ => {}
        }
    }

    fn opened(&mut self) {
        let Some(link) = self.link.as_mut() else {
            return;
        };
        let started = match link.wanted.take() {
            Some(Wanted::Probe) => Rdp::probe(self.pool.clone()),
            Some(Wanted::SignIn {
                pin,
                credentials,
                width,
                height,
                resize,
            }) => Rdp::sign_in(self.pool.clone(), pin, credentials, width, height).and_then(
                |mut rdp| {
                    if resize {
                        rdp.offer_resize()?;
                    }
                    Ok(rdp)
                },
            ),
            None => return,
        };
        match started {
            Ok(rdp) => {
                link.rdp = Some(rdp);
                self.after(Ok(()));
            }
            Err(e) => self.after(Err(e)),
        }
    }

    /// Sends what the connection produced, and closes the channel when it is over.
    fn after(&mut self, result: Result<(), String>) {
        let (Some(link), Some(bridge)) = (self.link.as_mut(), self.bridge.as_mut()) else {
            return;
        };
        let failed = result.err();
        let mut over = failed.is_some();
        if let Some(rdp) = link.rdp.as_mut() {
            let out = rdp.take_output();
            if !out.is_empty() && bridge.send(link.channel, &out).is_err() {
                self.error = "the host is not taking data".into();
                over = true;
            }
            if rdp.licensing_requested() {
                self.notice =
                    "the server asked for a licensing exchange, which this client does not answer";
            }
            if link.probe {
                if let (Phase::Ended, Some(fp), None) = (rdp.phase(), rdp.fingerprint(), &failed) {
                    self.probed = Some((link.target.clone(), fp));
                }
            }
            over |= rdp.phase() == Phase::Ended;
        }
        if let Some(e) = failed {
            self.error = e;
        }
        if over {
            bridge.close(link.channel);
            // A session that ended keeps its last picture until the next one.
            self.link = None;
        }
    }

    fn open(&mut self, target: &str, wanted: Wanted) {
        self.disconnect();
        self.error.clear();
        self.notice = "";
        if !self.targets.iter().any(|t| t == target) {
            self.error = "that target is not offered by the host".into();
            return;
        }
        let channel = self
            .bridge
            .as_mut()
            .and_then(|b| b.open(CAPABILITY, 1, target.as_bytes()));
        match channel {
            Some(channel) => {
                self.link = Some(Link {
                    channel,
                    probe: matches!(wanted, Wanted::Probe),
                    target: target.into(),
                    wanted: Some(wanted),
                    rdp: None,
                });
            }
            None => self.error = "the host is not ready".into(),
        }
    }

    /// Fetches the certificate fingerprint of `target`.
    pub fn probe(&mut self, target: &str) {
        self.probed = None;
        self.open(target, Wanted::Probe);
    }

    /// Signs in. `request` is eight NUL-separated fields: target, accepted fingerprint, width, height, `1` to let the
    /// desktop be resized afterwards or `0` not to, domain, user, password (which may itself hold anything).
    pub fn connect(&mut self, request: &str) {
        let fields: Vec<&str> = request.splitn(8, '\0').collect();
        let [
            target,
            accepted,
            width,
            height,
            resize @ ("0" | "1"),
            domain,
            user,
            password,
        ] = fields[..]
        else {
            self.error = "malformed request".into();
            return;
        };
        let accepted = Fingerprint::parse(accepted).ok();
        let pin = self
            .probed
            .as_ref()
            .filter(|(t, fp)| t == target && Some(*fp) == accepted)
            .map(|(_, fp)| *fp);
        let Some(pin) = pin else {
            self.error = "check the server's certificate first".into();
            return;
        };
        let size = |v: &str| v.parse::<u16>().ok().filter(|v| (200..=4096).contains(v));
        let (Some(width), Some(height)) = (size(width), size(height)) else {
            self.error = "width and height must be 200 to 4096".into();
            return;
        };
        let wanted = Wanted::SignIn {
            pin,
            credentials: Credentials::new(domain, user, password),
            width,
            height,
            resize: resize == "1",
        };
        self.open(target, wanted);
    }

    /// Input lines from the page.
    pub fn input(&mut self, lines: &str) {
        let clock = self.clock;
        let Some(rdp) = self.link.as_mut().and_then(|l| l.rdp.as_mut()) else {
            return;
        };
        let r = match rdp.input(lines) {
            Ok(()) => rdp.tick(clock),
            Err(e) => Err(e.to_string()),
        };
        self.after(r);
    }

    /// The page's window size, `WIDTHxHEIGHT`. It does nothing unless the sign-in asked for resizing.
    pub fn resize(&mut self, size: &str) {
        let clock = self.clock;
        let Some(rdp) = self.link.as_mut().and_then(|l| l.rdp.as_mut()) else {
            return;
        };
        if let Ok((width, height)) = input::parse_resize(size) {
            rdp.request_resize(width, height, clock);
        }
    }

    /// Leaves.
    pub fn disconnect(&mut self) {
        if let Some(rdp) = self.link.as_mut().and_then(|l| l.rdp.as_mut()) {
            rdp.disconnect();
            self.after(Ok(()));
        }
        if let (Some(link), Some(bridge)) = (self.link.take(), self.bridge.as_mut()) {
            bridge.close(link.channel);
        }
    }

    /// The screen rectangle that changed ([`Rdp::frame`]).
    pub fn frame(&mut self) -> Option<Vec<u8>> {
        self.link.as_mut()?.rdp.as_mut()?.frame()
    }

    /// The pointer when it changed ([`Rdp::pointer`]).
    pub fn pointer(&mut self) -> Option<Vec<u8>> {
        self.link.as_mut()?.rdp.as_mut()?.pointer()
    }

    /// `starting`, `ready`, `probing`, `probed`, `securing`, `authenticating`, `connecting` or `active`.
    #[must_use]
    pub fn phase(&self) -> &'static str {
        match &self.link {
            Some(l) if l.probe => "probing",
            Some(l) => match l.rdp.as_ref().map(Rdp::phase) {
                None | Some(Phase::Securing) => "securing",
                Some(Phase::Authenticating) => "authenticating",
                Some(Phase::Connecting) => "connecting",
                Some(Phase::Active) => "active",
                Some(Phase::Ended) => "ready",
            },
            None if self.targets.is_empty() => "starting",
            None if self.probed.is_some() => "probed",
            None => "ready",
        }
    }

    /// What the page shows, one `name=value` per line. It holds nothing secret.
    #[must_use]
    pub fn status(&self) -> String {
        let mut s = format!("phase={}\n", self.phase());
        for t in &self.targets {
            let _ = writeln!(s, "target={t}");
        }
        if let Some((target, fp)) = &self.probed {
            let _ = writeln!(s, "probed={target}\nfingerprint={}", fp.colon_hex());
        }
        let refusal = self
            .link
            .as_ref()
            .and_then(|l| l.rdp.as_ref())
            .and_then(Rdp::resize_refusal);
        let notice = if self.notice.is_empty() {
            refusal.unwrap_or("")
        } else {
            self.notice
        };
        let _ = writeln!(
            s,
            "error={}\nnotice={}",
            self.error.replace('\n', " "),
            notice.replace('\n', " ")
        );
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasihost_client::proto::{Message, Offer};

    fn welcomed() -> App {
        let mut app = App::default();
        app.start();
        assert_eq!(app.phase(), "starting");
        let welcome = Message::Welcome {
            version: 1,
            offers: vec![Offer {
                name: CAPABILITY.into(),
                version: 1,
                grants: vec!["lab:3389".into()],
            }],
        };
        app.receive(&welcome.encode().unwrap());
        while app.next_message().is_some() {}
        app
    }

    fn sent(app: &mut App) -> Vec<Message> {
        std::iter::from_fn(|| app.next_message())
            .map(|m| Message::decode(&m).unwrap())
            .collect()
    }

    fn request(target: &str, fp: &str, size: &str) -> String {
        [target, fp, size, size, "0", "D", "user", "pw\0with nul"].join("\0")
    }

    #[test]
    fn credentials_are_refused_until_that_certificate_was_probed() {
        let mut app = welcomed();
        let fp = Fingerprint([7; 32]);
        app.connect(&request("lab:3389", &fp.hex(), "800"));
        assert_eq!(sent(&mut app), [], "nothing leaves");
        assert!(
            app.status()
                .contains("check the server's certificate first")
        );
        app.probed = Some(("lab:3389".into(), fp));
        for (target, accepted) in [
            ("other:3389", fp.hex()),
            ("lab:3389", Fingerprint([8; 32]).hex()),
            ("lab:3389", String::new()),
        ] {
            app.connect(&request(target, &accepted, "800"));
            assert_eq!(sent(&mut app), [], "{target} {accepted}");
        }
        app.connect(&request("lab:3389", &fp.hex(), "99999"));
        assert_eq!(sent(&mut app), []);
        app.connect(&request("lab:3389", &fp.colon_hex(), "800"));
        assert!(matches!(sent(&mut app)[..], [Message::Open { .. }]));
        assert_eq!(app.phase(), "securing");
        assert!(!format!("{app:?}{}", app.status()).contains("pw"));
    }

    #[test]
    fn only_offered_targets_are_opened() {
        let mut app = welcomed();
        app.probe("elsewhere:3389");
        assert_eq!(sent(&mut app), []);
        app.probe("lab:3389");
        assert!(matches!(sent(&mut app)[..], [Message::Open { .. }]));
        assert_eq!(app.phase(), "probing");
        app.receive(&Message::Close { channel: 1 }.encode().unwrap());
        assert_eq!(app.phase(), "ready");
        assert!(app.status().contains("error=the server closed"));
    }

    #[test]
    fn a_host_that_breaks_the_protocol_is_left() {
        let mut app = welcomed();
        app.receive(&[0xFF; 9]);
        assert_eq!(app.next_message(), None);
        assert!(app.status().contains("broke the protocol"));
    }
}
