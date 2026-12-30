//! The session window: paints the picture, sends the mouse and keyboard, and shows where the connection stands in its
//! title.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rdpconnect::gfx::Codecs;
use rdpconnect::trust::Refusal;
use rdpconnect::view::input::Command;
use rdpconnect::{Credentials, Fingerprint, Options, TrustPolicy};

use crate::args::Args;
use crate::connect::Target;
use crate::ffi::{self, Window};
use crate::profiles::{self, Profile};
use crate::session::{Ended, Session};
use crate::{framebuf, keys, scale};

const CLASS: &str = "rdpwin.session";
const CTRL_ALT_DEL: u16 = 101;
const DISCONNECT: u16 = 102;
/// Closing waits this long for the connection to say goodbye.
const CLOSE_TIMER: usize = 1;
const CLOSE_MS: u32 = 3000;
/// `--reconnect`: the wait before the next attempt.
const RETRY_TIMER: usize = 2;
/// `--reconnect`: the attempts for one loss. The waits are 1, 2, 4, 8 and 16 times [`RETRY_MS`].
const RETRIES: u32 = 5;
const RETRY_MS: u32 = 1000;
/// A session that stayed live this long starts the count again; a shorter one goes on with it, so that a server which
/// accepts and drops at once is not retried for ever.
const STABLE: Duration = Duration::from_secs(60);

/// What to ask the person, when the certificate is not one that was already trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Prompt {
    /// Nothing is pinned: trust what the server showed?
    FirstUse(Fingerprint),
    /// A pin is saved and the server showed another certificate.
    Changed { old: Fingerprint, new: Fingerprint },
}

/// What to do about the certificate after an attempt ended (or the desktop went live).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    /// Not a certificate matter: report the end as usual.
    Nothing,
    /// Ask the person, then call again with the answer.
    Ask(Prompt),
    /// The person said yes: connect again with a pin of exactly this fingerprint.
    Connect(Fingerprint),
    /// The person said no: stop. Nothing is saved.
    Refuse,
    /// The desktop went live with a certificate the person accepted: write it to the profile now, and not before.
    SavePin(Fingerprint),
}

/// The trust decision, apart from the window. `pin` is the profile's saved fingerprint, `pending` the one the person
/// accepted for the connection now running, `ended` what the attempt saw (for "the desktop is live", pass
/// `reached_active` set), and `answer` the reply to a prompt, `None` before it was asked.
///
/// A changed certificate is never accepted without an answer, and no answer here changes the saved pin: only
/// [`Decision::SavePin`] does, and only once the desktop is live.
fn decide(
    pin: Option<Fingerprint>,
    pending: Option<Fingerprint>,
    ended: &Ended,
    answer: Option<bool>,
) -> Decision {
    if ended.reached_active {
        return match pending {
            Some(fp) if pin != Some(fp) => Decision::SavePin(fp),
            _ => Decision::Nothing,
        };
    }
    let Some(seen) = ended.fingerprint else {
        return Decision::Nothing;
    };
    let prompt = match (ended.refusal, pin) {
        (Some(Refusal::NoPolicy), _) => Prompt::FirstUse(seen),
        (Some(Refusal::FingerprintMismatch), Some(old)) if old != seen => {
            Prompt::Changed { old, new: seen }
        }
        _ => return Decision::Nothing,
    };
    match answer {
        None => Decision::Ask(prompt),
        Some(true) => Decision::Connect(seen),
        Some(false) => Decision::Refuse,
    }
}

/// The policy the first attempt uses: what the command line said, else the profile's pin, else refuse and show.
fn initial_policy(given: &TrustPolicy, pin: Option<Fingerprint>) -> TrustPolicy {
    match (given, pin) {
        (TrustPolicy::Refuse, Some(fp)) => TrustPolicy::Pin(vec![fp]),
        _ => given.clone(),
    }
}

/// What a `WM_SIZE` of `kind` (its `wParam`) with this client area asks the server for: nothing without `--resize`, for
/// a minimised window or for an empty area. Rounding and limits are the Hub's (`Hub::request_resize`), and so is the
/// wait for the size to settle.
fn resize_request(resize: bool, kind: usize, client: (i32, i32)) -> Option<(u32, u32)> {
    if !resize || kind == ffi::SIZE_MINIMIZED {
        return None;
    }
    let edge = |v: i32| u32::try_from(v).ok().filter(|v| *v > 0);
    Some((edge(client.0)?, edge(client.1)?))
}

/// The title's state while the desktop is live.
fn live_status(view_only: bool, refusal: Option<&str>) -> String {
    let state = if view_only {
        "connected (view only)"
    } else {
        "connected"
    };
    refusal.map_or_else(|| state.to_string(), |why| format!("{state}; {why}"))
}

/// The options of every attempt of this window.
fn session_options(
    args: &Args,
    credentials: Credentials,
    size: (u16, u16),
    pin: Option<Fingerprint>,
    clipboard: bool,
) -> Options {
    let mut options = Options::new(credentials);
    (options.width, options.height) = size;
    options.trust = initial_policy(&args.trust, pin);
    options.connect_timeout = Duration::from_secs(30);
    options.channels.view_clipboard = clipboard && !args.view_only;
    // `--resize` offers the Display Control endpoint; `Session::start` then lets the Hub take sizes.
    options.channels.disp = args.resize;
    if args.weston {
        // The set `rdpconnect` was run with against Weston 9 (FreeRDP 2.4), which closed connections without it.
        options.channels.egfx = true;
        options.channels.audio = true;
        options.channels.clipboard_join = true;
        options.gfx.codecs = Codecs::Rfx;
        options.gfx.bpp = Some(32);
    }
    options
}

/// Two lines of sixteen octets.
fn two_lines(fp: Fingerprint) -> String {
    let shown = fp.colon_hex();
    let (left, right) = shown.split_at(shown.len() / 2);
    format!("{left}\n{}", right.trim_start_matches(':'))
}

/// The profile this connection is, without the pin and without any secret.
fn base_profile(target: &Target, name: &str) -> Profile {
    Profile {
        name: name.to_string(),
        host: target.host.clone(),
        user: target.credentials.user().to_string(),
        domain: target.credentials.domain().to_string(),
        fingerprint: None,
        width: target.width,
        height: target.height,
        clipboard: target.clipboard,
    }
}

/// Writes `profile` over the one of its name. A file that cannot be read is reported and left as it is.
fn write_profile(store: Option<&Path>, profile: Profile) -> Result<(), String> {
    let path = store
        .ok_or("there is no place for the profiles file (APPDATA and USERPROFILE are not set)")?;
    let mut list = profiles::load(path).map_err(|e| e.to_string())?;
    profiles::upsert(&mut list, profile);
    profiles::save(path, &list).map_err(|e| e.to_string())
}

/// What [`write_pin`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pinned {
    /// The pin is in the file.
    Saved,
    /// The profile of that name is for another server: nothing was written.
    OtherServer,
    /// The file has no profile of that name (and none was to be made): nothing was written.
    NoProfile,
}

/// Sets the pin of the saved profile `name` when it is the profile of `host`; when there is no such profile, writes
/// `fallback` with the pin.
fn write_pin(
    store: Option<&Path>,
    name: &str,
    host: &str,
    fp: Fingerprint,
    fallback: Option<Profile>,
) -> Result<Pinned, String> {
    let path = store
        .ok_or("there is no place for the profiles file (APPDATA and USERPROFILE are not set)")?;
    let mut list = profiles::load(path).map_err(|e| e.to_string())?;
    if let Some(p) = list.iter_mut().find(|p| p.name.eq_ignore_ascii_case(name)) {
        if !profiles::may_pin(p, host) {
            return Ok(Pinned::OtherServer);
        }
        p.fingerprint = Some(fp);
    } else if let Some(mut p) = fallback {
        p.fingerprint = Some(fp);
        profiles::upsert(&mut list, p);
    } else {
        return Ok(Pinned::NoProfile);
    }
    profiles::save(path, &list).map_err(|e| e.to_string())?;
    Ok(Pinned::Saved)
}

/// Asks Yes or No: the owner, the title, the text.
pub(crate) type Ask = dyn Fn(Window, &str, &str) -> bool;
/// Says something: the owner, the text, the `MB_ICON*`.
pub(crate) type Tell = dyn Fn(Option<Window>, &str, u32);

/// The message boxes of the windows, apart from them so that a test can answer them without showing one.
pub(crate) struct Dialogs {
    /// A warning with Yes and No, No the default: the owner, the title, the text.
    pub(crate) ask: Box<Ask>,
    /// A message to read: the owner, the text, the `MB_ICON*`.
    pub(crate) tell: Box<Tell>,
}

impl Default for Dialogs {
    fn default() -> Self {
        Self {
            ask: Box::new(ffi::ask_yes_no),
            tell: Box::new(|owner, text, icon| ffi::message_box(owner, "rdpwin", text, icon)),
        }
    }
}

/// "Save as profile": writes the profile as the connection starts, with the pin it already had. A failure is said and
/// the connection goes on.
fn save_on_connect(
    store: Option<&Path>,
    profile: Profile,
    pin: Option<Fingerprint>,
    dialogs: &Dialogs,
) {
    let saved = Profile {
        fingerprint: pin,
        ..profile
    };
    if let Err(e) = write_profile(store, saved) {
        (dialogs.tell)(
            None,
            &format!("The profile could not be saved; the connection goes on.\n\n{e}"),
            ffi::MB_ICONWARNING,
        );
    }
}

#[derive(Default)]
enum Pointer {
    #[default]
    Arrow,
    Hidden,
    Image(ffi::Cursor),
}

impl Pointer {
    /// From a Hub pointer message: kind, 0, width, height, hot x, hot y, then R, G, B, A.
    fn of(message: &[u8]) -> Self {
        let two = |i: usize| {
            message
                .get(i..i + 2)
                .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
        };
        match message.first() {
            Some(1) => Self::Hidden,
            Some(2) => {
                let (w, h) = (usize::from(two(2)), usize::from(two(4)));
                let rgba = message.get(10..).unwrap_or_default();
                let mut bgra = vec![0; rgba.len()];
                framebuf::swap_red_blue(rgba, &mut bgra);
                let hot = (u32::from(two(6)), u32::from(two(8)));
                ffi::Cursor::new(w, h, hot, &bgra).map_or(Self::Arrow, Self::Image)
            }
            _ => Self::Arrow,
        }
    }

    fn shape(&self) -> ffi::Shape<'_> {
        match self {
            Self::Arrow => ffi::Shape::Arrow,
            Self::Hidden => ffi::Shape::Hidden,
            Self::Image(c) => ffi::Shape::Image(c),
        }
    }
}

#[allow(clippy::struct_excessive_bools)] // one switch per option
struct App {
    host: String,
    /// The profile's saved fingerprint; changes only after a save.
    pin: Cell<Option<Fingerprint>>,
    /// Accepted by the person for the attempt now running; saved when the desktop is live.
    pending: Cell<Option<Fingerprint>>,
    store: Option<PathBuf>,
    profile_name: Option<String>,
    /// What to write if the profile is not in the file when its pin is saved (only when "Save as profile" was ticked).
    fallback: Option<Profile>,
    options: RefCell<Options>,
    view_only: bool,
    clipboard: bool,
    /// `--resize`: the remote desktop follows the window.
    resize: bool,
    /// The last size asked of a session; the next attempt is asked again.
    wanted: Cell<Option<(u32, u32)>>,
    /// The refused resize now shown in the title.
    refusal: RefCell<Option<String>>,
    session: RefCell<Option<Session>>,
    pointer: RefCell<Pointer>,
    /// The desktop is live: input is sent.
    active: Cell<bool>,
    /// The size of the picture last shown.
    desktop: Cell<(i32, i32)>,
    /// Mouse buttons down, one bit per button number.
    buttons: Cell<u8>,
    /// The clipboard sequence number of our own last write.
    own_clip: Cell<u32>,
    closing: Cell<bool>,
    failed: Cell<bool>,
    dialogs: Dialogs,
    /// `--reconnect`.
    reconnect: bool,
    /// Attempts used since a session last stayed live for `stable`.
    attempts: Cell<u32>,
    /// Between a loss and the next live desktop (or giving up): nothing is asked of the person.
    recovering: Cell<bool>,
    /// The retry timer is running.
    waiting: Cell<bool>,
    /// The person asked to disconnect: no further attempt.
    left: Cell<bool>,
    /// The end of the current session has been handled; what its threads still say is old.
    done: Cell<bool>,
    live_since: Cell<Option<Instant>>,
    /// The first wait; [`RETRY_MS`] outside tests.
    retry_ms: u32,
    /// [`STABLE`] outside tests.
    stable: Duration,
}

impl App {
    /// A window's state before its first attempt: no pin, no profile.
    fn new(host: String, options: Options, args: &Args) -> Self {
        let desktop = (i32::from(options.width), i32::from(options.height));
        Self {
            host,
            pin: Cell::new(None),
            pending: Cell::new(None),
            store: None,
            profile_name: None,
            fallback: None,
            view_only: args.view_only,
            clipboard: options.channels.view_clipboard,
            options: RefCell::new(options),
            resize: args.resize,
            wanted: Cell::new(None),
            refusal: RefCell::new(None),
            session: RefCell::new(None),
            pointer: RefCell::default(),
            active: Cell::new(false),
            desktop: Cell::new(desktop),
            buttons: Cell::new(0),
            own_clip: Cell::new(0),
            closing: Cell::new(false),
            failed: Cell::new(false),
            dialogs: Dialogs::default(),
            reconnect: args.reconnect,
            attempts: Cell::new(0),
            recovering: Cell::new(false),
            waiting: Cell::new(false),
            left: Cell::new(false),
            done: Cell::new(false),
            live_since: Cell::new(None),
            retry_ms: RETRY_MS,
            stable: STABLE,
        }
    }

    fn title(&self, window: Window, state: &str) {
        ffi::set_title(window, &format!("{} - {state} - rdpwin", self.host));
    }

    fn start(&self, window: Window) {
        let notify = Arc::new(move || ffi::post_news(window));
        let session = Session::start(
            self.host.clone(),
            self.options.borrow().clone(),
            self.view_only,
            notify,
        );
        // The certificate question ends one attempt and makes another: a size asked of the first is not lost.
        if let Some((w, h)) = self.wanted.get() {
            let _ = session.hub.request_resize(w, h);
        }
        *self.refusal.borrow_mut() = None;
        *self.session.borrow_mut() = Some(session);
        self.done.set(false);
        self.live_since.set(None);
        if self.recovering.get() {
            self.title(
                window,
                &format!(
                    "reconnecting (attempt {} of {RETRIES})",
                    self.attempts.get()
                ),
            );
        } else {
            self.title(window, "connecting");
        }
    }

    fn push(&self, commands: Vec<Command>) {
        if !self.active.get() || self.view_only || commands.is_empty() {
            return;
        }
        if let Some(s) = self.session.borrow().as_ref() {
            // A full queue drops the input; nothing useful to say to the person.
            let _ = s.hub.push_input(commands);
        }
    }

    fn sync_toggles(&self) {
        // VK_SCROLL, VK_NUMLOCK, VK_CAPITAL.
        let flags = keys::toggles(ffi::toggled(0x91), ffi::toggled(0x90), ffi::toggled(0x14));
        self.push(vec![Command::Sync(flags)]);
    }

    fn release_all(&self) {
        self.buttons.set(0);
        self.push(vec![Command::ReleaseAll]);
    }

    /// The window changed size. A size arriving while connecting is held by the Hub until the channel is open.
    fn resized(&self, window: Window, kind: usize) {
        let Some((w, h)) = resize_request(self.resize, kind, ffi::client_size(window)) else {
            return;
        };
        // Before the first attempt nothing is kept: the desktop starts at `--size`.
        if let Some(s) = self.session.borrow().as_ref() {
            self.wanted.set(Some((w, h)));
            // Refused only when this run does not offer resize, and then nothing asks.
            let _ = s.hub.request_resize(w, h);
        }
    }

    fn area(&self, window: Window) -> scale::Area {
        scale::fit(ffi::client_size(window), self.desktop.get())
    }

    /// A client point as a desktop point.
    fn at(&self, window: Window, point: (i32, i32)) -> (u16, u16) {
        scale::to_desktop(self.area(window), self.desktop.get(), point)
    }

    fn button(&self, window: Window, button: u8, down: bool, lparam: isize) {
        let at = self.at(window, scale::point_of(lparam));
        let mut held = self.buttons.get();
        if down {
            ffi::focus(window);
            held |= 1 << button;
            ffi::capture_mouse(window);
        } else {
            held &= !(1 << button);
        }
        self.buttons.set(held);
        self.push(vec![Command::Button { button, down, at }]);
        if held == 0 {
            ffi::release_mouse(window);
        }
    }

    fn wheel(&self, window: Window, horizontal: bool, wparam: usize, lparam: isize) {
        let b = wparam.to_le_bytes();
        let units = i16::from_le_bytes([b[2], b[3]]);
        let point = ffi::to_client(window, scale::point_of(lparam));
        let at = self.at(window, point);
        self.push(vec![Command::Wheel {
            horizontal,
            units,
            at,
        }]);
    }

    fn paint(&self, window: Window) {
        let client = ffi::client_size(window);
        ffi::paint(window, |p| {
            let session = self.session.borrow();
            let remote = session.as_ref().map(Session::remote);
            let picture = remote.as_ref().map(|r| &r.picture);
            let area = self.area(window);
            for bar in scale::bars(client, area) {
                p.black(bar);
            }
            if let Some(f) = picture.filter(|f| f.width > 0) {
                p.picture(area, f.width, f.height, &f.bgra);
            }
        });
    }

    /// Takes what the other threads left.
    fn news(&self, window: Window) {
        // The other thread of an ended session may still report the desktop live.
        if self.done.get() {
            return;
        }
        // Take everything under the borrow, act after it: some of the calls below send messages back to us.
        let (active, desktop, pointer, clip, refusal, ended) = {
            let session = self.session.borrow();
            let Some(s) = session.as_ref() else {
                return;
            };
            let mut r = s.remote();
            let desktop = (
                i32::try_from(r.picture.width).unwrap_or(0),
                i32::try_from(r.picture.height).unwrap_or(0),
            );
            let ended = r.ended.clone();
            let refusal = r.resize_refusal.clone();
            (
                r.active,
                desktop,
                r.pointer.take(),
                r.clip.take(),
                refusal,
                ended,
            )
        };
        self.desktop.set(desktop);
        if let Some(message) = pointer {
            let next = Pointer::of(&message);
            // Show the new one before the old one is destroyed.
            if ffi::pointer_over(window) {
                ffi::set_cursor(&next.shape());
            }
            *self.pointer.borrow_mut() = next;
        }
        if let (true, Some(text)) = (self.clipboard, clip) {
            if ffi::set_clipboard_text(window, &text) {
                self.own_clip.set(ffi::clipboard_sequence());
            }
        }
        if active && ended.is_none() && !self.active.replace(true) {
            self.recovering.set(false);
            self.live_since.set(Some(Instant::now()));
            eprintln!("rdpwin: connected, desktop {}x{}", desktop.0, desktop.1);
            self.title(window, &live_status(self.view_only, None));
            if ffi::has_focus(window) {
                self.sync_toggles();
            }
            self.on_active(window);
        }
        if self.active.get()
            && !self.closing.get()
            && ended.is_none()
            && refusal != *self.refusal.borrow()
        {
            if let Some(why) = &refusal {
                eprintln!("rdpwin: {why}");
            }
            self.title(window, &live_status(self.view_only, refusal.as_deref()));
            *self.refusal.borrow_mut() = refusal;
        }
        ffi::invalidate(window);
        if let Some(ended) = ended {
            self.ended(window, ended);
        }
    }

    /// The desktop is live: a certificate the person accepted is now saved, not before.
    fn on_active(&self, window: Window) {
        let live = Ended {
            reached_active: true,
            ..Ended::default()
        };
        let Decision::SavePin(fp) = decide(self.pin.get(), self.pending.get(), &live, None) else {
            return;
        };
        self.pending.set(None);
        let Some(name) = self.profile_name.as_deref() else {
            // Trusted for this session only: there is no profile to hold it.
            return;
        };
        let not_saved = match write_pin(
            self.store.as_deref(),
            name,
            &self.host,
            fp,
            self.fallback.clone(),
        ) {
            Ok(Pinned::Saved) => {
                self.pin.set(Some(fp));
                eprintln!("rdpwin: certificate pinned in the profile");
                return;
            }
            Ok(Pinned::OtherServer) => "The certificate was not saved: the profile is for a different server. Tick Save as profile to keep this server.".to_string(),
            Ok(Pinned::NoProfile) => "The certificate was not saved: the profile is no longer in the file. Tick Save as profile to keep this server.".to_string(),
            Err(e) => format!(
                "The certificate could not be saved to the profile; the connection goes on.\n\n{e}"
            ),
        };
        (self.dialogs.tell)(Some(window), &not_saved, ffi::MB_ICONWARNING);
    }

    /// Asks what `decision` asks, and acts on the answer. True when the end was handled here.
    fn trust(&self, window: Window, decision: Decision, ended: &Ended) -> bool {
        let Decision::Ask(prompt) = decision else {
            return false;
        };
        // Nothing but the TLS handshake has happened: no credential has left this machine.
        let (title, question, refused) = match prompt {
            Prompt::FirstUse(fp) => {
                eprintln!("rdpwin: server certificate SHA-256: {}", fp.colon_hex());
                self.title(window, "certificate not trusted yet");
                (
                    "rdpwin - server certificate",
                    format!(
                        "The server presented this certificate (SHA-256):\n\n{}\n\n\
                         It has not been checked. Compare it with the fingerprint you know for this server.\n\n\
                         Trust it for this connection and sign in?",
                        two_lines(fp)
                    ),
                    "certificate refused",
                )
            }
            Prompt::Changed { old, new } => {
                eprintln!(
                    "rdpwin: the server certificate CHANGED: saved {}, now {}",
                    old.colon_hex(),
                    new.colon_hex()
                );
                self.title(window, "certificate changed");
                (
                    "rdpwin - CERTIFICATE CHANGED",
                    format!(
                        "The certificate of this server has CHANGED since the profile was saved.\n\n\
                         Saved (SHA-256):\n{}\n\nNow presented (SHA-256):\n{}\n\n\
                         A renewed or reinstalled server explains this; so does someone standing between you and \
                         the server. No credential has been sent.\n\n\
                         Replace the saved pin with the new certificate and sign in? Choose No unless you know why \
                         it changed.",
                        two_lines(old),
                        two_lines(new)
                    ),
                    "certificate changed - refused",
                )
            }
        };
        let yes = (self.dialogs.ask)(window, title, &question);
        if let Decision::Connect(fp) = decide(self.pin.get(), self.pending.get(), ended, Some(yes))
        {
            self.options.borrow_mut().trust = TrustPolicy::Pin(vec![fp]);
            self.pending.set(Some(fp));
            self.start(window);
        } else {
            self.failed.set(true);
            self.title(window, refused);
        }
        true
    }

    fn ended(&self, window: Window, ended: Ended) {
        // Handle an end once.
        {
            let session = self.session.borrow();
            let Some(s) = session.as_ref() else {
                return;
            };
            if s.remote().ended.take().is_none() {
                return;
            }
        }
        self.done.set(true);
        self.active.set(false);
        self.buttons.set(0);
        ffi::release_mouse(window);
        if self.closing.get() {
            eprintln!(
                "rdpwin: ended: {}",
                ended.error.as_deref().unwrap_or("disconnected")
            );
            ffi::destroy(window);
            return;
        }
        if self.left.get() && self.attempts.get() > 0 {
            self.title(window, "disconnected");
            return;
        }
        let lost = ended.reached_active && ended.link_lost;
        if self.reconnect && !self.left.get() && (self.recovering.get() || lost) {
            self.lost(window, &ended);
            return;
        }
        let decision = decide(self.pin.get(), self.pending.get(), &ended, None);
        if self.trust(window, decision, &ended) {
            return;
        }
        // No error is an ordinary end: the person asked, or the server closed a live session.
        let Some(why) = ended.error else {
            eprintln!("rdpwin: ended: disconnected");
            self.title(window, "disconnected");
            return;
        };
        eprintln!("rdpwin: ended: {why}");
        self.title(window, &format!("disconnected: {why}"));
        if !ended.reached_active {
            self.failed.set(true);
            let mut text = format!("Could not connect.\n\n{why}");
            if let Some(fp) = ended.fingerprint {
                text.push_str("\n\nThe server's certificate (SHA-256):\n");
                text.push_str(&fp.colon_hex());
            }
            (self.dialogs.tell)(Some(window), &text, ffi::MB_ICONERROR);
        }
    }

    /// `--reconnect`: a live session was lost, or an attempt after that ended. Waits for the next attempt or stops.
    /// Nothing is asked here: a certificate other than the lost session's ends it.
    fn lost(&self, window: Window, ended: &Ended) {
        let why = ended.error.as_deref().unwrap_or("the connection was lost");
        eprintln!("rdpwin: ended: {why}");
        // MS-RDPBCGR 3.2.5.6.1: a cookie the server has refused is not presented again.
        if ended.cookie_refused {
            self.options.borrow_mut().reconnect.cookie = None;
        }
        if ended.reached_active {
            // What the next attempts are held to, whatever the first was: the certificate of the session just lost.
            let Some(fp) = ended.fingerprint else {
                self.stop(window, &format!("disconnected: {why}"));
                return;
            };
            let mut options = self.options.borrow_mut();
            options.trust = TrustPolicy::Pin(vec![fp]);
            if ended.cookie.is_some() {
                options.reconnect.cookie = ended.cookie;
            }
            if self
                .live_since
                .get()
                .is_some_and(|t| t.elapsed() >= self.stable)
            {
                self.attempts.set(0);
            }
        }
        if ended.refusal == Some(Refusal::FingerprintMismatch) {
            self.failed.set(true);
            self.stop(window, "reconnect stopped: the certificate changed");
            let now = ended.fingerprint.map_or_else(String::new, two_lines);
            (self.dialogs.tell)(
                Some(window),
                &format!(
                    "Reconnecting stopped: the server now presents a different certificate (SHA-256):\n\n{now}\n\n\
                     No credential was sent to it."
                ),
                ffi::MB_ICONWARNING,
            );
        } else if !ended.link_lost {
            // The server said why, or refused the sign-in: trying again would not be asked for.
            self.stop(window, &format!("reconnect stopped: {why}"));
        } else if self.attempts.get() >= RETRIES {
            self.stop(
                window,
                &format!("disconnected: gave up after {RETRIES} attempts: {why}"),
            );
        } else {
            let attempt = self.attempts.get() + 1;
            self.attempts.set(attempt);
            self.recovering.set(true);
            self.waiting.set(true);
            let wait = self.retry_ms << (attempt - 1);
            self.title(
                window,
                &format!(
                    "connection lost, retrying in {} s (attempt {attempt} of {RETRIES})",
                    wait.div_ceil(1000)
                ),
            );
            ffi::set_timer(window, RETRY_TIMER, wait);
        }
    }

    fn stop(&self, window: Window, state: &str) {
        eprintln!("rdpwin: {state}");
        self.recovering.set(false);
        self.title(window, state);
    }

    fn retry(&self, window: Window) {
        ffi::kill_timer(window, RETRY_TIMER);
        if self.waiting.replace(false) && !self.closing.get() {
            self.start(window);
        }
    }

    /// Asks the connection to leave. True while there is one to wait for.
    fn disconnect(&self) -> bool {
        self.left.set(true);
        self.recovering.set(false);
        self.waiting.set(false);
        let session = self.session.borrow();
        let Some(s) = session.as_ref() else {
            return false;
        };
        let running = s.remote().ended.is_none();
        s.hub.request_disconnect();
        running && self.active.get()
    }

    fn local_clipboard_changed(&self, window: Window) {
        if !self.clipboard
            || self.view_only
            || !self.active.get()
            || ffi::clipboard_sequence() == self.own_clip.get()
        {
            return;
        }
        let Some(text) = ffi::clipboard_text(window) else {
            return;
        };
        if let Some(s) = self.session.borrow().as_ref() {
            let _ = s.hub.push_clipboard(text);
        }
    }
}

impl ffi::Handler for App {
    #[allow(clippy::too_many_lines)] // one arm per message
    fn message(&self, window: Window, msg: u32, wparam: usize, lparam: isize) -> Option<isize> {
        match msg {
            ffi::WM_APP_NEWS => self.news(window),
            ffi::WM_PAINT => self.paint(window),
            // Painted whole in WM_PAINT; erasing first would flicker.
            ffi::WM_ERASEBKGND => return Some(1),
            ffi::WM_SIZE => {
                self.resized(window, wparam);
                ffi::invalidate(window);
            }
            ffi::WM_MOUSEMOVE => {
                let (x, y) = self.at(window, scale::point_of(lparam));
                self.push(vec![Command::Move(x, y)]);
            }
            ffi::WM_LBUTTONDOWN => self.button(window, 0, true, lparam),
            ffi::WM_LBUTTONUP => self.button(window, 0, false, lparam),
            ffi::WM_MBUTTONDOWN => self.button(window, 1, true, lparam),
            ffi::WM_MBUTTONUP => self.button(window, 1, false, lparam),
            ffi::WM_RBUTTONDOWN => self.button(window, 2, true, lparam),
            ffi::WM_RBUTTONUP => self.button(window, 2, false, lparam),
            ffi::WM_XBUTTONDOWN | ffi::WM_XBUTTONUP => {
                // XBUTTON1 and XBUTTON2 in the high word: buttons 3 and 4.
                let button = if (wparam >> 16) & 0xFFFF == 1 { 3 } else { 4 };
                self.button(window, button, msg == ffi::WM_XBUTTONDOWN, lparam);
                return Some(1);
            }
            ffi::WM_MOUSEWHEEL => self.wheel(window, false, wparam, lparam),
            ffi::WM_MOUSEHWHEEL => self.wheel(window, true, wparam, lparam),
            ffi::WM_CAPTURECHANGED => {
                // The system took the mouse away mid-drag.
                if self.buttons.get() != 0 {
                    self.release_all();
                }
            }
            // All of these are the remote's, Alt and F10 included: returning keeps the local menu out of it.
            ffi::WM_KEYDOWN | ffi::WM_SYSKEYDOWN | ffi::WM_KEYUP | ffi::WM_SYSKEYUP => {
                let down = matches!(msg, ffi::WM_KEYDOWN | ffi::WM_SYSKEYDOWN);
                let vk = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
                self.push(keys::commands(down, vk, lparam));
            }
            ffi::WM_SYSCHAR => {}
            ffi::WM_SETFOCUS => self.sync_toggles(),
            ffi::WM_KILLFOCUS => self.release_all(),
            ffi::WM_ENTERMENULOOP => {
                self.release_all();
                return None;
            }
            ffi::WM_SETCURSOR => {
                // HTCLIENT: elsewhere (borders, caption) the system chooses.
                if lparam & 0xFFFF != 1 || !self.active.get() {
                    return None;
                }
                ffi::set_cursor(&self.pointer.borrow().shape());
                return Some(1);
            }
            ffi::WM_COMMAND => match u16::try_from(wparam & 0xFFFF).unwrap_or(0) {
                CTRL_ALT_DEL => self.push(vec![Command::CtrlAltDel]),
                DISCONNECT => {
                    // Between attempts there is nothing to tell the server.
                    if self.waiting.get() {
                        self.title(window, "disconnected");
                    }
                    self.disconnect();
                }
                _ => return None,
            },
            ffi::WM_CLIPBOARDUPDATE => self.local_clipboard_changed(window),
            ffi::WM_CLOSE => {
                // A second close does not wait.
                if !self.closing.replace(true) && self.disconnect() {
                    self.title(window, "disconnecting");
                    ffi::set_timer(window, CLOSE_TIMER, CLOSE_MS);
                } else {
                    ffi::destroy(window);
                }
            }
            ffi::WM_TIMER if wparam == RETRY_TIMER => self.retry(window),
            ffi::WM_TIMER => ffi::destroy(window),
            ffi::WM_DESTROY => ffi::quit(),
            _ => return None,
        }
        Some(0)
    }
}

/// Opens the session window and runs until it is closed.
///
/// # Errors
/// The window could not be made.
pub fn run(args: &Args, target: Target) -> Result<ExitCode, String> {
    // A pin saved in a profile is for the case where nothing else said what to trust.
    let pin = if args.trust == TrustPolicy::Refuse {
        target.fingerprint
    } else {
        None
    };
    let fallback = target
        .profile_name
        .as_deref()
        .filter(|_| target.save_profile)
        .map(|n| base_profile(&target, n));
    let store = args.store();
    if let Some(profile) = fallback.clone() {
        save_on_connect(
            store.as_deref(),
            profile,
            target.fingerprint,
            &Dialogs::default(),
        );
    }
    let (width, height) = (target.width, target.height);
    let options = session_options(
        args,
        target.credentials,
        (width, height),
        pin,
        target.clipboard,
    );
    let clipboard = options.channels.view_clipboard;

    let mut app = App::new(target.host, options, args);
    app.pin.set(pin);
    app.store = store;
    app.profile_name = target.profile_name;
    app.fallback = fallback;
    let app = Rc::new(app);
    ffi::register_class(CLASS, false);
    let menu = ffi::menu(
        "&Session",
        &[
            (CTRL_ALT_DEL, "Send Ctrl+Alt+&Del"),
            (DISCONNECT, "&Disconnect"),
        ],
    );
    let handler: Rc<dyn ffi::Handler> = Rc::clone(&app) as _;
    let window = ffi::create_window(
        CLASS,
        "rdpwin",
        ffi::WS_OVERLAPPEDWINDOW,
        Some(menu),
        handler,
    )
    .ok_or("cannot create the window")?;
    ffi::size_client(window, (i32::from(width), i32::from(height)));
    if clipboard {
        ffi::watch_clipboard(window);
    }
    ffi::show(window);
    app.start(window);
    ffi::message_loop(None);
    Ok(if app.failed.get() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Instant;

    use rdpkit::update::ArcScPrivatePacket;
    use rdpserve::cert::{self, GenerateParams};
    use rdpserve::{Account, Log, Security, ServeOptions, serve_connection};
    use tlskit_io::random::OsRandom;

    use super::*;

    const CANARY: &str = "CANARY-pw-91c2";

    fn fp(b: u8) -> Fingerprint {
        Fingerprint([b; 32])
    }

    fn ended(reached: bool, seen: Option<Fingerprint>, refusal: Option<Refusal>) -> Ended {
        Ended {
            error: Some("x".into()),
            fingerprint: seen,
            reached_active: reached,
            refusal,
            ..Ended::default()
        }
    }

    fn first_use(seen: u8) -> Ended {
        ended(false, Some(fp(seen)), Some(Refusal::NoPolicy))
    }

    #[test]
    fn no_pin_and_not_active_offers_first_use_pinning() {
        let d = decide(None, None, &first_use(1), None);
        assert_eq!(d, Decision::Ask(Prompt::FirstUse(fp(1))));
    }

    #[test]
    fn first_use_yes_connects_with_that_pin_and_no_refuses() {
        assert_eq!(
            decide(None, None, &first_use(1), Some(true)),
            Decision::Connect(fp(1))
        );
        assert_eq!(
            decide(None, None, &first_use(1), Some(false)),
            Decision::Refuse
        );
    }

    #[test]
    fn an_accepted_pin_is_saved_only_after_the_desktop_was_live() {
        // Yes was said, the attempt is running: nothing is saved while it has not reached active.
        let not_yet = ended(false, Some(fp(1)), None);
        assert_eq!(decide(None, Some(fp(1)), &not_yet, None), Decision::Nothing);
        let live = ended(true, None, None);
        assert_eq!(
            decide(None, Some(fp(1)), &live, None),
            Decision::SavePin(fp(1))
        );
        // Nothing accepted, nothing to save; already saved, nothing to save again.
        assert_eq!(decide(None, None, &live, None), Decision::Nothing);
        assert_eq!(
            decide(Some(fp(1)), Some(fp(1)), &live, None),
            Decision::Nothing
        );
    }

    #[test]
    fn a_matching_pin_connects_without_a_question() {
        let p = initial_policy(&TrustPolicy::Refuse, Some(fp(5)));
        assert_eq!(p, TrustPolicy::Pin(vec![fp(5)]));
        let live = ended(true, Some(fp(5)), None);
        assert_eq!(decide(Some(fp(5)), None, &live, None), Decision::Nothing);
    }

    #[test]
    fn an_explicit_trust_option_is_not_replaced_by_the_profile_pin() {
        assert_eq!(
            initial_policy(&TrustPolicy::InsecureAny, Some(fp(5))),
            TrustPolicy::InsecureAny
        );
        let given = TrustPolicy::Pin(vec![fp(9)]);
        assert_eq!(initial_policy(&given, Some(fp(5))), given);
        assert_eq!(
            initial_policy(&TrustPolicy::Refuse, None),
            TrustPolicy::Refuse
        );
    }

    #[test]
    fn a_changed_certificate_is_reported_and_never_replaced_without_an_answer() {
        let e = ended(false, Some(fp(2)), Some(Refusal::FingerprintMismatch));
        let d = decide(Some(fp(1)), None, &e, None);
        assert_eq!(
            d,
            Decision::Ask(Prompt::Changed {
                old: fp(1),
                new: fp(2)
            })
        );
        // No answer: no connection and no save.
        assert!(!matches!(d, Decision::Connect(_) | Decision::SavePin(_)));
        // No: refused, and the pin is not part of any outcome.
        assert_eq!(decide(Some(fp(1)), None, &e, Some(false)), Decision::Refuse);
        // The distinct yes connects with the new certificate; it is saved only once the desktop is live.
        assert_eq!(
            decide(Some(fp(1)), None, &e, Some(true)),
            Decision::Connect(fp(2))
        );
    }

    #[test]
    fn other_failures_are_not_certificate_questions() {
        // No certificate seen (TCP failure).
        assert_eq!(
            decide(None, None, &ended(false, None, None), None),
            Decision::Nothing
        );
        // A mismatch with an explicit pin and no profile pin is the ordinary error.
        let e = ended(false, Some(fp(2)), Some(Refusal::FingerprintMismatch));
        assert_eq!(decide(None, None, &e, None), Decision::Nothing);
        // Another refusal reason.
        let e = ended(false, Some(fp(2)), Some(Refusal::BadSignature));
        assert_eq!(decide(Some(fp(1)), None, &e, None), Decision::Nothing);
        // The same certificate refused for some other reason is no change.
        let e = ended(false, Some(fp(1)), Some(Refusal::FingerprintMismatch));
        assert_eq!(decide(Some(fp(1)), None, &e, None), Decision::Nothing);
    }

    #[test]
    fn saving_a_profile_writes_no_password_anywhere() {
        let dir = std::env::temp_dir().join(format!("rdpwin-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("profiles.txt");
        let target = Target {
            host: "192.0.2.5:3389".into(),
            credentials: Credentials::new("LAB", "alice", CANARY),
            clipboard: true,
            fingerprint: None,
            width: 1024,
            height: 768,
            profile_name: Some("lab".into()),
            save_profile: true,
        };
        write_profile(Some(&file), base_profile(&target, "lab")).unwrap();
        assert_eq!(
            write_pin(Some(&file), "lab", "192.0.2.5", fp(3), None),
            Ok(Pinned::Saved)
        );
        let bytes = std::fs::read(&file).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));
        assert!(!text.to_lowercase().contains("password"));
        let list = profiles::load(&file).unwrap();
        assert_eq!(list[0].user, "alice");
        assert_eq!(list[0].fingerprint, Some(fp(3)));
        assert!(!format!("{:?}", target.credentials).contains(CANARY));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_pin_for_a_profile_that_is_not_there_is_not_invented() {
        let dir = std::env::temp_dir().join(format!("rdpwin-app2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("profiles.txt");
        assert_eq!(
            write_pin(Some(&file), "ghost", "h", fp(1), None),
            Ok(Pinned::NoProfile)
        );
        assert!(!file.exists());
        write_pin(None, "ghost", "h", fp(1), None).unwrap_err();
    }

    #[test]
    fn a_pin_is_not_written_into_a_profile_of_another_server() {
        let dir = std::env::temp_dir().join(format!("rdpwin-app4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("profiles.txt");
        let lab = Profile {
            name: "lab".into(),
            host: "host-a".into(),
            user: String::new(),
            domain: String::new(),
            fingerprint: Some(fp(1)),
            width: 800,
            height: 600,
            clipboard: false,
        };
        write_profile(Some(&file), lab).unwrap();
        let before = std::fs::read(&file).unwrap();
        assert_eq!(
            write_pin(Some(&file), "lab", "host-b:3389", fp(9), None),
            Ok(Pinned::OtherServer)
        );
        assert_eq!(std::fs::read(&file).unwrap(), before);
        assert_eq!(
            write_pin(Some(&file), "lab", "HOST-A:3389", fp(9), None),
            Ok(Pinned::Saved)
        );
        assert_eq!(profiles::load(&file).unwrap()[0].fingerprint, Some(fp(9)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_corrupt_file_is_not_overwritten_by_a_pin_save() {
        let dir = std::env::temp_dir().join(format!("rdpwin-app3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("profiles.txt");
        std::fs::write(&file, "garbage").unwrap();
        let p = Profile {
            name: "a".into(),
            host: "h".into(),
            user: String::new(),
            domain: String::new(),
            fingerprint: None,
            width: 800,
            height: 600,
            clipboard: false,
        };
        assert!(write_profile(Some(&file), p.clone()).is_err());
        assert!(write_pin(Some(&file), "a", "h", fp(1), Some(p)).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"garbage");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_size_is_asked_for_only_with_resize_and_a_visible_area() {
        assert_eq!(resize_request(true, 0, (801, 600)), Some((801, 600)));
        // Maximised is a size like any other.
        assert_eq!(resize_request(true, 2, (1920, 1017)), Some((1920, 1017)));
        assert_eq!(resize_request(false, 0, (801, 600)), None);
        assert_eq!(resize_request(true, ffi::SIZE_MINIMIZED, (801, 600)), None);
        for empty in [(0, 0), (0, 600), (800, 0), (-1, 600)] {
            assert_eq!(resize_request(true, 0, empty), None, "{empty:?}");
        }
    }

    #[test]
    fn without_resize_the_display_control_channel_is_not_offered() {
        let offered = |given: &[&str]| {
            let args = arguments(given);
            let credentials = Credentials::new("", "u", "not-a-real-password");
            session_options(&args, credentials, (800, 600), None, false)
                .channels
                .disp
        };
        assert!(!offered(&[]));
        assert!(!offered(&["--view-only"]));
        assert!(offered(&["--resize"]));
    }

    /// `--weston` against `rdpserve` in this process, which offers the graphics pipeline, a tone and the clipboard: the
    /// client takes the first two and joins the third without sharing through it. Without the option it takes none.
    #[test]
    fn weston_takes_the_pipeline_and_audio_and_joins_the_clipboard_without_sharing() {
        let run = |given: &[&str]| {
            let generated = cert::generate(
                &GenerateParams::now("rdpwin weston test", vec![]),
                &mut OsRandom,
            )
            .unwrap();
            let fingerprint = Fingerprint(generated.identity.fingerprint());
            let password = "rdpwin-test-password-not-real";
            let mut serve = ServeOptions::new(Security::Tls {
                identity: generated.identity,
                versions: rdpserve::tlsserver::Versions::default(),
                account: Some(Account::new("lab-user", "LAB", password)),
            });
            (serve.width, serve.height) = (320, 240);
            serve.frames = 0;
            serve.audio_tone = true;
            serve.connect_timeout = Duration::from_secs(60);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                serve_connection(stream, &serve, &Log::capturing())
            });
            let args = arguments(given);
            let credentials = Credentials::new("LAB", "lab-user", password);
            let options = session_options(&args, credentials, (320, 240), Some(fingerprint), false);
            assert!(!options.channels.view_clipboard);
            let s = Session::start(addr, options, args.view_only, Arc::new(|| {}));
            until(&s, "the desktop", |r| r.active && r.picture.width == 320);
            // Past the server's wait for the graphics pipeline, so that frames and the tone have gone out.
            thread::sleep(Duration::from_secs(4));
            s.hub.request_disconnect();
            until(&s, "the end", |r| r.ended.is_some());
            server.join().unwrap()
        };

        let report = run(&["--weston"]);
        assert!(
            report.egfx_frames > 0 && report.egfx_acked > 0,
            "{report:?}"
        );
        assert!(report.audio.confirmed > 0, "{report:?}");
        assert!(report.clip.format_lists > 0, "{report:?}");
        assert_eq!((report.clip.received, report.clip.served), (0, 0));

        let report = run(&[]);
        assert_eq!(
            (
                report.egfx_frames,
                report.audio.confirmed,
                report.clip.format_lists
            ),
            (0, 0, 0)
        );
        assert!(report.bitmap_updates > 0, "{report:?}");
    }

    #[test]
    fn weston_asks_for_remotefx_at_32_bits() {
        let gfx = |given: &[&str]| {
            let credentials = Credentials::new("", "u", "not-a-real-password");
            let options = session_options(&arguments(given), credentials, (800, 600), None, false);
            (options.gfx.codecs, options.gfx.bpp)
        };
        assert_eq!(gfx(&["--weston"]), (Codecs::Rfx, Some(32)));
        assert_eq!(gfx(&[]), (Codecs::None, None));
    }

    fn arguments(given: &[&str]) -> Args {
        crate::args::parse(given.iter().map(ToString::to_string))
            .unwrap()
            .unwrap()
    }

    /// A window of the session's handler that is never shown.
    fn hidden_window(host: &str, given: &[&str]) -> (Rc<App>, Window) {
        hidden_window_with(host, given, |_| {})
    }

    fn hidden_window_with(
        host: &str,
        given: &[&str],
        set: impl FnOnce(&mut App),
    ) -> (Rc<App>, Window) {
        let args = arguments(given);
        let credentials = Credentials::new("", "u", "not-a-real-password");
        let options = session_options(&args, credentials, (800, 600), None, false);
        let mut app = App::new(host.to_string(), options, &args);
        set(&mut app);
        let app = Rc::new(app);
        ffi::register_class("rdpwin.test.session", false);
        let handler: Rc<dyn ffi::Handler> = Rc::clone(&app) as _;
        let window = ffi::create_window(
            "rdpwin.test.session",
            "t",
            ffi::WS_OVERLAPPEDWINDOW,
            None,
            handler,
        )
        .unwrap();
        (app, window)
    }

    /// Sizes the window, which sends it `WM_SIZE`, and gives what the Hub should then hold.
    fn size(window: Window, client: (i32, i32)) -> (u32, u32) {
        ffi::size_client(window, client);
        let (w, h) = ffi::client_size(window);
        assert!(w > 0 && h > 0);
        (u32::try_from(w).unwrap() & !1, u32::try_from(h).unwrap())
    }

    fn asked(app: &App) -> Option<(u32, u32)> {
        app.session.borrow().as_ref().unwrap().hub.take_resize()
    }

    #[test]
    fn a_wm_size_reaches_the_hub_only_with_resize() {
        for given in [&["--resize"][..], &[]] {
            let (app, window) = hidden_window("h", given);
            let hub = rdpconnect::view::Hub::new(false, false);
            // Offered in both runs, so that the window's own switch is what is tested.
            hub.set_resize_offered(true);
            *app.session.borrow_mut() = Some(Session::idle(hub));
            let want = size(window, (501, 401));
            assert_eq!(
                asked(&app),
                (!given.is_empty()).then_some(want),
                "{given:?}"
            );
            ffi::destroy(window);
        }
    }

    #[test]
    fn a_size_asked_of_one_attempt_is_asked_of_the_next() {
        // A port that was just free: both attempts fail to connect and never take the request.
        let host = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let (app, window) = hidden_window(&host, &["--resize"]);
        // Sized before the first attempt: the desktop starts at `--size`.
        let _ = size(window, (640, 480));
        app.start(window);
        assert_eq!(asked(&app), None);
        let want = size(window, (501, 401));
        assert_eq!(asked(&app), Some(want));
        // What `App::trust` does after a yes.
        app.start(window);
        assert_eq!(asked(&app), Some(want));
        ffi::destroy(window);
    }

    #[test]
    fn a_refused_resize_is_shown_in_the_title_until_one_is_sent() {
        let (app, window) = hidden_window("h", &["--resize"]);
        let hub = rdpconnect::view::Hub::new(false, false);
        *app.session.borrow_mut() = Some(Session::idle(hub));
        let show = |refusal: Option<&str>| {
            {
                let session = app.session.borrow();
                let mut r = session.as_ref().unwrap().remote();
                r.active = true;
                r.resize_refusal = refusal.map(String::from);
            }
            app.news(window);
            ffi::text(window)
        };
        assert_eq!(show(None), "h - connected - rdpwin");
        assert_eq!(
            show(Some("resize 8192x8192 refused")),
            "h - connected; resize 8192x8192 refused - rdpwin"
        );
        assert_eq!(show(None), "h - connected - rdpwin");
        ffi::destroy(window);
    }

    /// What the dialogs of a test window were asked and told, in order.
    type Said = Rc<RefCell<Vec<String>>>;

    /// Dialogs that show nothing: every question is answered `yes`.
    fn dialogs(yes: bool) -> (Dialogs, Said) {
        let said = Said::default();
        let (asked, told) = (Rc::clone(&said), Rc::clone(&said));
        let dialogs = Dialogs {
            ask: Box::new(move |_, title, text| {
                asked.borrow_mut().push(format!("ASK {title}\n{text}"));
                yes
            }),
            tell: Box::new(move |_, text, _| told.borrow_mut().push(format!("TELL {text}"))),
        };
        (dialogs, said)
    }

    /// A directory of this test's own, not there yet.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rdpwin-app-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn saved(host: &str, pin: Option<Fingerprint>) -> Profile {
        Profile {
            name: "lab".into(),
            host: host.into(),
            user: "alice".into(),
            domain: String::new(),
            fingerprint: pin,
            width: 800,
            height: 600,
            clipboard: false,
        }
    }

    /// The window as it is when the desktop of an attempt goes live.
    fn go_live(app: &App, window: Window) {
        let session = Session::idle(rdpconnect::view::Hub::new(false, false));
        session.remote().active = true;
        *app.session.borrow_mut() = Some(session);
        app.news(window);
    }

    /// A certificate other than the pinned one, from the end of the attempt to the pin in the file.
    #[test]
    fn a_changed_certificate_is_replaced_only_after_yes_and_a_live_desktop() {
        for yes in [false, true] {
            // A port that was just free: the second attempt fails to connect.
            let host = {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().to_string()
            };
            let dir = scratch(&format!("changed-{yes}"));
            let file = dir.join("profiles.txt");
            write_profile(Some(&file), saved(&host, Some(fp(1)))).unwrap();
            let before = std::fs::read(&file).unwrap();
            let (dialogs, said) = dialogs(yes);
            let (app, window) = hidden_window_with(&host, &[], |app| {
                app.dialogs = dialogs;
                app.store = Some(file.clone());
                app.profile_name = Some("lab".into());
                app.pin.set(Some(fp(1)));
            });
            let session = Session::idle(rdpconnect::view::Hub::new(false, false));
            session.remote().ended = Some(ended(
                false,
                Some(fp(2)),
                Some(Refusal::FingerprintMismatch),
            ));
            *app.session.borrow_mut() = Some(session);
            app.news(window);

            assert_eq!(said.borrow().len(), 1, "{said:?}");
            let question = said.borrow()[0].clone();
            assert!(question.starts_with("ASK rdpwin - CERTIFICATE CHANGED\n"));
            let (old, new) = (two_lines(fp(1)), two_lines(fp(2)));
            assert!(question.find(&old).unwrap() < question.find(&new).unwrap());
            // Nothing is written on the answer alone.
            assert_eq!(std::fs::read(&file).unwrap(), before);
            if yes {
                assert_eq!(app.options.borrow().trust, TrustPolicy::Pin(vec![fp(2)]));
                assert_eq!(app.pending.get(), Some(fp(2)));
                assert!(!app.failed.get());
                assert!(ffi::text(window).contains("connecting"));
                go_live(&app, window);
                assert_eq!(profiles::load(&file).unwrap(), [saved(&host, Some(fp(2)))]);
                assert_eq!(app.pin.get(), Some(fp(2)));
                assert_eq!(said.borrow().len(), 1, "{said:?}");
            } else {
                assert_eq!(app.pending.get(), None);
                assert!(app.failed.get());
                assert!(ffi::text(window).contains("certificate changed - refused"));
                // No second attempt was made.
                assert_eq!(app.options.borrow().trust, TrustPolicy::Refuse);
            }
            ffi::destroy(window);
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn saving_as_the_connection_starts_keeps_the_pin() {
        let dir = scratch("start-pin");
        let file = dir.join("profiles.txt");
        let (dialogs, said) = dialogs(false);
        // The profile as made from the target carries no pin of its own here: the argument is what is written.
        save_on_connect(Some(&file), saved("h", None), Some(fp(1)), &dialogs);
        assert_eq!(profiles::load(&file).unwrap(), [saved("h", Some(fp(1)))]);
        assert!(said.borrow().is_empty(), "{said:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_profile_too_long_for_the_file_is_said_and_the_file_is_left_as_it_was() {
        let dir = scratch("long");
        let file = dir.join("profiles.txt");
        write_profile(Some(&file), saved("h", Some(fp(1)))).unwrap();
        let before = std::fs::read(&file).unwrap();
        let long = Profile {
            name: "big".into(),
            user: "u".repeat(profiles::MAX_FILE),
            ..saved("h", None)
        };
        // As the connection starts.
        let (dialogs_at_start, said) = dialogs(false);
        save_on_connect(Some(&file), long.clone(), None, &dialogs_at_start);
        assert_eq!(said.borrow().len(), 1);
        let text = said.borrow()[0].clone();
        assert!(text.contains("could not be saved") && text.contains("larger than 64 KiB"));
        assert!(!text.contains("uuuu"), "the value is not repeated");
        assert_eq!(std::fs::read(&file).unwrap(), before);
        // And when the desktop is live and the accepted certificate is to be written.
        let (dialogs_later, said) = dialogs(false);
        let (app, window) = hidden_window_with("h", &[], |app| {
            app.dialogs = dialogs_later;
            app.store = Some(file.clone());
            app.profile_name = Some("big".into());
            app.fallback = Some(long);
            app.pending.set(Some(fp(2)));
        });
        go_live(&app, window);
        assert_eq!(said.borrow().len(), 1);
        assert!(said.borrow()[0].contains("larger than 64 KiB"));
        assert_eq!(app.pin.get(), None, "not taken as saved");
        assert_eq!(std::fs::read(&file).unwrap(), before);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["profiles.txt"]);
        ffi::destroy(window);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_pin_that_was_not_written_is_not_reported_as_saved() {
        let dir = scratch("gone");
        let file = dir.join("profiles.txt");
        let (dialogs, said) = dialogs(false);
        let (app, window) = hidden_window_with("h", &[], |app| {
            app.dialogs = dialogs;
            app.store = Some(file.clone());
            app.profile_name = Some("lab".into());
            app.pending.set(Some(fp(2)));
        });
        // The profile was removed from the file after it was picked.
        go_live(&app, window);
        assert_eq!(said.borrow().len(), 1);
        assert!(said.borrow()[0].contains("no longer in the file"));
        assert_eq!(app.pin.get(), None);
        assert!(!file.exists());
        ffi::destroy(window);
    }

    /// Waits until `done` holds for what the window would read.
    fn until(s: &Session, what: &str, done: impl Fn(&crate::session::Remote) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            {
                let r = s.remote();
                if done(&r) {
                    return;
                }
                assert!(r.ended.is_none(), "{what}: ended: {:?}", r.ended);
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// The window's own options and requests against `rdpserve --disp` in this process. No window is made here.
    #[test]
    fn with_resize_the_lab_server_takes_the_window_size_and_the_picture_follows() {
        let generated = cert::generate(
            &GenerateParams::now("rdpwin resize test", vec![]),
            &mut OsRandom,
        )
        .unwrap();
        let fingerprint = Fingerprint(generated.identity.fingerprint());
        let password = "rdpwin-test-password-not-real";
        let mut serve = ServeOptions::new(Security::Tls {
            identity: generated.identity,
            versions: rdpserve::tlsserver::Versions::default(),
            account: Some(Account::new("lab-user", "LAB", password)),
        });
        (serve.width, serve.height) = (320, 240);
        serve.egfx = false;
        serve.disp = true;
        serve.connect_timeout = Duration::from_secs(60);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve_connection(stream, &serve, &Log::capturing())
        });

        let args = crate::args::parse(["--resize".to_string()])
            .unwrap()
            .unwrap();
        let credentials = Credentials::new("LAB", "lab-user", password);
        let options = session_options(&args, credentials, (320, 240), Some(fingerprint), false);
        let s = Session::start(addr, options, args.view_only, Arc::new(|| {}));
        until(&s, "the desktop", |r| r.active && r.picture.width == 320);
        assert!(s.hub.resize_offered());
        let client = (801, 600);
        let (w, h) = resize_request(args.resize, 0, client).unwrap();
        s.hub.request_resize(w, h).unwrap();
        until(&s, "the new size", |r| {
            (r.picture.width, r.picture.height) == (800, 600)
        });
        // The mouse maps into the new desktop: one bar pixel on the right of an odd-width window.
        let desktop = (800, 600);
        let area = scale::fit(client, desktop);
        assert_eq!(scale::to_desktop(area, desktop, (799, 599)), (799, 599));
        assert_eq!(scale::to_desktop(area, desktop, (800, 300)), (799, 300));
        // Over the lab server's area of 4096 by 4096: refused here, and the window is told why.
        s.hub.request_resize(8192, 8192).unwrap();
        until(&s, "the refusal", |r| {
            r.resize_refusal.as_deref().is_some_and(|why| {
                why.starts_with("resize 8192x8192 refused locally against the server limits")
            })
        });
        s.hub.request_resize(640, 480).unwrap();
        until(&s, "a sent size clears it", |r| {
            r.resize_refusal.is_none() && (r.picture.width, r.picture.height) == (640, 480)
        });
        s.hub.request_disconnect();
        let deadline = Instant::now() + Duration::from_secs(60);
        while s.remote().ended.is_none() {
            assert!(Instant::now() < deadline, "no end");
            thread::sleep(Duration::from_millis(20));
        }
        let report = server.join().unwrap();
        assert_eq!(
            (report.disp_layouts, report.disp_rejected, report.resizes),
            (2, 0, 2)
        );
    }

    /// Needs two `rdpserve --generate-cert` servers on this machine and test credentials; see the README. Run with
    /// `RDPWIN_LOOPBACK=127.0.0.1:33900,127.0.0.1:33901 RDPWIN_LOOPBACK_USER=.. RDPWIN_LOOPBACK_PASSWORD=.. cargo test
    /// -- --ignored loopback`. The first server's certificate is observed with `Refuse`, written to a profile,
    /// reloaded and used as a pin; the second server's different certificate must give a mismatch and leave the file
    /// as it was.
    #[test]
    #[ignore = "needs two running rdpserve servers"]
    fn loopback_observe_pin_reload_connect_and_a_second_certificate() {
        use std::sync::mpsc;
        use std::time::Duration;

        let var = |n: &str| std::env::var(n).expect(n);
        let servers = var("RDPWIN_LOOPBACK");
        let (one, two) = servers.split_once(',').expect("two addresses");
        let attempt = |host: &str, trust: TrustPolicy| -> Ended {
            let (tx, rx) = mpsc::channel();
            let tx = std::sync::Mutex::new(tx);
            let notify = Arc::new(move || {
                let _ = tx.lock().unwrap().send(());
            });
            let credentials = Credentials::new(
                "",
                &var("RDPWIN_LOOPBACK_USER"),
                &var("RDPWIN_LOOPBACK_PASSWORD"),
            );
            let mut options = Options::new(credentials);
            options.trust = trust;
            options.connect_timeout = Duration::from_secs(10);
            let s = Session::start(host.to_string(), options, true, notify);
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            loop {
                let _ = rx.recv_timeout(Duration::from_millis(500));
                let (active, ended) = {
                    let r = s.remote();
                    (r.active, r.ended.clone())
                };
                if let Some(e) = ended {
                    return e;
                }
                if active {
                    // Reached the desktop: ask it to leave and take the end.
                    s.hub.request_disconnect();
                }
                assert!(std::time::Instant::now() < deadline, "timed out");
            }
        };
        let dir = std::env::temp_dir().join(format!("rdpwin-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("profiles.txt");

        // 1. Observed, refused, nothing signed in.
        let seen = attempt(one, TrustPolicy::Refuse);
        assert!(!seen.reached_active && seen.refusal == Some(Refusal::NoPolicy));
        let fp1 = seen.fingerprint.expect("a fingerprint");
        assert_eq!(
            decide(None, None, &seen, None),
            Decision::Ask(Prompt::FirstUse(fp1))
        );
        // 2. Written, reloaded.
        let mut p = Profile {
            name: "loop".into(),
            host: one.into(),
            user: var("RDPWIN_LOOPBACK_USER"),
            domain: String::new(),
            fingerprint: Some(fp1),
            width: 800,
            height: 600,
            clipboard: false,
        };
        profiles::save(&file, std::slice::from_ref(&p)).unwrap();
        let loaded = profiles::load(&file).unwrap();
        assert_eq!(loaded[0].fingerprint, Some(fp1));
        // 3. Active with the pin.
        let ok = attempt(
            one,
            initial_policy(&TrustPolicy::Refuse, loaded[0].fingerprint),
        );
        assert!(ok.reached_active, "{:?}", ok.error);
        // 4. Another server, another certificate: a mismatch, and the file is as it was.
        let before = std::fs::read(&file).unwrap();
        let other = attempt(
            two,
            initial_policy(&TrustPolicy::Refuse, loaded[0].fingerprint),
        );
        assert!(!other.reached_active);
        assert_eq!(other.refusal, Some(Refusal::FingerprintMismatch));
        let fp2 = other.fingerprint.expect("a fingerprint");
        assert_ne!(fp1, fp2);
        assert_eq!(
            decide(Some(fp1), None, &other, None),
            Decision::Ask(Prompt::Changed { old: fp1, new: fp2 })
        );
        assert_eq!(std::fs::read(&file).unwrap(), before);
        p.fingerprint = Some(fp1);
        assert_eq!(profiles::load(&file).unwrap(), vec![p]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // `--reconnect`: windows that are never shown, against `rdpserve` in this process behind a relay that can be cut.

    const ACCOUNT: (&str, &str) = ("u", "not-a-real-password");

    /// An `rdpserve` on loopback that serves every connection; 0 `frames` means until the client leaves.
    fn lab(frames: u32) -> (String, Fingerprint) {
        let generated = cert::generate(
            &GenerateParams::now("rdpwin reconnect test", vec![]),
            &mut OsRandom,
        )
        .unwrap();
        let fingerprint = Fingerprint(generated.identity.fingerprint());
        let mut serve = ServeOptions::new(Security::Tls {
            identity: generated.identity,
            versions: rdpserve::tlsserver::Versions::default(),
            account: Some(Account::new(ACCOUNT.0, "", ACCOUNT.1)),
        });
        (serve.width, serve.height) = (320, 240);
        serve.egfx = false;
        serve.frames = frames;
        serve.connect_timeout = Duration::from_secs(60);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let serve = Arc::new(serve);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (stream, serve) = (stream.unwrap(), Arc::clone(&serve));
                thread::spawn(move || serve_connection(stream, &serve, &Log::capturing()));
            }
        });
        (addr, fingerprint)
    }

    /// What the relay does with the next connection.
    #[derive(Clone, Copy, PartialEq)]
    enum Relay {
        /// Both ways until cut.
        Pass,
        /// Closed at once.
        Drop,
        /// The Connection Request and its answer, then closed: the loss falls in the TLS handshake.
        DropAfterConfirm,
    }

    #[derive(Clone)]
    struct Proxy {
        addr: String,
        upstream: Arc<Mutex<String>>,
        mode: Arc<Mutex<Relay>>,
        open: Arc<Mutex<Vec<TcpStream>>>,
        accepted: Arc<AtomicUsize>,
    }

    impl Proxy {
        fn start(upstream: String) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let proxy = Self {
                addr: listener.local_addr().unwrap().to_string(),
                upstream: Arc::new(Mutex::new(upstream)),
                mode: Arc::new(Mutex::new(Relay::Pass)),
                open: Arc::default(),
                accepted: Arc::default(),
            };
            let p = proxy.clone();
            thread::spawn(move || {
                for client in listener.incoming() {
                    p.relay(client.unwrap());
                }
            });
            proxy
        }

        fn relay(&self, mut client: TcpStream) {
            self.accepted.fetch_add(1, Ordering::SeqCst);
            let mode = *self.mode.lock().unwrap();
            if mode == Relay::Drop {
                return;
            }
            let mut server = TcpStream::connect(self.upstream.lock().unwrap().as_str()).unwrap();
            if mode == Relay::DropAfterConfirm {
                let mut buf = [0; 4096];
                let n = client.read(&mut buf).unwrap();
                server.write_all(&buf[..n]).unwrap();
                let n = server.read(&mut buf).unwrap();
                client.write_all(&buf[..n]).unwrap();
                return;
            }
            let mut open = self.open.lock().unwrap();
            for (from, to) in [(&client, &server), (&server, &client)] {
                let mut from = from.try_clone().unwrap();
                let mut to = to.try_clone().unwrap();
                thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(Shutdown::Write);
                });
            }
            open.push(client);
            open.push(server);
        }

        /// The network goes: every open connection is closed with no word from either end.
        fn cut(&self) {
            for s in self.open.lock().unwrap().drain(..) {
                let _ = s.shutdown(Shutdown::Both);
            }
        }

        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::SeqCst)
        }
    }

    /// Runs the window's messages, timers included, until `done`.
    fn pump_until(window: Window, what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            ffi::pump();
            if done() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}; the title is {:?}",
                ffi::text(window)
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Runs the messages for long enough that an attempt, had one been made, would have reached the relay.
    fn linger() {
        let until = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < until {
            ffi::pump();
            thread::sleep(Duration::from_millis(5));
        }
    }

    struct Live {
        proxy: Proxy,
        app: Rc<App>,
        window: Window,
        said: Said,
    }

    impl Live {
        /// A window connected through a relay, with any certificate accepted on the first attempt, so that only the
        /// retry's own pin can refuse one.
        fn connect(upstream: String, given: &[&str], set: impl FnOnce(&mut App)) -> Self {
            let proxy = Proxy::start(upstream);
            let (dialogs, said) = dialogs(false);
            let mut given = given.to_vec();
            given.push("--insecure-trust-any");
            let (app, window) = hidden_window_with(&proxy.addr, &given, |app| {
                app.dialogs = dialogs;
                app.retry_ms = 20;
                set(app);
            });
            app.start(window);
            let live = Self {
                proxy,
                app,
                window,
                said,
            };
            live.until_connected();
            live
        }

        fn until_connected(&self) {
            pump_until(self.window, "the desktop", || self.app.active.get());
        }

        fn until_title(&self, part: &str) {
            pump_until(self.window, part, || ffi::text(self.window).contains(part));
        }

        /// Cuts the link and waits until the window has seen it.
        fn cut(&self) {
            self.proxy.cut();
            pump_until(self.window, "the loss", || !self.app.active.get());
        }

        fn end(self) {
            self.proxy.cut();
            ffi::destroy(self.window);
        }
    }

    #[test]
    fn a_lost_link_is_reconnected_with_the_certificate_of_the_lost_session() {
        let (server, fingerprint) = lab(0);
        let live = Live::connect(server, &["--reconnect"], |_| {});
        assert_eq!(live.app.options.borrow().trust, TrustPolicy::InsecureAny);
        live.cut();
        assert!(
            ffi::text(live.window).contains("retrying in"),
            "{}",
            ffi::text(live.window)
        );
        live.until_connected();
        assert!(ffi::text(live.window).contains(" - connected - "));
        assert_eq!(live.proxy.accepted(), 2);
        assert_eq!(
            live.app.options.borrow().trust,
            TrustPolicy::Pin(vec![fingerprint])
        );
        assert!(live.said.borrow().is_empty(), "{:?}", live.said);
        live.end();
    }

    #[test]
    fn without_the_switch_a_lost_link_is_not_reconnected() {
        let (server, _) = lab(0);
        let live = Live::connect(server, &[], |_| {});
        live.cut();
        linger();
        assert_eq!(live.proxy.accepted(), 1);
        assert!(ffi::text(live.window).contains(" - disconnected - "));
        live.end();
    }

    #[test]
    fn a_disconnect_the_server_sent_is_not_retried() {
        // `rdpserve` sends the Disconnect Provider Ultimatum after its last frame.
        let (server, _) = lab(20);
        let live = Live::connect(server, &["--reconnect"], |_| {});
        pump_until(live.window, "the server's end", || !live.app.active.get());
        linger();
        assert_eq!(live.proxy.accepted(), 1);
        assert!(
            ffi::text(live.window).contains(" - disconnected - "),
            "{}",
            ffi::text(live.window)
        );
        live.end();
    }

    #[test]
    fn a_certificate_change_stops_the_retries_without_a_question() {
        let (server, first) = lab(0);
        let (other, _) = lab(0);
        let live = Live::connect(server, &["--reconnect"], |_| {});
        *live.proxy.upstream.lock().unwrap() = other;
        live.cut();
        live.until_title("the certificate changed");
        linger();
        assert_eq!(live.proxy.accepted(), 2);
        assert!(live.app.failed.get());
        assert_eq!(
            live.app.options.borrow().trust,
            TrustPolicy::Pin(vec![first])
        );
        let said = live.said.borrow().clone();
        assert!(said.len() == 1 && said[0].starts_with("TELL "), "{said:?}");
        live.end();
    }

    #[test]
    fn a_refused_sign_in_is_not_tried_again() {
        let (server, _) = lab(0);
        let live = Live::connect(server, &["--reconnect"], |_| {});
        live.app.options.borrow_mut().credentials =
            Credentials::new("", ACCOUNT.0, "another-password-not-real");
        live.cut();
        live.until_title("reconnect stopped");
        linger();
        assert_eq!(live.proxy.accepted(), 2);
        assert!(live.said.borrow().is_empty(), "{:?}", live.said);
        live.end();
    }

    #[test]
    fn five_failed_attempts_and_no_more_wherever_the_link_fails() {
        let (server, _) = lab(0);
        for mode in [Relay::Drop, Relay::DropAfterConfirm] {
            let live = Live::connect(server.clone(), &["--reconnect"], |app| app.retry_ms = 5);
            *live.proxy.mode.lock().unwrap() = mode;
            live.cut();
            live.until_title("gave up after 5 attempts");
            linger();
            assert_eq!(live.proxy.accepted(), 6);
            live.end();
        }
    }

    /// A server that accepts and drops at once must not be retried for ever.
    #[test]
    fn the_count_starts_again_only_after_a_session_that_lasted() {
        let (server, _) = lab(0);
        for (stable, after_two) in [(Duration::from_secs(3600), 2), (Duration::ZERO, 1)] {
            let live = Live::connect(server.clone(), &["--reconnect"], |app| app.stable = stable);
            for _ in 0..2 {
                live.cut();
                live.until_connected();
            }
            assert_eq!(live.app.attempts.get(), after_two, "{stable:?}");
            live.end();
        }
    }

    #[test]
    fn closing_the_window_or_disconnecting_ends_the_retries() {
        let (server, _) = lab(0);
        for menu in [false, true] {
            let live = Live::connect(server.clone(), &["--reconnect"], |app| app.retry_ms = 500);
            live.cut();
            assert!(live.app.waiting.get());
            let handler: &dyn ffi::Handler = live.app.as_ref();
            if menu {
                handler.message(live.window, ffi::WM_COMMAND, usize::from(DISCONNECT), 0);
                assert!(ffi::text(live.window).contains(" - disconnected - "));
            } else {
                handler.message(live.window, ffi::WM_CLOSE, 0, 0);
                assert!(ffi::text(live.window).is_empty(), "destroyed");
            }
            linger();
            // A timer message already on its way changes nothing either.
            handler.message(live.window, ffi::WM_TIMER, RETRY_TIMER, 0);
            linger();
            assert_eq!(live.proxy.accepted(), 1, "menu: {menu}");
            live.end();
        }
    }

    #[test]
    fn a_disconnect_during_an_attempt_is_the_last_of_them() {
        let (server, _) = lab(0);
        let live = Live::connect(server, &["--reconnect"], |_| {});
        live.cut();
        // The timer has fired and the attempt is on its way.
        pump_until(live.window, "the attempt", || !live.app.waiting.get());
        let handler: &dyn ffi::Handler = live.app.as_ref();
        handler.message(live.window, ffi::WM_COMMAND, usize::from(DISCONNECT), 0);
        live.until_title(" - disconnected - ");
        linger();
        assert!(live.proxy.accepted() <= 2);
        assert!(
            ffi::text(live.window).contains(" - disconnected - "),
            "{}",
            ffi::text(live.window)
        );
        live.end();
    }

    #[test]
    fn a_retry_keeps_the_cookie_and_the_first_certificate_and_ignores_late_news() {
        let (dialogs, said) = dialogs(false);
        let (app, window) = hidden_window_with("h", &["--reconnect"], |app| {
            app.dialogs = dialogs;
            app.retry_ms = 60_000;
        });
        let end = |e: Ended| {
            let session = Session::idle(rdpconnect::view::Hub::new(false, false));
            session.remote().ended = Some(e);
            *app.session.borrow_mut() = Some(session);
            app.done.set(false);
            app.news(window);
        };
        let mut lost = ended(true, Some(fp(1)), None);
        lost.link_lost = true;
        lost.cookie = Some(ArcScPrivatePacket {
            version: 1,
            logon_id: 7,
            arc_random_bits: [9; 16],
        });
        end(lost);
        assert!(app.waiting.get());
        assert_eq!(app.options.borrow().trust, TrustPolicy::Pin(vec![fp(1)]));
        assert_eq!(
            app.options.borrow().reconnect.cookie.map(|c| c.logon_id),
            Some(7)
        );
        // The other thread of the ended session still says the desktop is live.
        let title = ffi::text(window);
        app.session.borrow().as_ref().unwrap().remote().active = true;
        app.news(window);
        assert!(!app.active.get() && app.recovering.get());
        assert_eq!(ffi::text(window), title);
        // An attempt that saw another certificate neither adopts it nor asks.
        end(ended(
            false,
            Some(fp(2)),
            Some(Refusal::FingerprintMismatch),
        ));
        assert_eq!(app.options.borrow().trust, TrustPolicy::Pin(vec![fp(1)]));
        assert!(!app.recovering.get());
        assert_eq!(said.borrow().len(), 1);
        assert!(said.borrow()[0].starts_with("TELL "), "{said:?}");
        ffi::destroy(window);
    }

    /// MS-RDPBCGR 3.2.5.6.1.
    #[test]
    fn a_refused_cookie_is_not_presented_again() {
        let (app, window) = hidden_window_with("h", &["--reconnect"], |app| app.retry_ms = 60_000);
        let cookie = |logon_id| ArcScPrivatePacket {
            version: 1,
            logon_id,
            arc_random_bits: [9; 16],
        };
        let held = || app.options.borrow().reconnect.cookie.map(|c| c.logon_id);
        let end = |e: Ended| {
            let session = Session::idle(rdpconnect::view::Hub::new(false, false));
            session.remote().ended = Some(e);
            *app.session.borrow_mut() = Some(session);
            app.done.set(false);
            app.news(window);
        };
        let mut lost = ended(true, Some(fp(1)), None);
        lost.link_lost = true;
        lost.cookie = Some(cookie(7));
        end(lost.clone());
        assert_eq!(held(), Some(7));
        // An attempt that never reached the desktop was told the cookie failed.
        let mut refused = ended(false, Some(fp(1)), None);
        refused.link_lost = true;
        refused.cookie_refused = true;
        end(refused);
        assert_eq!(held(), None);
        // A cookie issued after the refusal is the one to keep.
        lost.cookie_refused = true;
        lost.cookie = Some(cookie(8));
        end(lost);
        assert_eq!(held(), Some(8));
        ffi::destroy(window);
    }

    /// Once a retried desktop is live the recovery is over: what ends it next is an ordinary end.
    #[test]
    fn a_live_desktop_ends_the_recovery() {
        let (app, window) = hidden_window_with("h", &["--reconnect"], |app| app.retry_ms = 60_000);
        let next = |active: bool, e: Option<Ended>| {
            let session = Session::idle(rdpconnect::view::Hub::new(false, false));
            session.remote().active = active;
            session.remote().ended = e;
            *app.session.borrow_mut() = Some(session);
            app.done.set(false);
            app.news(window);
        };
        let mut lost = ended(true, Some(fp(1)), None);
        lost.link_lost = true;
        next(false, Some(lost));
        assert!(app.recovering.get());
        next(true, None);
        assert!(app.active.get() && !app.recovering.get());
        // The server ends it: not "reconnect stopped".
        let mut over = ended(true, Some(fp(1)), None);
        over.error = None;
        next(false, Some(over));
        assert_eq!(ffi::text(window), "h - disconnected - rdpwin");
        ffi::destroy(window);
    }

    #[test]
    fn a_loss_that_crosses_the_persons_disconnect_is_not_retried() {
        let (dialogs, said) = dialogs(false);
        let (app, window) = hidden_window_with("h", &["--reconnect"], |app| {
            app.dialogs = dialogs;
            app.retry_ms = 60_000;
        });
        *app.session.borrow_mut() = Some(Session::idle(rdpconnect::view::Hub::new(false, false)));
        app.disconnect();
        let mut lost = ended(true, Some(fp(1)), None);
        lost.link_lost = true;
        app.session.borrow().as_ref().unwrap().remote().ended = Some(lost.clone());
        app.news(window);
        assert!(!app.waiting.get() && !app.recovering.get());
        // And an attempt the person gave up on ends quietly, however it ended.
        app.attempts.set(1);
        lost.reached_active = false;
        app.done.set(false);
        app.session.borrow().as_ref().unwrap().remote().ended = Some(lost);
        app.news(window);
        assert_eq!(ffi::text(window), "h - disconnected - rdpwin");
        assert!(said.borrow().is_empty(), "{said:?}");
        ffi::destroy(window);
    }
}
