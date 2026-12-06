//! The session window: paints the picture, sends the mouse and keyboard, and shows where the connection stands in its
//! title.

use std::cell::{Cell, RefCell};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rdpconnect::view::input::Command;
use rdpconnect::{Options, TrustPolicy};

use crate::args::Args;
use crate::connect::Target;
use crate::ffi::{self, Window};
use crate::session::{Ended, Session};
use crate::{framebuf, keys, scale};

const CLASS: &str = "rdpwin.session";
const CTRL_ALT_DEL: u16 = 101;
const DISCONNECT: u16 = 102;
/// Closing waits this long for the connection to say goodbye.
const CLOSE_TIMER: usize = 1;
const CLOSE_MS: u32 = 3000;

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

struct App {
    host: String,
    options: RefCell<Options>,
    view_only: bool,
    clipboard: bool,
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
}

impl App {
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
        *self.session.borrow_mut() = Some(session);
        self.title(window, "connecting");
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
        // Take everything under the borrow, act after it: some of the calls below send messages back to us.
        let (active, desktop, pointer, clip, ended) = {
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
            (r.active, desktop, r.pointer.take(), r.clip.take(), ended)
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
            eprintln!("rdpwin: connected, desktop {}x{}", desktop.0, desktop.1);
            self.title(
                window,
                if self.view_only {
                    "connected (view only)"
                } else {
                    "connected"
                },
            );
            if ffi::has_focus(window) {
                self.sync_toggles();
            }
        }
        ffi::invalidate(window);
        if let Some(ended) = ended {
            self.ended(window, ended);
        }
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
        let refused = matches!(self.options.borrow().trust, TrustPolicy::Refuse);
        if let (true, false, Some(fp)) = (refused, ended.reached_active, ended.fingerprint) {
            // Nothing but the TLS handshake has happened: no credential has left this machine.
            let shown = fp.colon_hex();
            eprintln!("rdpwin: server certificate SHA-256: {shown}");
            self.title(window, "certificate not trusted yet");
            // Two lines of sixteen octets.
            let (left, right) = shown.split_at(shown.len() / 2);
            let right = right.trim_start_matches(':');
            let question = format!(
                "The server presented this certificate (SHA-256):\n\n{left}\n{right}\n\n\
                 It has not been checked. Compare it with the fingerprint you know for this server.\n\n\
                 Trust it for this connection and sign in?"
            );
            if ffi::ask_yes_no(window, "rdpwin - server certificate", &question) {
                self.options.borrow_mut().trust = TrustPolicy::Pin(vec![fp]);
                self.start(window);
            } else {
                self.failed.set(true);
                self.title(window, "certificate refused");
            }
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
            ffi::message_box(Some(window), "rdpwin", &text, ffi::MB_ICONERROR);
        }
    }

    /// Asks the connection to leave. True while there is one to wait for.
    fn disconnect(&self) -> bool {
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
            ffi::WM_SIZE => ffi::invalidate(window),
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
    let mut options = Options::new(target.credentials);
    options.width = args.width;
    options.height = args.height;
    options.trust = args.trust.clone();
    options.connect_timeout = Duration::from_secs(30);
    options.channels.view_clipboard = target.clipboard && !args.view_only;
    let clipboard = options.channels.view_clipboard;

    let app = Rc::new(App {
        host: target.host,
        options: RefCell::new(options),
        view_only: args.view_only,
        clipboard,
        session: RefCell::new(None),
        pointer: RefCell::default(),
        active: Cell::new(false),
        desktop: Cell::new((i32::from(args.width), i32::from(args.height))),
        buttons: Cell::new(0),
        own_clip: Cell::new(0),
        closing: Cell::new(false),
        failed: Cell::new(false),
    });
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
    ffi::size_client(window, (i32::from(args.width), i32::from(args.height)));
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
