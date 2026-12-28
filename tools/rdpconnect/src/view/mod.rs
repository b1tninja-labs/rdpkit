//! The interactive viewer (`--view`): the remote desktop on a `<canvas>` in a browser on this machine.
//!
//! * [`http`] is the loopback web server and its refusals (token, `Host`, `Origin`, sizes, connection count);
//! * [`frame`] is the mirrored picture and the binary rectangles the page draws;
//! * [`input`] is what the page posts and the RDP input events it becomes;
//! * [`Hub`] is what the connection thread and the web server share;
//! * [`Bridge`] is the connection thread's side: publish the screen, send the input.
//!
//! The page (`page.html`) is one self-contained file with no library. The credentials are not known to this module:
//! nothing here holds, serves or logs them. What the person types is turned into input events and not written anywhere.

// Test shorthand only.
#![cfg_attr(test, allow(clippy::assert_is_empty, clippy::unnecessary_wraps))]

pub mod frame;
pub mod http;
pub mod input;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rdpkit::input::{FastPathEvent, InputPduData, PTRFLAGS_MOVE, SlowPathEvent};
use rdpkit::screen::{PointerState, Screen};
use rdpkit::session::Session;

pub use http::Server;

use crate::resize::Debounce;
use crate::script::DEFAULT_PACE_MS;

/// The most commands waiting for the connection thread.
const MAX_QUEUED: usize = 4096;
/// Input events per PDU, as the scripted input paces them (a Windows server loses input sent in a burst).
const PER_PDU: usize = 16;
/// The shortest time between two copies of the screen to the viewer.
const PUBLISH_MS: u64 = 20;
/// With keys or buttons held and no request from any page for this long, they are released.
const ABANDONED: Duration = Duration::from_secs(15);
/// The codes of the refused-resize notice in the frame flags run from 1 to this (five bits; 0 is no notice).
const NOTICES: u8 = 31;
/// The smallest and largest desktop edge a resize request is clamped to (MS-RDPEDISP 2.2.2.2.1: 200 to 8192).
pub const RESIZE_MIN: u32 = 200;
/// See [`RESIZE_MIN`].
pub const RESIZE_MAX: u32 = 8192;

/// The connection as the page shows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Connection {
    /// Not yet active.
    #[default]
    Connecting,
    /// The desktop is live.
    Active,
    /// Over.
    Ended,
}

/// Why a request that would act on the session was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The viewer is view only, the clipboard is not hosted, or resize is not offered.
    NotAllowed,
    /// Too much is waiting already; try again.
    Busy,
}

/// What the two threads share.
struct Inner {
    mirror: frame::Mirror,
    connection: Connection,
    pointer: Vec<u8>,
    pointer_seq: u32,
    clip_remote: String,
    clip_seq: u32,
    clip_local: Option<String>,
    commands: VecDeque<input::Command>,
    disconnect: bool,
    closing: bool,
    last_request: Instant,
    end_delivered: bool,
    resize: Option<(u32, u32)>,
    resize_refusal: Option<String>,
    /// Counts the refusals, 1 to [`NOTICES`] and round again.
    refusals: u8,
}

impl Inner {
    fn notice(&self) -> u8 {
        if self.resize_refusal.is_some() {
            self.refusals
        } else {
            0
        }
    }
}

/// The meeting point of the connection and the web server. It holds pixels, pointer images, clipboard text and pending
/// input; its `Debug` shows none of them.
pub struct Hub {
    inner: Mutex<Inner>,
    changed: Condvar,
    view_only: bool,
    clipboard: bool,
    resize_offered: AtomicBool,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Hub(view_only {}, clipboard {}, contents redacted)",
            self.view_only, self.clipboard
        )
    }
}

/// What a page has already seen, from its frame request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// Picture sequence number.
    pub frame: u32,
    /// Pointer sequence number.
    pub pointer: u32,
    /// Clipboard sequence number.
    pub clip: u32,
    /// Connection state code.
    pub state: u8,
}

impl Hub {
    /// A hub. `view_only` refuses input and clipboard text from the page; `clipboard` says the clipboard channel is
    /// hosted for the viewer.
    #[must_use]
    pub fn new(view_only: bool, clipboard: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                mirror: frame::Mirror::default(),
                connection: Connection::default(),
                pointer: vec![0; 10],
                pointer_seq: 0,
                clip_remote: String::new(),
                clip_seq: 0,
                clip_local: None,
                commands: VecDeque::new(),
                disconnect: false,
                closing: false,
                last_request: Instant::now(),
                end_delivered: false,
                resize: None,
                resize_refusal: None,
                refusals: 0,
            }),
            changed: Condvar::new(),
            view_only,
            clipboard,
            resize_offered: AtomicBool::new(false),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic elsewhere leaves plain data behind; the viewer carries on with it.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the clipboard is hosted for the viewer.
    #[must_use]
    pub fn clipboard(&self) -> bool {
        self.clipboard
    }

    // The page's side.

    /// The frame message for a page that has seen `seen`, waiting up to `wait` for something new.
    #[must_use]
    pub fn frame(&self, seen: Seen, wait: Duration) -> Vec<u8> {
        self.frame_noting(seen, None, wait)
    }

    /// [`Self::frame`] for a page that also follows the refused-resize notice: with `notice` the code the page last
    /// showed (bits 3 to 7 of the flags; 0 for none), a different one is news too.
    #[must_use]
    pub fn frame_noting(&self, seen: Seen, notice: Option<u8>, wait: Duration) -> Vec<u8> {
        let deadline = Instant::now() + wait;
        let mut g = self.lock();
        g.last_request = Instant::now();
        while g.mirror.seq() == seen.frame
            && g.pointer_seq == seen.pointer
            && g.clip_seq == seen.clip
            && g.connection as u8 == seen.state
            && notice.is_none_or(|n| n == g.notice())
            && !g.closing
        {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            g = self
                .changed
                .wait_timeout(g, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let meta = frame::Meta {
            state: g.connection as u8,
            flags: u8::from(self.view_only)
                | (u8::from(self.clipboard) << 1)
                | (u8::from(self.resize_offered()) << 2)
                | (g.notice() << 3),
            pointer_seq: g.pointer_seq,
            clip_seq: g.clip_seq,
        };
        let msg = g.mirror.encode(seen.frame, meta);
        g.end_delivered |= g.connection == Connection::Ended;
        msg
    }

    /// The pointer message: kind (0 default, 1 hidden, 2 image), a zero octet, width, height, hot spot x and y (2
    /// octets each, little-endian) and, for an image, its R, G, B, A.
    #[must_use]
    pub fn pointer(&self) -> Vec<u8> {
        self.lock().pointer.clone()
    }

    /// The last text the server copied.
    #[must_use]
    pub fn clipboard_text(&self) -> String {
        self.lock().clip_remote.clone()
    }

    /// Queues input.
    ///
    /// # Errors
    /// [`Refused`] for a view-only viewer or a full queue; nothing is queued then.
    pub fn push_input(&self, commands: Vec<input::Command>) -> Result<(), Refused> {
        if self.view_only {
            return Err(Refused::NotAllowed);
        }
        let mut g = self.lock();
        g.last_request = Instant::now();
        if g.commands.len() + commands.len() > MAX_QUEUED {
            return Err(Refused::Busy);
        }
        g.commands.extend(commands);
        Ok(())
    }

    /// Offers `text` as the clipboard of this side.
    ///
    /// # Errors
    /// [`Refused::NotAllowed`] for a view-only viewer or one without the clipboard.
    pub fn push_clipboard(&self, text: String) -> Result<(), Refused> {
        if self.view_only || !self.clipboard {
            return Err(Refused::NotAllowed);
        }
        self.lock().clip_local = Some(text);
        Ok(())
    }

    /// Asks for the remote desktop to be `width` by `height`. The width is rounded down to even and both edges are
    /// clamped to [`RESIZE_MIN`]..=[`RESIZE_MAX`] (MS-RDPEDISP 2.2.2.2.1); only the latest request is kept. It stays
    /// pending until the connection side takes it with [`Self::take_resize`].
    ///
    /// # Errors
    /// [`Refused::NotAllowed`] for a view-only viewer or a run that does not offer resize
    /// ([`Self::set_resize_offered`]); nothing is kept then.
    pub fn request_resize(&self, width: u32, height: u32) -> Result<(), Refused> {
        if self.view_only || !self.resize_offered() {
            return Err(Refused::NotAllowed);
        }
        let w = (width & !1).clamp(RESIZE_MIN, RESIZE_MAX);
        let h = height.clamp(RESIZE_MIN, RESIZE_MAX);
        let mut g = self.lock();
        g.last_request = Instant::now();
        g.resize = Some((w, h));
        Ok(())
    }

    /// Says that this run can resize the remote desktop (the page then sends its size). Off by default.
    pub fn set_resize_offered(&self, offered: bool) {
        self.resize_offered.store(offered, Ordering::Relaxed);
    }

    /// Whether this run can resize the remote desktop.
    #[must_use]
    pub fn resize_offered(&self) -> bool {
        self.resize_offered.load(Ordering::Relaxed)
    }

    /// Asks the connection thread to leave.
    pub fn request_disconnect(&self) {
        self.lock().disconnect = true;
    }

    /// Releases every waiting frame request (the server is shutting down).
    pub fn close(&self) {
        self.lock().closing = true;
        self.changed.notify_all();
    }

    /// Whether some page has been told that the connection ended.
    #[must_use]
    pub fn end_delivered(&self) -> bool {
        self.lock().end_delivered
    }

    // The connection's side.

    /// Takes the dirty part of `screen` into the mirror, and its pointer.
    pub fn publish(&self, screen: &mut Screen) {
        let dirty = screen.take_dirty();
        let pointer = pointer_message(screen);
        let mut g = self.lock();
        let mut news = false;
        if let (Some((w, h)), Some(bgra)) = (screen.size(), screen.bgra()) {
            news = g.mirror.update(w, h, bgra, dirty);
        }
        if g.pointer != pointer {
            g.pointer = pointer;
            g.pointer_seq = g.pointer_seq.wrapping_add(1);
            news = true;
        }
        drop(g);
        if news {
            self.changed.notify_all();
        }
    }

    /// Records the connection state.
    pub fn set_connection(&self, connection: Connection) {
        let mut g = self.lock();
        if g.connection != connection {
            g.connection = connection;
            drop(g);
            self.changed.notify_all();
        }
    }

    /// Records text the server copied.
    pub fn set_remote_clipboard(&self, text: String) {
        let mut g = self.lock();
        g.clip_remote = text;
        g.clip_seq = g.clip_seq.wrapping_add(1);
        drop(g);
        self.changed.notify_all();
    }

    /// The text the page offered since the last call.
    #[must_use]
    pub fn take_local_clipboard(&self) -> Option<String> {
        self.lock().clip_local.take()
    }

    /// The size the page asked for since the last call (the latest request only).
    #[must_use]
    pub fn take_resize(&self) -> Option<(u32, u32)> {
        self.lock().resize.take()
    }

    /// Records what became of the last layout that was due: `Some` says why it was not sent, `None` that it was.
    pub fn set_resize_refusal(&self, refusal: Option<String>) {
        let mut g = self.lock();
        let before = g.notice();
        if refusal.is_some() && refusal != g.resize_refusal {
            g.refusals = g.refusals % NOTICES + 1;
        }
        g.resize_refusal = refusal;
        if g.notice() != before {
            drop(g);
            self.changed.notify_all();
        }
    }

    /// Why the last layout that was due was not sent, when it was not. For a front end that shows it.
    /// The page is told by the frame flags and fetches the text (`GET /refusal`).
    #[must_use]
    pub fn resize_refusal(&self) -> Option<String> {
        self.lock().resize_refusal.clone()
    }

    /// Whether the person asked to disconnect.
    #[must_use]
    pub fn disconnect_requested(&self) -> bool {
        self.lock().disconnect
    }

    fn take_commands(&self) -> Vec<input::Command> {
        self.lock().commands.drain(..).collect()
    }

    fn abandoned(&self) -> bool {
        self.lock().last_request.elapsed() >= ABANDONED
    }
}

fn pointer_message(screen: &Screen) -> Vec<u8> {
    let mut out = vec![0u8; 10];
    match screen.pointer() {
        PointerState::Default => {}
        PointerState::Hidden => out[0] = 1,
        PointerState::Shape(_) => {
            if let Some(p) = screen.pointer_shape() {
                out[0] = 2;
                for (i, v) in [p.width, p.height, p.hot_x, p.hot_y]
                    .into_iter()
                    .enumerate()
                {
                    out[2 + i * 2..4 + i * 2].copy_from_slice(&v.to_le_bytes());
                }
                out.extend_from_slice(&p.rgba);
            }
        }
    }
    out
}

/// The connection thread's side of the viewer.
#[derive(Debug)]
pub struct Bridge {
    hub: Arc<Hub>,
    held: input::State,
    queue: VecDeque<FastPathEvent>,
    next_send: u64,
    next_publish: u64,
    debounce: Debounce,
}

fn is_motion(e: FastPathEvent) -> bool {
    matches!(e, FastPathEvent::Mouse(p) if p.flags == PTRFLAGS_MOVE)
}

impl Bridge {
    /// A bridge to `hub`.
    #[must_use]
    pub fn new(hub: Arc<Hub>) -> Self {
        Self {
            hub,
            held: input::State::default(),
            queue: VecDeque::new(),
            next_send: 0,
            next_publish: 0,
            debounce: Debounce::default(),
        }
    }

    /// The hub.
    #[must_use]
    pub fn hub(&self) -> &Hub {
        &self.hub
    }

    /// Feeds the page's latest resize request into the debounce and returns the size to send now, if one is due. A
    /// request is held until `ready` (the Display Control channel is open and the server limits are known) and until
    /// it has been quiet for [`crate::resize::QUIET_MS`]; `generation` changes when the channel was opened afresh.
    pub fn due_resize(&mut self, now_ms: u64, ready: bool, generation: u32) -> Option<(u32, u32)> {
        if let Some(size) = self.hub.take_resize() {
            self.debounce.request(now_ms, size);
        }
        self.debounce.poll(now_ms, ready, generation)
    }

    /// Copies the screen to the viewer, at most every few milliseconds unless `force`.
    pub fn publish(&mut self, screen: &mut Screen, now_ms: u64, force: bool) {
        if force || now_ms >= self.next_publish {
            self.next_publish = now_ms + PUBLISH_MS;
            self.hub.publish(screen);
        }
    }

    /// Turns the waiting commands into events (consecutive motion collapses to the last position).
    fn gather(&mut self, size: (u16, u16), server_flags: u16) {
        let mut commands = self.hub.take_commands();
        if commands.is_empty() && self.held.holding() && self.hub.abandoned() {
            commands.push(input::Command::ReleaseAll);
        }
        let mut events = Vec::new();
        for c in commands {
            self.held.apply(c, size, server_flags, &mut events);
        }
        for e in events {
            if is_motion(e) && self.queue.back().copied().is_some_and(is_motion) {
                self.queue.pop_back();
            }
            self.queue.push_back(e);
        }
    }

    /// Sends the next PDU of input when one is due. Call while the session is active.
    ///
    /// # Errors
    /// What the session refuses both encodings with.
    pub fn send_input(
        &mut self,
        session: &mut Session,
        now_ms: u64,
        size: (u16, u16),
        server_flags: u16,
    ) -> Result<(), rdpkit::Error> {
        self.gather(size, server_flags);
        if self.queue.is_empty() || now_ms < self.next_send {
            return Ok(());
        }
        let n = self.queue.len().min(PER_PDU);
        let chunk: Vec<FastPathEvent> = self.queue.drain(..n).collect();
        self.next_send = now_ms + DEFAULT_PACE_MS;
        if session.send_fast_path_input(&chunk).is_ok() {
            return Ok(());
        }
        let events = chunk
            .iter()
            .filter_map(input::slow)
            .map(|event| SlowPathEvent {
                event_time: 0,
                event,
            })
            .collect();
        session.send_input(InputPduData { events })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use input::{Command, parse};

    #[test]
    fn view_only_takes_no_input_and_no_clipboard() {
        let hub = Hub::new(true, true);
        assert_eq!(
            hub.push_input(vec![Command::CtrlAltDel]),
            Err(Refused::NotAllowed)
        );
        assert_eq!(hub.push_clipboard("x".into()), Err(Refused::NotAllowed));
        assert!(hub.take_commands().is_empty());
        assert_eq!(hub.take_local_clipboard(), None);
        let no_clip = Hub::new(false, false);
        assert_eq!(no_clip.push_clipboard("x".into()), Err(Refused::NotAllowed));
        assert_eq!(no_clip.push_input(vec![Command::CtrlAltDel]), Ok(()));
    }

    #[test]
    fn the_queue_is_bounded() {
        let hub = Hub::new(false, false);
        assert_eq!(
            hub.push_input(vec![Command::ReleaseAll; MAX_QUEUED]),
            Ok(())
        );
        assert_eq!(
            hub.push_input(vec![Command::ReleaseAll]),
            Err(Refused::Busy)
        );
        assert_eq!(hub.take_commands().len(), MAX_QUEUED);
    }

    #[test]
    fn consecutive_motion_collapses_but_a_click_keeps_its_place() {
        let hub = Hub::new(false, false);
        let mut bridge = Bridge::new(Arc::clone(&hub));
        hub.push_input(parse("m 1 1\nm 2 2\nm 3 3\nb d 0 3 3\nm 4 4\nm 5 5").unwrap())
            .unwrap();
        bridge.gather((100, 100), 0);
        let at: Vec<(u16, u16)> = bridge
            .queue
            .iter()
            .map(|e| match e {
                FastPathEvent::Mouse(p) => (p.flags, p.x),
                _ => (0, 0),
            })
            .collect();
        assert_eq!(at, [(0x0800, 3), (0x9000, 3), (0x0800, 5)]);
    }

    #[test]
    fn a_frame_request_returns_at_once_when_there_is_news_and_waits_when_not() {
        let hub = Hub::new(false, false);
        let first = hub.frame(Seen::default(), Duration::ZERO);
        assert_eq!((first[12], first[13]), (0, 0));
        let t = Instant::now();
        let _ = hub.frame(Seen::default(), Duration::from_millis(80));
        assert!(t.elapsed() >= Duration::from_millis(70), "no news: wait");
        let waiter = {
            let hub = Arc::clone(&hub);
            std::thread::spawn(move || hub.frame(Seen::default(), Duration::from_secs(20)))
        };
        std::thread::sleep(Duration::from_millis(30));
        let t = Instant::now();
        hub.set_connection(Connection::Ended);
        assert_eq!(waiter.join().unwrap()[12], 2);
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(hub.end_delivered());
    }

    #[test]
    fn the_screen_reaches_the_frame_and_debug_shows_nothing() {
        let hub = Hub::new(false, true);
        let mut screen = Screen::new();
        screen.set_desktop_size(8, 4).unwrap();
        hub.publish(&mut screen);
        let msg = hub.frame(Seen::default(), Duration::ZERO);
        assert_eq!(&msg[8..12], &[8, 0, 4, 0]);
        assert_eq!(msg.len(), frame::HEADER_LEN + 8 + 8 * 4 * 4);
        assert_eq!(msg[13], 2, "clipboard flag");
        hub.set_remote_clipboard("private words".into());
        assert!(!format!("{hub:?}").contains("private"));
    }

    #[test]
    fn a_resize_request_is_clamped_evened_and_the_last_one_wins() {
        let hub = Hub::new(false, false);
        assert_eq!(hub.request_resize(800, 600), Err(Refused::NotAllowed));
        assert_eq!(hub.take_resize(), None, "not offered, nothing kept");
        hub.set_resize_offered(true);
        hub.request_resize(10, 10).unwrap();
        assert_eq!(hub.take_resize(), Some((RESIZE_MIN, RESIZE_MIN)));
        hub.request_resize(20_000, 9000).unwrap();
        assert_eq!(hub.take_resize(), Some((RESIZE_MAX, RESIZE_MAX)));
        hub.request_resize(1025, 769).unwrap();
        assert_eq!(
            hub.take_resize(),
            Some((1024, 769)),
            "width even, height as is"
        );
        hub.request_resize(800, 600).unwrap();
        hub.request_resize(1281, 721).unwrap();
        assert_eq!(hub.take_resize(), Some((1280, 721)));
        assert_eq!(hub.take_resize(), None, "taking empties it");
        // An odd width just above the minimum rounds down below it and is clamped back up.
        hub.request_resize(201, 200).unwrap();
        assert_eq!(hub.take_resize(), Some((200, 200)));
    }

    #[test]
    fn a_view_only_viewer_takes_no_resize() {
        let hub = Hub::new(true, false);
        hub.set_resize_offered(true);
        assert_eq!(hub.request_resize(800, 600), Err(Refused::NotAllowed));
        assert_eq!(hub.take_resize(), None);
    }

    #[test]
    fn the_resize_flag_reaches_the_page() {
        let hub = Hub::new(false, false);
        assert_eq!(hub.frame(Seen::default(), Duration::ZERO)[13] & 4, 0);
        hub.set_resize_offered(true);
        assert_eq!(hub.frame(Seen::default(), Duration::ZERO)[13] & 4, 4);
    }

    #[test]
    fn the_refusal_code_changes_with_the_refusal_and_never_reads_as_none_while_there_is_one() {
        let hub = Hub::new(false, false);
        let code = || hub.frame(Seen::default(), Duration::ZERO)[13] >> 3;
        assert_eq!(code(), 0);
        hub.set_resize_refusal(Some("a".into()));
        assert_eq!(code(), 1);
        hub.set_resize_refusal(Some("a".into()));
        assert_eq!(code(), 1, "the same words are not news");
        hub.set_resize_refusal(Some("b".into()));
        assert_eq!(code(), 2);
        hub.set_resize_refusal(None);
        assert_eq!(code(), 0);
        hub.set_resize_refusal(Some("b".into()));
        assert_eq!(code(), 3, "refused again after a layout went out");
        for i in 0..100 {
            hub.set_resize_refusal(Some(i.to_string()));
            assert!((1..=NOTICES).contains(&code()), "{i}");
        }
    }

    #[test]
    fn the_bridge_debounces_what_the_hub_holds() {
        let hub = Hub::new(false, false);
        let mut bridge = Bridge::new(Arc::clone(&hub));
        hub.set_resize_offered(true);
        hub.request_resize(1280, 720).unwrap();
        assert_eq!(bridge.due_resize(0, false, 0), None);
        assert_eq!(bridge.due_resize(10_000, true, 1), Some((1280, 720)));
        assert_eq!(bridge.due_resize(20_000, true, 1), None);
    }
}
