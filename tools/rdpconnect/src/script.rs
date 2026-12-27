//! The scripted-input mode (`--script FILE`): input, resize and disconnect steps driven against a live server, and the
//! lifecycle events they provoke written down as `events.txt`.
//!
//! One step per line; `#` starts a comment. Times are milliseconds on the tool's clock. Scancodes are hexadecimal,
//! optionally `e0:` prefixed for the extended form (`e0:5b` is the left Windows key).
//!
//! | Line | Effect |
//! | --- | --- |
//! | `wait MS` | do nothing for `MS` |
//! | `path auto\|fast\|slow` | the input encoding: fast-path where the server allows it (default), or one of them |
//! | `pace MS` | spacing between input PDUs of 16 events (default 5; 0 sends everything at once, 64 events a PDU; a Windows server loses events in a burst, `docs/notes/live-input.md`) |
//! | `key down\|up\|press SC` | one scancode event (`press` is down then up) |
//! | `keys TEXT` | the US-layout scancodes of an ASCII string (letters, digits, space and `.-/\:_`), shift included |
//! | `text TEXT` | Unicode keyboard events, one down and one up per UTF-16 unit |
//! | `move X Y` | pointer move |
//! | `down\|up left\|right\|middle X Y` | a button event at a position |
//! | `click left\|right\|middle X Y` | move, down, up |
//! | `xclick 1\|2 X Y` | an extended button (4 or 5) press and release |
//! | `wheel N` / `hwheel N` | vertical or horizontal rotation by `N` units (negative is down or left; 120 is one notch) |
//! | `sync caps\|num\|scroll\|none ...` | a synchronize event with those toggle keys on |
//! | `resize WxH` | a Display Control monitor layout of one primary monitor (needs the `drdynvc` channel; the run asks for it) |
//! | `screenshot NAME` | writes `NAME.png` into the output directory |
//! | `pause NAME` | creates `at-NAME` in the output directory and waits (at most 120 s) until a file `go-NAME` exists there: a rendezvous for a person or script that inspects the guest meanwhile |
//! | `shutdown` | a Shutdown Request PDU (the server may answer with a disconnect or a denial) |
//! | `disconnect` | an MCS Disconnect Provider Ultimatum, then the socket is closed |
//! | `close` | the socket is closed with nothing sent |
//!
//! Steps run only while the session is active, so a Deactivate All pauses the script until the new Demand Active has
//! been answered. The log holds step names, counts, codes and sizes; it never holds the text typed.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rdpkit::disp::{self, DispPdu, MONITOR_PRIMARY, Monitor, MonitorLayoutPdu};
use rdpkit::dvc_manager::DvcHandler;
use rdpkit::input::{
    FastPathEvent, InputEvent, InputPduData, KBDFLAGS_EXTENDED, KBDFLAGS_RELEASE, KeyboardEvent,
    PTRFLAGS_BUTTON1, PTRFLAGS_BUTTON2, PTRFLAGS_BUTTON3, PTRFLAGS_DOWN, PTRFLAGS_HWHEEL,
    PTRFLAGS_MOVE, PTRFLAGS_WHEEL, PTRFLAGS_WHEEL_NEGATIVE, PTRXFLAGS_BUTTON1, PTRXFLAGS_BUTTON2,
    PTRXFLAGS_DOWN, PointerEvent, SlowPathEvent, TS_SYNC_CAPS_LOCK, TS_SYNC_NUM_LOCK,
    TS_SYNC_SCROLL_LOCK, UnicodeKeyboardEvent, WHEEL_ROTATION_MASK,
};
use rdpkit::screen::Screen;
use rdpkit::session::{Event, Session};
use rdpkit::update::PointerUpdate;

/// Which encoding carries the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputPath {
    /// Fast path when the session allows it, slow path otherwise.
    Auto,
    /// Fast path only.
    Fast,
    /// Slow path only.
    Slow,
}

/// A mouse button.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    /// `PTRFLAGS_BUTTON1`.
    Left,
    /// `PTRFLAGS_BUTTON2`.
    Right,
    /// `PTRFLAGS_BUTTON3`.
    Middle,
}

/// One step of a script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Pause.
    Wait(u64),
    /// Choose the input encoding.
    Path(InputPath),
    /// Milliseconds between input PDUs of at most 16 events (default 5; 0 sends at once, 64 events a PDU).
    Pace(u64),
    /// One scancode event.
    Key {
        /// The scancode.
        code: u8,
        /// The extended (`E0`) form.
        extended: bool,
        /// Press, release or both (`None` is both).
        down: Option<bool>,
    },
    /// ASCII text as US-layout scancodes.
    Keys(String),
    /// Text as Unicode keyboard events.
    Text(String),
    /// Pointer move.
    Move(u16, u16),
    /// A button event.
    Button {
        /// The button.
        button: Button,
        /// Press, release or both (`None` is a click with a move first).
        down: Option<bool>,
        /// Position.
        at: (u16, u16),
    },
    /// An extended button press and release (1 is button 4, 2 is button 5).
    XClick(u8, u16, u16),
    /// Wheel rotation; `true` for the horizontal wheel.
    Wheel(i16, bool),
    /// Synchronize with these toggle bits (`TS_SYNC_*`).
    Sync(u32),
    /// Display Control resize.
    Resize(u32, u32),
    /// Write a picture.
    Screenshot(String),
    /// Rendezvous with an outside observer.
    Pause(String),
    /// Shutdown Request PDU.
    Shutdown,
    /// Disconnect Provider Ultimatum, then close.
    Disconnect,
    /// Close the socket.
    Close,
}

fn hex_u8(s: &str) -> Result<(u8, bool), String> {
    let (ext, h) = match s.to_ascii_lowercase().strip_prefix("e0:") {
        Some(r) => (true, r.to_string()),
        None => (false, s.to_ascii_lowercase()),
    };
    u8::from_str_radix(&h, 16)
        .map(|v| (v, ext))
        .map_err(|_| format!("bad scancode {s:?}"))
}

fn num<T: std::str::FromStr>(s: Option<&str>, what: &str) -> Result<T, String> {
    s.and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad or missing {what}"))
}

fn button(s: Option<&str>) -> Result<Button, String> {
    match s {
        Some("left") => Ok(Button::Left),
        Some("right") => Ok(Button::Right),
        Some("middle") => Ok(Button::Middle),
        _ => Err("button is left, right or middle".into()),
    }
}

/// Parses a script.
///
/// # Errors
/// A message with the line number.
#[allow(clippy::too_many_lines)] // one arm per step
pub fn parse(text: &str) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (word, rest) = t.split_once(' ').map_or((t, ""), |(a, b)| (a, b));
        let mut it = rest.split_whitespace();
        let at = |e: String| format!("line {}: {e}", i + 1);
        let step = (|| -> Result<Step, String> {
            Ok(match word {
                "wait" => Step::Wait(num(it.next(), "milliseconds")?),
                "pace" => Step::Pace(num(it.next(), "milliseconds")?),
                "path" => Step::Path(match it.next() {
                    Some("auto") => InputPath::Auto,
                    Some("fast") => InputPath::Fast,
                    Some("slow") => InputPath::Slow,
                    _ => return Err("path is auto, fast or slow".into()),
                }),
                "key" => {
                    let down = match it.next() {
                        Some("down") => Some(true),
                        Some("up") => Some(false),
                        Some("press") => None,
                        _ => return Err("key takes down, up or press".into()),
                    };
                    let (code, extended) = hex_u8(it.next().ok_or("missing scancode")?)?;
                    Step::Key {
                        code,
                        extended,
                        down,
                    }
                }
                "keys" => {
                    if let Some(c) = rest.chars().find(|c| ascii_scancode(*c).is_none()) {
                        return Err(format!("keys cannot type {c:?}"));
                    }
                    Step::Keys(rest.to_string())
                }
                "text" => Step::Text(rest.to_string()),
                "move" => Step::Move(num(it.next(), "x")?, num(it.next(), "y")?),
                "down" | "up" | "click" => {
                    let b = button(it.next())?;
                    let pos = (num(it.next(), "x")?, num(it.next(), "y")?);
                    Step::Button {
                        button: b,
                        down: match word {
                            "down" => Some(true),
                            "up" => Some(false),
                            _ => None,
                        },
                        at: pos,
                    }
                }
                "xclick" => {
                    let n: u8 = num(it.next(), "button 1 or 2")?;
                    if !(1..=2).contains(&n) {
                        return Err("xclick takes 1 or 2".into());
                    }
                    Step::XClick(n, num(it.next(), "x")?, num(it.next(), "y")?)
                }
                "wheel" | "hwheel" => {
                    let n: i16 = num(it.next(), "rotation")?;
                    if !(-255..=255).contains(&n) {
                        return Err("rotation is -255 to 255 (nine bits, sign extended)".into());
                    }
                    Step::Wheel(n, word == "hwheel")
                }
                "sync" => {
                    let mut f = 0;
                    for k in it.by_ref() {
                        f |= match k {
                            "caps" => TS_SYNC_CAPS_LOCK,
                            "num" => TS_SYNC_NUM_LOCK,
                            "scroll" => TS_SYNC_SCROLL_LOCK,
                            "none" => 0,
                            _ => return Err("sync takes caps, num, scroll or none".into()),
                        };
                    }
                    Step::Sync(f)
                }
                "resize" => {
                    let (w, h) = it
                        .next()
                        .and_then(|s| s.split_once('x'))
                        .ok_or("resize takes WxH")?;
                    Step::Resize(num(Some(w), "width")?, num(Some(h), "height")?)
                }
                "screenshot" => {
                    let n = it.next().ok_or("missing name")?;
                    if n.is_empty()
                        || !n
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    {
                        return Err("a screenshot name is letters, digits, _ and -".into());
                    }
                    Step::Screenshot(n.to_string())
                }
                "pause" => {
                    let n = it.next().ok_or("missing name")?;
                    if n.is_empty()
                        || !n
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    {
                        return Err("a pause name is letters, digits, _ and -".into());
                    }
                    Step::Pause(n.to_string())
                }
                "shutdown" => Step::Shutdown,
                "disconnect" => Step::Disconnect,
                "close" => Step::Close,
                _ => return Err(format!("unknown step {word:?}")),
            })
        })()
        .map_err(at)?;
        steps.push(step);
    }
    Ok(steps)
}

/// The US-layout scancode of an ASCII character and whether Shift is held (set 1 make codes).
#[must_use]
pub fn ascii_scancode(c: char) -> Option<(u8, bool)> {
    const ROW: &[(char, u8)] = &[
        ('q', 0x10),
        ('w', 0x11),
        ('e', 0x12),
        ('r', 0x13),
        ('t', 0x14),
        ('y', 0x15),
        ('u', 0x16),
        ('i', 0x17),
        ('o', 0x18),
        ('p', 0x19),
        ('a', 0x1E),
        ('s', 0x1F),
        ('d', 0x20),
        ('f', 0x21),
        ('g', 0x22),
        ('h', 0x23),
        ('j', 0x24),
        ('k', 0x25),
        ('l', 0x26),
        ('z', 0x2C),
        ('x', 0x2D),
        ('c', 0x2E),
        ('v', 0x2F),
        ('b', 0x30),
        ('n', 0x31),
        ('m', 0x32),
    ];
    let lower = c.to_ascii_lowercase();
    if let Some((_, sc)) = ROW.iter().find(|(k, _)| *k == lower) {
        return Some((*sc, c.is_ascii_uppercase()));
    }
    Some(match c {
        '1'..='9' => (0x02 + (c as u8 - b'1'), false),
        '0' => (0x0B, false),
        ' ' => (0x39, false),
        '.' => (0x34, false),
        '-' => (0x0C, false),
        '_' => (0x0C, true),
        '/' => (0x35, false),
        '\\' => (0x2B, false),
        ':' => (0x27, true),
        ';' => (0x27, false),
        _ => return None,
    })
}

/// What the Display Control channel has seen, shared between the handler the channel manager owns and the script.
#[derive(Debug, Default)]
pub struct DispState {
    /// The dynamic channel id while the channel is open.
    pub channel: Option<u32>,
    /// The server's capabilities PDU.
    pub caps: Option<disp::CapsPdu>,
    /// Messages waiting to be sent on the channel.
    pub outgoing: Vec<Vec<u8>>,
    /// Messages received.
    pub received: u32,
    /// Times the channel was opened.
    pub opened: u32,
}

/// The shared handle.
pub type DispShared = Rc<RefCell<DispState>>;

/// The Display Control endpoint of the dynamic channel manager.
pub struct DispHandler(pub DispShared);

impl DvcHandler for DispHandler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let mut s = self.0.borrow_mut();
        s.channel = Some(channel_id);
        // The server sends its capabilities again on a new channel (MS-RDPEDISP 1.3).
        s.caps = None;
        s.opened += 1;
        true
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let mut s = self.0.borrow_mut();
        s.received += 1;
        if let Ok(DispPdu::Caps(c)) = DispPdu::decode(data) {
            s.caps = Some(c);
        }
        Vec::new()
    }

    fn closed(&mut self, _channel_id: u32) {
        self.0.borrow_mut().channel = None;
    }
}

/// How the driver should go on after a call to [`Runner::advance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Call again.
    Running,
    /// Every step ran.
    Done,
    /// Close the socket now (after flushing what is queued).
    Close,
}

/// The script in progress.
pub struct Runner {
    steps: Vec<Step>,
    next: usize,
    wait_until: Option<u64>,
    path: InputPath,
    shots: PathBuf,
    /// The step log (no typed text).
    pub log: Vec<String>,
    /// Input waiting to be sent, in PDU-sized chunks.
    queue: std::collections::VecDeque<Vec<Ev>>,
    /// Milliseconds between PDUs (`pace`); zero sends at once.
    pace_ms: u64,
    next_send: u64,
    sent_events: usize,
    sent_pdus: usize,
    last_how: &'static str,
    /// The pause in progress and when it began.
    pausing: Option<(String, u64)>,
    /// Waiting for the Display Control channel and the server's capabilities since this time.
    disp_wait_since: Option<u64>,
}

/// The default spacing between input PDUs. A Windows Server 2025 guest lost, duplicated or reordered input sent in an
/// unpaced burst and kept all of it at 5 ms (`docs/notes/live-input.md`).
pub const DEFAULT_PACE_MS: u64 = 5;

/// Longest wait for the Display Control channel and the server's capabilities before a `resize` is given up.
const DISP_WAIT_MS: u64 = 15_000;

enum Ev {
    Scan { code: u8, ext: bool, down: bool },
    Uni { unit: u16, down: bool },
    Mouse(PointerEvent),
    MouseX(PointerEvent),
    Sync(u32),
}

fn slow(e: &Ev) -> InputEvent {
    match *e {
        Ev::Scan { code, ext, down } => InputEvent::Scancode(KeyboardEvent {
            flags: (if down { 0 } else { KBDFLAGS_RELEASE })
                | (if ext { KBDFLAGS_EXTENDED } else { 0 }),
            key_code: u16::from(code),
        }),
        Ev::Uni { unit, down } => InputEvent::Unicode(UnicodeKeyboardEvent {
            flags: if down { 0 } else { KBDFLAGS_RELEASE },
            unicode_code: unit,
        }),
        Ev::Mouse(p) => InputEvent::Mouse(p),
        Ev::MouseX(p) => InputEvent::MouseX(p),
        Ev::Sync(t) => InputEvent::Sync(t),
    }
}

fn fast(e: &Ev) -> FastPathEvent {
    match *e {
        Ev::Scan { code, ext, down } => FastPathEvent::Scancode {
            flags: u8::from(!down) | if ext { 2 } else { 0 },
            key_code: code,
        },
        Ev::Uni { unit, down } => FastPathEvent::Unicode {
            flags: u8::from(!down),
            unicode_code: unit,
        },
        Ev::Mouse(p) => FastPathEvent::Mouse(p),
        Ev::MouseX(p) => FastPathEvent::MouseX(p),
        Ev::Sync(t) => FastPathEvent::Sync {
            toggle_flags: u8::try_from(t & 0x1F).unwrap_or(0),
        },
    }
}

fn button_flag(b: Button) -> u16 {
    match b {
        Button::Left => PTRFLAGS_BUTTON1,
        Button::Right => PTRFLAGS_BUTTON2,
        Button::Middle => PTRFLAGS_BUTTON3,
    }
}

/// The `pointerFlags` of a wheel event: nine-bit two's complement rotation (2.2.8.1.1.3.1.1.3).
#[must_use]
pub fn wheel_flags(n: i16, horizontal: bool) -> u16 {
    let base = if horizontal {
        PTRFLAGS_HWHEEL
    } else {
        PTRFLAGS_WHEEL
    };
    if n < 0 {
        let mag = n.unsigned_abs();
        base | PTRFLAGS_WHEEL_NEGATIVE | ((0x200 - mag) & WHEEL_ROTATION_MASK & 0xFF)
    } else {
        base | (n.unsigned_abs() & 0xFF)
    }
}

impl Runner {
    /// A runner for `steps`; screenshots go to `shots` (an existing directory).
    #[must_use]
    pub fn new(steps: Vec<Step>, shots: &Path) -> Self {
        Self {
            steps,
            next: 0,
            wait_until: None,
            path: InputPath::Auto,
            shots: shots.to_path_buf(),
            log: Vec::new(),
            disp_wait_since: None,
            pausing: None,
            queue: std::collections::VecDeque::new(),
            pace_ms: DEFAULT_PACE_MS,
            next_send: 0,
            sent_events: 0,
            sent_pdus: 0,
            last_how: "slow",
        }
    }

    /// Queues `evs`; [`Self::drain`] sends them, `pace_ms` apart when that is set.
    fn send(&mut self, evs: Vec<Ev>) {
        let size = if self.pace_ms > 0 { 16 } else { 64 };
        let mut it = evs.into_iter().peekable();
        while it.peek().is_some() {
            self.queue.push_back(it.by_ref().take(size).collect());
        }
    }

    /// Sends queued chunks. `true` when the queue is empty and the steps may go on.
    fn drain(&mut self, session: &mut Session, now: u64) -> bool {
        while !self.queue.is_empty() {
            if self.pace_ms > 0 && now < self.next_send {
                return false;
            }
            if let Some(chunk) = self.queue.pop_front() {
                self.send_chunk(session, &chunk, now);
            }
            if self.pace_ms > 0 {
                self.next_send = now + self.pace_ms;
                if !self.queue.is_empty() {
                    return false;
                }
            }
        }
        if self.sent_pdus > 0 {
            let line = format!(
                "sent {} input event(s) in {} PDU(s) by {} path",
                self.sent_events, self.sent_pdus, self.last_how
            );
            self.note(now, &line);
            self.sent_events = 0;
            self.sent_pdus = 0;
        }
        true
    }

    fn send_chunk(&mut self, session: &mut Session, chunk: &[Ev], now: u64) {
        let mut how = "slow";
        let mut sent = false;
        if self.path != InputPath::Slow {
            let fe: Vec<FastPathEvent> = chunk.iter().map(fast).collect();
            match session.send_fast_path_input(&fe) {
                Ok(()) => {
                    sent = true;
                    how = "fast";
                }
                Err(e) => {
                    if self.path == InputPath::Fast {
                        self.note(now, &format!("input fast path refused: {e}"));
                        return;
                    }
                }
            }
        }
        if !sent {
            let se = chunk
                .iter()
                .map(|e| SlowPathEvent {
                    event_time: 0,
                    event: slow(e),
                })
                .collect();
            if let Err(e) = session.send_input(InputPduData { events: se }) {
                self.note(now, &format!("input slow path refused: {e}"));
                return;
            }
        }
        self.sent_events += chunk.len();
        self.sent_pdus += 1;
        self.last_how = how;
    }

    fn note(&mut self, now: u64, what: &str) {
        self.log.push(format!("t={now} script {what}"));
    }

    #[allow(clippy::too_many_lines)] // one arm per step
    /// Runs steps until one has to wait. Call it when the session is `Active`.
    pub fn advance(
        &mut self,
        session: &mut Session,
        now: u64,
        screen: &Screen,
        disp: Option<&DispShared>,
    ) -> Progress {
        loop {
            if !self.drain(session, now) {
                return Progress::Running;
            }
            if let Some(t) = self.wait_until {
                if now < t {
                    return Progress::Running;
                }
                self.wait_until = None;
            }
            let Some(step) = self.steps.get(self.next).cloned() else {
                return Progress::Done;
            };
            if let Step::Pause(name) = &step {
                let at = self.shots.join(format!("at-{name}"));
                let go = self.shots.join(format!("go-{name}"));
                let since = self.pausing.as_ref().map_or(now, |p| p.1);
                if self.pausing.is_none() {
                    let _ = std::fs::write(&at, b"");
                    self.note(now, &format!("pause {name}: waiting for go-{name}"));
                    self.pausing = Some((name.clone(), now));
                }
                if go.exists() || now.saturating_sub(since) > 120_000 {
                    self.note(now, &format!("pause {name}: released"));
                    self.pausing = None;
                    self.next += 1;
                    continue;
                }
                return Progress::Running;
            }
            // A resize waits for the channel and then for the server's capabilities, which come first (MS-RDPEDISP
            // 1.3); every other step runs at once.
            if let Step::Resize(w, h) = step {
                let (open, caps) = disp.map_or((None, false), |d| {
                    let s = d.borrow();
                    (s.channel, s.caps.is_some())
                });
                let Some(ch) = open.filter(|_| caps) else {
                    let since = *self.disp_wait_since.get_or_insert(now);
                    if now.saturating_sub(since) > DISP_WAIT_MS {
                        let why = if open.is_none() {
                            "resize: the Display Control channel never opened; step skipped"
                        } else {
                            "resize: no Display Control capabilities from the server; step skipped"
                        };
                        self.note(now, why);
                        self.disp_wait_since = None;
                        self.next += 1;
                        continue;
                    }
                    return Progress::Running;
                };
                self.disp_wait_since = None;
                let res = Self::resize(disp, ch, w, h);
                self.note(now, &format!("resize {w}x{h}: {res}"));
                self.next += 1;
                continue;
            }
            self.next += 1;
            match step {
                Step::Wait(ms) => {
                    self.wait_until = Some(now + ms);
                }
                Step::Path(p) => self.path = p,
                Step::Pace(ms) => self.pace_ms = ms,
                Step::Key {
                    code,
                    extended,
                    down,
                } => {
                    let evs: Vec<Ev> = match down {
                        Some(d) => vec![Ev::Scan {
                            code,
                            ext: extended,
                            down: d,
                        }],
                        None => vec![
                            Ev::Scan {
                                code,
                                ext: extended,
                                down: true,
                            },
                            Ev::Scan {
                                code,
                                ext: extended,
                                down: false,
                            },
                        ],
                    };
                    self.send(evs);
                }
                Step::Keys(text) => {
                    let mut evs = Vec::new();
                    for c in text.chars() {
                        if let Some((code, shift)) = ascii_scancode(c) {
                            if shift {
                                evs.push(Ev::Scan {
                                    code: 0x2A,
                                    ext: false,
                                    down: true,
                                });
                            }
                            evs.push(Ev::Scan {
                                code,
                                ext: false,
                                down: true,
                            });
                            evs.push(Ev::Scan {
                                code,
                                ext: false,
                                down: false,
                            });
                            if shift {
                                evs.push(Ev::Scan {
                                    code: 0x2A,
                                    ext: false,
                                    down: false,
                                });
                            }
                        }
                    }
                    self.note(now, &format!("keys: {} characters", text.chars().count()));
                    self.send(evs);
                }
                Step::Text(text) => {
                    let mut evs = Vec::new();
                    for unit in text.encode_utf16() {
                        evs.push(Ev::Uni { unit, down: true });
                        evs.push(Ev::Uni { unit, down: false });
                    }
                    self.note(now, &format!("text: {} UTF-16 units", evs.len() / 2));
                    self.send(evs);
                }
                Step::Move(x, y) => {
                    let p = PointerEvent {
                        flags: PTRFLAGS_MOVE,
                        x,
                        y,
                    };
                    self.send(vec![Ev::Mouse(p)]);
                }
                Step::Button {
                    button: b,
                    down,
                    at: (x, y),
                } => {
                    let f = button_flag(b);
                    let ev = |flags| Ev::Mouse(PointerEvent { flags, x, y });
                    let evs = match down {
                        Some(true) => vec![ev(f | PTRFLAGS_DOWN)],
                        Some(false) => vec![ev(f)],
                        None => vec![ev(PTRFLAGS_MOVE), ev(f | PTRFLAGS_DOWN), ev(f)],
                    };
                    self.send(evs);
                }
                Step::XClick(n, x, y) => {
                    let f = if n == 1 {
                        PTRXFLAGS_BUTTON1
                    } else {
                        PTRXFLAGS_BUTTON2
                    };
                    let evs = [
                        Ev::Mouse(PointerEvent {
                            flags: PTRFLAGS_MOVE,
                            x,
                            y,
                        }),
                        Ev::MouseX(PointerEvent {
                            flags: f | PTRXFLAGS_DOWN,
                            x,
                            y,
                        }),
                        Ev::MouseX(PointerEvent { flags: f, x, y }),
                    ];
                    self.send(evs.into());
                }
                Step::Wheel(n, h) => {
                    let p = PointerEvent {
                        flags: wheel_flags(n, h),
                        x: 0,
                        y: 0,
                    };
                    self.send(vec![Ev::Mouse(p)]);
                }
                Step::Sync(t) => self.send(vec![Ev::Sync(t)]),
                Step::Resize(..) | Step::Pause(_) => {}
                Step::Screenshot(name) => {
                    let r = crate::output::screen_png(screen).map_or_else(
                        || "no canvas".to_string(),
                        |png| {
                            let path = self.shots.join(format!("{name}.png"));
                            match std::fs::OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(&path)
                                .and_then(|mut f| std::io::Write::write_all(&mut f, &png))
                            {
                                Ok(()) => {
                                    let (w, h) = screen.size().unwrap_or((0, 0));
                                    format!("wrote {name}.png ({w}x{h})")
                                }
                                Err(e) => format!("cannot write {name}.png: {}", e.kind()),
                            }
                        },
                    );
                    self.note(now, &format!("screenshot: {r}"));
                }
                Step::Shutdown => {
                    let r = session.request_shutdown();
                    self.note(
                        now,
                        &format!(
                            "shutdown request: {}",
                            r.map_or_else(|e| e.to_string(), |()| "queued".into())
                        ),
                    );
                }
                Step::Disconnect => {
                    let r = session.disconnect();
                    self.note(
                        now,
                        &format!(
                            "disconnect ultimatum: {}",
                            r.map_or_else(|e| e.to_string(), |()| "queued".into())
                        ),
                    );
                    return Progress::Close;
                }
                Step::Close => {
                    self.note(now, "close: socket closed with nothing sent");
                    return Progress::Close;
                }
            }
        }
    }

    fn resize(disp: Option<&DispShared>, channel: u32, w: u32, h: u32) -> String {
        let Some(d) = disp else {
            return "no Display Control state".into();
        };
        let caps = d.borrow().caps;
        match monitor_layout_bytes(caps.as_ref(), w, h) {
            Ok(b) => {
                d.borrow_mut().outgoing.push(b);
                format!("layout queued on dynamic channel {channel}")
            }
            Err(e) => e,
        }
    }

    /// Whether every step has run.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.next >= self.steps.len() && self.wait_until.is_none()
    }
}

/// The Display Control Monitor Layout PDU for one primary monitor of `w` by `h` at 0,0 with scale factors 100/100,
/// checked against the server's `caps` when they are known.
///
/// # Errors
/// The text a script step logs: the layout refused locally against the server limits, or not encodable (a width or
/// height outside 200..=8192, an odd width).
pub fn monitor_layout_bytes(
    caps: Option<&disp::CapsPdu>,
    w: u32,
    h: u32,
) -> Result<Vec<u8>, String> {
    let layout = MonitorLayoutPdu {
        monitors: vec![Monitor {
            flags: MONITOR_PRIMARY,
            left: 0,
            top: 0,
            width: w,
            height: h,
            physical_width: 0,
            physical_height: 0,
            orientation: 0,
            desktop_scale_factor: 100,
            device_scale_factor: 100,
        }],
    };
    if let Some(c) = caps {
        if let Err(e) = c.check_layout(&layout) {
            return Err(format!("refused locally against the server limits: {e}"));
        }
    }
    DispPdu::MonitorLayout(layout)
        .encode()
        .map_err(|e| format!("not encodable: {e}"))
}

/// One line for an event worth writing down: lifecycle and pointer events, with codes and sizes and never contents.
#[must_use]
pub fn describe(ev: &Event) -> Option<String> {
    Some(match ev {
        Event::Pointer(p) => match p {
            PointerUpdate::Position(pt) => format!("pointer position {},{}", pt.x, pt.y),
            PointerUpdate::Hidden => "pointer system null (hidden)".into(),
            PointerUpdate::Default => "pointer system default".into(),
            PointerUpdate::Color(c) => format!(
                "pointer color (24 bpp) cache={} {}x{} hot={},{} xor={}B and={}B",
                c.cache_index,
                c.width,
                c.height,
                c.hot_spot.x,
                c.hot_spot.y,
                c.xor_mask.len(),
                c.and_mask.len()
            ),
            PointerUpdate::New(n) => format!(
                "pointer new xor_bpp={} cache={} {}x{} hot={},{} xor={}B and={}B",
                n.xor_bpp,
                n.pointer.cache_index,
                n.pointer.width,
                n.pointer.height,
                n.pointer.hot_spot.x,
                n.pointer.hot_spot.y,
                n.pointer.xor_mask.len(),
                n.pointer.and_mask.len()
            ),
            PointerUpdate::Cached(i) => format!("pointer cached index={i}"),
            PointerUpdate::Large(l) => format!(
                "pointer large xor_bpp={} cache={} {}x{} hot={},{} xor={}B and={}B",
                l.xor_bpp,
                l.cache_index,
                l.width,
                l.height,
                l.hot_spot.x,
                l.hot_spot.y,
                l.xor_mask.len(),
                l.and_mask.len()
            ),
        },
        Event::ErrorInfo(e) => format!(
            "error info {:#x} {}",
            e.0,
            e.name().unwrap_or("(not in the table)")
        ),
        Event::License(l) => format!(
            "license pdu msg_type={:#x} flags={:#x} body={}B",
            l.msg_type,
            l.flags,
            l.body.len()
        ),
        Event::LicensingComplete => "licensing complete (ERROR_ALERT STATUS_VALID_CLIENT)".into(),
        Event::DemandActive { share_id } => format!("demand active share_id={share_id:#x}"),
        Event::DeactivateAll => "deactivate all".into(),
        Event::DesktopResize {
            width,
            height,
            bits_per_pixel,
        } => format!("desktop resize {width}x{height} bpp={bits_per_pixel}"),
        Event::Active => "active".into(),
        Event::Disconnected { reason } => {
            format!("disconnect provider ultimatum reason={reason:?}")
        }
        Event::ShutdownDenied => "shutdown request denied".into(),
        Event::MonitorLayout(_) => "monitor layout (server)".into(),
        Event::AutoReconnectStatus(_) => "auto-reconnect status".into(),
        Event::SessionInfo(i) => session_info_line(i),
        Event::KeyboardIndicators(_) => "keyboard indicators".into(),
        Event::KeyboardImeStatus(_) => "keyboard ime status".into(),
        Event::PlaySound(_) => "play sound".into(),
        Event::Redirect(_) => "server redirection".into(),
        Event::StatusInfo(s) => format!("status info {:#x}", s.0),
        Event::Dvc(p) => format!("dvc {}", dvc_kind(p)),
        _ => return None,
    })
}

/// Save Session Info, by kind: the session id, whether a cookie is there and its version and logon id (never the random
/// bits, the user name or the domain).
fn session_info_line(info: &rdpkit::update::SaveSessionInfo) -> String {
    use rdpkit::update::SaveSessionInfo as S;
    match info {
        S::Logon(v) => format!("save session info: logon v1 session_id={:?}", v.session_id),
        S::LogonLong(v) => format!("save session info: logon v2 session_id={}", v.session_id),
        S::PlainNotify => "save session info: plain notify".into(),
        S::Extended(e) => {
            let mut s = String::from("save session info: extended");
            if let Some(c) = &e.auto_reconnect {
                let _ = write!(
                    s,
                    " auto-reconnect cookie version={} logon_id={}",
                    c.version, c.logon_id
                );
            }
            if let Some(l) = &e.logon_errors {
                let _ = write!(
                    s,
                    " logon errors type={:#x} data={:#x}",
                    l.error_notification_type, l.error_notification_data
                );
            }
            s
        }
    }
}

fn dvc_kind(p: &rdpkit::dvc::DvcPdu) -> String {
    let mut s = String::new();
    let _ = write!(s, "{p:?}");
    s.truncate(s.find(['{', '(']).unwrap_or(s.len()).min(40));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_parses_every_step() {
        let s = parse(
            "# c\nwait 10\npath slow\nkey press e0:5b\nkey down 1e\nkeys Ab.\ntext hé\nmove 1 2\nclick left 3 4\n\
             down right 5 6\nxclick 2 7 8\nwheel -120\nhwheel 3\nsync caps num\nresize 800x600\nscreenshot a-1\nshutdown\ndisconnect\nclose\n",
        );
        let s = s.unwrap();
        assert_eq!(s.len(), 18);
        assert_eq!(
            s[2],
            Step::Key {
                code: 0x5b,
                extended: true,
                down: None
            }
        );
        assert_eq!(s[12], Step::Sync(TS_SYNC_CAPS_LOCK | TS_SYNC_NUM_LOCK));
    }

    #[test]
    fn bad_lines_name_their_number() {
        for bad in [
            "wait x",
            "key tap 1",
            "keys \u{e9}",
            "click up 1 2",
            "resize 800",
            "screenshot a/b",
            "wheel 999",
            "nope",
        ] {
            let e = parse(&format!("wait 1\n{bad}")).unwrap_err();
            assert!(e.starts_with("line 2:"), "{bad}: {e}");
        }
    }

    #[test]
    fn input_is_queued_in_paced_chunks_of_sixteen_and_in_order() {
        let mut r = Runner::new(Vec::new(), Path::new("."));
        assert_eq!(r.pace_ms, DEFAULT_PACE_MS);
        let evs: Vec<Ev> = (0..40)
            .map(|i| Ev::Uni {
                unit: i,
                down: true,
            })
            .collect();
        r.send(evs);
        let sizes: Vec<usize> = r.queue.iter().map(Vec::len).collect();
        assert_eq!(sizes, [16, 16, 8]);
        let units: Vec<u16> = r
            .queue
            .iter()
            .flatten()
            .map(|e| match e {
                Ev::Uni { unit, .. } => *unit,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(units, (0..40).collect::<Vec<u16>>());
        r.queue.clear();
        r.pace_ms = 0;
        r.send(
            (0..100)
                .map(|i| Ev::Uni {
                    unit: i,
                    down: true,
                })
                .collect(),
        );
        assert_eq!(r.queue.iter().map(Vec::len).collect::<Vec<_>>(), [64, 36]);
    }

    #[test]
    fn wheel_flags_are_nine_bit_twos_complement() {
        // MS-RDPBCGR 2.2.8.1.1.3.1.1.3: WheelRotationMask 0x01FF, PTRFLAGS_WHEEL_NEGATIVE 0x0100 sign-extends.
        assert_eq!(wheel_flags(120, false), 0x0200 | 0x78);
        assert_eq!(wheel_flags(-120, false), 0x0200 | 0x100 | 0x88);
        assert_eq!(wheel_flags(-1, true), 0x0400 | 0x100 | 0xFF);
        assert_eq!(wheel_flags(1, true), 0x0401);
    }

    #[test]
    fn ascii_scancodes_follow_the_us_layout() {
        assert_eq!(ascii_scancode('a'), Some((0x1E, false)));
        assert_eq!(ascii_scancode('A'), Some((0x1E, true)));
        assert_eq!(ascii_scancode('1'), Some((0x02, false)));
        assert_eq!(ascii_scancode('9'), Some((0x0A, false)));
        assert_eq!(ascii_scancode('0'), Some((0x0B, false)));
        assert_eq!(ascii_scancode(':'), Some((0x27, true)));
        assert_eq!(ascii_scancode('é'), None);
    }

    #[test]
    fn the_monitor_layout_is_one_primary_monitor_at_the_origin() {
        let caps = disp::CapsPdu {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 1920,
            max_monitor_area_factor_b: 1080,
        };
        let bytes = monitor_layout_bytes(Some(&caps), 1280, 720).unwrap();
        let DispPdu::MonitorLayout(l) = DispPdu::decode(&bytes).unwrap() else {
            panic!("not a monitor layout");
        };
        assert_eq!(l.monitors.len(), 1);
        let m = l.monitors[0];
        assert!(m.is_primary());
        assert_eq!((m.left, m.top, m.width, m.height), (0, 0, 1280, 720));
        assert_eq!((m.desktop_scale_factor, m.device_scale_factor), (100, 100));
        assert_eq!(m.width % 2, 0);
        // Without the server's limits the layout is still built.
        assert!(monitor_layout_bytes(None, 1280, 720).is_ok());
    }

    #[test]
    fn a_resize_step_waits_for_the_capabilities_of_the_open_channel() {
        let opts = crate::Options::new(crate::Credentials::new("", "u", "not-a-real-password"));
        let mut session = Session::new(crate::driver::config(&opts)).unwrap();
        let screen = Screen::new();
        let disp = DispShared::default();
        let mut handler = DispHandler(disp.clone());
        let caps = DispPdu::Caps(disp::CapsPdu {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 1920,
            max_monitor_area_factor_b: 1080,
        })
        .encode()
        .unwrap();
        let mut r = Runner::new(vec![Step::Resize(800, 600)], Path::new("."));
        assert!(handler.open(3, 0));
        let p = r.advance(&mut session, 0, &screen, Some(&disp));
        assert_eq!(p, Progress::Running, "open, no capabilities yet");
        assert_eq!(disp.borrow().outgoing.len(), 0);
        let _ = handler.message(3, &caps);
        let p = r.advance(&mut session, 10, &screen, Some(&disp));
        assert_eq!(p, Progress::Done);
        assert_eq!(disp.borrow().outgoing.len(), 1);

        // A reopened channel has sent no capabilities yet, and a server that never sends them ends the step.
        handler.closed(3);
        assert!(handler.open(4, 0));
        disp.borrow_mut().outgoing.clear();
        let mut r = Runner::new(vec![Step::Resize(800, 600)], Path::new("."));
        let p = r.advance(&mut session, 100, &screen, Some(&disp));
        assert_eq!(p, Progress::Running);
        let p = r.advance(&mut session, 101 + DISP_WAIT_MS, &screen, Some(&disp));
        assert_eq!(p, Progress::Done);
        assert_eq!(disp.borrow().outgoing.len(), 0);
        assert!(
            r.log
                .iter()
                .any(|l| l.contains("no Display Control capabilities")),
            "{:?}",
            r.log
        );
    }

    #[test]
    fn a_layout_larger_than_the_server_area_or_not_encodable_is_refused() {
        let caps = disp::CapsPdu {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 1920,
            max_monitor_area_factor_b: 1080,
        };
        let e = monitor_layout_bytes(Some(&caps), 2560, 1440).unwrap_err();
        assert!(
            e.starts_with("refused locally against the server limits"),
            "{e}"
        );
        assert!(
            monitor_layout_bytes(Some(&caps), 1920, 1080).is_ok(),
            "at the limit"
        );
        let odd = monitor_layout_bytes(None, 801, 600).unwrap_err();
        assert!(odd.starts_with("not encodable"), "{odd}");
        assert!(monitor_layout_bytes(None, 100, 600).is_err());
    }
}
