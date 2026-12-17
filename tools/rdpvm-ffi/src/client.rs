//! What a handle stands for: the registry, the thread that owns the console, and the calls made on it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use rdpconnect::Fingerprint;
use rdpkit::input::{self, FastPathEvent, PointerEvent};
use rdpvm::console::{
    AUDIO_QUEUE_BYTES, AudioError, AudioFormatInfo, AudioRead, Canceller, Console, Options, Stage,
};

use crate::ffi::Status;

/// How long a disconnect waits for the thread before it cuts the socket.
const DISCONNECT_PATIENCE: Duration = Duration::from_secs(2);

/// The most rotation one wheel event holds: nine bits, two's complement (MS-RDPBCGR 2.2.8.1.1.3.1.1.3).
const WHEEL_STEP: i32 = 255;

/// A call that did not succeed. The message holds no credential and no token.
#[derive(Debug)]
pub(crate) struct Fail {
    pub status: Status,
    pub message: String,
}

pub(crate) fn fail(status: Status, message: impl Into<String>) -> Fail {
    Fail {
        status,
        message: message.into(),
    }
}

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

pub(crate) fn set_last_error(message: &str) {
    LAST_ERROR.with(|last| {
        let mut last = last.borrow_mut();
        last.clear();
        // The text crosses as a C string.
        last.extend(message.chars().filter(|&c| c != '\0'));
    });
}

pub(crate) fn last_error() -> String {
    LAST_ERROR.with(|last| last.borrow().clone())
}

/// A rectangle of the screen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Area {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// What one poll brought.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Polled {
    pub ended: bool,
    pub resized: bool,
    pub drawing: u32,
    pub width: u32,
    pub height: u32,
    pub dirty: Area,
}

/// The console and what the last poll said about its size.
#[derive(Default)]
struct Slot {
    console: Option<Console>,
    size: (u32, u32),
}

type Job = Box<dyn FnOnce(&mut Slot) + Send>;

// The phases of a handle.
const NEW: u8 = 0;
const CONNECTING: u8 = 1;
const CONNECTED: u8 = 2;
const CLOSED: u8 = 3;

pub(crate) struct Client {
    cancel: Canceller,
    phase: AtomicU8,
    jobs: Sender<Job>,
}

static NEXT: AtomicU64 = AtomicU64::new(1);
static CLIENTS: Mutex<BTreeMap<u64, Arc<Client>>> = Mutex::new(BTreeMap::new());

/// Handles are numbers that are never reused, so a stale one finds nothing.
fn clients() -> MutexGuard<'static, BTreeMap<u64, Arc<Client>>> {
    CLIENTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The thread of one handle. It ends, dropping the console, when the handle's last user is gone.
fn serve(jobs: &Receiver<Job>) {
    let mut slot = Slot::default();
    for job in jobs {
        // A job that panics drops its reply sender, which the caller sees; the console is then in no known state.
        if catch_unwind(AssertUnwindSafe(|| job(&mut slot))).is_err() {
            let console = slot.console.take();
            let _ = catch_unwind(AssertUnwindSafe(|| drop(console)));
        }
    }
}

/// A new handle.
pub(crate) fn create() -> Result<u64, Fail> {
    let (jobs, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("rdpvm-console".into())
        .spawn(move || serve(&receiver))
        .map_err(|e| fail(Status::Failed, format!("thread: {}", e.kind())))?;
    let handle = NEXT.fetch_add(1, Ordering::Relaxed);
    let client = Client {
        cancel: Canceller::default(),
        phase: AtomicU8::new(NEW),
        jobs,
    };
    clients().insert(handle, Arc::new(client));
    Ok(handle)
}

pub(crate) fn find(handle: u64) -> Result<Arc<Client>, Fail> {
    clients()
        .get(&handle)
        .cloned()
        .ok_or_else(|| fail(Status::Handle, "no such handle"))
}

/// Disconnects and forgets `handle`.
pub(crate) fn destroy(handle: u64) -> Result<(), Fail> {
    let removed = clients().remove(&handle);
    let client = removed.ok_or_else(|| fail(Status::Handle, "no such handle"))?;
    // The handle is gone whether or not the server could be told.
    let _ = client.disconnect();
    client.cancel.cancel();
    Ok(())
}

fn lost() -> Fail {
    fail(Status::Panic, "internal error (panic)")
}

fn cancelled() -> Fail {
    fail(Status::Cancelled, "cancelled")
}

impl Client {
    /// Runs `job` on the console's thread and waits for it.
    fn call<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Slot) -> T + Send + 'static,
    ) -> Result<T, Fail> {
        self.start(job)?.recv().map_err(|_| lost())
    }

    fn start<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Slot) -> T + Send + 'static,
    ) -> Result<Receiver<T>, Fail> {
        let (reply, result) = mpsc::channel();
        self.jobs
            .send(Box::new(move |slot| {
                let _ = reply.send(job(slot));
            }))
            .map_err(|_| lost())?;
        Ok(result)
    }

    /// Runs `job` on the connected console.
    fn on_console<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Console, &mut (u32, u32)) -> Result<T, Fail> + Send + 'static,
    ) -> Result<T, Fail> {
        if self.cancel.is_cancelled() {
            return Err(cancelled());
        }
        let not_connected = || fail(Status::State, "not connected");
        if self.phase.load(Ordering::SeqCst) != CONNECTED {
            return Err(not_connected());
        }
        let result = self.call(move |slot| match slot.console.as_mut() {
            Some(console) => job(console, &mut slot.size),
            None => Err(not_connected()),
        })?;
        // An interrupted read fails in words of its own, or looks like the server ending the connection; say what
        // happened instead. What the call had applied (a poll's drawing count and dirty rectangle, audio taken) is
        // discarded with it, and nothing could carry it over: cancelling shuts the socket and is never undone, so no
        // later read on this handle succeeds.
        if self.cancel.is_cancelled() {
            return Err(cancelled());
        }
        result
    }

    /// Takes the handle from new to connecting.
    fn begin(&self) -> Result<(), Fail> {
        if self.cancel.is_cancelled() {
            return Err(cancelled());
        }
        self.phase
            .compare_exchange(NEW, CONNECTING, Ordering::SeqCst, Ordering::SeqCst)
            .map(drop)
            .map_err(|_| fail(Status::State, "the handle has already been used"))
    }

    /// Connects on the console's thread. `report` is called on this thread, as the stages arrive.
    ///
    /// Returns the result and the certificate the server presented. The console is kept when `keep` says so.
    fn run_connect(
        &self,
        options: Options,
        keep: bool,
        report: &mut dyn FnMut(&Stage),
    ) -> Result<(Result<(), String>, Option<Fingerprint>), Fail> {
        let cancel = self.cancel.clone();
        let (stages, arriving) = mpsc::channel();
        let result = self.start(move |slot| {
            Console::connect_cancellable(&options, &cancel, &mut |stage| {
                let _ = stages.send(stage.clone());
            })
            .map(|console| {
                if keep {
                    slot.console = Some(console);
                    slot.size = (0, 0);
                }
            })
            .map_err(|e| e.to_string())
        })?;
        let mut certificate = None;
        // Ends when the job drops its sender.
        for stage in arriving {
            if let Stage::Certificate(fingerprint) = stage {
                certificate = Some(fingerprint);
            }
            report(&stage);
        }
        Ok((result.recv().map_err(|_| lost())?, certificate))
    }

    pub(crate) fn connect(
        &self,
        options: Options,
        report: &mut dyn FnMut(&Stage),
    ) -> Result<(), Fail> {
        let pin = options.pin;
        self.begin()?;
        let ran = self.run_connect(options, true, report);
        let connected = matches!(ran, Ok((Ok(()), _)));
        // A disconnect may have closed the handle meanwhile; it stays closed.
        let kept = self
            .phase
            .compare_exchange(
                CONNECTING,
                if connected { CONNECTED } else { CLOSED },
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok();
        let (result, certificate) = ran?;
        result.map_err(|message| {
            if self.cancel.is_cancelled() {
                cancelled()
            } else if certificate.is_some() && certificate != pin {
                fail(Status::Certificate, message)
            } else {
                fail(Status::Failed, message)
            }
        })?;
        // The connection was made, but the handle was closed while it was: the console is gone with it, and the
        // caller must not be told it can poll.
        if kept {
            Ok(())
        } else if self.cancel.is_cancelled() {
            Err(cancelled())
        } else {
            Err(fail(
                Status::State,
                "the handle was closed while connecting",
            ))
        }
    }

    /// The certificate the server presents, without authenticating. The handle stays new.
    pub(crate) fn probe(
        &self,
        mut options: Options,
        report: &mut dyn FnMut(&Stage),
    ) -> Result<Fingerprint, Fail> {
        // With no pin the connection stops after the TLS handshake, before `CredSSP`.
        options.pin = None;
        self.begin()?;
        let ran = self.run_connect(options, false, report);
        let _ = self
            .phase
            .compare_exchange(CONNECTING, NEW, Ordering::SeqCst, Ordering::SeqCst);
        let (result, certificate) = ran?;
        if self.cancel.is_cancelled() {
            return Err(cancelled());
        }
        certificate.ok_or_else(|| {
            fail(
                Status::Failed,
                result
                    .err()
                    .unwrap_or_else(|| "no certificate was seen".into()),
            )
        })
    }

    pub(crate) fn poll(&self) -> Result<Polled, Fail> {
        self.on_console(|console, last| {
            let update = console
                .poll()
                .map_err(|e| fail(Status::Failed, e.to_string()))?;
            let (width, height) = console.screen().size().map_or((0, 0), |(w, h)| {
                (u32::try_from(w).unwrap_or(0), u32::try_from(h).unwrap_or(0))
            });
            let resized = std::mem::replace(last, (width, height)) != (width, height);
            let dirty = update.dirty.map_or_else(Area::default, |r| {
                let (x, y) = (r.left.min(width), r.top.min(height));
                Area {
                    x,
                    y,
                    width: r.right.min(width).saturating_sub(x),
                    height: r.bottom.min(height).saturating_sub(y),
                }
            });
            Ok(Polled {
                ended: update.ended,
                resized,
                drawing: update.drawing,
                width,
                height,
                dirty,
            })
        })
    }

    /// The pixels of `area`, row after row without padding. `area` must lie in a screen of `width` by `height`.
    pub(crate) fn pixels(&self, width: u32, height: u32, area: Area) -> Result<Vec<u8>, Fail> {
        self.on_console(move |console, _| {
            let screen = console.screen();
            let size = screen.size();
            let wanted = (width as usize, height as usize);
            let (Some(bgra), true) = (screen.bgra(), size == Some(wanted)) else {
                return Err(fail(
                    Status::Size,
                    format!("the screen is {size:?}, not {width} by {height}"),
                ));
            };
            let row = area.width as usize * 4;
            let mut out = Vec::with_capacity(row * area.height as usize);
            for y in area.y..area.y + area.height {
                let at = (y as usize * wanted.0 + area.x as usize) * 4;
                out.extend_from_slice(&bgra[at..at + row]);
            }
            Ok(out)
        })
    }

    /// Takes at most `capacity` octets of the queued audio. The inner `Err` is the format whose frame does not fit.
    pub(crate) fn audio(
        &self,
        capacity: usize,
    ) -> Result<Result<(Vec<u8>, AudioRead), AudioFormatInfo>, Fail> {
        self.on_console(move |console, _| {
            let mut out = vec![0; capacity.min(AUDIO_QUEUE_BYTES)];
            match console.take_audio(&mut out) {
                Ok(read) => {
                    out.truncate(read.len);
                    Ok(Ok((out, read)))
                }
                Err(AudioError::TooSmall(format)) => Ok(Err(format)),
                Err(e @ AudioError::Off) => Err(fail(Status::State, e.to_string())),
                Err(e @ AudioError::Failed(_)) => Err(fail(Status::Failed, e.to_string())),
            }
        })
    }

    pub(crate) fn send(&self, events: Vec<FastPathEvent>) -> Result<(), Fail> {
        self.on_console(move |console, _| {
            console
                .send_input(&events)
                .map_err(|e| fail(Status::Failed, e.to_string()))
        })
    }

    /// Breaks the connection. It does not wait for the console's thread.
    pub(crate) fn interrupt(&self) {
        self.cancel.cancel();
    }

    /// Sends the Disconnect Provider Ultimatum and closes; cancels a connect in progress.
    pub(crate) fn disconnect(&self) -> Result<(), Fail> {
        if self.phase.swap(CLOSED, Ordering::SeqCst) == CONNECTING {
            self.cancel.cancel();
        }
        let done = self.start(|slot| {
            slot.console.take().map_or(Ok(()), |console| {
                console.disconnect().map_err(|e| e.to_string())
            })
        })?;
        let result = match done.recv_timeout(DISCONNECT_PATIENCE) {
            Ok(result) => result,
            // The thread is held up, in a write the server does not take or in a connect: cut the socket.
            Err(RecvTimeoutError::Timeout) => {
                self.cancel.cancel();
                done.recv().map_err(|_| lost())?
            }
            Err(RecvTimeoutError::Disconnected) => return Err(lost()),
        };
        match result {
            Err(message) if !self.cancel.is_cancelled() => Err(fail(Status::Failed, message)),
            _ => Ok(()),
        }
    }
}

/// The events of a wheel rotation of `delta` units, in as many steps as nine bits need.
pub(crate) fn wheel_events(delta: i32, horizontal: bool, x: u16, y: u16) -> Vec<FastPathEvent> {
    let axis = if horizontal {
        input::PTRFLAGS_HWHEEL
    } else {
        input::PTRFLAGS_WHEEL
    };
    let mut left = delta;
    let mut events = Vec::new();
    while left != 0 {
        let step = left.clamp(-WHEEL_STEP, WHEEL_STEP);
        left -= step;
        // The low nine bits of a negative number set PTRFLAGS_WHEEL_NEGATIVE, the ninth.
        let rotation = u16::try_from(step & i32::from(input::WHEEL_ROTATION_MASK)).unwrap_or(0);
        events.push(FastPathEvent::Mouse(PointerEvent {
            flags: axis | rotation,
            x,
            y,
        }));
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(events: &[FastPathEvent]) -> Vec<u16> {
        events
            .iter()
            .map(|e| match e {
                FastPathEvent::Mouse(p) => p.flags,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_wheel_rotation_is_nine_bit_twos_complement_in_steps() {
        assert_eq!(flags(&wheel_events(120, false, 0, 0)), [0x0200 | 0x78]);
        assert_eq!(flags(&wheel_events(-120, false, 0, 0)), [0x0200 | 0x188]);
        assert_eq!(flags(&wheel_events(-1, true, 0, 0)), [0x0400 | 0x1ff]);
        assert_eq!(
            flags(&wheel_events(300, false, 0, 0)),
            [0x02ff, 0x0200 | 0x2d]
        );
        assert_eq!(wheel_events(0, false, 0, 0).len(), 0);
    }

    #[test]
    fn a_job_that_panics_is_an_error_and_the_thread_lives_on() {
        let handle = create().unwrap();
        let client = find(handle).unwrap();
        let outcome: Result<(), Fail> = client.call(|_| panic!("test"));
        assert_eq!(outcome.unwrap_err().status, Status::Panic);
        assert_eq!(client.call(|_| 7).unwrap(), 7);
        destroy(handle).unwrap();
    }
}
