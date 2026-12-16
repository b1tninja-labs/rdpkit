//! The exported functions. `include/rdpvm.h` is their contract; this is the only module with `unsafe`.
//!
//! Every function body runs inside `catch_unwind`, so no panic crosses into the caller. Pointers are checked for
//! null; that they point at what the header says is the caller's promise.

#![allow(unsafe_code)]

use std::ffi::{CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::time::Duration;

use rdpconnect::Fingerprint;
use rdpkit::input::{self, FastPathEvent, PointerEvent};
use rdpvm::console::{AudioFormatInfo, Options, Stage};

use crate::client::{self, Area, Fail, fail, set_last_error};

/// The version of this interface. It changes when a function or a structure changes incompatibly.
pub const RDPVM_ABI_VERSION: u32 = 1;

/// What a function returns.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Success.
    Ok = 0,
    /// A null pointer or a value out of range.
    Argument = 1,
    /// The handle does not exist.
    Handle = 2,
    /// The handle is not in a state for this call.
    State = 3,
    /// The handle was interrupted or disconnected during a connect.
    Cancelled = 4,
    /// The connection or the protocol failed.
    Failed = 5,
    /// A buffer is too small, or the screen is not the size the caller named.
    Size = 6,
    /// An internal panic.
    Panic = 7,
    /// The server's certificate is not the pinned one. Nothing was authenticated.
    Certificate = 8,
}

/// Ask for the enhanced session.
pub const RDPVM_OPTION_ENHANCED: u32 = 0x1;
/// Ask for audio playback.
pub const RDPVM_OPTION_AUDIO: u32 = 0x2;
/// The server has opened an audio channel.
pub const RDPVM_AUDIO_CHANNEL: u32 = 0x1;
/// A format list has been agreed with the server.
pub const RDPVM_AUDIO_NEGOTIATED: u32 = 0x2;
/// The connection ended.
pub const RDPVM_UPDATE_ENDED: u32 = 0x1;
/// The screen's size differs from the one the previous poll reported.
pub const RDPVM_UPDATE_RESIZED: u32 = 0x2;
/// A key release.
pub const RDPVM_KEY_RELEASE: u32 = 0x1;
/// An extended scan code.
pub const RDPVM_KEY_EXTENDED: u32 = 0x2;
/// The PAUSE key sequence.
pub const RDPVM_KEY_EXTENDED1: u32 = 0x4;
/// The left button.
pub const RDPVM_BUTTON_LEFT: u32 = 1;
/// The right button.
pub const RDPVM_BUTTON_RIGHT: u32 = 2;
/// The middle button.
pub const RDPVM_BUTTON_MIDDLE: u32 = 3;
/// Extended button 1.
pub const RDPVM_BUTTON_X1: u32 = 4;
/// Extended button 2.
pub const RDPVM_BUTTON_X2: u32 = 5;

/// The longest wheel rotation one call takes, either way.
const WHEEL_LIMIT: i32 = 32767;

/// The longest string read, its terminator included.
const STRING_LIMIT: usize = 512;

/// The stage numbers of the callback.
pub mod stage {
    /// TCP connected.
    pub const TCP_CONNECTED: u32 = 1;
    /// The pre-connection PDU was sent.
    pub const PRECONNECTION_SENT: u32 = 2;
    /// The server's certificate.
    pub const CERTIFICATE: u32 = 3;
    /// TLS established.
    pub const TLS_ESTABLISHED: u32 = 4;
    /// One `CredSSP` message.
    pub const CREDSSP: u32 = 5;
    /// `CredSSP` done.
    pub const CREDSSP_COMPLETE: u32 = 6;
    /// X.224 Connection Confirm.
    pub const CONNECTION_CONFIRMED: u32 = 7;
    /// MCS Connect Response.
    pub const BASIC_SETTINGS: u32 = 8;
    /// MCS user attached.
    pub const USER_ATTACHED: u32 = 9;
    /// Channels joined.
    pub const CHANNELS_JOINED: u32 = 10;
    /// A licensing PDU was answered.
    pub const LICENSING: u32 = 11;
    /// Licensing complete.
    pub const LICENSING_COMPLETE: u32 = 12;
    /// Demand Active.
    pub const DEMAND_ACTIVE: u32 = 13;
    /// Active.
    pub const ACTIVE: u32 = 14;
}

fn stage_code(s: &Stage) -> u32 {
    match s {
        Stage::TcpConnected => stage::TCP_CONNECTED,
        Stage::PreconnectionSent(_) => stage::PRECONNECTION_SENT,
        Stage::Certificate(_) => stage::CERTIFICATE,
        Stage::TlsEstablished { .. } => stage::TLS_ESTABLISHED,
        Stage::CredSsp { .. } => stage::CREDSSP,
        Stage::CredSspComplete { .. } => stage::CREDSSP_COMPLETE,
        Stage::ConnectionConfirmed(_) => stage::CONNECTION_CONFIRMED,
        Stage::BasicSettings => stage::BASIC_SETTINGS,
        Stage::UserAttached => stage::USER_ATTACHED,
        Stage::ChannelsJoined => stage::CHANNELS_JOINED,
        Stage::Licensing => stage::LICENSING,
        Stage::LicensingComplete => stage::LICENSING_COMPLETE,
        Stage::DemandActive => stage::DEMAND_ACTIVE,
        Stage::Active => stage::ACTIVE,
    }
}

/// `rdpvm_stage_fn`. `text` is valid for the duration of the call.
pub type StageFn = Option<unsafe extern "C" fn(user: *mut c_void, stage: u32, text: *const c_char)>;

/// `rdpvm_options`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RdpvmOptions {
    /// The size of this structure.
    pub struct_size: u32,
    /// The console port; 0 means 2179.
    pub port: u16,
    /// The desktop width; 0 means 1024.
    pub width: u16,
    /// The desktop height; 0 means 768.
    pub height: u16,
    /// Zero.
    pub reserved: u16,
    /// `RDPVM_OPTION_*`.
    pub flags: u32,
    /// The connect timeout in milliseconds; 0 means 30000.
    pub timeout_ms: u32,
    /// The longest a poll waits, in milliseconds; 0 means 10.
    pub read_wait_ms: u32,
    /// The Hyper-V host.
    pub host: *const c_char,
    /// The VM's id.
    pub vm_id: *const c_char,
    /// The certificate's SHA-256 in hex.
    pub pin_sha256: *const c_char,
    /// The host name of the service principal name, or null.
    pub spn_host: *const c_char,
}

/// `rdpvm_rect`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RdpvmRect {
    /// Left edge.
    pub x: u32,
    /// Top edge.
    pub y: u32,
    /// Width.
    pub width: u32,
    /// Height.
    pub height: u32,
}

/// `rdpvm_update`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RdpvmUpdate {
    /// `RDPVM_UPDATE_*`.
    pub flags: u32,
    /// Drawing events applied since the previous poll; the first poll includes those seen while connecting.
    pub drawing: u32,
    /// The screen's width.
    pub width: u32,
    /// The screen's height.
    pub height: u32,
    /// Octets from one row to the next in the library's frame: `width * 4`.
    pub stride: u32,
    /// What changed; all zero when nothing did.
    pub dirty: RdpvmRect,
}

/// `rdpvm_audio`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RdpvmAudio {
    /// `RDPVM_AUDIO_*`.
    pub flags: u32,
    /// Octets written.
    pub length: u32,
    /// Samples per second of one channel.
    pub sample_rate: u32,
    /// Interleaved channels.
    pub channels: u16,
    /// Bits of one sample of one channel.
    pub bits_per_sample: u16,
    /// `wFormatTag`; 1 is PCM.
    pub format_tag: u16,
    /// Octets of one frame.
    pub block_align: u16,
    /// Octets still queued.
    pub queued: u32,
    /// Octets dropped since the connection.
    pub dropped: u64,
}

impl RdpvmAudio {
    fn set_format(&mut self, format: AudioFormatInfo) {
        self.sample_rate = format.samples_per_sec;
        self.channels = format.channels;
        self.bits_per_sample = format.bits_per_sample;
        self.format_tag = format.format_tag;
        self.block_align = format.block_align;
    }
}

/// Runs one exported function: no unwinding out, the error kept for `rdpvm_last_error`.
fn run(body: impl FnOnce() -> Result<(), Fail>) -> Status {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => Status::Ok,
        Ok(Err(e)) => {
            set_last_error(&e.message);
            e.status
        }
        Err(_) => {
            set_last_error("internal error (panic)");
            Status::Panic
        }
    }
}

fn argument(what: &str) -> Fail {
    fail(Status::Argument, what)
}

/// The string at `pointer`, or `None` for null.
///
/// # Safety
///
/// `pointer` is null or points at a NUL-terminated string, or at [`STRING_LIMIT`] readable octets.
unsafe fn string(pointer: *const c_char, name: &str) -> Result<Option<String>, Fail> {
    if pointer.is_null() {
        return Ok(None);
    }
    let mut octets = Vec::new();
    for i in 0..STRING_LIMIT {
        // SAFETY: every octet before this one was not the terminator, so this one is in the string.
        let octet = unsafe { pointer.add(i).cast::<u8>().read() };
        if octet == 0 {
            return String::from_utf8(octets)
                .map(Some)
                .map_err(|_| argument(&format!("{name} is not UTF-8")));
        }
        octets.push(octet);
    }
    Err(argument(&format!("{name} is too long")))
}

/// # Safety
///
/// `options` is null or points at an `rdpvm_options` whose strings satisfy [`string`].
unsafe fn read_options(options: *const RdpvmOptions) -> Result<Options, Fail> {
    if options.is_null() {
        return Err(argument("options is null"));
    }
    // SAFETY: not null; the first member says how much of the structure the caller has.
    let size = unsafe { ptr::addr_of!((*options).struct_size).read() };
    if size as usize != size_of::<RdpvmOptions>() {
        return Err(argument("options.struct_size does not match this library"));
    }
    // SAFETY: not null, and the caller's structure has this one's size.
    let o = unsafe { options.read() };
    if o.reserved != 0 || o.flags & !(RDPVM_OPTION_ENHANCED | RDPVM_OPTION_AUDIO) != 0 {
        return Err(argument("options has unknown flags"));
    }
    // SAFETY: the caller's strings, as the header describes them.
    let (host, vm_id, pin, spn_host) = unsafe {
        (
            string(o.host, "host")?,
            string(o.vm_id, "vm_id")?,
            string(o.pin_sha256, "pin_sha256")?,
            string(o.spn_host, "spn_host")?,
        )
    };
    let required = |value: Option<String>, name: &str| {
        value
            .filter(|v| !v.is_empty())
            .ok_or_else(|| argument(&format!("{name} is required")))
    };
    let mut out = Options::new(&required(host, "host")?, &required(vm_id, "vm_id")?);
    if o.port != 0 {
        out.port = o.port;
    }
    if o.width != 0 {
        out.width = o.width;
    }
    if o.height != 0 {
        out.height = o.height;
    }
    out.enhanced = o.flags & RDPVM_OPTION_ENHANCED != 0;
    out.audio = o.flags & RDPVM_OPTION_AUDIO != 0;
    if o.timeout_ms != 0 {
        out.timeout = Duration::from_millis(o.timeout_ms.into());
    }
    out.read_wait = Duration::from_millis(match o.read_wait_ms {
        0 => 10,
        n => n.min(1000).into(),
    });
    out.spn_host = spn_host;
    out.pin = pin
        .map(|text| Fingerprint::parse(&text).map_err(|e| argument(&format!("pin_sha256: {e}"))))
        .transpose()?;
    Ok(out)
}

/// The stage callback as a closure.
///
/// # Safety
///
/// `callback` is null or a function of the declared type that does not unwind and accepts `user`.
unsafe fn reporter(callback: StageFn, user: *mut c_void) -> impl FnMut(&Stage) {
    move |s: &Stage| {
        let Some(callback) = callback else {
            return;
        };
        let Ok(text) = CString::new(s.to_string()) else {
            return;
        };
        // SAFETY: the caller of `reporter` vouches for the function and `user`; `text` outlives the call.
        unsafe { callback(user, stage_code(s), text.as_ptr()) }
    }
}

/// `rdpvm_abi_version`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_abi_version() -> u32 {
    RDPVM_ABI_VERSION
}

/// `rdpvm_new`: a handle, or 0.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_new() -> u64 {
    let mut handle = 0;
    run(|| {
        handle = client::create()?;
        Ok(())
    });
    handle
}

/// `rdpvm_free`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_free(handle: u64) -> Status {
    run(|| client::destroy(handle))
}

/// `rdpvm_probe_certificate`.
///
/// # Safety
///
/// As the header says: `options` points at an `rdpvm_options`, `callback` does not unwind, and `fingerprint` has
/// `capacity` writable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdpvm_probe_certificate(
    handle: u64,
    options: *const RdpvmOptions,
    callback: StageFn,
    user: *mut c_void,
    fingerprint: *mut c_char,
    capacity: usize,
) -> Status {
    run(|| {
        let client = client::find(handle)?;
        if fingerprint.is_null() || capacity < 65 {
            return Err(fail(Status::Size, "the fingerprint buffer needs 65 octets"));
        }
        // SAFETY: the caller's promise about `options`.
        let options = unsafe { read_options(options) }?;
        // SAFETY: the caller's promise about `callback` and `user`.
        let mut report = unsafe { reporter(callback, user) };
        let hex = client.probe(options, &mut report)?.hex();
        // SAFETY: 64 digits and a terminator, into at least 65 octets.
        unsafe {
            ptr::copy_nonoverlapping(hex.as_ptr(), fingerprint.cast::<u8>(), 64);
            fingerprint.add(64).write(0);
        }
        Ok(())
    })
}

/// `rdpvm_connect`.
///
/// # Safety
///
/// As the header says: `options` points at an `rdpvm_options` and `callback` does not unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdpvm_connect(
    handle: u64,
    options: *const RdpvmOptions,
    callback: StageFn,
    user: *mut c_void,
) -> Status {
    run(|| {
        let client = client::find(handle)?;
        // SAFETY: the caller's promise about `options`.
        let options = unsafe { read_options(options) }?;
        if options.pin.is_none() {
            return Err(argument("pin_sha256 is required"));
        }
        // SAFETY: the caller's promise about `callback` and `user`.
        let mut report = unsafe { reporter(callback, user) };
        client.connect(options, &mut report)
    })
}

/// `rdpvm_poll`.
///
/// # Safety
///
/// `update` is null or points at a writable `rdpvm_update`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdpvm_poll(handle: u64, update: *mut RdpvmUpdate) -> Status {
    run(|| {
        if update.is_null() {
            return Err(argument("update is null"));
        }
        // SAFETY: not null and writable. It is cleared first, so a failure leaves nothing stale.
        unsafe { update.write(RdpvmUpdate::default()) };
        let p = client::find(handle)?.poll()?;
        let mut flags = 0;
        if p.ended {
            flags |= RDPVM_UPDATE_ENDED;
        }
        if p.resized {
            flags |= RDPVM_UPDATE_RESIZED;
        }
        let out = RdpvmUpdate {
            flags,
            drawing: p.drawing,
            width: p.width,
            height: p.height,
            stride: p.width * 4,
            dirty: RdpvmRect {
                x: p.dirty.x,
                y: p.dirty.y,
                width: p.dirty.width,
                height: p.dirty.height,
            },
        };
        // SAFETY: as above.
        unsafe { update.write(out) };
        Ok(())
    })
}

/// `rdpvm_copy_frame`.
///
/// # Safety
///
/// `rect` is null or points at an `rdpvm_rect`; `destination` has `length` writable octets that no other thread
/// writes during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdpvm_copy_frame(
    handle: u64,
    width: u32,
    height: u32,
    rect: *const RdpvmRect,
    destination: *mut u8,
    length: usize,
    stride: u32,
) -> Status {
    run(|| {
        let client = client::find(handle)?;
        if destination.is_null() {
            return Err(argument("destination is null"));
        }
        let area = if rect.is_null() {
            Area {
                x: 0,
                y: 0,
                width,
                height,
            }
        } else {
            // SAFETY: not null, so the caller's rectangle.
            let r = unsafe { rect.read() };
            Area {
                x: r.x,
                y: r.y,
                width: r.width,
                height: r.height,
            }
        };
        let inside = |at: u32, extent: u32, limit: u32| {
            at.checked_add(extent).is_some_and(|end| end <= limit)
        };
        if width == 0
            || height == 0
            || !inside(area.x, area.width, width)
            || !inside(area.y, area.height, height)
        {
            return Err(argument("the rectangle is not inside the frame"));
        }
        // The destination is a whole frame, whatever part of it is copied.
        let row = u64::from(width) * 4;
        let needed = u64::from(height - 1) * u64::from(stride) + row;
        if u64::from(stride) < row || (length as u64) < needed || needed > isize::MAX as u64 {
            return Err(fail(
                Status::Size,
                "the destination or its stride is too small for the frame",
            ));
        }
        let pixels = client.pixels(width, height, area)?;
        if area.width == 0 {
            return Ok(());
        }
        for (i, line) in pixels.chunks_exact(area.width as usize * 4).enumerate() {
            let at = (area.y as usize + i) * stride as usize + area.x as usize * 4;
            // SAFETY: the row lies in the frame, and `needed`, which covers the frame, fits in `length`.
            unsafe { ptr::copy_nonoverlapping(line.as_ptr(), destination.add(at), line.len()) };
        }
        Ok(())
    })
}

/// `rdpvm_copy_audio`.
///
/// # Safety
///
/// `audio` is null or points at a writable `rdpvm_audio`; `destination` has `capacity` writable octets that no other
/// thread touches during the call, or is null with `capacity` 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdpvm_copy_audio(
    handle: u64,
    destination: *mut u8,
    capacity: usize,
    audio: *mut RdpvmAudio,
) -> Status {
    run(|| {
        if audio.is_null() {
            return Err(argument("audio is null"));
        }
        // SAFETY: not null and writable. It is cleared first, so a failure leaves nothing stale.
        unsafe { audio.write(RdpvmAudio::default()) };
        if destination.is_null() && capacity != 0 {
            return Err(argument("destination is null"));
        }
        let client = client::find(handle)?;
        let mut out = RdpvmAudio::default();
        let (data, read) = match client.audio(capacity)? {
            Ok(taken) => taken,
            Err(format) => {
                out.set_format(format);
                // SAFETY: as above.
                unsafe { audio.write(out) };
                return Err(fail(
                    Status::Size,
                    "the destination is under one frame of audio",
                ));
            }
        };
        if !data.is_empty() {
            // SAFETY: `data` is at most `capacity` octets long, and not empty, so `destination` is not null.
            unsafe { ptr::copy_nonoverlapping(data.as_ptr(), destination, data.len()) };
        }
        if let Some(format) = read.format {
            out.set_format(format);
        }
        if read.channel {
            out.flags |= RDPVM_AUDIO_CHANNEL;
        }
        if read.negotiated {
            out.flags |= RDPVM_AUDIO_NEGOTIATED;
        }
        // Both are bounded by the queue.
        out.length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        out.queued = u32::try_from(read.queued).unwrap_or(u32::MAX);
        out.dropped = read.dropped;
        // SAFETY: as above.
        unsafe { audio.write(out) };
        Ok(())
    })
}

fn send(handle: u64, events: Vec<FastPathEvent>) -> Result<(), Fail> {
    client::find(handle)?.send(events)
}

/// `rdpvm_send_scancode`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_send_scancode(handle: u64, scancode: u8, flags: u32) -> Status {
    run(|| {
        if flags & !(RDPVM_KEY_RELEASE | RDPVM_KEY_EXTENDED | RDPVM_KEY_EXTENDED1) != 0 {
            return Err(argument("unknown key flags"));
        }
        let mut wire = 0;
        for (ours, theirs) in [
            (RDPVM_KEY_RELEASE, input::FASTPATH_INPUT_KBDFLAGS_RELEASE),
            (RDPVM_KEY_EXTENDED, input::FASTPATH_INPUT_KBDFLAGS_EXTENDED),
            (
                RDPVM_KEY_EXTENDED1,
                input::FASTPATH_INPUT_KBDFLAGS_EXTENDED1,
            ),
        ] {
            if flags & ours != 0 {
                wire |= theirs;
            }
        }
        send(
            handle,
            vec![FastPathEvent::Scancode {
                flags: wire,
                key_code: scancode,
            }],
        )
    })
}

/// `rdpvm_send_unicode`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_send_unicode(handle: u64, code_unit: u16, flags: u32) -> Status {
    run(|| {
        let wire = match flags {
            0 => 0,
            RDPVM_KEY_RELEASE => input::FASTPATH_INPUT_KBDFLAGS_RELEASE,
            _ => return Err(argument("unknown key flags")),
        };
        send(
            handle,
            vec![FastPathEvent::Unicode {
                flags: wire,
                unicode_code: code_unit,
            }],
        )
    })
}

/// `rdpvm_send_mouse_move`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_send_mouse_move(handle: u64, x: u16, y: u16) -> Status {
    run(|| {
        send(
            handle,
            vec![FastPathEvent::Mouse(PointerEvent {
                flags: input::PTRFLAGS_MOVE,
                x,
                y,
            })],
        )
    })
}

/// `rdpvm_send_mouse_button`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_send_mouse_button(
    handle: u64,
    button: u32,
    down: u32,
    x: u16,
    y: u16,
) -> Status {
    run(|| {
        let (extended, flag) = match button {
            RDPVM_BUTTON_LEFT => (false, input::PTRFLAGS_BUTTON1),
            RDPVM_BUTTON_RIGHT => (false, input::PTRFLAGS_BUTTON2),
            RDPVM_BUTTON_MIDDLE => (false, input::PTRFLAGS_BUTTON3),
            RDPVM_BUTTON_X1 => (true, input::PTRXFLAGS_BUTTON1),
            RDPVM_BUTTON_X2 => (true, input::PTRXFLAGS_BUTTON2),
            _ => return Err(argument("unknown button")),
        };
        let pressed = match (down != 0, extended) {
            (false, _) => 0,
            (true, false) => input::PTRFLAGS_DOWN,
            (true, true) => input::PTRXFLAGS_DOWN,
        };
        let event = PointerEvent {
            flags: flag | pressed,
            x,
            y,
        };
        send(
            handle,
            vec![if extended {
                FastPathEvent::MouseX(event)
            } else {
                FastPathEvent::Mouse(event)
            }],
        )
    })
}

/// `rdpvm_send_mouse_wheel`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_send_mouse_wheel(
    handle: u64,
    delta: i32,
    horizontal: u32,
    x: u16,
    y: u16,
) -> Status {
    run(|| {
        if !(-WHEEL_LIMIT..=WHEEL_LIMIT).contains(&delta) {
            return Err(argument("wheel delta out of range"));
        }
        let events = client::wheel_events(delta, horizontal != 0, x, y);
        if events.is_empty() {
            client::find(handle)?;
            return Ok(());
        }
        send(handle, events)
    })
}

/// `rdpvm_interrupt`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_interrupt(handle: u64) -> Status {
    run(|| {
        client::find(handle)?.interrupt();
        Ok(())
    })
}

/// `rdpvm_disconnect`.
#[unsafe(no_mangle)]
pub extern "C" fn rdpvm_disconnect(handle: u64) -> Status {
    run(|| client::find(handle)?.disconnect())
}

/// `rdpvm_last_error`: copies what fits, terminated, and returns the octets the whole text needs.
///
/// # Safety
///
/// `buffer` is null or has `capacity` writable octets.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rdpvm_last_error(buffer: *mut c_char, capacity: usize) -> usize {
    catch_unwind(|| {
        let text = client::last_error();
        if !buffer.is_null() && capacity > 0 {
            let mut n = text.len().min(capacity - 1);
            while !text.is_char_boundary(n) {
                n -= 1;
            }
            // SAFETY: `n + 1` is at most `capacity`.
            unsafe {
                ptr::copy_nonoverlapping(text.as_ptr(), buffer.cast::<u8>(), n);
                buffer.add(n).write(0);
            }
        }
        text.len() + 1
    })
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_becomes_a_status() {
        assert_eq!(run(|| panic!("test")), Status::Panic);
        assert_eq!(client::last_error(), "internal error (panic)");
    }
}
