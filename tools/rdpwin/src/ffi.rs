//! The Win32 declarations and the safe functions over them. The only module of this crate with `unsafe`.
//!
//! Names, values and layouts are those of the Windows SDK headers (`winuser.h`, `wingdi.h`, `winbase.h`), written
//! out by hand because the project takes no third-party crate. The layouts are asserted for 64-bit Windows below.
//!
//! The rule that keeps the rest of the crate safe: no function here takes or returns a pointer. Windows and cursors
//! are opaque integers (a stale window handle makes a call fail, nothing more), buffers are slices whose length is
//! checked, and a window's handler is held by reference count for as long as a message is inside it.

use std::ffi::c_void;
use std::ptr;
use std::rc::Rc;

type Handle = *mut c_void;
type WndProc = unsafe extern "system" fn(Handle, u32, usize, isize) -> isize;

// Messages.
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SIZE: u32 = 0x0005;
/// `wParam` of `WM_SIZE` for a window that was minimised.
pub const SIZE_MINIMIZED: usize = 1;
pub const WM_SETFOCUS: u32 = 0x0007;
pub const WM_KILLFOCUS: u32 = 0x0008;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_SETCURSOR: u32 = 0x0020;
const WM_SETFONT: u32 = 0x0030;
const WM_NCCREATE: u32 = 0x0081;
const WM_NCDESTROY: u32 = 0x0082;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_SYSKEYUP: u32 = 0x0105;
pub const WM_SYSCHAR: u32 = 0x0106;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_RBUTTONDOWN: u32 = 0x0204;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_MBUTTONDOWN: u32 = 0x0207;
pub const WM_MBUTTONUP: u32 = 0x0208;
pub const WM_MOUSEWHEEL: u32 = 0x020A;
pub const WM_XBUTTONDOWN: u32 = 0x020B;
pub const WM_XBUTTONUP: u32 = 0x020C;
pub const WM_MOUSEHWHEEL: u32 = 0x020E;
pub const WM_ENTERMENULOOP: u32 = 0x0211;
pub const WM_CAPTURECHANGED: u32 = 0x0215;
pub const WM_CLIPBOARDUPDATE: u32 = 0x031D;
/// The one message of our own.
pub const WM_APP_NEWS: u32 = 0x8001;

// Window styles.
pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
/// Caption, system menu and minimise box; no resizing.
pub const WS_DIALOG: u32 = 0x00CA_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_TABSTOP: u32 = 0x0001_0000;
pub const WS_BORDER: u32 = 0x0080_0000;
pub const ES_AUTOHSCROLL: u32 = 0x0080;
pub const ES_PASSWORD: u32 = 0x0020;
pub const BS_DEFPUSHBUTTON: u32 = 0x0001;
pub const BS_AUTOCHECKBOX: u32 = 0x0003;
pub const CBS_DROPDOWNLIST: u32 = 0x0003;
pub const WS_VSCROLL: u32 = 0x0020_0000;
/// `CBN_SELCHANGE`: in the high word of `wParam` of the `WM_COMMAND` a combo box sends when the choice changes.
pub const CBN_SELCHANGE: u16 = 1;
const CB_ADDSTRING: u32 = 0x0143;
const CB_GETCURSEL: u32 = 0x0147;
const CB_SETCURSEL: u32 = 0x014E;
const CB_ERR: isize = -1;

pub const MB_ICONERROR: u32 = 0x0010;
pub const MB_ICONWARNING: u32 = 0x0030;
const MB_YESNO: u32 = 0x0004;
const MB_DEFBUTTON2: u32 = 0x0100;
const IDYES: i32 = 6;

const CW_USEDEFAULT: i32 = i32::MIN;
const GWLP_USERDATA: i32 = -21;
const SW_SHOWNORMAL: i32 = 1;
const IDC_ARROW: usize = 32512;
const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 0x0002;
const SRCCOPY: u32 = 0x00CC_0020;
const COLORONCOLOR: i32 = 3;
const HALFTONE: i32 = 4;
const BLACK_BRUSH: i32 = 4;
const COLOR_BTNFACE: usize = 15;
const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
const SWP_NOZORDER_NOACTIVATE: u32 = 0x0004 | 0x0010;
const SPI_GETWORKAREA: u32 = 0x0030;
/// The most UTF-16 units of clipboard text taken.
const MAX_CLIP_UNITS: usize = 1 << 20;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    wnd_proc: WndProc,
    cls_extra: i32,
    wnd_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: usize,
    menu_name: *const u16,
    class_name: *const u16,
    icon_small: Handle,
}

#[repr(C)]
struct Msg {
    hwnd: Handle,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[repr(C)]
struct PaintStruct {
    hdc: Handle,
    erase: i32,
    paint: Rect,
    restore: i32,
    inc_update: i32,
    reserved: [u8; 32],
}

/// `BITMAPINFO` with its one-entry colour table, which `BI_RGB` at 32 bits does not use.
#[repr(C)]
struct BitmapInfo {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    x_per_meter: i32,
    y_per_meter: i32,
    clr_used: u32,
    clr_important: u32,
    colors: [u32; 1],
}

impl BitmapInfo {
    /// A top-down (negative height) 32-bit `BI_RGB` bitmap: B, G, R, x in memory.
    fn top_down(width: i32, height: i32) -> Self {
        Self {
            // The header alone, without the colour table.
            size: 40,
            width,
            height: -height,
            planes: 1,
            bit_count: 32,
            compression: 0,
            size_image: 0,
            x_per_meter: 0,
            y_per_meter: 0,
            clr_used: 0,
            clr_important: 0,
            colors: [0],
        }
    }
}

#[repr(C)]
struct IconInfo {
    is_icon: i32,
    x_hotspot: u32,
    y_hotspot: u32,
    mask: Handle,
    color: Handle,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Point>() == 8);
    assert!(size_of::<Rect>() == 16);
    assert!(size_of::<WndClassExW>() == 80);
    assert!(offset_of!(WndClassExW, wnd_proc) == 8);
    assert!(offset_of!(WndClassExW, class_name) == 64);
    assert!(size_of::<Msg>() == 48);
    assert!(offset_of!(Msg, wparam) == 16);
    assert!(offset_of!(Msg, pt) == 36);
    assert!(size_of::<PaintStruct>() == 72);
    assert!(offset_of!(PaintStruct, paint) == 12);
    assert!(size_of::<BitmapInfo>() == 44);
    assert!(offset_of!(BitmapInfo, colors) == 40);
    assert!(size_of::<IconInfo>() == 32);
    assert!(offset_of!(IconInfo, mask) == 16);
};

#[link(name = "user32")]
// SAFETY: the signatures are those of winuser.h for the Win64 ABI.
unsafe extern "system" {
    fn RegisterClassExW(class: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Handle,
        menu: Handle,
        instance: Handle,
        param: *const c_void,
    ) -> Handle;
    fn DefWindowProcW(w: Handle, msg: u32, wp: usize, lp: isize) -> isize;
    fn SetWindowLongPtrW(w: Handle, index: i32, value: isize) -> isize;
    fn GetWindowLongPtrW(w: Handle, index: i32) -> isize;
    fn GetMessageW(msg: *mut Msg, w: Handle, min: u32, max: u32) -> i32;
    fn IsDialogMessageW(dialog: Handle, msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostMessageW(w: Handle, msg: u32, wp: usize, lp: isize) -> i32;
    fn SendMessageW(w: Handle, msg: u32, wp: usize, lp: isize) -> isize;
    fn PostQuitMessage(code: i32);
    fn ShowWindow(w: Handle, cmd: i32) -> i32;
    fn DestroyWindow(w: Handle) -> i32;
    fn InvalidateRect(w: Handle, rect: *const Rect, erase: i32) -> i32;
    fn BeginPaint(w: Handle, ps: *mut PaintStruct) -> Handle;
    fn EndPaint(w: Handle, ps: *const PaintStruct) -> i32;
    fn FillRect(dc: Handle, rect: *const Rect, brush: Handle) -> i32;
    fn GetClientRect(w: Handle, rect: *mut Rect) -> i32;
    fn GetWindowRect(w: Handle, rect: *mut Rect) -> i32;
    fn SetWindowPos(w: Handle, after: Handle, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
    fn SystemParametersInfoW(action: u32, param: u32, data: *mut c_void, ini: u32) -> i32;
    fn SetWindowTextW(w: Handle, text: *const u16) -> i32;
    fn GetWindowTextLengthW(w: Handle) -> i32;
    fn GetWindowTextW(w: Handle, text: *mut u16, max: i32) -> i32;
    fn SetFocus(w: Handle) -> Handle;
    fn GetFocus() -> Handle;
    fn SetCapture(w: Handle) -> Handle;
    fn GetCapture() -> Handle;
    fn ReleaseCapture() -> i32;
    fn ScreenToClient(w: Handle, point: *mut Point) -> i32;
    fn GetCursorPos(point: *mut Point) -> i32;
    fn WindowFromPoint(point: Point) -> Handle;
    fn LoadCursorW(instance: Handle, name: usize) -> Handle;
    fn SetCursor(cursor: Handle) -> Handle;
    fn CreateIconIndirect(info: *const IconInfo) -> Handle;
    fn DestroyIcon(icon: Handle) -> i32;
    fn GetKeyState(vk: i32) -> i16;
    fn CreateMenu() -> Handle;
    fn CreatePopupMenu() -> Handle;
    fn AppendMenuW(menu: Handle, flags: u32, id: usize, text: *const u16) -> i32;
    fn MessageBoxW(w: Handle, text: *const u16, caption: *const u16, kind: u32) -> i32;
    fn SetTimer(w: Handle, id: usize, ms: u32, callback: *const c_void) -> usize;
    fn KillTimer(w: Handle, id: usize) -> i32;
    fn GetDpiForWindow(w: Handle) -> u32;
    fn SetProcessDpiAwarenessContext(context: isize) -> i32;
    fn OpenClipboard(w: Handle) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn GetClipboardData(format: u32) -> Handle;
    fn SetClipboardData(format: u32, data: Handle) -> Handle;
    fn AddClipboardFormatListener(w: Handle) -> i32;
    fn GetClipboardSequenceNumber() -> u32;
}

#[link(name = "gdi32")]
// SAFETY: the signatures are those of wingdi.h for the Win64 ABI.
unsafe extern "system" {
    fn StretchDIBits(
        dc: Handle,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        src_x: i32,
        src_y: i32,
        src_w: i32,
        src_h: i32,
        bits: *const c_void,
        info: *const BitmapInfo,
        usage: u32,
        rop: u32,
    ) -> i32;
    fn SetStretchBltMode(dc: Handle, mode: i32) -> i32;
    fn SetBrushOrgEx(dc: Handle, x: i32, y: i32, previous: *mut Point) -> i32;
    fn GetStockObject(object: i32) -> Handle;
    fn CreateDIBSection(
        dc: Handle,
        info: *const BitmapInfo,
        usage: u32,
        bits: *mut *mut c_void,
        section: Handle,
        offset: u32,
    ) -> Handle;
    fn CreateBitmap(
        w: i32,
        h: i32,
        planes: u32,
        bits_per_pixel: u32,
        bits: *const c_void,
    ) -> Handle;
    fn DeleteObject(object: Handle) -> i32;
    fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike_out: u32,
        char_set: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch_and_family: u32,
        face: *const u16,
    ) -> Handle;
}

#[link(name = "kernel32")]
// SAFETY: the signatures are those of winbase.h and wincon.h for the Win64 ABI.
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GlobalAlloc(flags: u32, bytes: usize) -> Handle;
    fn GlobalFree(mem: Handle) -> Handle;
    fn GlobalLock(mem: Handle) -> *mut c_void;
    fn GlobalUnlock(mem: Handle) -> i32;
    fn GlobalSize(mem: Handle) -> usize;
    fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
    fn FreeConsole() -> i32;
}

/// An address as Windows passes it in a signed word (`cast_unsigned` is newer than the MSRV).
fn address(word: isize) -> usize {
    usize::from_ne_bytes(word.to_ne_bytes())
}

fn number(address: usize) -> isize {
    isize::from_ne_bytes(address.to_ne_bytes())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16()
        .filter(|u| *u != 0)
        .chain(std::iter::once(0))
        .collect()
}

/// A window, by handle. Using one that has been destroyed fails harmlessly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window(isize);

impl Window {
    fn raw(self) -> Handle {
        ptr::with_exposed_provenance_mut(address(self.0))
    }

    fn of(handle: Handle) -> Self {
        Self(number(handle.expose_provenance()))
    }
}

/// What a window does with its messages. `None` means the default handling.
///
/// A message may arrive while another is being handled (a message box, `DestroyWindow`), so this takes `&self`.
pub trait Handler {
    /// One message.
    fn message(&self, window: Window, msg: u32, wparam: usize, lparam: isize) -> Option<isize>;
}

/// What a window's user data points to.
type Slot = Rc<dyn Handler>;

unsafe extern "system" fn window_proc(w: Handle, msg: u32, wp: usize, lp: isize) -> isize {
    if msg == WM_NCCREATE {
        // SAFETY: for WM_NCCREATE `lp` points to a CREATESTRUCTW whose first member is the creation parameter, which
        // `create_window` set to a `*const Slot` that lives until CreateWindowExW returns.
        let slot = unsafe {
            let param = *ptr::with_exposed_provenance::<*const Slot>(address(lp));
            Box::new(Rc::clone(&*param))
        };
        // SAFETY: stores our own pointer in the window's user data; it is taken back at WM_NCDESTROY.
        unsafe {
            SetWindowLongPtrW(
                w,
                GWLP_USERDATA,
                number(Box::into_raw(slot).expose_provenance()),
            );
        }
    }
    // SAFETY: the user data of a window of our classes is zero or the pointer stored above.
    let stored = unsafe { GetWindowLongPtrW(w, GWLP_USERDATA) };
    if stored != 0 {
        let slot = ptr::with_exposed_provenance_mut::<Slot>(address(stored));
        // SAFETY: the box is alive until WM_NCDESTROY clears the user data; the clone keeps the handler alive even if
        // handling this message destroys the window. All of this is on the window's one thread.
        let handler = unsafe { Rc::clone(&*slot) };
        let result = handler.message(Window::of(w), msg, wp, lp);
        if msg == WM_NCDESTROY {
            // SAFETY: WM_NCDESTROY is the last message. The user data is cleared before the box is freed, so no later
            // call can reach it; it is read again in case a nested call already took it.
            unsafe {
                if GetWindowLongPtrW(w, GWLP_USERDATA) != 0 {
                    SetWindowLongPtrW(w, GWLP_USERDATA, 0);
                    drop(Box::from_raw(slot));
                }
            }
        } else if let Some(value) = result {
            return value;
        }
    }
    // SAFETY: passes the arguments we were given to the default procedure.
    unsafe { DefWindowProcW(w, msg, wp, lp) }
}

fn instance() -> Handle {
    // SAFETY: a null name asks for the module of this process.
    unsafe { GetModuleHandleW(ptr::null()) }
}

/// The arrow cursor.
fn arrow() -> Handle {
    // SAFETY: a predefined system cursor, identified by number.
    unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) }
}

/// Registers a window class once; `dialog` gives it the dialog background. A second registration fails harmlessly.
pub fn register_class(name: &str, dialog: bool) {
    let name = wide(name);
    let class = WndClassExW {
        cb_size: 80,
        style: 0,
        wnd_proc: window_proc,
        cls_extra: 0,
        wnd_extra: 0,
        instance: instance(),
        icon: ptr::null_mut(),
        cursor: arrow(),
        background: if dialog { COLOR_BTNFACE + 1 } else { 0 },
        menu_name: ptr::null(),
        class_name: name.as_ptr(),
        icon_small: ptr::null_mut(),
    };
    // SAFETY: `class` and the name it points to outlive the call, which copies them.
    unsafe { RegisterClassExW(&raw const class) };
}

/// A menu bar with one popup of `(id, label)` items.
#[derive(Clone, Copy, Debug)]
pub struct Menu(Handle);

/// Builds a menu bar named `title`.
pub fn menu(title: &str, items: &[(u16, &str)]) -> Menu {
    // SAFETY: creates two menus and appends strings that live across each call (menus copy them). The popup is owned
    // by the bar, and the bar by the window it is given to.
    unsafe {
        let bar = CreateMenu();
        let popup = CreatePopupMenu();
        for (id, label) in items {
            let label = wide(label);
            AppendMenuW(popup, 0, usize::from(*id), label.as_ptr());
        }
        let title = wide(title);
        // MF_POPUP
        AppendMenuW(bar, 0x0010, popup.expose_provenance(), title.as_ptr());
        Menu(bar)
    }
}

/// Creates a top-level window of a registered class, not yet shown.
pub fn create_window(
    class: &str,
    title: &str,
    style: u32,
    menu: Option<Menu>,
    handler: Rc<dyn Handler>,
) -> Option<Window> {
    let (class, title) = (wide(class), wide(title));
    let slot: Slot = handler;
    // SAFETY: the strings and `slot` outlive the call; WM_NCCREATE, sent during it, clones the Rc.
    let w = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            640,
            480,
            ptr::null_mut(),
            menu.map_or(ptr::null_mut(), |m| m.0),
            instance(),
            (&raw const slot).cast(),
        )
    };
    (!w.is_null()).then(|| Window::of(w))
}

/// A child control of a system class (`STATIC`, `EDIT`, `BUTTON`).
#[allow(clippy::many_single_char_names)] // x, y, w, h
pub fn child(
    parent: Window,
    class: &str,
    text: &str,
    style: u32,
    (x, y, w, h): (i32, i32, i32, i32),
    id: u16,
) -> Window {
    let (class, text) = (wide(class), wide(text));
    // SAFETY: strings outlive the call; for a child window the menu argument is the control identifier.
    let c = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            text.as_ptr(),
            style | WS_CHILD | WS_VISIBLE,
            x,
            y,
            w,
            h,
            parent.raw(),
            ptr::without_provenance_mut(usize::from(id)),
            instance(),
            ptr::null(),
        )
    };
    Window::of(c)
}

/// A user interface font of `pixels` height. Kept for the life of the process.
#[derive(Clone, Copy, Debug)]
pub struct Font(Handle);

/// Creates a Segoe UI font.
pub fn font(pixels: i32) -> Font {
    let face = wide("Segoe UI");
    // SAFETY: the face name outlives the call; every other argument is a number (weight normal, default charset,
    // ClearType quality).
    Font(unsafe { CreateFontW(-pixels, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr()) })
}

pub fn set_font(control: Window, font: Font) {
    // SAFETY: WM_SETFONT takes a font handle in wParam; no memory is passed.
    unsafe { SendMessageW(control.raw(), WM_SETFONT, font.0.expose_provenance(), 1) };
}

pub fn set_checked(checkbox: Window, checked: bool) {
    // SAFETY: BM_SETCHECK takes a number.
    unsafe { SendMessageW(checkbox.raw(), BM_SETCHECK, usize::from(checked), 0) };
}

pub fn is_checked(checkbox: Window) -> bool {
    // SAFETY: BM_GETCHECK takes and returns numbers.
    unsafe { SendMessageW(checkbox.raw(), BM_GETCHECK, 0, 0) == 1 }
}

/// Sends a message whose two arguments are plain numbers. Private on purpose: a message that takes a pointer in
/// either argument has its own wrapper, so no caller can pass an address this function would not vouch for.
fn send_message(window: Window, msg: u32, wparam: usize, lparam: isize) -> isize {
    // SAFETY: the callers below send messages (CB_GETCURSEL, CB_SETCURSEL) whose arguments are numbers, to a window
    // of ours on this thread; no memory is read or written through them.
    unsafe { SendMessageW(window.raw(), msg, wparam, lparam) }
}

/// Appends a line to a combo box. Returns its index.
pub fn combo_add(combo: Window, text: &str) -> Option<usize> {
    let text = wide(text);
    // SAFETY: CB_ADDSTRING takes a pointer to a NUL-terminated string in lParam and copies it before returning;
    // `text` outlives the call.
    let at = unsafe {
        SendMessageW(
            combo.raw(),
            CB_ADDSTRING,
            0,
            number(text.as_ptr().expose_provenance()),
        )
    };
    (at != CB_ERR).then(|| usize::try_from(at).unwrap_or(0))
}

/// Makes line `index` of a combo box the choice. Does not send `CBN_SELCHANGE`.
pub fn combo_select(combo: Window, index: usize) {
    send_message(combo, CB_SETCURSEL, index, 0);
}

/// The chosen line of a combo box, if any.
pub fn combo_selected(combo: Window) -> Option<usize> {
    usize::try_from(send_message(combo, CB_GETCURSEL, 0, 0)).ok()
}

pub fn show(window: Window) {
    // SAFETY: shows a window by handle.
    unsafe { ShowWindow(window.raw(), SW_SHOWNORMAL) };
}

pub fn destroy(window: Window) {
    // SAFETY: destroys a window of this thread; a stale handle fails.
    unsafe { DestroyWindow(window.raw()) };
}

pub fn focus(window: Window) {
    // SAFETY: moves the keyboard focus by handle.
    unsafe { SetFocus(window.raw()) };
}

pub fn has_focus(window: Window) -> bool {
    // SAFETY: reads which window of this thread has the focus.
    unsafe { GetFocus() == window.raw() }
}

pub fn quit() {
    // SAFETY: posts WM_QUIT to this thread.
    unsafe { PostQuitMessage(0) };
}

/// Runs the thread's messages until [`quit`]. With `dialog`, Tab, Enter and Escape work as in a dialog and typed
/// characters reach edit controls; without it, no `WM_CHAR` is made.
pub fn message_loop(dialog: Option<Window>) {
    let mut msg = Msg {
        hwnd: ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt: Point::default(),
    };
    loop {
        // SAFETY: `msg` is a valid MSG for the system to fill.
        let got = unsafe { GetMessageW(&raw mut msg, ptr::null_mut(), 0, 0) };
        if got <= 0 {
            return;
        }
        // SAFETY: `msg` was just filled by GetMessageW; a stale dialog handle makes IsDialogMessageW return false.
        unsafe {
            if dialog.is_none_or(|d| IsDialogMessageW(d.raw(), &raw const msg) == 0) {
                DispatchMessageW(&raw const msg);
            }
        }
    }
}

/// Dispatches what is waiting and returns, for a test that drives a window it never shows.
#[cfg(test)]
pub fn pump() {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn PeekMessageW(msg: *mut Msg, w: Handle, min: u32, max: u32, remove: u32) -> i32;
    }
    let mut msg = Msg {
        hwnd: ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt: Point::default(),
    };
    // SAFETY: `msg` is a valid MSG for the system to fill and then to dispatch; 1 is PM_REMOVE.
    unsafe {
        while PeekMessageW(&raw mut msg, ptr::null_mut(), 0, 0, 1) != 0 {
            DispatchMessageW(&raw const msg);
        }
    }
}

/// Wakes a window's thread with [`WM_APP_NEWS`]. May be called from any thread.
pub fn post_news(window: Window) {
    // SAFETY: posts a message that carries no pointer.
    unsafe { PostMessageW(window.raw(), WM_APP_NEWS, 0, 0) };
}

pub fn set_timer(window: Window, id: usize, ms: u32) {
    // SAFETY: a timer that posts WM_TIMER; no callback.
    unsafe { SetTimer(window.raw(), id, ms, ptr::null()) };
}

pub fn kill_timer(window: Window, id: usize) {
    // SAFETY: stops a timer of this window; an unknown one fails.
    unsafe { KillTimer(window.raw(), id) };
}

pub fn set_title(window: Window, text: &str) {
    let text = wide(text);
    // SAFETY: the string outlives the call.
    unsafe { SetWindowTextW(window.raw(), text.as_ptr()) };
}

fn text_units(window: Window) -> Vec<u16> {
    // SAFETY: asks for a length.
    let len = unsafe { GetWindowTextLengthW(window.raw()) };
    let mut buf = vec![0u16; usize::try_from(len).unwrap_or(0) + 1];
    let max = i32::try_from(buf.len()).unwrap_or(i32::MAX);
    // SAFETY: `buf` has room for `max` units.
    let got = unsafe { GetWindowTextW(window.raw(), buf.as_mut_ptr(), max) };
    buf.truncate(usize::try_from(got).unwrap_or(0));
    buf
}

/// The text of a window or control.
pub fn text(window: Window) -> String {
    String::from_utf16_lossy(&text_units(window))
}

/// The text of a password control: the control is emptied and the intermediate copy overwritten. The caller overwrites
/// the result when done. (What the control itself held in memory is the system's.)
pub fn take_secret(window: Window) -> String {
    let mut units = text_units(window);
    let secret = String::from_utf16_lossy(&units);
    units.fill(0);
    std::hint::black_box(&units);
    set_title(window, "");
    secret
}

/// Asks for the whole client area to be painted again, without erasing it first.
pub fn invalidate(window: Window) {
    // SAFETY: a null rectangle means the whole client area.
    unsafe { InvalidateRect(window.raw(), ptr::null(), 0) };
}

fn client_rect(window: Window) -> Rect {
    let mut r = Rect::default();
    // SAFETY: `r` is a valid RECT to fill; on failure it stays zero.
    unsafe { GetClientRect(window.raw(), &raw mut r) };
    r
}

/// Width and height of the client area.
pub fn client_size(window: Window) -> (i32, i32) {
    let r = client_rect(window);
    (r.right - r.left, r.bottom - r.top)
}

/// Sizes a window so that its client area is `want`, shrunk (keeping aspect) and moved to lie in the work area.
pub fn size_client(window: Window, want: (i32, i32)) {
    let (mut outer, mut work) = (Rect::default(), Rect::default());
    // SAFETY: both are valid RECTs to fill.
    unsafe {
        GetWindowRect(window.raw(), &raw mut outer);
        SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut work).cast(), 0);
    }
    let client = client_size(window);
    let frame = (
        outer.right - outer.left - client.0,
        outer.bottom - outer.top - client.1,
    );
    let room = (
        work.right - work.left - frame.0,
        work.bottom - work.top - frame.1,
    );
    let mut size = want;
    if room.0 > 0 && room.1 > 0 && (want.0 > room.0 || want.1 > room.1) {
        let a = crate::scale::fit(room, want);
        size = (a.w, a.h);
    }
    let (w, h) = (size.0 + frame.0, size.1 + frame.1);
    let x = work.left + ((work.right - work.left - w) / 2).max(0);
    let y = work.top + ((work.bottom - work.top - h) / 2).max(0);
    // SAFETY: moves and sizes a window by handle.
    unsafe {
        SetWindowPos(
            window.raw(),
            ptr::null_mut(),
            x,
            y,
            w,
            h,
            SWP_NOZORDER_NOACTIVATE,
        );
    }
}

/// The window's dots per inch, 96 when unknown.
pub fn dpi(window: Window) -> i32 {
    // SAFETY: reads a number for a window handle.
    let d = unsafe { GetDpiForWindow(window.raw()) };
    i32::try_from(d).ok().filter(|d| *d > 0).unwrap_or(96)
}

/// Declares this process per-monitor DPI aware, so that the picture is not stretched a second time. It changes nothing
/// outside this process.
pub fn set_dpi_aware() {
    // SAFETY: DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 is the value -4; failure leaves the default.
    unsafe { SetProcessDpiAwarenessContext(-4) };
}

/// Lets go of a console that holds only this process (the program was started from Explorer).
pub fn drop_own_console() {
    let mut list = [0u32; 2];
    // SAFETY: `list` has room for the two entries named.
    unsafe {
        if GetConsoleProcessList(list.as_mut_ptr(), 2) == 1 {
            FreeConsole();
        }
    }
}

/// Draws into a window during `WM_PAINT`.
pub struct Painter {
    dc: Handle,
}

impl Painter {
    /// Fills an area with black.
    pub fn black(&self, a: crate::scale::Area) {
        let r = Rect {
            left: a.x,
            top: a.y,
            right: a.x + a.w,
            bottom: a.y + a.h,
        };
        // SAFETY: the device context is live between BeginPaint and EndPaint; the stock brush needs no freeing.
        unsafe { FillRect(self.dc, &raw const r, GetStockObject(BLACK_BRUSH)) };
    }

    /// Draws a top-down B, G, R, x picture of `width` by `height` into `to`. Does nothing for a buffer too short.
    pub fn picture(&self, to: crate::scale::Area, width: usize, height: usize, bgra: &[u8]) {
        let (Ok(w), Ok(h)) = (i32::try_from(width), i32::try_from(height)) else {
            return;
        };
        let enough = width
            .checked_mul(height)
            .and_then(|p| p.checked_mul(4))
            .is_some_and(|n| n > 0 && bgra.len() >= n);
        if !enough || to.w <= 0 || to.h <= 0 {
            return;
        }
        let info = BitmapInfo::top_down(w, h);
        let mode = if (to.w, to.h) == (w, h) {
            COLORONCOLOR
        } else {
            HALFTONE
        };
        // SAFETY: the device context is live; `bgra` holds at least the `w * h * 4` octets that `info` describes
        // (checked above) and is only read during the call. HALFTONE asks for the brush origin to be set.
        unsafe {
            SetStretchBltMode(self.dc, mode);
            SetBrushOrgEx(self.dc, 0, 0, ptr::null_mut());
            StretchDIBits(
                self.dc,
                to.x,
                to.y,
                to.w,
                to.h,
                0,
                0,
                w,
                h,
                bgra.as_ptr().cast(),
                &raw const info,
                0,
                SRCCOPY,
            );
        }
    }
}

/// Handles `WM_PAINT`: `draw` paints between `BeginPaint` and `EndPaint`.
pub fn paint(window: Window, draw: impl FnOnce(&Painter)) {
    let mut ps = PaintStruct {
        hdc: ptr::null_mut(),
        erase: 0,
        paint: Rect::default(),
        restore: 0,
        inc_update: 0,
        reserved: [0; 32],
    };
    // SAFETY: `ps` is a valid PAINTSTRUCT, passed back to EndPaint unchanged.
    let dc = unsafe { BeginPaint(window.raw(), &raw mut ps) };
    if !dc.is_null() {
        draw(&Painter { dc });
    }
    // SAFETY: pairs the BeginPaint above.
    unsafe { EndPaint(window.raw(), &raw const ps) };
}

pub fn capture_mouse(window: Window) {
    // SAFETY: captures the mouse for a window of this thread.
    unsafe { SetCapture(window.raw()) };
}

pub fn release_mouse(window: Window) {
    // SAFETY: releases the capture only if this window holds it.
    unsafe {
        if GetCapture() == window.raw() {
            ReleaseCapture();
        }
    }
}

/// A screen point as a point of the window's client area (wheel messages give screen points).
pub fn to_client(window: Window, (x, y): (i32, i32)) -> (i32, i32) {
    let mut p = Point { x, y };
    // SAFETY: `p` is a valid POINT to convert in place.
    unsafe { ScreenToClient(window.raw(), &raw mut p) };
    (p.x, p.y)
}

/// Whether the mouse pointer is over this window.
pub fn pointer_over(window: Window) -> bool {
    let mut p = Point::default();
    // SAFETY: `p` is a valid POINT to fill; WindowFromPoint takes it by value.
    unsafe { GetCursorPos(&raw mut p) != 0 && WindowFromPoint(p) == window.raw() }
}

/// A pointer image of our own.
pub struct Cursor(Handle);

impl Drop for Cursor {
    fn drop(&mut self) {
        // SAFETY: created by CreateIconIndirect and owned by this value; destroying the one on show is refused or
        // replaced by the system, not a memory error.
        unsafe { DestroyIcon(self.0) };
    }
}

impl Cursor {
    /// A cursor from `width * height` B, G, R, A pixels, top row first, with its hot spot.
    pub fn new(width: usize, height: usize, hot: (u32, u32), bgra: &[u8]) -> Option<Self> {
        if width == 0
            || height == 0
            || width > 512
            || height > 512
            || bgra.len() != width * height * 4
        {
            return None;
        }
        let (w, h) = (i32::try_from(width).ok()?, i32::try_from(height).ok()?);
        let info = BitmapInfo::top_down(w, h);
        // A monochrome AND mask of zeros (rows are padded to 16 bits): the alpha channel decides.
        let mask_bits = vec![0u8; width.div_ceil(16) * 2 * height];
        let mut bits: *mut c_void = ptr::null_mut();
        // SAFETY: `info` describes a 32-bit bitmap of `w` by `h`, so on success `bits` points to `width * height * 4`
        // writable octets, the length of `bgra`. `mask_bits` has the size CreateBitmap reads for 1 bit per pixel. Both
        // bitmaps are copied by CreateIconIndirect and deleted here.
        unsafe {
            let color = CreateDIBSection(
                ptr::null_mut(),
                &raw const info,
                0,
                &raw mut bits,
                ptr::null_mut(),
                0,
            );
            if color.is_null() || bits.is_null() {
                return None;
            }
            ptr::copy_nonoverlapping(bgra.as_ptr(), bits.cast::<u8>(), bgra.len());
            let mask = CreateBitmap(w, h, 1, 1, mask_bits.as_ptr().cast());
            let icon = IconInfo {
                is_icon: 0,
                x_hotspot: hot.0,
                y_hotspot: hot.1,
                mask,
                color,
            };
            let cursor = CreateIconIndirect(&raw const icon);
            DeleteObject(color);
            DeleteObject(mask);
            (!cursor.is_null()).then_some(Self(cursor))
        }
    }
}

/// What the mouse pointer looks like over the desktop.
pub enum Shape<'a> {
    /// The arrow.
    Arrow,
    /// Nothing.
    Hidden,
    /// An image.
    Image(&'a Cursor),
}

pub fn set_cursor(shape: &Shape<'_>) {
    let handle = match shape {
        Shape::Arrow => arrow(),
        Shape::Hidden => ptr::null_mut(),
        Shape::Image(c) => c.0,
    };
    // SAFETY: a null, system or live owned cursor handle.
    unsafe { SetCursor(handle) };
}

/// Whether a toggle key (Caps Lock and the like) is on.
pub fn toggled(vk: u8) -> bool {
    // SAFETY: reads this thread's keyboard state.
    unsafe { GetKeyState(i32::from(vk)) & 1 != 0 }
}

pub fn message_box(owner: Option<Window>, title: &str, text: &str, icon: u32) {
    let (title, text) = (wide(title), wide(text));
    let owner = owner.map_or(ptr::null_mut(), Window::raw);
    // SAFETY: the strings outlive the (modal) call.
    unsafe { MessageBoxW(owner, text.as_ptr(), title.as_ptr(), icon) };
}

/// A warning with Yes and No, No being the default. True only for Yes.
pub fn ask_yes_no(owner: Window, title: &str, text: &str) -> bool {
    let (title, text) = (wide(title), wide(text));
    // SAFETY: the strings outlive the (modal) call.
    unsafe {
        MessageBoxW(
            owner.raw(),
            text.as_ptr(),
            title.as_ptr(),
            MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2,
        ) == IDYES
    }
}

/// Sends `WM_CLIPBOARDUPDATE` to the window from now on (until it is destroyed).
pub fn watch_clipboard(window: Window) {
    // SAFETY: registers a window by handle; the system forgets it with the window.
    unsafe { AddClipboardFormatListener(window.raw()) };
}

/// Changes with every change of the clipboard.
pub fn clipboard_sequence() -> u32 {
    // SAFETY: reads a counter.
    unsafe { GetClipboardSequenceNumber() }
}

/// The clipboard's text, if it holds text.
pub fn clipboard_text(owner: Window) -> Option<String> {
    // SAFETY: the clipboard is opened, read and closed on one path. The handle from GetClipboardData stays owned by the
    // clipboard; while locked it points to `GlobalSize` octets, and only that many are read.
    unsafe {
        if OpenClipboard(owner.raw()) == 0 {
            return None;
        }
        let mut result = None;
        let data = GetClipboardData(CF_UNICODETEXT);
        if !data.is_null() {
            let units = (GlobalSize(data) / 2).min(MAX_CLIP_UNITS);
            let p = GlobalLock(data).cast::<u16>();
            if !p.is_null() {
                let all = std::slice::from_raw_parts(p, units);
                let end = all.iter().position(|u| *u == 0).unwrap_or(all.len());
                result = Some(String::from_utf16_lossy(&all[..end]));
                GlobalUnlock(data);
            }
        }
        CloseClipboard();
        result
    }
}

/// Puts `text` on the clipboard.
pub fn set_clipboard_text(owner: Window, text: &str) -> bool {
    let units = wide(text);
    // SAFETY: a movable block of the size of `units` is filled while locked. SetClipboardData takes ownership when it
    // succeeds; otherwise the block is freed here.
    unsafe {
        if OpenClipboard(owner.raw()) == 0 {
            return false;
        }
        let mut ok = false;
        let mem = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2);
        if !mem.is_null() {
            let p = GlobalLock(mem).cast::<u16>();
            if !p.is_null() {
                ptr::copy_nonoverlapping(units.as_ptr(), p, units.len());
                GlobalUnlock(mem);
                ok = EmptyClipboard() != 0 && !SetClipboardData(CF_UNICODETEXT, mem).is_null();
            }
            if !ok {
                GlobalFree(mem);
            }
        }
        CloseClipboard();
        ok
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn a_cursor_is_made_from_pixels_of_the_right_length_only() {
        let px = vec![0x80u8; 32 * 32 * 4];
        assert!(Cursor::new(32, 32, (1, 1), &px).is_some());
        assert!(Cursor::new(32, 31, (1, 1), &px).is_none());
        assert!(Cursor::new(0, 32, (0, 0), &[]).is_none());
    }

    struct Seen(Rc<Cell<u32>>);

    impl Handler for Seen {
        fn message(&self, window: Window, msg: u32, _: usize, _: isize) -> Option<isize> {
            if msg == WM_CLOSE {
                // Destroys the window while its handler is still on the stack.
                destroy(window);
                self.0.set(self.0.get() + 1);
                return Some(0);
            }
            None
        }
    }

    #[test]
    fn a_handler_lives_as_long_as_its_window_and_the_message_in_it() {
        register_class("rdpwin.test", false);
        let count = Rc::new(Cell::new(0));
        let handler = Rc::new(Seen(Rc::clone(&count)));
        let weak = Rc::downgrade(&handler);
        let w = create_window("rdpwin.test", "t", WS_OVERLAPPEDWINDOW, None, handler).unwrap();
        assert!(weak.upgrade().is_some());
        // SAFETY: sends a message without pointers to a window of this thread.
        unsafe { SendMessageW(w.raw(), WM_CLOSE, 0, 0) };
        assert_eq!(count.get(), 1);
        assert!(
            weak.upgrade().is_none(),
            "the window's reference is dropped"
        );
    }
}
