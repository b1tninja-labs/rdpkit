//! The connect window: server, account and a password box. What is typed stays in this process: it is not logged and
//! not saved.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use rdpconnect::Credentials;

use crate::args::Args;
use crate::ffi::{self, Window};

/// What to connect to, and as whom.
pub struct Target {
    /// `host[:port]`.
    pub host: String,
    /// The account; redacted in `Debug` and overwritten on drop.
    pub credentials: Credentials,
    /// Share clipboard text.
    pub clipboard: bool,
}

const CLASS: &str = "rdpwin.connect";
/// `IDOK`: what Enter sends.
const OK: u16 = 1;
/// `IDCANCEL`: what Escape sends.
const CANCEL: u16 = 2;

#[derive(Clone, Copy, Default)]
struct Controls {
    host: Window,
    user: Window,
    domain: Window,
    password: Window,
    clipboard: Window,
}

struct Form {
    password_env: String,
    controls: Cell<Controls>,
    result: RefCell<Option<Target>>,
}

fn wipe(secret: String) {
    let mut bytes = secret.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

impl Form {
    fn submit(&self, window: Window) {
        let c = self.controls.get();
        let host = ffi::text(c.host).trim().to_string();
        let user = ffi::text(c.user).trim().to_string();
        if host.is_empty() || user.is_empty() {
            ffi::message_box(
                Some(window),
                "rdpwin",
                "A server and a user name are needed.",
                ffi::MB_ICONWARNING,
            );
            return;
        }
        let mut password = ffi::take_secret(c.password);
        if password.is_empty() {
            password = std::env::var(&self.password_env).unwrap_or_default();
        }
        if password.is_empty() {
            ffi::message_box(
                Some(window),
                "rdpwin",
                "A password is needed.",
                ffi::MB_ICONWARNING,
            );
            return;
        }
        let credentials = Credentials::new(ffi::text(c.domain).trim(), &user, &password);
        wipe(password);
        *self.result.borrow_mut() = Some(Target {
            host,
            credentials,
            clipboard: ffi::is_checked(c.clipboard),
        });
        ffi::destroy(window);
    }
}

impl ffi::Handler for Form {
    fn message(&self, window: Window, msg: u32, wparam: usize, _: isize) -> Option<isize> {
        match msg {
            ffi::WM_COMMAND => {
                match u16::try_from(wparam & 0xFFFF).unwrap_or(0) {
                    OK => self.submit(window),
                    CANCEL => ffi::destroy(window),
                    _ => return None,
                }
                Some(0)
            }
            ffi::WM_DESTROY => {
                ffi::quit();
                Some(0)
            }
            _ => None,
        }
    }
}

/// Shows the window and waits. `None` when it is closed without connecting.
///
/// # Errors
/// The window could not be made.
pub fn ask(args: &Args) -> Result<Option<Target>, String> {
    ffi::register_class(CLASS, true);
    let form = Rc::new(Form {
        password_env: args.password_env.clone(),
        controls: Cell::default(),
        result: RefCell::new(None),
    });
    let handler: Rc<dyn ffi::Handler> = Rc::clone(&form) as _;
    let window = ffi::create_window(CLASS, "rdpwin - connect", ffi::WS_DIALOG, None, handler)
        .ok_or("cannot create the connect window")?;
    let dpi = ffi::dpi(window);
    let px = |v: i32| v * dpi / 96;
    let font = ffi::font(px(14));
    let add = |class: &str, text: &str, style: u32, at: (i32, i32, i32, i32), id: u16| {
        let at = (px(at.0), px(at.1), px(at.2), px(at.3));
        let c = ffi::child(window, class, text, style, at, id);
        ffi::set_font(c, font);
        c
    };
    let edit = ffi::WS_TABSTOP | ffi::WS_BORDER | ffi::ES_AUTOHSCROLL;
    let row = |n: i32, label: &str, value: &str, style: u32| {
        let y = 14 + n * 32;
        add("STATIC", label, 0, (14, y + 3, 90, 20), 0);
        add("EDIT", value, style, (108, y, 258, 24), 0)
    };
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let controls = Controls {
        host: row(0, "Server", args.host.as_deref().unwrap_or(""), edit),
        user: row(1, "User name", &env("RDP_USER"), edit),
        domain: row(2, "Domain", &env("RDP_DOMAIN"), edit),
        password: row(3, "Password", "", edit | ffi::ES_PASSWORD),
        clipboard: add(
            "BUTTON",
            "Share clipboard text with the server",
            ffi::WS_TABSTOP | ffi::BS_AUTOCHECKBOX,
            (108, 142, 258, 22),
            0,
        ),
    };
    ffi::set_checked(controls.clipboard, args.clipboard);
    if std::env::var_os(&args.password_env).is_some() {
        add(
            "STATIC",
            "An empty password box uses the environment variable.",
            0,
            (14, 170, 352, 20),
            0,
        );
    }
    add(
        "BUTTON",
        "Connect",
        ffi::WS_TABSTOP | ffi::BS_DEFPUSHBUTTON,
        (180, 196, 90, 28),
        OK,
    );
    add(
        "BUTTON",
        "Cancel",
        ffi::WS_TABSTOP,
        (276, 196, 90, 28),
        CANCEL,
    );
    form.controls.set(controls);

    ffi::size_client(window, (px(380), px(238)));
    ffi::show(window);
    let first = if args.host.is_none() {
        controls.host
    } else if env("RDP_USER").is_empty() {
        controls.user
    } else {
        controls.password
    };
    ffi::focus(first);
    ffi::message_loop(Some(window));
    Ok(form.result.borrow_mut().take())
}
