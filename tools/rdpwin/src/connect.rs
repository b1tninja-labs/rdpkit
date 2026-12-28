//! The connect window: a profile picker, server, account and a password box. What is typed in the password box stays in
//! this process: it is not logged and not saved, and choosing a profile never fills it.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use rdpconnect::{Credentials, Fingerprint};

use crate::app::Dialogs;
use crate::args::{self, Args};
use crate::ffi::{self, Window};
use crate::profiles::{self, Profile};

/// What to connect to, and as whom.
pub struct Target {
    /// `host[:port]`.
    pub host: String,
    /// The account; redacted in `Debug` and overwritten on drop.
    pub credentials: Credentials,
    /// Share clipboard text.
    pub clipboard: bool,
    /// The certificate pinned by the profile, when the server shown is still the profile's.
    pub fingerprint: Option<Fingerprint>,
    /// Requested desktop width.
    pub width: u16,
    /// Requested desktop height.
    pub height: u16,
    /// The profile this connection belongs to: the one saved under, or the one picked.
    pub profile_name: Option<String>,
    /// "Save as profile" was ticked: write the profile when the connection starts.
    pub save_profile: bool,
}

const CLASS: &str = "rdpwin.connect";
/// `IDOK`: what Enter sends.
const OK: u16 = 1;
/// `IDCANCEL`: what Escape sends.
const CANCEL: u16 = 2;
/// The profile picker.
const PICKER: u16 = 10;

#[derive(Clone, Copy, Default)]
struct Controls {
    picker: Window,
    host: Window,
    user: Window,
    domain: Window,
    password: Window,
    clipboard: Window,
    save: Window,
    save_name: Window,
}

struct Form {
    password_env: String,
    controls: Cell<Controls>,
    result: RefCell<Option<Target>>,
    profiles: Vec<Profile>,
    /// Index into `profiles` of the one in use.
    chosen: Cell<Option<usize>>,
    /// Its pinned certificate.
    pin: Cell<Option<Fingerprint>>,
    size: Cell<(u16, u16)>,
    /// What "New" goes back to.
    default_size: (u16, u16),
    /// The question before a profile is replaced.
    dialogs: Dialogs,
}

impl Form {
    /// The picker changed: fill the fields from the profile, or leave them for a new one. The password box is emptied
    /// and focused; it is never filled.
    fn pick(&self) {
        let c = self.controls.get();
        let index = ffi::combo_selected(c.picker)
            .and_then(|i| i.checked_sub(1))
            .filter(|i| *i < self.profiles.len());
        self.chosen.set(index);
        let Some(p) = index.map(|i| &self.profiles[i]) else {
            self.pin.set(None);
            self.size.set(self.default_size);
            ffi::focus(c.host);
            return;
        };
        ffi::set_title(c.host, &p.host);
        ffi::set_title(c.user, &p.user);
        ffi::set_title(c.domain, &p.domain);
        ffi::set_title(c.password, "");
        ffi::set_checked(c.clipboard, p.clipboard);
        ffi::set_checked(c.save, false);
        ffi::set_title(c.save_name, &p.name);
        self.pin.set(p.fingerprint);
        self.size.set((p.width, p.height));
        ffi::focus(c.password);
    }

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
        let chosen = self.chosen.get().map(|i| &self.profiles[i]);
        let (profile_name, save_profile) = if ffi::is_checked(c.save) {
            let name = ffi::text(c.save_name).trim().to_string();
            if !profiles::valid_name(&name) {
                ffi::message_box(
                    Some(window),
                    "rdpwin",
                    "The profile name must be 1 to 64 characters, with no brackets or control characters.",
                    ffi::MB_ICONWARNING,
                );
                return;
            }
            let question =
                profiles::find(&self.profiles, &name).and_then(|p| replacing(p, chosen, &host));
            if question.is_some_and(|q| !(self.dialogs.ask)(window, "rdpwin - save profile", &q)) {
                return;
            }
            (Some(name), true)
        } else {
            (chosen.map(|p| p.name.clone()), false)
        };
        // A pin belongs to the server it was taken from: another server starts without one. The same server written
        // another way (the default port spelled out) keeps it, so a changed certificate is still reported as changed.
        let fingerprint = chosen
            .filter(|p| profiles::may_pin(p, &host))
            .and_then(|_| self.pin.get());
        let (width, height) = self.size.get();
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
        args::wipe(&mut password);
        *self.result.borrow_mut() = Some(Target {
            host,
            credentials,
            clipboard: ffi::is_checked(c.clipboard),
            fingerprint,
            width,
            height,
            profile_name,
            save_profile,
        });
        ffi::destroy(window);
    }
}

/// What to ask before saving replaces `old`: it is for another server than `host`, or it is not the profile picked.
/// `None` when the picked profile is saved again for its own server.
fn replacing(old: &Profile, picked: Option<&Profile>, host: &str) -> Option<String> {
    if !profiles::may_pin(old, host) {
        let pin = if old.fingerprint.is_some() {
            " Its pinned certificate is dropped."
        } else {
            ""
        };
        return Some(format!(
            "The profile \"{}\" is for another server ({}). Replace it with one for {host}?{pin}",
            old.name, old.host
        ));
    }
    if picked.is_some_and(|p| p.name.eq_ignore_ascii_case(&old.name)) {
        return None;
    }
    Some(
        "A profile with this name already exists. Replace it? (Its pinned certificate is dropped.)"
            .to_string(),
    )
}

impl ffi::Handler for Form {
    fn message(&self, window: Window, msg: u32, wparam: usize, _: isize) -> Option<isize> {
        match msg {
            ffi::WM_COMMAND => {
                let id = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
                let code = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
                match id {
                    OK => self.submit(window),
                    CANCEL => ffi::destroy(window),
                    PICKER if code == ffi::CBN_SELCHANGE => self.pick(),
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
#[allow(clippy::too_many_lines)] // one control per line
pub fn ask(args: &Args) -> Result<Option<Target>, String> {
    ffi::register_class(CLASS, true);
    // A file that cannot be read is not replaced: the list stays empty and saving reads the file again first.
    let (profiles, unreadable) = match args.store().map(|p| profiles::load(&p)) {
        Some(Ok(list)) => (list, false),
        Some(Err(_)) => (Vec::new(), true),
        None => (Vec::new(), false),
    };
    let chosen = args
        .profile
        .as_deref()
        .and_then(|n| profiles.iter().position(|p| p.name.eq_ignore_ascii_case(n)));
    let form = Rc::new(Form {
        password_env: args.password_env.clone(),
        controls: Cell::default(),
        result: RefCell::new(None),
        chosen: Cell::new(chosen),
        pin: Cell::new(chosen.and(args.pin)),
        size: Cell::new((args.width, args.height)),
        default_size: (args.width, args.height),
        profiles,
        dialogs: Dialogs::default(),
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
    // The account of a profile wins over the environment; an empty one falls back to it.
    let or_env = |own: &str, var: &str| {
        if own.is_empty() {
            env(var)
        } else {
            own.to_string()
        }
    };
    let user = or_env(&args.user, "RDP_USER");
    // Created first, so the picker is first in the tab order.
    add("STATIC", "Profile", 0, (14, 17, 90, 20), 0);
    let picker = add(
        "COMBOBOX",
        "",
        ffi::WS_TABSTOP | ffi::WS_VSCROLL | ffi::CBS_DROPDOWNLIST,
        (108, 14, 258, 160),
        PICKER,
    );
    let controls = Controls {
        picker,
        host: row(1, "Server", args.host.as_deref().unwrap_or(""), edit),
        user: row(2, "User name", &user, edit),
        domain: row(3, "Domain", &or_env(&args.domain, "RDP_DOMAIN"), edit),
        password: row(4, "Password", "", edit | ffi::ES_PASSWORD),
        clipboard: add(
            "BUTTON",
            "Share clipboard text with the server",
            ffi::WS_TABSTOP | ffi::BS_AUTOCHECKBOX,
            (108, 174, 258, 22),
            0,
        ),
        save: add(
            "BUTTON",
            "Save as profile",
            ffi::WS_TABSTOP | ffi::BS_AUTOCHECKBOX,
            (108, 202, 120, 22),
            0,
        ),
        save_name: add("EDIT", "", edit, (232, 200, 134, 24), 0),
    };
    ffi::combo_add(picker, "New");
    for p in &form.profiles {
        ffi::combo_add(picker, &p.name);
    }
    ffi::combo_select(picker, chosen.map_or(0, |i| i + 1));
    if let Some(i) = chosen {
        ffi::set_title(controls.save_name, &form.profiles[i].name);
    }
    ffi::set_checked(controls.clipboard, args.clipboard);
    if std::env::var_os(&args.password_env).is_some() {
        add(
            "STATIC",
            "An empty password box uses the environment variable.",
            0,
            (14, 232, 352, 20),
            0,
        );
    }
    if unreadable {
        add(
            "STATIC",
            "The profiles file could not be read; it was left as it is.",
            0,
            (14, 252, 352, 20),
            0,
        );
    }
    add(
        "BUTTON",
        "Connect",
        ffi::WS_TABSTOP | ffi::BS_DEFPUSHBUTTON,
        (180, 276, 90, 28),
        OK,
    );
    add(
        "BUTTON",
        "Cancel",
        ffi::WS_TABSTOP,
        (276, 276, 90, 28),
        CANCEL,
    );
    form.controls.set(controls);

    ffi::size_client(window, (px(380), px(318)));
    ffi::show(window);
    let first = if args.host.is_none() {
        controls.host
    } else if user.is_empty() {
        controls.user
    } else {
        controls.password
    };
    ffi::focus(first);
    ffi::message_loop(Some(window));
    Ok(form.result.borrow_mut().take())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One submit of a connect window that is never shown.
    struct Submit {
        /// Typed in the server box.
        host: &'static str,
        /// "Save as profile" ticked, under this name.
        save_as: Option<&'static str>,
        /// The profile "lab" is picked; else "New".
        picked: bool,
        /// The pin of "lab".
        pin: Option<Fingerprint>,
        /// The answer to any question.
        yes: bool,
        /// A second profile, "spare", for the same server.
        spare: bool,
    }

    const PIN: Option<Fingerprint> = Some(Fingerprint([4; 32]));

    impl Default for Submit {
        fn default() -> Self {
            Self {
                host: "h",
                save_as: None,
                picked: true,
                pin: PIN,
                yes: false,
                spare: false,
            }
        }
    }

    impl Submit {
        /// What it connects to (`None`: the window stays), and what was asked. The profile is "lab", host `h`.
        fn run(&self) -> (Option<Target>, Vec<String>) {
            let asked = Rc::new(RefCell::new(Vec::new()));
            let (heard, yes) = (Rc::clone(&asked), self.yes);
            let mut profiles = vec![Profile {
                name: "lab".into(),
                host: "h".into(),
                user: "alice".into(),
                domain: String::new(),
                fingerprint: self.pin,
                width: 800,
                height: 600,
                clipboard: false,
            }];
            if self.spare {
                profiles.push(Profile {
                    name: "spare".into(),
                    ..profiles[0].clone()
                });
            }
            let form = Rc::new(Form {
                password_env: "RDPWIN_TEST_UNSET".into(),
                controls: Cell::default(),
                result: RefCell::new(None),
                profiles,
                chosen: Cell::new(self.picked.then_some(0)),
                pin: Cell::new(self.pin.filter(|_| self.picked)),
                size: Cell::new((800, 600)),
                default_size: (800, 600),
                dialogs: Dialogs {
                    ask: Box::new(move |_, title, text| {
                        heard.borrow_mut().push(format!("{title}\n{text}"));
                        yes
                    }),
                    tell: Box::new(|_, text, _| panic!("told: {text}")),
                },
            });
            ffi::register_class("rdpwin.test.connect", true);
            let handler: Rc<dyn ffi::Handler> = Rc::clone(&form) as _;
            let window =
                ffi::create_window("rdpwin.test.connect", "t", ffi::WS_DIALOG, None, handler)
                    .expect("a window");
            let child = |class: &str, text: &str, style| {
                ffi::child(window, class, text, style, (0, 0, 100, 20), 0)
            };
            let edit = |text: &str, style| child("EDIT", text, style);
            let save = child("BUTTON", "Save as profile", ffi::BS_AUTOCHECKBOX);
            ffi::set_checked(save, self.save_as.is_some());
            form.controls.set(Controls {
                host: edit(self.host, ffi::ES_AUTOHSCROLL),
                user: edit("alice", ffi::ES_AUTOHSCROLL),
                password: edit("not-a-real-password", ffi::ES_PASSWORD),
                save,
                save_name: edit(self.save_as.unwrap_or(""), ffi::ES_AUTOHSCROLL),
                ..Controls::default()
            });
            form.submit(window);
            let target = form.result.borrow_mut().take();
            if target.is_none() {
                ffi::destroy(window);
            }
            let asked = asked.borrow().clone();
            (target, asked)
        }
    }

    #[test]
    fn the_pin_stays_with_its_server_however_it_is_written_and_goes_with_no_other() {
        let submitted = |host| {
            let how = Submit {
                host,
                ..Submit::default()
            };
            let (target, asked) = how.run();
            assert_eq!(asked, Vec::<String>::new(), "nothing is saved: {host}");
            target.expect("submitted")
        };
        for same in ["h", "H", "h:3389"] {
            assert_eq!(submitted(same).fingerprint, PIN, "{same}");
        }
        for other in ["g", "h:3390", "h.example"] {
            assert_eq!(submitted(other).fingerprint, None, "{other}");
        }
    }

    #[test]
    fn saving_the_picked_profile_for_another_server_asks_first_and_no_connects_nothing() {
        for name in ["lab", "LAB"] {
            for yes in [false, true] {
                let how = Submit {
                    host: "g",
                    save_as: Some(name),
                    yes,
                    ..Submit::default()
                };
                let (target, asked) = how.run();
                assert_eq!(
                    asked,
                    [
                        "rdpwin - save profile\nThe profile \"lab\" is for another server (h). Replace it with one for g? \
                      Its pinned certificate is dropped."
                    ]
                );
                assert_eq!(target.is_some(), yes);
                if let Some(t) = target {
                    assert!(t.save_profile);
                    assert_eq!(t.profile_name.as_deref(), Some(name));
                    assert_eq!((t.host.as_str(), t.fingerprint), ("g", None));
                }
            }
        }
        // With no pin to lose it still asks, and does not speak of one.
        let how = Submit {
            host: "g",
            save_as: Some("lab"),
            pin: None,
            ..Submit::default()
        };
        let (target, asked) = how.run();
        assert!(target.is_none());
        assert_eq!(asked.len(), 1);
        assert!(!asked[0].contains("pinned"), "{asked:?}");
    }

    #[test]
    fn saving_one_profile_over_another_for_the_same_server_asks() {
        let how = Submit {
            save_as: Some("spare"),
            spare: true,
            ..Submit::default()
        };
        let (target, asked) = how.run();
        assert!(target.is_none());
        assert_eq!(asked.len(), 1);
        assert!(asked[0].contains("already exists"), "{asked:?}");
    }

    #[test]
    fn saving_over_another_profile_asks_and_saving_again_or_a_new_name_does_not() {
        // The same server, but "lab" was not the one picked.
        let how = Submit {
            save_as: Some("lab"),
            picked: false,
            ..Submit::default()
        };
        let (target, asked) = how.run();
        assert!(target.is_none());
        assert_eq!(asked.len(), 1);
        assert!(asked[0].contains("already exists"), "{asked:?}");
        for (host, name, picked, pin) in [
            ("h", "lab", true, PIN),
            ("h:3389", "lab", true, PIN),
            ("g", "other", true, None),
            ("g", "other", false, None),
        ] {
            let how = Submit {
                host,
                save_as: Some(name),
                picked,
                ..Submit::default()
            };
            let (target, asked) = how.run();
            assert_eq!(asked, Vec::<String>::new(), "{host} {name}");
            assert_eq!(target.expect("submitted").fingerprint, pin, "{host} {name}");
        }
    }
}
