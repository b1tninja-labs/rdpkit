//! Automatic reconnection (MS-RDPBCGR 5.5): connect, take the auto-reconnect cookie from the Save Session Info PDU,
//! leave without logging off (the MCS Disconnect Provider Ultimatum only, which leaves the session `Disc` on a Windows
//! server), connect again and present the cookie in the Client Info.
//!
//! The cookie lives in memory for the length of the run and is never written: `Outcome::cookie` has no `Debug`
//! output and `events.txt` names only the version and the logon id (`script::describe`).
//!
//! What the second connection sends is chosen by [`ReconnectPlan`]: the cookie (or none, or a wrong one), blank or
//! real credentials in the Client Info, and whether the session id also goes in a `CS_CLUSTER` block. Under NLA the
//! `CredSSP` step runs before any of this and needs the account whatever the Client Info says.

use std::net::TcpStream;
use std::time::Duration;

use rdpkit::info::{InfoPacket, Password};
use rdpkit::session::Session;
use rdpkit::update::{ArcScPrivatePacket, SaveSessionInfo};

use crate::driver::{Options, Outcome, run};
use crate::rng::SharedRng;

/// What one connection does about reconnection; part of [`Options`].
#[derive(Clone, Default)]
#[allow(clippy::struct_excessive_bools)] // independent switches
pub struct ReconnectOptions {
    /// Present this cookie in the Client Info (`Session::set_reconnect_cookie`).
    pub cookie: Option<ArcScPrivatePacket>,
    /// Once the cookie has arrived, send the Disconnect Provider Ultimatum and end the run (no logoff).
    pub leave_on_cookie: bool,
    /// Send an empty domain, user name and password in the Client Info.
    pub blank_info: bool,
    /// Also ask for this session id in a `CS_CLUSTER` block of the Connect Initial.
    pub cluster_session: Option<u32>,
    /// Set `INFO_AUTOLOGON` in the Client Info: the server logs on with what the Client Info carries (or the
    /// cookie) instead of showing its logon screen. Without NLA this is what makes a credential count.
    pub autologon: bool,
}

/// What `--reconnect` does: the switches of the second connection.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)] // independent switches
pub struct ReconnectPlan {
    /// Empty credentials in the second Client Info.
    pub blank_info: bool,
    /// A `CS_CLUSTER` block naming the first connection's session id.
    pub cluster: bool,
    /// `INFO_AUTOLOGON` in both Client Infos.
    pub autologon: bool,
    /// Flip one bit of the cookie's random, so that the verifier cannot match.
    pub wrong_cookie: bool,
    /// Send no cookie at all (a plain second connection, for comparison).
    pub no_cookie: bool,
    /// The pause between the two connections.
    pub wait: Duration,
}

impl Default for ReconnectPlan {
    fn default() -> Self {
        Self {
            blank_info: false,
            cluster: false,
            autologon: false,
            wrong_cookie: false,
            no_cookie: false,
            wait: Duration::from_secs(2),
        }
    }
}

/// The two runs of a reconnection.
pub struct ReconnectOutcome {
    /// The first connection, ended by the Ultimatum once the cookie had arrived (or by whatever stopped it).
    pub first: Outcome,
    /// The second connection, when the first produced a cookie and the second could connect.
    pub second: Option<Outcome>,
    /// Why there is no second run, or `None`.
    pub note: Option<String>,
}

impl ReconnectOutcome {
    fn stopped(first: Outcome, note: impl Into<String>) -> Self {
        Self {
            first,
            second: None,
            note: Some(note.into()),
        }
    }
}

/// Remembers what a Save Session Info PDU carries: the session id and the cookie.
pub fn note_session_info(
    info: &SaveSessionInfo,
    cookie: &mut Option<ArcScPrivatePacket>,
    session_id: &mut Option<u32>,
) {
    match info {
        SaveSessionInfo::LogonLong(v) => *session_id = Some(v.session_id),
        SaveSessionInfo::Extended(e) => {
            if let Some(c) = e.auto_reconnect {
                *cookie = Some(c);
            }
        }
        _ => {}
    }
}

/// Applies `opts` to a new session and its Client Info.
///
/// # Errors
/// The session's own refusal (a cookie or a session id after the point where it can be set).
pub fn apply(
    opts: &ReconnectOptions,
    session: &mut Session,
    info: &mut InfoPacket,
) -> Result<(), rdpkit::Error> {
    if opts.autologon {
        info.flags |= rdpkit::info::INFO_AUTOLOGON;
    }
    if opts.blank_info {
        info.domain.clear();
        info.user_name.clear();
        info.password = Password::new("");
    }
    if let Some(cookie) = opts.cookie {
        session.set_reconnect_cookie(cookie)?;
    }
    if let Some(id) = opts.cluster_session {
        session.set_reconnect_session_id(id, 0, false)?;
    }
    Ok(())
}

/// `cookie` with one bit of `ArcRandomBits` flipped.
#[must_use]
pub fn tampered(mut cookie: ArcScPrivatePacket) -> ArcScPrivatePacket {
    cookie.arc_random_bits[0] ^= 0x01;
    cookie
}

/// Runs the first connection with `opts`, then, if a cookie arrived, the second as `plan` says. `connect` opens one TCP
/// connection per call.
///
/// # Errors
/// The message of the first `connect` call when it fails (a failed second connect is in the outcome's `note`).
pub fn run_plan(
    connect: &mut dyn FnMut() -> Result<TcpStream, String>,
    opts: &Options,
    plan: &ReconnectPlan,
    rng: &SharedRng,
    now_ms: &mut dyn FnMut() -> u64,
) -> Result<ReconnectOutcome, String> {
    let mut first_opts = opts.clone();
    first_opts.reconnect = ReconnectOptions {
        leave_on_cookie: true,
        autologon: plan.autologon,
        ..ReconnectOptions::default()
    };
    // A recording is per connection, as the other output is: an index is never written into twice.
    let record_under = |sub: &str| opts.channels.avc420_record.as_ref().map(|d| d.join(sub));
    first_opts.channels.avc420_record = record_under("first");
    // The first connection ends by itself once the cookie is in; the hold only bounds the wait for it.
    let first = run(connect()?, &first_opts, rng, now_ms);
    let Some(cookie) = first.cookie else {
        return Ok(ReconnectOutcome::stopped(
            first,
            "the server sent no auto-reconnect cookie",
        ));
    };
    std::thread::sleep(plan.wait);
    let mut second_opts = opts.clone();
    // The script (what the first connection opened on the desktop) is not run again.
    second_opts.script = None;
    second_opts.channels.avc420_record = record_under("second");
    second_opts.reconnect = ReconnectOptions {
        cookie: (!plan.no_cookie).then(|| {
            if plan.wrong_cookie {
                tampered(cookie)
            } else {
                cookie
            }
        }),
        leave_on_cookie: false,
        blank_info: plan.blank_info,
        autologon: plan.autologon,
        cluster_session: if plan.cluster { first.session_id } else { None },
    };
    let stream = match connect() {
        Ok(s) => s,
        Err(e) => return Ok(ReconnectOutcome::stopped(first, e)),
    };
    let second = Some(run(stream, &second_opts, rng, now_ms));
    Ok(ReconnectOutcome {
        first,
        second,
        note: None,
    })
}

/// The facts of a reconnection in words that hold no credential and no cookie octet.
#[must_use]
pub fn describe(r: &ReconnectOutcome) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let line = |s: &mut String, tag: &str, o: &Outcome| {
        let _ = writeln!(
            s,
            "{tag}: active={} final_state={:?} session_id={:?} cookie_logon_id={:?} error={}",
            o.reached_active,
            o.final_state,
            o.session_id,
            o.cookie.map(|c| c.logon_id),
            o.error.as_deref().unwrap_or("none")
        );
    };
    line(&mut s, "first", &r.first);
    match &r.second {
        Some(second) => {
            line(&mut s, "second", second);
            let _ = writeln!(
                s,
                "same_session_id: {}",
                r.first.session_id.is_some() && r.first.session_id == second.session_id
            );
            let _ = writeln!(
                s,
                "cookie_renewed: {}",
                matches!((r.first.cookie, second.cookie), (Some(a), Some(b)) if a != b)
            );
        }
        None => {
            let _ = writeln!(s, "second: not run");
        }
    }
    if let Some(n) = &r.note {
        let _ = writeln!(s, "note: {n}");
    }
    s
}

/// Writes `first/`, `second/` and `reconnect.txt` under `dir`, prints what was written and returns the exit code: success
/// when the second connection reached the active state.
///
/// # Errors
/// A message when a file cannot be written.
pub fn report(
    r: &ReconnectOutcome,
    dir: &std::path::Path,
    format: crate::ScreenFormat,
) -> Result<std::process::ExitCode, String> {
    let text = describe(r);
    let mut files = crate::write_outputs(&r.first, &dir.join("first"), format)
        .map_err(|e| format!("writing output: {}", e.kind()))?;
    if let Some(second) = &r.second {
        files.extend(
            crate::write_outputs(second, &dir.join("second"), format)
                .map_err(|e| format!("writing output: {}", e.kind()))?,
        );
    }
    let summary = dir.join("reconnect.txt");
    std::fs::write(&summary, &text).map_err(|e| format!("writing reconnect.txt: {}", e.kind()))?;
    files.push(summary);
    for f in &files {
        println!("wrote {}", f.display());
    }
    print!("{text}");
    Ok(if r.second.as_ref().is_some_and(|o| o.reached_active) {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdpkit::update::{LogonInfoExtended, SaveSessionInfo};

    fn cookie() -> ArcScPrivatePacket {
        ArcScPrivatePacket {
            version: 1,
            logon_id: 2,
            arc_random_bits: [7; 16],
        }
    }

    #[test]
    fn a_tampered_cookie_differs_in_exactly_one_bit() {
        let t = tampered(cookie());
        assert_eq!(t.logon_id, 2);
        let diff: u32 = t
            .arc_random_bits
            .iter()
            .zip(cookie().arc_random_bits)
            .map(|(a, b)| (a ^ b).count_ones())
            .sum();
        assert_eq!(diff, 1);
    }

    #[test]
    fn blank_info_clears_the_account_and_a_cookie_reaches_the_session() {
        let mut info = rdpkit::session::client_info("D", "u", Password::new("p"));
        let mut session = Session::new(crate::driver::config(&Options::new(
            crate::Credentials::new("D", "u", "p"),
        )))
        .unwrap();
        let opts = ReconnectOptions {
            cookie: Some(cookie()),
            blank_info: true,
            ..ReconnectOptions::default()
        };
        apply(&opts, &mut session, &mut info).unwrap();
        assert!(info.domain.is_empty() && info.user_name.is_empty());
        assert_eq!(
            format!("{:?}", info.password),
            format!("{:?}", Password::new(""))
        );
        // The default options touch nothing.
        let mut info = rdpkit::session::client_info("D", "u", Password::new("p"));
        apply(&ReconnectOptions::default(), &mut session, &mut info).unwrap();
        assert_eq!(info.user_name, "u");
    }

    #[test]
    fn the_cookie_and_the_session_id_are_taken_from_save_session_info() {
        let (mut c, mut id) = (None, None);
        note_session_info(
            &SaveSessionInfo::Extended(LogonInfoExtended {
                auto_reconnect: Some(cookie()),
                logon_errors: None,
            }),
            &mut c,
            &mut id,
        );
        assert_eq!(c, Some(cookie()));
        assert_eq!(id, None);
        note_session_info(&SaveSessionInfo::PlainNotify, &mut c, &mut id);
        assert_eq!(c, Some(cookie()));
    }
}
