//! `rdpwin`: a native Windows window for a lab RDP session. See `README.md`.
//!
//! The connection, the session and the shared picture are `rdpconnect`'s (its viewer [`Hub`](rdpconnect::view::Hub));
//! this crate is the window: it paints the picture with GDI and turns window messages into the Hub's input commands.
//! The password comes from the environment, standard input or the connect window's password box, never from an
//! argument, and is written nowhere.

#![cfg_attr(not(windows), allow(dead_code))]

// `ffi` is the only module that may hold `unsafe`.
#[cfg(windows)]
#[forbid(unsafe_code)]
mod app;
#[forbid(unsafe_code)]
mod args;
#[cfg(windows)]
#[forbid(unsafe_code)]
mod connect;
#[cfg(windows)]
#[allow(unsafe_code)]
mod ffi;
#[forbid(unsafe_code)]
mod framebuf;
#[forbid(unsafe_code)]
mod keys;
#[forbid(unsafe_code)]
mod profiles;
#[forbid(unsafe_code)]
mod scale;
#[forbid(unsafe_code)]
mod session;

use std::process::ExitCode;

#[cfg(windows)]
fn main() -> ExitCode {
    // Started from Explorer, the console is ours alone and only in the way.
    ffi::drop_own_console();
    match real_main() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("rdpwin: {msg}");
            ffi::message_box(None, "rdpwin", &msg, ffi::MB_ICONERROR);
            ExitCode::from(2)
        }
    }
}

#[cfg(windows)]
fn real_main() -> Result<ExitCode, String> {
    use rdpconnect::{Credentials, TrustPolicy};

    let Some(mut args) = args::parse(std::env::args().skip(1))? else {
        print!("{}", args::USAGE);
        return Ok(ExitCode::SUCCESS);
    };
    if args.list_profiles || args.profile.is_some() {
        let path = args
            .store()
            .ok_or("there is no profiles file location (APPDATA and USERPROFILE are not set)")?;
        let list = profiles::load(&path).map_err(|e| e.to_string())?;
        if args.list_profiles {
            for p in &list {
                println!("{}\t{}\t{}", p.name, p.host, p.user);
            }
            return Ok(ExitCode::SUCCESS);
        }
        let name = args.profile.as_deref().unwrap_or_default();
        let found = profiles::find(&list, name).ok_or("no such profile (see --list-profiles)")?;
        args.apply(found);
    }
    ffi::set_dpi_aware();
    if args.trust == TrustPolicy::InsecureAny {
        eprintln!("rdpwin: --insecure-trust-any: the server's identity is NOT checked");
    }
    let target = match args.credentials {
        args::CredentialSource::Prompt => {
            let host = args
                .host
                .clone()
                .ok_or("--credentials prompt needs --host")?;
            let stdin = std::io::stdin();
            let credentials = Credentials::from_prompt(&mut stdin.lock(), &mut std::io::stderr())
                .map_err(|e| format!("reading the account: {}", e.kind()))?;
            Some(target(&args, host, credentials))
        }
        args::CredentialSource::Env => {
            match (&args.host, credentials_from_env(&args)) {
                (Some(host), Ok(credentials)) => Some(target(&args, host.clone(), credentials)),
                // Something is missing: ask in a window.
                _ => connect::ask(&args)?,
            }
        }
    };
    let Some(target) = target else {
        return Ok(ExitCode::SUCCESS);
    };
    app::run(&args, target)
}

/// The account from the environment (`RDP_USER`, `RDP_DOMAIN`, the password variable); when `RDP_USER` is not set, the
/// user and domain of the profile in use with the password variable.
#[cfg(windows)]
fn credentials_from_env(args: &args::Args) -> Result<rdpconnect::Credentials, String> {
    let named = rdpconnect::Credentials::from_env(&args.password_env);
    // The helper wipes this copy of the password on every path.
    let mut password = std::env::var(&args.password_env).unwrap_or_default();
    args::account_or_profile(args, named, &mut password)
}

/// The target of a command-line start: the profile in use, its pin and its size, and the account as given.
#[cfg(windows)]
fn target(
    args: &args::Args,
    host: String,
    credentials: rdpconnect::Credentials,
) -> connect::Target {
    connect::Target {
        host,
        credentials,
        clipboard: args.clipboard,
        fingerprint: args.pin,
        width: args.width,
        height: args.height,
        profile_name: args.profile.clone(),
        save_profile: false,
    }
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("rdpwin is a Win32 application; on other systems use rdpconnect --view");
    ExitCode::from(2)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// Set only in the child process of the test below, so it is also the password variable.
    const PASSWORD: &str = "RDPWIN_TEST_PROFILE_PASSWORD";

    /// Without `RDP_USER`, the account is the profile's with the password variable. The environment is read for real, so
    /// the test runs itself again with one of its own rather than changing this process's.
    #[test]
    fn the_profile_account_is_used_when_rdp_user_is_not_set() {
        if std::env::var_os(PASSWORD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::the_profile_account_is_used_when_rdp_user_is_not_set",
                ])
                .env_remove("RDP_USER")
                .env_remove("RDP_DOMAIN")
                .env(PASSWORD, "hunter2")
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "{text}");
            assert!(text.contains("1 passed"), "the child ran nothing: {text}");
            return;
        }
        let mut args = args::parse(["--password-env", PASSWORD].map(String::from))
            .unwrap()
            .unwrap();
        args.user = "alice".into();
        args.domain = "LAB".into();
        let got = credentials_from_env(&args).unwrap();
        assert_eq!(
            (got.user(), got.domain(), got.expose_password()),
            ("alice", "LAB", "hunter2")
        );
    }
}
