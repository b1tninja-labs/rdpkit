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

    let Some(args) = args::parse(std::env::args().skip(1))? else {
        print!("{}", args::USAGE);
        return Ok(ExitCode::SUCCESS);
    };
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
            Some(connect::Target {
                host,
                credentials,
                clipboard: args.clipboard,
            })
        }
        args::CredentialSource::Env => {
            match (&args.host, Credentials::from_env(&args.password_env)) {
                (Some(host), Ok(credentials)) => Some(connect::Target {
                    host: host.clone(),
                    credentials,
                    clipboard: args.clipboard,
                }),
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

#[cfg(not(windows))]
fn main() -> ExitCode {
    eprintln!("rdpwin is a Win32 application; on other systems use rdpconnect --view");
    ExitCode::from(2)
}
