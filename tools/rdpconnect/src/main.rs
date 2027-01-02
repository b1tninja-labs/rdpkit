//! `rdpconnect`: connect to an RDP server with TLS and `CredSSP`, and write a redacted trace and a screen to a
//! directory outside the repository. See `README.md` and `docs/`; the program is [`rdpconnect::app::main`]. This build
//! has no smart card backend, so `--host-smartcard` is refused.

use std::process::ExitCode;

fn main() -> ExitCode {
    rdpconnect::app::main(std::env::args().skip(1), None)
}
