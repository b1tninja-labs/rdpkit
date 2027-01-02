//! `rdpconnect-pcsc`: `rdpconnect` with this computer's smart card readers. It takes the same options and does the same
//! without `--host-smartcard`; with it, the server can use the cards in the readers. See `README.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    rdpconnect::app::main(
        std::env::args().skip(1),
        Some(rdpconnect_pcsc::card_source()),
    )
}
