//! `rdpweb-host`: serve the browser RDP client on 127.0.0.1.

use std::path::PathBuf;
use std::process::ExitCode;

/// `<target>/wasm32-unknown-unknown/release/rdpweb_client.wasm`, seen from `<target>/<profile>/rdpweb-host`.
fn default_wasm() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(
        exe.parent()?
            .parent()?
            .join("wasm32-unknown-unknown")
            .join("release")
            .join("rdpweb_client.wasm"),
    )
}

fn run() -> Result<(), String> {
    let Some(cli) = rdpweb_host::parse(std::env::args().skip(1))? else {
        println!("{}", rdpweb_host::USAGE);
        return Ok(());
    };
    let path = cli
        .wasm
        .as_ref()
        .map(PathBuf::from)
        .or_else(default_wasm)
        .ok_or("give --wasm FILE")?;
    let wasm = std::fs::read(&path).map_err(|e| {
        format!(
            "cannot read the module {}: {e} (build it with: cargo build --release --target wasm32-unknown-unknown -p rdpweb-client)",
            path.display()
        )
    })?;
    let mut token = [0u8; 16];
    tlskit_io::os::fill_random(&mut token).map_err(|_| "the system generator failed")?;
    let running = rdpweb_host::host(token, cli.targets.clone(), wasm)
        .start(cli.port)
        .map_err(|e| format!("cannot listen: {e}"))?;
    println!("targets: {}", cli.targets.join(", "));
    println!(
        "open (private, it gives access to the targets): {}",
        running.url()
    );
    running.wait();
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rdpweb-host: {e}\n{}", rdpweb_host::USAGE);
            ExitCode::from(2)
        }
    }
}
