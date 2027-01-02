//! `rdpvm`: connect to a Hyper-V VM console as the current Windows user and report each stage reached.
//!
//! It takes no user name and no password, and sends no keyboard or mouse input.

#[cfg(windows)]
mod cli {
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    use rdpconnect::Fingerprint;
    use rdpvm::console::{Console, Options};

    const USAGE: &str =
        "usage: rdpvm --vm VM-ID [--host HOST] [--port N] [--enhanced] [--pin SHA256]
             [--spn-host NAME] [--timeout SECONDS] [--hold SECONDS] [--audio]
             [--avc420-record DIR]

--audio asks for playback and counts what arrives; the samples are thrown away.
--avc420-record offers AVC420 and writes what the server sends into DIR, which must be outside a git repository.
The files hold screen content.
Without --pin the run prints the server certificate's fingerprint and stops before authenticating.";

    fn parse(args: &[String]) -> Result<(Options, Duration), String> {
        let mut options = Options::new("127.0.0.1", "");
        let mut hold = Duration::from_secs(5);
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let mut value = || {
                args.next()
                    .cloned()
                    .ok_or_else(|| format!("{arg} needs a value"))
            };
            let seconds = |text: String| {
                text.parse()
                    .map(Duration::from_secs)
                    .map_err(|_| "not a number of seconds".to_string())
            };
            match arg.as_str() {
                "--vm" => options.vm_id = value()?,
                "--host" => options.host = value()?,
                "--port" => {
                    options.port = value()?.parse().map_err(|_| "not a port number")?;
                }
                "--enhanced" => options.enhanced = true,
                "--audio" => options.audio = true,
                "--avc420-record" => {
                    let dir = std::path::PathBuf::from(value()?);
                    if rdpconnect::inside_git_repo(&dir) {
                        return Err(
                            "--avc420-record: the directory is inside a git repository".into()
                        );
                    }
                    options.avc420_record = Some(dir);
                }
                "--pin" => options.pin = Some(Fingerprint::parse(&value()?)?),
                "--spn-host" => options.spn_host = Some(value()?),
                "--timeout" => options.timeout = seconds(value()?)?,
                "--hold" => hold = seconds(value()?)?,
                _ => return Err(format!("unknown argument {arg}")),
            }
        }
        if options.vm_id.is_empty() {
            return Err("--vm is required".into());
        }
        Ok((options, hold))
    }

    pub fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let (options, hold) = match parse(&args) {
            Ok(parsed) => parsed,
            Err(e) => {
                eprintln!("rdpvm: {e}\n{USAGE}");
                return ExitCode::from(2);
            }
        };
        let start = Instant::now();
        let say = move |text: &dyn std::fmt::Display| {
            println!("{:>6} ms  {text}", start.elapsed().as_millis());
        };
        let mut console = match Console::connect(&options, &mut |stage| say(stage)) {
            Ok(console) => console,
            Err(e) => {
                say(&format_args!("stopped: {e}"));
                return ExitCode::FAILURE;
            }
        };
        let until = Instant::now() + hold;
        let (mut drawing, mut failed) = (0, false);
        let (mut sound, mut heard) = (vec![0_u8; 64 * 1024], 0);
        let mut last = None;
        while Instant::now() < until {
            match console.poll() {
                Ok(update) => {
                    drawing += update.drawing;
                    if options.audio {
                        loop {
                            match console.take_audio(&mut sound) {
                                Ok(read) => {
                                    heard += read.len;
                                    last = Some(read);
                                    if read.len == 0 {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    say(&format_args!("audio: {e}"));
                                    break;
                                }
                            }
                        }
                    }
                    if update.ended {
                        say(&"the server ended the connection");
                        break;
                    }
                }
                Err(e) => {
                    say(&format_args!("stopped: {e}"));
                    failed = true;
                    break;
                }
            }
        }
        // Counts only: the pixels are a VM's screen.
        let screen = console.screen();
        let colours = screen
            .bgra()
            .map(|pixels| {
                pixels
                    .chunks_exact(4)
                    .map(|p| [p[2], p[1], p[0]])
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default();
        say(&format_args!(
            "screen {:?}, {drawing} drawing events while holding, {} distinct colours (least {:?}), unsupported {:?}",
            screen.size(),
            colours.len(),
            colours.first(),
            screen.unsupported()
        ));
        if let Some(read) = last {
            say(&format_args!(
                "audio: channel {}, formats agreed {}, {heard} octets, {} dropped, format {:?}",
                read.channel, read.negotiated, read.dropped, read.format
            ));
        }
        for line in console.graphics_summary() {
            say(&line);
        }
        if let Err(e) = console.disconnect() {
            say(&format_args!("{e}"));
        } else {
            say(&"disconnected");
        }
        if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    cli::main()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("rdpvm: Windows only (SSPI)");
    std::process::ExitCode::FAILURE
}
