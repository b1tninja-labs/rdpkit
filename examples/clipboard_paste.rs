//! A clipboard round trip over the `cliprdr` channel (MS-RDPECLIP): the server copies text, the
//! client pastes it. Two `ClipSession` state machines exchange whole PDUs through a function
//! call; a real caller sends them on a static virtual channel (`clip_session::encode_for_channel`
//! chunks one for the wire).
//!
//! Run it with `cargo run --example clipboard_paste`.

use rdpkit::clip::{CB_USE_LONG_FORMAT_NAMES, ClipPdu, LongFormatName};
use rdpkit::clip_session::{ClipError, ClipSession, Event, Output, Policy, Role};

/// `CF_UNICODETEXT`, a predefined Windows clipboard format.
const CF_UNICODETEXT: u32 = 13;

fn deliver(to: &mut ClipSession, pdus: Vec<ClipPdu>) -> Result<Output, ClipError> {
    let mut all = Output::default();
    for pdu in pdus {
        let out = to.receive(pdu)?;
        all.send.extend(out.send);
        all.events.extend(out.events);
    }
    Ok(all)
}

fn main() -> Result<(), ClipError> {
    let policy = Policy {
        general_flags: CB_USE_LONG_FORMAT_NAMES,
        ..Policy::default()
    };
    let mut client = ClipSession::new(Role::Client, policy.clone())?;
    let mut server = ClipSession::new(Role::Server, policy)?;

    // Initialization (1.3.2.1): the server sends Capabilities and Monitor Ready, the client
    // answers with its Capabilities and an empty Format List, and the server answers that.
    let hello = server.start()?;
    println!("server opens with {} PDUs", hello.len());
    let answer = deliver(&mut client, hello)?;
    let answer = deliver(&mut server, answer.send)?;
    deliver(&mut client, answer.send)?;
    println!(
        "active: client {}, server {}",
        client.is_active(),
        server.is_active()
    );

    // The server copies; the client is told which formats exist.
    let copy = server.local_copy(&[LongFormatName {
        format_id: CF_UNICODETEXT,
        name: String::new(),
    }])?;
    let out = deliver(&mut client, vec![copy])?;
    for event in &out.events {
        if let Event::RemoteFormats(formats) = event {
            println!(
                "client sees formats: {:?}",
                formats.iter().map(|f| f.id).collect::<Vec<_>>()
            );
        }
    }
    deliver(&mut server, out.send)?;

    // The client pastes: it asks for the data, the server provides it.
    let request = client.request_data(CF_UNICODETEXT)?;
    let out = deliver(&mut server, vec![request])?;
    let wanted = out.events.iter().find_map(|e| match e {
        Event::DataRequested { format_id } => Some(*format_id),
        _ => None,
    });
    println!("server asked for format: {wanted:?}");
    let text: Vec<u8> = "hello, world\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let response = server.respond_data(CF_UNICODETEXT, Some(text))?;
    let out = deliver(&mut client, vec![response])?;
    for event in out.events {
        if let Event::Data { format_id, data } = event {
            let units: Vec<u16> = data
                .as_bytes()
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|u| *u != 0)
                .collect();
            println!(
                "pasted format {format_id}: {}",
                String::from_utf16_lossy(&units)
            );
        }
    }
    Ok(())
}
