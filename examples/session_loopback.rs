//! Drive a client `Session` against a `ServerSession` through in-memory queues, from the X.224
//! Connection Request to the Active state (MS-RDPBCGR 1.3.1.1), with no sockets and no TLS.
//!
//! Both ends are this crate's own, so this shows the shape of the state machines and nothing
//! about interoperability; see `docs/live-testing.md` for what ran against a real server.
//!
//! Run it with `cargo run --example session_loopback`.

mod support;

use rdpkit::server_session::ServerEvent;
use rdpkit::session::Event;
use support::Pair;

fn main() {
    let mut pair = Pair::new();
    pair.connect();

    println!("client state: {:?}", pair.client.state());
    println!("server state: {:?}", pair.server.state());
    println!(
        "selected protocol: {:#x}",
        pair.server.selected_protocol().unwrap_or(0)
    );
    println!(
        "user channel: {}, I/O channel: {}",
        pair.server.user_channel_id(),
        pair.server.io_channel_id()
    );

    let steps: Vec<&str> = pair
        .server_events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::ConnectionRequested { .. } => Some("connection-request"),
            ServerEvent::BasicSettingsExchanged { .. } => Some("basic-settings"),
            ServerEvent::UserAttached { .. } => Some("attach-user"),
            ServerEvent::ChannelsConnected => Some("channels-joined"),
            ServerEvent::ClientInfo(_) => Some("client-info"),
            ServerEvent::LicensingComplete => Some("licensing"),
            ServerEvent::ClientCapabilities { .. } => Some("capabilities"),
            ServerEvent::Active => Some("active"),
            _ => None,
        })
        .collect();
    println!("server saw: {}", steps.join(", "));

    let client_active = pair
        .client_events
        .iter()
        .any(|e| matches!(e, Event::Active));
    println!("client saw Active: {client_active}");
}
