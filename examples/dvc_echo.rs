//! A dynamic virtual channel round trip (MS-RDPEDYC): a `DvcServerManager` negotiates
//! capabilities with a `DvcManager`, creates a channel, sends a message and gets it echoed back.
//! The `drdynvc` messages move between the two managers as byte vectors; a real caller carries
//! them on the `drdynvc` static channel.
//!
//! Run it with `cargo run --example dvc_echo`.

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::dvc_manager::{DvcHandler, DvcLimits, DvcManager};
use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};

/// The client's side: echo every message back.
struct Echo;

impl DvcHandler for Echo {
    fn open(&mut self, channel_id: u32, priority: u8) -> bool {
        println!("client: channel {channel_id} opened, priority {priority}");
        true
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        println!("client: {} octets in, echoing", data.len());
        vec![data.to_vec()]
    }
    fn closed(&mut self, channel_id: u32) {
        println!("client: channel {channel_id} closed");
    }
}

/// The server's side: send one message when the channel opens, and keep what comes back.
struct Probe(Rc<RefCell<Vec<Vec<u8>>>>);

impl DvcServerHandler for Probe {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        println!("server: channel {channel_id} accepted by the client");
        vec![b"ping".to_vec()]
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.0.borrow_mut().push(data.to_vec());
        Vec::new()
    }
    fn close(&mut self, _channel_id: u32) {}
}

/// Move `drdynvc` messages between the managers until neither has more to say.
fn pump(
    server: &mut DvcServerManager,
    client: &mut DvcManager,
    mut to_client: Vec<Vec<u8>>,
) -> Result<(), Error> {
    while !to_client.is_empty() {
        let mut to_server = Vec::new();
        for message in to_client.drain(..) {
            to_server.extend(client.handle(&message)?);
        }
        for message in to_server {
            to_client.extend(server.handle(&message)?);
        }
    }
    Ok(())
}

fn main() -> Result<(), Error> {
    let mut client = DvcManager::new(DvcLimits::default());
    client.register(b"ECHO", Box::new(Echo))?;
    let mut server = DvcServerManager::new(DvcServerLimits::default());

    // Capabilities: the server asks, the client answers with its version.
    let request = server.start()?;
    pump(&mut server, &mut client, vec![request])?;
    println!("negotiated version: {:?}", server.version());

    // Create the channel; its first message goes out as soon as the client accepts.
    let received = Rc::new(RefCell::new(Vec::new()));
    let (channel_id, messages) =
        server.create_channel(b"ECHO", 0, Box::new(Probe(received.clone())))?;
    pump(&mut server, &mut client, messages)?;

    for message in received.borrow().iter() {
        println!(
            "server: channel {channel_id} got {:?} back",
            String::from_utf8_lossy(message)
        );
    }
    Ok(())
}
