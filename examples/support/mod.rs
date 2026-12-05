//! Shared by the session examples: a client `Config`, and a client `Session` wired to a
//! `ServerSession` through in-memory queues. Nothing here touches a socket.

#![allow(dead_code)]

use rdpkit::gcc::{
    ClientBlock, ClientCoreData, ClientCoreOptional, ClientSecurityData, ConferenceCreateRequest,
};
use rdpkit::info::Password;
use rdpkit::mcs::{ConnectInitial, DomainParameters};
use rdpkit::server_session::{ServerConfig, ServerEvent, ServerSession, ServerState};
use rdpkit::session::{Config, Event, Session, State, client_info};
use rdpkit::x224::{ConnectionRequest, NegReq};

/// `PROTOCOL_SSL`: the client asks for TLS (the example never runs TLS; see `Pair::connect`).
pub const PROTOCOL_SSL: u32 = 1;

/// A client `Config` for a `width` x `height` desktop requesting `PROTOCOL_SSL`. The Connect
/// Initial carries a Client Core Data block and a Client Security Data block; the domain
/// parameters are the ones of MS-RDPBCGR 4.1.3.
pub fn client_config(width: u16, height: u16) -> Config {
    let mut client_name = [0u8; 32];
    for (i, u) in "EXAMPLE".encode_utf16().enumerate() {
        client_name[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    let core = ClientCoreData {
        version: 0x0008_0004,
        desktop_width: width,
        desktop_height: height,
        color_depth: 0xCA01,
        sas_sequence: 0xAA03,
        keyboard_layout: 0x0409,
        client_build: 3790,
        client_name,
        keyboard_type: 4,
        keyboard_sub_type: 0,
        keyboard_function_key: 12,
        ime_file_name: [0; 64],
        optional: ClientCoreOptional {
            post_beta2_color_depth: Some(0xCA01),
            client_product_id: Some(1),
            serial_number: Some(0),
            high_color_depth: Some(24),
            supported_color_depths: Some(7),
            early_capability_flags: Some(1),
            client_dig_product_id: Some([0; 64]),
            connection_type: Some(0),
            pad1octet: Some(0),
            server_selected_protocol: Some(0),
            ..ClientCoreOptional::default()
        },
    };
    let blocks = vec![
        ClientBlock::Core(core),
        ClientBlock::Security(ClientSecurityData {
            encryption_methods: 0,
            ext_encryption_methods: 0,
        }),
    ];
    let params = |ch, us, tok, thr, pdu| DomainParameters {
        max_channel_ids: ch,
        max_user_ids: us,
        max_token_ids: tok,
        num_priorities: 1,
        min_throughput: thr,
        max_height: 1,
        max_mcs_pdu_size: pdu,
        protocol_version: 2,
    };
    Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: Vec::new(),
            neg_req: Some(NegReq {
                flags: 0,
                requested_protocols: PROTOCOL_SSL,
            }),
            correlation_id: None,
        },
        connect_initial: ConnectInitial {
            calling_domain_selector: vec![1],
            called_domain_selector: vec![1],
            upward_flag: true,
            target_parameters: params(34, 2, 0, 0, 0xffff),
            minimum_parameters: params(1, 1, 1, 0, 0x420),
            maximum_parameters: params(0xffff, 0xfc17, 0xffff, 0, 0xffff),
            user_data: ConferenceCreateRequest { blocks }
                .encode()
                .expect("fixed GCC blocks encode"),
        },
        capabilities: Vec::new(),
        source_descriptor: b"EXAMPLE\0".to_vec(),
    }
}

/// A client and a server joined by two in-memory queues.
pub struct Pair {
    pub client: Session,
    pub server: ServerSession,
    pub client_events: Vec<Event>,
    pub server_events: Vec<ServerEvent>,
    /// The octets the server sent, one entry per packet.
    pub server_packets: Vec<Vec<u8>>,
}

impl Pair {
    pub fn new() -> Self {
        let mut client = Session::new(client_config(1024, 768)).expect("config");
        // The password is a placeholder: nothing here leaves the process.
        client
            .set_client_info(client_info("", "example", Password::new("placeholder")))
            .expect("client info");
        Self {
            client,
            server: ServerSession::new(ServerConfig::default()).expect("server config"),
            client_events: Vec::new(),
            server_events: Vec::new(),
            server_packets: Vec::new(),
        }
    }

    /// Move octets both ways until neither end has any more to say.
    pub fn run(&mut self) {
        loop {
            let mut moved = false;
            while let Some(packet) = self.client.poll_transmit() {
                moved = true;
                self.server.feed(&packet).expect("server accepts");
            }
            while let Some(packet) = self.server.poll_transmit() {
                moved = true;
                self.server_packets.push(packet.clone());
                self.client.feed(&packet).expect("client accepts");
            }
            while let Some(e) = self.client.poll_event() {
                self.client_events.push(e);
            }
            while let Some(e) = self.server.poll_event() {
                self.server_events.push(e);
            }
            if !moved {
                break;
            }
        }
    }

    /// Run the whole connection sequence to the Active state. A real caller runs the TLS
    /// handshake where both ends are told it is done; this example has no TLS library, so both
    /// ends are simply told.
    pub fn connect(&mut self) {
        self.run();
        assert_eq!(self.client.state(), State::AwaitSecurityUpgrade);
        self.client.security_upgrade_done().expect("client upgrade");
        self.server.security_upgrade_done().expect("server upgrade");
        self.run();
        assert_eq!(self.client.state(), State::Active);
        assert_eq!(self.server.state(), ServerState::Active);
    }
}
