//! Mutation audit of the channel drivers and transports (`docs/notes/audit-chan.md`). Each test here kills a
//! mutant that survived every existing test target; the mutant is named in the test's comment by module and
//! source line of the commit the audit ran against (83f83f4).

#![allow(
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::needless_pass_by_value,
    clippy::items_after_statements,
    clippy::doc_markdown
)]

use rdpkit::bulk::{MppcCompressor, MppcKind};
use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::channel::{CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST};
use rdpkit::channel_host::{ChannelEndpoint, RailChannel};
use rdpkit::dvc_manager::{DvcHandler, DvcLimits, DvcManager, Outbound, Route, StaticChunk};
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};
use rdpkit::fastpath::{OutputPdu, UpdateCode};
use rdpkit::rail::{Event as RailEvent, Policy as RailPolicy, RailClient};
use rdpkit::rdpdr::{Capabilities, CapabilitySet, GeneralCaps, Pdu};
use rdpkit::rdpdr_server::{
    AbortReason, Server as DriveServer, ServerEvent as DriveEvent, ServerOutput as DriveOutput,
};
use rdpkit::rdpsnd::{
    AudioFormat, Formats, ServerPolicy, SndPdu, SndServer, TSSNDCAPS_ALIVE, UdpServerPolicy,
};
use rdpkit::server_channel_host::DriveServerChannel;
use rdpkit::server_channel_host::{DvcServerChannel, ServerChannelEndpoint, SndServerChannel};
use rdpkit::update_server::{FastPathBuilder, OutputCompression};

/// rdpdr.rs 588: a general capability set whose length does not match its version is refused, in both
/// directions (2.2.2.7.1: 40 octets for version 1, 44 for version 2).
#[test]
fn rdpdr_general_capability_length_must_match_its_version() {
    let v1 = Capabilities {
        sets: vec![CapabilitySet::General(GeneralCaps {
            version: 1,
            os_type: 0,
            os_version: 0,
            protocol_major: 1,
            protocol_minor: 5,
            io_code1: 0x3fff,
            io_code2: 0,
            extended_pdu: 0,
            extra_flags1: 0,
            extra_flags2: 0,
            special_type_device_cap: 0,
        })],
    };
    let good = Pdu::ClientCapability(v1).encode().unwrap();
    assert!(Pdu::decode(&good).is_ok());
    // The set starts after the 4-octet header, the count and the padding: type, then length.
    let mut long = good.clone();
    long[10] = 44;
    long.extend_from_slice(&[0; 4]);
    assert!(Pdu::decode(&long).is_err(), "version 1 with a 44 octet set");
    let mut short = good.clone();
    short[10] = 36;
    short.truncate(good.len() - 4);
    assert!(
        Pdu::decode(&short).is_err(),
        "version 1 with a 36 octet set"
    );
}

/// update_server.rs 868: a build that succeeds does not flush the compressor, so the history carries into the next
/// build and its first update is not marked PACKET_FLUSHED (0x80); a flush after every build would mark it.
#[test]
fn update_server_keeps_the_compression_history_after_a_successful_build() {
    let text = b"The quick brown fox jumps over the lazy dog. ";
    let data: Vec<u8> = (0..300).map(|i| text[i % text.len()]).collect();
    let mut b = FastPathBuilder::new(1000)
        .unwrap()
        .with_compression(OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp5)));
    let flags_of = |pdu: &[u8]| {
        let (p, _) = OutputPdu::decode(pdu, false).unwrap();
        p.parse_updates().unwrap()[0].compression_flags.unwrap()
    };
    let first = b.build(&[(UpdateCode::Bitmap, &data)]).unwrap();
    let second = b.build(&[(UpdateCode::Bitmap, &data)]).unwrap();
    assert_eq!(flags_of(&first[0]) & 0x80, 0);
    assert_eq!(
        flags_of(&second[0]) & 0x80,
        0,
        "the second one continues it"
    );
}

struct Closes(Rc<RefCell<Vec<u32>>>);

impl DvcHandler for Closes {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn closed(&mut self, channel_id: u32) {
        self.0.borrow_mut().push(channel_id);
    }
}

/// dvc_manager.rs 1126: closing a channel from this side tells the handler (`DvcHandler::closed` is documented
/// as called "because the manager closed it").
#[test]
fn dvc_manager_tells_the_handler_when_it_closes_a_channel_itself() {
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(b"testdvc", Box::new(Closes(Rc::clone(&log))))
        .unwrap();
    // MS-RDPEDYC 4.1.1 (capabilities version 2) and 4.2.1 (create channel 3 "testdvc").
    m.handle(&[
        0x58, 0, 2, 0, 0x33, 0x33, 0x11, 0x11, 0x3d, 0x0a, 0xa7, 0x04,
    ])
    .unwrap();
    m.handle(&[0x10, 0x03, b't', b'e', b's', b't', b'd', b'v', b'c', 0])
        .unwrap();
    assert!(m.is_open(3));
    m.close(3).unwrap();
    assert_eq!(*log.borrow(), vec![3]);
}

/// rdpdr_server.rs 116 and egfx_server.rs 140: the documented default caps are part of the contract (a caller that
/// takes `Default` gets these bounds).
#[test]
fn default_caps_of_the_servers_are_pinned() {
    assert_eq!(
        rdpkit::rdpdr_server::ServerPolicy::default().max_outstanding,
        256
    );
    assert_eq!(
        rdpkit::rdpdr_server::ServerPolicy::default().max_abandoned,
        256
    );
    assert_eq!(rdpkit::egfx_server::ServerLimits::default().max_events, 256);
}

/// server_channel_host.rs 981: PDUs given to `queue_routed` on a static route go out with the channel's next drain.
#[test]
fn server_host_queue_routed_sends_static_pdus_and_keeps_tunnel_ones() {
    let mut dvc = DvcServerChannel::new(DvcServerManager::new(DvcServerLimits::default()));
    dvc.queue_routed(vec![
        Outbound {
            route: Route::Static,
            pdu: vec![1, 2, 3],
        },
        Outbound {
            route: Route::Tunnel(0),
            pdu: vec![9],
        },
    ]);
    assert_eq!(dvc.drain().unwrap(), vec![vec![1, 2, 3]]);
    assert_eq!(dvc.take_tunnel_outbound().len(), 1);
}

/// server_channel_host.rs 496: the datagrams the audio server wants sent are handed to the caller by `take_udp`.
#[test]
fn server_host_hands_over_the_audio_servers_datagrams() {
    let pcm = AudioFormat::pcm(2, 44100, 16).unwrap();
    let mut udp = UdpServerPolicy::new([0x5a; 32]);
    udp.training_retries = 1;
    let policy = ServerPolicy {
        formats: vec![pcm.clone()],
        last_block_confirmed: 255,
        udp: Some(udp),
        ..ServerPolicy::default()
    };
    let mut ch = SndServerChannel::new(SndServer::new(policy).unwrap());
    ch.start(0).unwrap();
    let reply = SndPdu::Formats(Formats {
        flags: TSSNDCAPS_ALIVE,
        volume: 0,
        pitch: 0,
        dgram_port: 3389,
        last_block_confirmed: 0,
        version: 5,
        formats: vec![pcm],
    })
    .encode()
    .unwrap();
    ch.receive(1, &reply).unwrap();
    let udp = ch.take_udp();
    assert!(matches!(udp.as_slice(), [SndPdu::Training(_)]), "{udp:?}");
}

/// channel_host.rs 569: the events of the RAIL driver's timers are kept for `take_events`.
#[test]
fn channel_host_keeps_the_rail_timer_events() {
    let mut ch = RailChannel::new(RailClient::new(RailPolicy {
        handshake_timeout_ms: Some(500),
        ..RailPolicy::default()
    }));
    ch.start(0).unwrap();
    ch.poll(1_500);
    assert_eq!(ch.take_events(), vec![RailEvent::HandshakeTimedOut]);
}

/// dvc_manager.rs 135: `StaticChunk::first` and `last` read their own flags.
#[test]
fn static_chunk_first_and_last_follow_the_flags() {
    let chunk = |flags| StaticChunk {
        flags,
        total_length: 0,
        data: &[],
    };
    assert!(chunk(CHANNEL_FLAG_FIRST).first());
    assert!(!chunk(CHANNEL_FLAG_FIRST).last());
    assert!(chunk(CHANNEL_FLAG_LAST).last());
    assert!(!chunk(CHANNEL_FLAG_LAST).first());
    assert!(!chunk(0).first() && !chunk(0).last());
}

/// server_channel_host.rs 596: the events of an output queued on the drive server channel are kept.
#[test]
fn server_host_queue_keeps_the_drive_servers_events() {
    let server = DriveServer::new(rdpkit::rdpdr_server::ServerPolicy::default()).unwrap();
    let mut ch = DriveServerChannel::new(server);
    let ev = DriveEvent::Aborted {
        device_id: 1,
        completion_id: 2,
        reason: AbortReason::ChannelClosed,
    };
    ch.queue(DriveOutput {
        send: vec![vec![7]],
        events: vec![ev.clone()],
    });
    assert_eq!(ch.take_events(), vec![ev]);
    assert_eq!(ch.drain().unwrap(), vec![vec![7]]);
}

/// tsgu_rpc.rs 747: an empty machine name is a null pointer with `nameLength` 0 and no string follows
/// (`TSG_PACKET_QUARREQUEST`), not a one-unit name.
#[test]
fn tsgu_rpc_empty_machine_name_is_a_null_pointer_with_length_zero() {
    use rdpkit::tsgu_rpc::{QuarRequest, TsgPacket};
    let b = TsgPacket::QuarRequest(QuarRequest {
        flags: 5,
        machine_name: String::new(),
        data: None,
    })
    .encode()
    .unwrap();
    // The 12 octets of the packet header and the discriminant come first, then flags, the name pointer
    // and its length, the data pointer and its length.
    assert_eq!(b.len(), 32);
    assert_eq!(&b[12..16], &[5, 0, 0, 0]);
    assert!(b[16..].iter().all(|&x| x == 0), "{b:02x?}");
}

/// rail.rs 606 and 1164, rpce.rs 79 and 119, tsgu_rpc.rs 97: constants checked against the values the specification
/// tables print (MS-RDPERP 2.2.1.2.x GUID_PROFILE_CANTONESE 0AEC109C-7E96-11D4-B2EF-0080C882687E and
/// TF_PROFILETYPE_KEYBOARDLAYOUT 0x0002; MS-RPCE RPC_C_AUTHN_LEVEL_CONNECT 0x02 and the bind_nak extended error
/// signature 90740320-fad0-11d3-82d7-009027b130ab; MS-TSGU TSG_MESSAGING_CAP_SERVICE_MSG 0x00000008), read from the
/// local openspecs pages (D: reference tree) in the audit session.
#[test]
fn constants_match_the_specification_tables() {
    assert_eq!(rdpkit::rail::TF_PROFILETYPE_KEYBOARDLAYOUT, 2);
    assert_eq!(
        rdpkit::rail::GUID_PROFILE_CANTONESE.0,
        [
            0x9C, 0x10, 0xEC, 0x0A, 0x96, 0x7E, 0xD4, 0x11, 0xB2, 0xEF, 0x00, 0x80, 0xC8, 0x82,
            0x68, 0x7E
        ]
    );
    assert_eq!(rdpkit::rpce::AUTHN_LEVEL_CONNECT, 2);
    assert_eq!(
        rdpkit::rpce::EXTENDED_ERROR_SIGNATURE.0,
        [
            0x20, 0x03, 0x74, 0x90, 0xD0, 0xFA, 0xD3, 0x11, 0x82, 0xD7, 0x00, 0x90, 0x27, 0xB1,
            0x30, 0xAB
        ]
    );
    assert_eq!(rdpkit::tsgu_rpc::TSG_MESSAGING_CAP_SERVICE_MSG, 8);
}

/// scard.rs 1240: a ReadCache call whose `CardIdentifier` pointer is NULL is refused (the crate's rule: the
/// identifier is a required field here; the specification text was not re-read for this test); the referent sits after the pickle header (16), the lookup-name
/// pointer (4), the context length (4) and the context pointer (4).
#[test]
fn scard_read_cache_with_a_null_card_identifier_is_refused() {
    use rdpkit::scard::{Call, Charset, ScardContext, ioctl};
    let call = Call::ReadCache {
        charset: Charset::Ascii,
        lookup_name: "N".into(),
        context: ScardContext::new(&[0, 0, 1, 0xCD]).unwrap(),
        card_identifier: (0u8..16).collect::<Vec<_>>().into(),
        freshness_counter: 7,
        data_is_null: false,
        cb_data_len: 0,
    };
    let bytes = call.encode().unwrap();
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_READCACHEA, &bytes).unwrap(),
        call
    );
    assert_eq!(
        &bytes[28..32],
        &[0x08, 0x00, 0x02, 0x00],
        "the CardIdentifier referent"
    );
    let mut null = bytes.clone();
    null[28..32].copy_from_slice(&[0; 4]);
    assert!(Call::decode(ioctl::SCARD_IOCTL_READCACHEA, &null).is_err());
}

/// egfx_server.rs 950: a scaled mapping before the capabilities are confirmed is refused for that reason (the later
/// checks would also refuse it, with another message).
#[test]
fn egfx_server_scaled_mapping_needs_confirmed_capabilities() {
    let mut s = rdpkit::egfx_server::EgfxServer::new(rdpkit::egfx_server::ServerConfig::new());
    assert!(s.open_channel(1));
    assert_eq!(
        s.map_surface_to_scaled_output(1, 0, 0, 4, 4),
        Err(rdpkit::Error::Invalid("capabilities not confirmed"))
    );
}

/// rdpdr.rs 834: `FileBasicInformation::LEN` is the size the encoder writes.
#[test]
fn rdpdr_file_basic_information_len_is_its_encoded_size() {
    use rdpkit::rdpdr::FileBasicInformation;
    assert_eq!(
        FileBasicInformation::default().encode().len(),
        FileBasicInformation::LEN
    );
    assert_eq!(FileBasicInformation::LEN, 36);
}
