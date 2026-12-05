//! What the client `Session` does with what the server session sends beyond the plain case:
//! compressed slow-path Share Data PDUs and compressed fast-path updates (MS-RDPBCGR 2.2.8.1.1.1.2,
//! 2.2.9.1.2.1, 3.1.8), a changed desktop size on reactivation (2.2.7.1.2, 1.3.1.3) and a
//! `Screen` that follows it, the heartbeat, and a redirection whose secrets stay out of `Debug`.
//!
//! The end-to-end tests are self-consistency exchanges: the server session and the update
//! builder are this crate's, so a misreading shared by both would pass. The hand-typed octets are
//! the Share Data header layout of 2.2.8.1.1.1.2 around a literal-only MPPC stream, in which
//! every octet below 0x80 stands for itself (a zero bit and seven value bits). Nothing was tried
//! against a Windows server.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use rdpkit::Error;
use rdpkit::bulk::{L1_NO_COMPRESSION, MppcCompressor, MppcKind, Rdp6BitOrder, Rdp6Compressor};
use rdpkit::fastpath::{Fragmentation, OutputPdu, Update, UpdateCode, parse_updates};
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT, Password};
use rdpkit::mcs::ConnectInitial;
use rdpkit::redirect::{
    HeartbeatPdu, SEC_HEARTBEAT, Secret, ServerRedirectionPacket, encode_unicode_string,
};
use rdpkit::screen::Screen;
use rdpkit::server_session::{PROTOCOL_SSL, ServerConfig, ServerSession};
use rdpkit::session::{Config, Event, McsPdu, Session, State, client_info};
use rdpkit::update::{ErrorInfo, PDUTYPE2_SET_ERROR_INFO, PDUTYPE2_UPDATE};
use rdpkit::update_server::{FastPathBuilder, OutputCompression};
use rdpkit::x224::{ConnectionRequest, NegReq};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// MS-RDPBCGR 4.1.3, 416 octets: the Connect Initial, with the channels rdpdr, cliprdr, rdpsnd.
fn initial_dump() -> Vec<u8> {
    hex("03 00 01 a0 02 f0 80 7f 65 82 01 94 04 01 01 04
         01 01 01 01 ff 30 19 02 01 22 02 01 02 02 01 00
         02 01 01 02 01 00 02 01 01 02 02 ff ff 02 01 02
         30 19 02 01 01 02 01 01 02 01 01 02 01 01 02 01
         00 02 01 01 02 02 04 20 02 01 02 30 1c 02 02 ff
         ff 02 02 fc 17 02 02 ff ff 02 01 01 02 01 00 02
         01 01 02 02 ff ff 02 01 02 04 82 01 33 00 05 00
         14 7c 00 01 81 2a 00 08 00 10 00 01 c0 00 44 75
         63 61 81 1c 01 c0 d8 00 04 00 08 00 00 05 00 04
         01 ca 03 aa 09 04 00 00 ce 0e 00 00 45 00 4c 00
         54 00 4f 00 4e 00 53 00 2d 00 44 00 45 00 56 00
         32 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00
         00 00 00 00 0c 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 01 ca 01 00 00 00 00 00
         18 00 07 00 01 00 36 00 39 00 37 00 31 00 32 00
         2d 00 37 00 38 00 33 00 2d 00 30 00 33 00 35 00
         37 00 39 00 37 00 34 00 2d 00 34 00 32 00 37 00
         31 00 34 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 04 c0 0c 00
         0d 00 00 00 00 00 00 00 02 c0 0c 00 1b 00 00 00
         00 00 00 00 03 c0 2c 00 03 00 00 00 72 64 70 64
         72 00 00 00 00 00 80 80 63 6c 69 70 72 64 72 00
         00 00 a0 c0 72 64 70 73 6e 64 00 00 00 00 00 c0")
}

fn client_config(user_data: Option<Vec<u8>>) -> Config {
    let mut initial = ConnectInitial::decode(&initial_dump()).unwrap();
    if let Some(u) = user_data {
        initial.user_data = u;
    }
    Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
            neg_req: Some(NegReq {
                flags: 0,
                requested_protocols: PROTOCOL_SSL,
            }),
            correlation_id: None,
        },
        connect_initial: initial,
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    }
}

/// The dump's GCC data with the message channel block added.
fn gcc_with_message_channel() -> Vec<u8> {
    let initial = ConnectInitial::decode(&initial_dump()).unwrap();
    let mut req = ConferenceCreateRequest::decode(&initial.user_data).unwrap();
    req.blocks.push(ClientBlock::MessageChannel);
    req.encode().unwrap()
}

struct Pair {
    client: Session,
    server: ServerSession,
    events: Vec<Event>,
}

impl Pair {
    /// A connection run to Active. `level` is the compression type the Client Info advertises
    /// (`None`: no `INFO_COMPRESSION`); `server_compresses` turns the server's output compression
    /// on.
    fn active(level: Option<u8>, server_compresses: bool, user_data: Option<Vec<u8>>) -> Self {
        let mut client = Session::new(client_config(user_data)).unwrap();
        let mut info = client_info("DOM", "alice", Password::new("pw-not-in-output"));
        if let Some(t) = level {
            info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
        }
        client.set_client_info(info).unwrap();
        client.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        let mut server = ServerSession::new(ServerConfig::default()).unwrap();
        server.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        server.set_compression(server_compresses);
        let mut p = Self {
            client,
            server,
            events: Vec::new(),
        };
        p.run();
        assert_eq!(p.client.state(), State::AwaitSecurityUpgrade);
        p.client.security_upgrade_done().unwrap();
        p.server.security_upgrade_done().unwrap();
        p.run();
        assert_eq!(p.client.state(), State::Active);
        p.events.clear();
        p
    }

    fn run(&mut self) {
        loop {
            let mut moved = false;
            while let Some(p) = self.client.poll_transmit() {
                moved = true;
                self.server.feed(&p).unwrap();
            }
            while let Some(p) = self.server.poll_transmit() {
                moved = true;
                self.client.feed(&p).unwrap();
            }
            self.drain();
            if !moved {
                break;
            }
        }
    }

    fn drain(&mut self) {
        while let Some(e) = self.client.poll_event() {
            self.events.push(e);
        }
        while self.server.poll_event().is_some() {}
    }

    /// Hand the client a Share PDU as the server's Send Data Indication on the I/O channel.
    fn feed_share(&mut self, share_pdu: &[u8]) -> Result<(), Error> {
        let packet = McsPdu::SendData {
            indication: true,
            initiator: 1002,
            channel_id: self.server.io_channel_id(),
            data_priority: 1,
            segmentation: 3,
            user_data: share_pdu.to_vec(),
        }
        .to_packet()
        .unwrap();
        let r = self.client.feed(&packet);
        self.drain();
        r
    }

    fn palettes(&self) -> Vec<&Vec<u8>> {
        self.events
            .iter()
            .filter_map(|e| match e {
                Event::Palette(d) => Some(d),
                _ => None,
            })
            .collect()
    }
}

fn text(n: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog; "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x2545_F491u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            ((x >> 11) & 0xFF) as u8
        })
        .collect()
}

/// A Data PDU as a server writes it (2.2.8.1.1.1.1, 2.2.8.1.1.1.2): `compressed_type` and the
/// already compressed `packed` octets after the 18 octets of the two headers.
fn share_wire(pdu_type2: u8, compressed_type: u8, packed: &[u8], uncompressed: usize) -> Vec<u8> {
    let total = u16::try_from(18 + packed.len()).unwrap();
    let mut w = Vec::new();
    w.extend_from_slice(&total.to_le_bytes());
    w.extend_from_slice(&[0x17, 0x00, 0xEA, 0x03]); // PDUTYPE_DATAPDU, version 1, pduSource 1002
    w.extend_from_slice(&0x0001_03EAu32.to_le_bytes()); // shareID
    w.extend_from_slice(&[0x00, 0x01]); // pad1, STREAM_LOW
    w.extend_from_slice(&u16::try_from(18 + uncompressed).unwrap().to_le_bytes());
    w.push(pdu_type2);
    w.push(compressed_type);
    let clen = if compressed_type == 0 {
        0
    } else {
        packed.len() + 4
    };
    w.extend_from_slice(&u16::try_from(clen).unwrap().to_le_bytes());
    w.extend_from_slice(packed);
    w
}

// ---------------------------------------------------------------------------------------------
// Compressed slow-path Share Data PDUs (2.2.8.1.1.1.2, 3.1.8.3)
// ---------------------------------------------------------------------------------------------

#[test]
fn compressed_slow_path_updates_from_the_server_session_are_decompressed_for_every_type() {
    for t in 0..=2u8 {
        let mut p = Pair::active(Some(t), true, None);
        assert_eq!(p.server.compression_type(), Some(t));
        let mut compressed = 0;
        let mut sent = Vec::new();
        for body in [text(2000), text(2000), noise(300), text(1000)] {
            let mut update = vec![0x02, 0x00]; // UPDATETYPE_PALETTE: kept whole by the client
            update.extend_from_slice(&body);
            p.server.send_slow_path_update(&update).unwrap();
            let pk = p.server.poll_transmit().unwrap();
            let McsPdu::SendData { user_data, .. } = McsPdu::decode(&pk[7..]).unwrap() else {
                panic!("not a Send Data Indication")
            };
            if user_data[15] != 0 {
                compressed += 1;
                assert_eq!(user_data[15] & 0x0F, t);
            }
            p.client.feed(&pk).unwrap();
            p.drain();
            sent.push(update);
        }
        assert!(compressed >= 2, "type {t}: {compressed} compressed");
        let got: Vec<Vec<u8>> = p.palettes().into_iter().cloned().collect();
        assert_eq!(got, sent, "type {t}");
        assert_eq!(p.client.state(), State::Active);
    }
}

#[test]
fn a_hand_typed_compressed_share_data_pdu_is_decompressed_before_it_is_decoded() {
    // Set Error Info (pduType2 0x2F) with ERRINFO_RPC_INITIATED_DISCONNECT, compressedType 0x20
    // (RDP 4.0, PACKET_COMPRESSED): the MPPC stream of four octets below 0x80 is those octets.
    let wire = hex("16 00 17 00 ea 03 ea 03 01 00 00 01 16 00 2f 20 08 00 01 00 00 00");
    let mut p = Pair::active(Some(0), false, None);
    p.feed_share(&wire).unwrap();
    assert_eq!(
        p.events.pop(),
        Some(Event::ErrorInfo(ErrorInfo::decode(&[1, 0, 0, 0]).unwrap()))
    );
    // The same body behind PACKET_FLUSHED, behind PACKET_AT_FRONT and behind both: the flags
    // only move the history.
    for octet in [0xA0, 0x60, 0xE0] {
        let w = share_wire(PDUTYPE2_SET_ERROR_INFO, octet, &[1, 0, 0, 0], 4);
        p.feed_share(&w).unwrap();
        assert!(
            matches!(p.events.pop(), Some(Event::ErrorInfo(_))),
            "{octet:#x}"
        );
    }
    // Without PACKET_COMPRESSED the packet is the data itself.
    let w = share_wire(PDUTYPE2_SET_ERROR_INFO, 0x00, &[1, 0, 0, 0], 4);
    p.feed_share(&w).unwrap();
    assert!(matches!(p.events.pop(), Some(Event::ErrorInfo(_))));
    assert_eq!(p.client.state(), State::Active);
}

#[test]
fn an_rdp_6_1_share_data_pdu_goes_through_the_level_one_stage() {
    // compressedType 0x23: RDP 6.1 with PACKET_COMPRESSED. The packet is RDP61_COMPRESSED_DATA:
    // Level1ComprFlags L1_NO_COMPRESSION, Level2ComprFlags 0, then the literal data.
    let mut p = Pair::active(Some(3), false, None);
    let packed = [L1_NO_COMPRESSION, 0, 1, 0, 0, 0];
    let w = share_wire(PDUTYPE2_SET_ERROR_INFO, 0x23, &packed, 4);
    p.feed_share(&w).unwrap();
    assert_eq!(
        p.events.pop(),
        Some(Event::ErrorInfo(ErrorInfo::decode(&[1, 0, 0, 0]).unwrap()))
    );
    // The outer history flags are refused for type 3, as for a channel chunk.
    let w = share_wire(PDUTYPE2_SET_ERROR_INFO, 0x63, &packed, 4);
    assert!(p.feed_share(&w).is_err());
}

#[test]
fn compressed_share_data_needs_the_advertisement_and_a_type_within_it() {
    let wire = hex("16 00 17 00 ea 03 ea 03 01 00 00 01 16 00 2f 20 08 00 01 00 00 00");
    // No compression level in the Client Info: refused as before.
    let mut p = Pair::active(None, false, None);
    assert!(matches!(
        p.feed_share(&wire),
        Err(Error::Unsupported("compressed share data PDU"))
    ));
    assert_eq!(p.client.state(), State::Failed);
    // RDP 4.0 advertised, RDP 5.0 sent.
    let mut p = Pair::active(Some(0), false, None);
    let w = share_wire(PDUTYPE2_SET_ERROR_INFO, 0x21, &[1, 0, 0, 0], 4);
    assert!(matches!(p.feed_share(&w), Err(Error::Invalid(_))));
}

// ---------------------------------------------------------------------------------------------
// Compressed fast-path updates (2.2.9.1.2.1, 3.2.5.9.3)
// ---------------------------------------------------------------------------------------------

#[test]
fn compressed_fast_path_updates_are_decompressed_and_reassembled() {
    for t in 0..=2u8 {
        let compression = match t {
            0 => OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp4)),
            1 => OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp5)),
            _ => OutputCompression::Rdp6(Rdp6Compressor::new(Rdp6BitOrder::MsbFirst)),
        };
        let mut p = Pair::active(Some(t), false, None);
        let mut b = FastPathBuilder::new(600)
            .unwrap()
            .with_fragmentation(60_000)
            .with_compression(compression);
        let big = text(5000);
        let small = text(40);
        let rough = noise(900);
        let pdus = b
            .build(&[
                (UpdateCode::Palette, &big),
                (UpdateCode::Palette, &small),
                (UpdateCode::Palette, &rough),
            ])
            .unwrap();
        assert!(pdus.len() > 3, "the big update was fragmented");
        let mut flagged = 0;
        let mut fragments = 0;
        for pdu in &pdus {
            let (out, _) = OutputPdu::decode(pdu, false).unwrap();
            for u in parse_updates(&out.updates).unwrap() {
                flagged += usize::from(u.compression_flags.is_some());
                fragments += usize::from(u.fragmentation != Fragmentation::Single);
            }
            p.client.feed(pdu).unwrap();
        }
        p.drain();
        assert!(flagged >= 3 && fragments >= 3, "type {t}");
        let got: Vec<Vec<u8>> = p.palettes().into_iter().cloned().collect();
        assert_eq!(got, [big, small, rough], "type {t}");
    }
}

#[test]
fn a_compressed_fast_path_update_without_the_advertisement_is_refused() {
    let mut b = FastPathBuilder::new(600)
        .unwrap()
        .with_compression(OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp4)));
    let pdus = b.build(&[(UpdateCode::Palette, &text(300))]).unwrap();
    let mut p = Pair::active(None, false, None);
    assert!(matches!(
        p.client.feed(&pdus[0]),
        Err(Error::Unsupported("compressed fast-path update"))
    ));
    // The advertised level bounds the type here too: RDP 5.0 data to a client that said 4.0.
    let mut b = FastPathBuilder::new(600)
        .unwrap()
        .with_compression(OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp5)));
    let pdus = b.build(&[(UpdateCode::Palette, &text(300))]).unwrap();
    let mut p = Pair::active(Some(0), false, None);
    assert!(matches!(p.client.feed(&pdus[0]), Err(Error::Invalid(_))));
}

#[test]
fn one_history_serves_slow_path_and_fast_path_output() {
    // One RDP 5.0 compressor, one stream: a slow-path update, a fast-path update that matches
    // back into the first, then another slow-path update that matches back into both.
    let mut p = Pair::active(Some(1), false, None);
    let mut c = MppcCompressor::new(MppcKind::Rdp5);
    let a = [vec![0x02, 0x00], text(1200)].concat();
    let b = text(1000);
    let d = [vec![0x02, 0x00], text(1500)].concat();
    let slow = |c: &mut MppcCompressor, body: &[u8]| {
        let mut packed = Vec::new();
        let octet = c.compress(body, &mut packed).unwrap();
        assert!(packed.len() < body.len() / 4);
        share_wire(PDUTYPE2_UPDATE, octet, &packed, body.len())
    };
    p.feed_share(&slow(&mut c, &a)).unwrap();
    let mut packed = Vec::new();
    let octet = c.compress(&b, &mut packed).unwrap();
    assert_eq!(octet & 0xC0, 0, "no flush, no restart: the history goes on");
    let mut updates = Vec::new();
    Update {
        code: UpdateCode::Palette,
        fragmentation: Fragmentation::Single,
        compression_flags: Some(octet),
        data: &packed,
    }
    .encode_into(&mut updates)
    .unwrap();
    let fast = OutputPdu {
        security: rdpkit::fastpath::Security::default(),
        updates,
    }
    .encode()
    .unwrap();
    p.client.feed(&fast).unwrap();
    p.drain();
    p.feed_share(&slow(&mut c, &d)).unwrap();
    let got: Vec<Vec<u8>> = p.palettes().into_iter().cloned().collect();
    assert_eq!(got, [a, b, d]);
}

// ---------------------------------------------------------------------------------------------
// Desktop resize (2.2.7.1.2, 1.3.1.3) and the Screen
// ---------------------------------------------------------------------------------------------

fn resizes(events: &[Event]) -> Vec<(u16, u16, u16)> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::DesktopResize {
                width,
                height,
                bits_per_pixel,
            } => Some((*width, *height, *bits_per_pixel)),
            _ => None,
        })
        .collect()
}

/// The Bitmap capability set of the client's Confirm Active, as the server read it.
fn confirmed_desktop(p: &Pair) -> (u16, u16) {
    p.server
        .client_capabilities()
        .expect("the server read a Confirm Active")
        .iter()
        .find_map(|c| match c {
            rdpkit::caps::CapabilitySet::Bitmap(b) => Some((b.desktop_width, b.desktop_height)),
            _ => None,
        })
        .expect("the Confirm Active has a Bitmap set")
}

/// MS-RDPBCGR 2.2.7.1.2: `desktopWidth` and `desktopHeight` are "the width of the desktop in the session". After a
/// Deactivation-Reactivation Sequence that changed the size, the client's Confirm Active has to say the new size. The
/// default capability list used to say 1024 by 768 whatever the Demand Active said; a Windows Server 2025 accepted
/// that (captured 2026-12-05, `docs/notes/live-input.md`), so this is the specification's reading, not a server's
/// complaint.
#[test]
fn the_confirm_active_after_a_resize_names_the_session_desktop_size() {
    let mut p = Pair::active(None, false, None);
    p.server.resize_desktop(1280, 720, None).unwrap();
    p.run();
    assert_eq!(p.client.state(), State::Active);
    assert_eq!(confirmed_desktop(&p), (1280, 720));
    p.server.resize_desktop(800, 600, None).unwrap();
    p.run();
    assert_eq!(confirmed_desktop(&p), (800, 600));
}

#[test]
fn a_reactivation_with_a_new_desktop_size_is_an_event_and_resizes_the_screen() {
    let mut screen = Screen::new();
    let mut p = Pair::active(None, false, None);
    // The first activation is not a resize; the screen learns its size from the capabilities.
    // (`Pair::active` cleared the events, so replay the Demand Active's size by reactivating.)
    p.server.begin_reactivation().unwrap();
    p.run();
    assert_eq!(resizes(&p.events), []);
    for e in &p.events {
        screen.on_event(e).unwrap();
    }
    let (w0, h0) = screen.size().expect("the capabilities created the canvas");
    assert_ne!((w0, h0), (1280, 720));
    assert!(!screen.awaiting_reactivation());
    // A reactivation with a new size: DeactivateAll, the new Demand Active, the event, Active.
    p.events.clear();
    p.server.resize_desktop(1280, 720, None).unwrap();
    p.run();
    assert_eq!(p.client.state(), State::Active);
    let tags: Vec<&str> = p
        .events
        .iter()
        .filter_map(|e| match e {
            Event::DeactivateAll => Some("deactivate"),
            Event::ServerCapabilities { .. } => Some("caps"),
            Event::DesktopResize { .. } => Some("resize"),
            Event::Active => Some("active"),
            _ => None,
        })
        .collect();
    assert_eq!(tags, ["deactivate", "caps", "resize", "active"]);
    let r = resizes(&p.events);
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].0, r[0].1), (1280, 720));
    for e in &p.events {
        screen.on_event(e).unwrap();
    }
    assert_eq!(screen.size(), Some((1280, 720)));
    assert!(!screen.awaiting_reactivation());
    assert!(screen.take_dirty().is_some());
    // Resizing again, and then reactivating at the size it has, is a resize and then not.
    p.events.clear();
    p.server.resize_desktop(800, 600, None).unwrap();
    p.run();
    assert_eq!(resizes(&p.events).len(), 1);
    for e in &p.events {
        screen.on_event(e).unwrap();
    }
    assert_eq!(screen.size(), Some((800, 600)));
    p.events.clear();
    p.server.begin_reactivation().unwrap();
    p.run();
    assert_eq!(resizes(&p.events), []);
}

// ---------------------------------------------------------------------------------------------
// Heartbeat and redirection
// ---------------------------------------------------------------------------------------------

#[test]
fn the_heartbeat_and_a_redirection_reach_the_client_as_events_without_secrets() {
    let mut p = Pair::active(None, false, Some(gcc_with_message_channel()));
    assert_ne!(p.server.message_channel_id(), 0);
    let hb = HeartbeatPdu {
        period: 5,
        count1: 2,
        count2: 3,
    };
    p.server
        .send_message_channel(SEC_HEARTBEAT, &hb.encode())
        .unwrap();
    p.run();
    assert!(
        p.events
            .iter()
            .any(|e| matches!(e, Event::Heartbeat(h) if *h == hb))
    );
    p.events.clear();
    let packet = ServerRedirectionPacket {
        session_id: 7,
        target_net_address: Some(encode_unicode_string("10.1.2.3")),
        user_name: Some(Secret::new(encode_unicode_string("alice"))),
        password: Some(Secret::new(b"redirect-password-DISTINCT".to_vec())),
        load_balance_info: Some(Secret::new(b"tsv://lb-cookie-DISTINCT".to_vec())),
        ..ServerRedirectionPacket::default()
    };
    p.server.send_redirection(&packet).unwrap();
    p.run();
    let got = p.events.iter().find_map(|e| match e {
        Event::Redirect(r) => Some(r.clone()),
        _ => None,
    });
    assert_eq!(got.as_ref(), Some(&packet));
    let shown = format!("{:?}", p.events);
    assert!(shown.contains("redacted"));
    for secret in [
        "redirect-password-DISTINCT",
        "lb-cookie-DISTINCT",
        "pw-not-in-output",
    ] {
        assert!(!shown.contains(secret));
    }
}

#[test]
#[ignore = "not implemented: a compressed Share Data PDU or fast-path update from a real Windows server, and compressed output under Standard RDP Security, are not tried; what compressedLength counts and whether each fast-path fragment is compressed on its own are unverified readings"]
fn compressed_output_against_a_real_server() {
    unimplemented!();
}
