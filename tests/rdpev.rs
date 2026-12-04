//! Rows `rdp.rdpev.*`: MS-RDPEV. The PDU vectors are the annotated dumps of MS-RDPEV 4.1 to 4.3 (the
//! octets, where an annotation disagrees with them: 4.1.5 Set Video Window carries `MessageId` 1 while
//! its annotation says 0, and 4.1.3 On Playback Rate Changed carries a four-octet field between the
//! presentation id and `NewRate` that the field table does not have). The driver is exercised through
//! a real `DvcManager` with two channels of the same name; the replies it must give where the
//! specification says "SHOULD" or nothing are CHOSEN readings, marked in `docs/notes/rdpev.md`.

#![allow(clippy::too_many_lines, clippy::assert_is_empty)] // one assertion per annotated PDU

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::rdpev::{
    Allocator, CHANNEL_NAME, Capability, ClientMessage, ClientPdu, DataSample, E_FAIL, Event,
    FormatSupport, GeometryInfo, MediaType, Platform, PlaybackCommand, Rect, ResponseTo,
    SampleOutcome, ServerMessage, ServerPdu, VideoBackend, VideoClient, VideoConfig, VideoLimits,
    capability, client_event,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn guid(s: &str) -> [u8; 16] {
    hex(s).try_into().unwrap()
}

// {28fd2a4a-efc7-44a0-bbca-f31789969fd2}, {e086049f-d926-45ae-8c0f-3e056af3f7d4} and the others of
// the dumps, as their wire octets.
const G_PARAMS: &str = "4a2afd28 c7efa044 bbcaf317 89969fd2";
const G_NEW: &str = "9f0486e0 26d9ae45 8c0f3e05 6af3f7d4";
const G_STREAM: &str = "d9f0eb82 cde8cd43 8409c4bc acd1ab47";
const G_PREROLL: &str = "9ef9484e 467b8e4a b77ae40f b59ecc63";

const H_PROXY: &str = "00000040 00000000";

fn server(bytes: &str, pdu: &ServerPdu, interface_value: u32, message_id: u32) {
    let raw = hex(bytes);
    let m = ServerMessage::decode(&raw).unwrap();
    assert_eq!(
        m,
        ServerMessage {
            interface_value,
            message_id,
            pdu: pdu.clone()
        }
    );
    assert_eq!(m.encode().unwrap(), raw);
}

const AUDIO_MT: &str = "61756473 00001000 800000aa 00389b71 \
     62010000 00001000 800000aa 00389b71 \
     00000000 01000000 00000000 \
     819f5805 56c3ce11 bf0100aa 0055595a \
     24000000 62010200 00770100 c05d0000 00101800 12001800 03000000 00000000 00000000 e0000000";

fn audio_mt(fixed: u32) -> MediaType {
    MediaType {
        major_type: guid("61756473 00001000 800000aa 00389b71"),
        sub_type: guid("62010000 00001000 800000aa 00389b71"),
        fixed_size_samples: fixed,
        temporal_compression: 1,
        sample_size: 0,
        format_type: guid("819f5805 56c3ce11 bf0100aa 0055595a"),
        format: hex(
            "62010200 00770100 c05d0000 00101800 12001800 03000000 00000000 00000000 e0000000",
        ),
    }
}

#[test]
fn spec_dumps_server_messages_decode_and_encode_to_the_same_octets() {
    // MS-RDPEV 4.1.1 to 4.1.6 and 4.3.
    server(
        &format!("{H_PROXY} 01010000 {G_PARAMS} 00000000"),
        &ServerPdu::SetChannelParams {
            presentation_id: guid(G_PARAMS),
            stream_id: 0,
        },
        0,
        0,
    );
    server(
        &format!(
            "{H_PROXY} 00010000 02000000 01000000 04000000 02000000 02000000 04000000 01000000"
        ),
        &ServerPdu::ExchangeCapabilitiesReq {
            capabilities: vec![Capability::new(1, 2), Capability::new(2, 1)],
        },
        0,
        0,
    );
    server(
        "02000000 00000000 00010000 01000000",
        &ServerPdu::RimExchangeCapabilityRequest {
            capability_value: 1,
        },
        2,
        0,
    );
    server(
        &format!("{H_PROXY} 05010000 {G_NEW} 02000000"),
        &ServerPdu::NewPresentation {
            presentation_id: guid(G_NEW),
            platform_cookie: 2,
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 08010000 01000000 01000000 64000000 {AUDIO_MT}"),
        &ServerPdu::CheckFormatSupportReq {
            platform_cookie: 1,
            no_rollover_flags: 1,
            media_type: audio_mt(0),
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 02010000 {G_STREAM} 02000000 64000000 {AUDIO_MT}"),
        &ServerPdu::AddStream {
            presentation_id: guid(G_STREAM),
            stream_id: 2,
            media_type: audio_mt(0),
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 07010000 fc7d2ed8 3463d649 90a7347d f08a5665"),
        &ServerPdu::SetTopologyReq {
            presentation_id: guid("fc7d2ed8 3463d649 90a7347d f08a5665"),
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 15010000 99acf131 0c839743 9228dcff 1a451dd1 01000000"),
        &ServerPdu::RemoveStream {
            presentation_id: guid("99acf131 0c839743 9228dcff 1a451dd1"),
            stream_id: 1,
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 06010000 {G_PREROLL}"),
        &ServerPdu::ShutdownPresentationReq {
            presentation_id: guid(G_PREROLL),
        },
        0,
        0,
    );
    server(
        &format!(
            "{H_PROXY} 09010000 2df9a3f1 9bc34a46 83332ca9 6a566359 2083 5de2 21000000 00000000"
        ),
        &ServerPdu::OnPlaybackStarted {
            presentation_id: guid("2df9a3f1 9bc34a46 83332ca9 6a566359"),
            playback_start_offset: 0x21_e25d_8320,
            is_seek: 0,
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 0a010000 2df9a3f1 9bc34a46 83332ca9 6a566359"),
        &ServerPdu::OnPlaybackPaused {
            presentation_id: guid("2df9a3f1 9bc34a46 83332ca9 6a566359"),
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 0c010000 cb646dbc 6aa0af4a a806e7bd 754f9f0b"),
        &ServerPdu::OnPlaybackRestarted {
            presentation_id: guid("cb646dbc 6aa0af4a a806e7bd 754f9f0b"),
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 0b010000 4a70bcde b98c9441 a4148a9a fbccea2f"),
        &ServerPdu::OnPlaybackStopped {
            presentation_id: guid("4a70bcde b98c9441 a4148a9a fbccea2f"),
        },
        0,
        0,
    );
    // The dump has a stream id before the rate; NewRate is 5.0.
    server(
        &format!("{H_PROXY} 0d010000 {G_PREROLL} 02000000 0000a040"),
        &ServerPdu::OnPlaybackRateChanged {
            presentation_id: guid(G_PREROLL),
            stream_id: Some(2),
            new_rate: 5.0,
        },
        0,
        0,
    );
    server(
        &format!(
            "{H_PROXY} 12010000 7940848b 0eb70f45 87933d7f fa31d053 01000000 \
             64000000 05000100 01000000 00000000"
        ),
        &ServerPdu::SetAllocator {
            presentation_id: guid("7940848b 0eb70f45 87933d7f fa31d053"),
            stream_id: 1,
            c_buffers: 0x64,
            cb_buffer: 0x10005,
            cb_align: 1,
            cb_prefix: 0,
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 13010000 {G_PREROLL} 01000000"),
        &ServerPdu::NotifyPreroll {
            presentation_id: guid(G_PREROLL),
            stream_id: 1,
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 0e010000 99acf131 0c839743 9228dcff 1a451dd1 01000000"),
        &ServerPdu::OnFlush {
            presentation_id: guid("99acf131 0c839743 9228dcff 1a451dd1"),
            stream_id: 1,
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 11010000 99acf131 0c839743 9228dcff 1a451dd1 01000000"),
        &ServerPdu::OnEndOfStream {
            presentation_id: guid("99acf131 0c839743 9228dcff 1a451dd1"),
            stream_id: 1,
        },
        0,
        0,
    );
    // 4.1.5: the octets carry MessageId 1 (the annotation says 0).
    server(
        "00000040 01000000 04010000 9ef9484e 467b8e4a b77ae40f b59ecc63 \
         00010200 00000000 ae030100 00000000",
        &ServerPdu::SetVideoWindow {
            presentation_id: guid(G_PREROLL),
            video_window_id: 0x20100,
            hwnd_parent: 0x103ae,
        },
        0,
        1,
    );
    server(
        &format!("{H_PROXY} 0f010000 8ba56bfd 29c01e4a b078cd93 9e703498 34080000 00000000"),
        &ServerPdu::OnStreamVolume {
            presentation_id: guid("8ba56bfd 29c01e4a b078cd93 9e703498"),
            new_volume: 0x834,
            muted: 0,
        },
        0,
        0,
    );
    server(
        &format!("{H_PROXY} 10010000 8ba56bfd 29c01e4a b078cd93 9e703498 10270000 01000000"),
        &ServerPdu::OnChannelVolume {
            presentation_id: guid("8ba56bfd 29c01e4a b078cd93 9e703498"),
            channel_volume: 0x2710,
            changed_channel: 1,
        },
        0,
        0,
    );
}

#[test]
fn on_sample_and_update_geometry_dumps() {
    // 4.1.4 On Sample: numSample 0x806 = 36 + cbData 0x7e2. The middle of the dump is elided in the
    // specification, so the data is the first four octets of the dump followed by zeros.
    let mut data = hex("000001b3");
    data.resize(0x7e2, 0);
    let pdu = ServerPdu::OnSample {
        presentation_id: guid("7940848b 0eb70f45 87933d7f fa31d053"),
        stream_id: 1,
        sample: DataSample {
            start_time: 0x37,
            end_time: 0x38,
            throttle_duration: 0x5_1615,
            sample_flags: 0,
            sample_extensions: 3,
            data,
        },
    };
    let m = ServerMessage::new(0, pdu);
    let bytes = m.encode().unwrap();
    let head = hex(
        "00000040 00000000 03010000 7940848b 0eb70f45 87933d7f fa31d053 01000000 \
         06080000 37000000 00000000 38000000 00000000 15160500 00000000 00000000 \
         03000000 e2070000 000001b3",
    );
    assert_eq!(&bytes[..head.len()], &head[..]);
    assert_eq!(bytes.len(), head.len() - 4 + 0x7e2);
    assert_eq!(ServerMessage::decode(&bytes).unwrap(), m);

    // 4.1.5 Update Geometry Information (the octets; numGeometryInfo 0x2c, two rectangles).
    server(
        &format!(
            "{H_PROXY} 14010000 {G_NEW} 2c000000 \
             fe000300 00000000 00100000 40010000 f0000000 5f010000 20010000 \
             00000000 00000000 5f010000 20010000 20000000 \
             00000000 00000000 84000000 40010000 \
             84000000 00000000 f0000000 a7000000"
        ),
        &ServerPdu::UpdateGeometryInfo {
            presentation_id: guid(G_NEW),
            geometry: GeometryInfo {
                video_window_id: 0x300fe,
                video_window_state: 0x1000,
                width: 0x140,
                height: 0xf0,
                left: 0x15f,
                top: 0x120,
                reserved: 0,
                client_left: 0x15f,
                client_top: 0x120,
                padding: None,
            },
            visible: vec![
                Rect {
                    top: 0,
                    left: 0,
                    bottom: 0x84,
                    right: 0x140,
                },
                Rect {
                    top: 0x84,
                    left: 0,
                    bottom: 0xf0,
                    right: 0xa7,
                },
            ],
        },
        0,
        0,
    );
}

fn client(bytes: &str, to: Option<ResponseTo>, interface_value: u32, id: u32, pdu: &ClientPdu) {
    let raw = hex(bytes);
    let m = match to {
        Some(t) => ClientMessage::decode_response(&raw, t).unwrap(),
        None => ClientMessage::decode_request(&raw).unwrap(),
    };
    assert_eq!(
        m,
        ClientMessage {
            interface_value,
            message_id: id,
            pdu: pdu.clone()
        }
    );
    assert_eq!(m.encode().unwrap(), raw);
}

#[test]
fn spec_dumps_client_messages_decode_and_encode_to_the_same_octets() {
    // 4.1.1 Exchange Capabilities Response, 4.1.2 responses, 4.2 and 4.3.
    client(
        "00000080 00000000 02000000 01000000 04000000 02000000 \
         02000000 04000000 03000000 00000000",
        Some(ResponseTo::ExchangeCapabilities),
        0,
        0,
        &ClientPdu::ExchangeCapabilitiesResponse {
            capabilities: vec![Capability::new(1, 2), Capability::new(2, 3)],
            result: 0,
        },
    );
    client(
        "00000080 00000000 01000000 01000000 00000000",
        Some(ResponseTo::CheckFormatSupport),
        0,
        0,
        &ClientPdu::CheckFormatSupportResponse {
            format_supported: 1,
            platform_cookie: 1,
            result: 0,
        },
    );
    client(
        "00000080 00000000 01000000 00000000",
        Some(ResponseTo::SetTopology),
        0,
        0,
        &ClientPdu::SetTopologyResponse {
            topology_ready: 1,
            result: 0,
        },
    );
    client(
        "00000080 00000000 00000000",
        Some(ResponseTo::ShutdownPresentation),
        0,
        0,
        &ClientPdu::ShutdownPresentationResponse { result: 0 },
    );
    client(
        "02000000 00000000 01000000 00000000",
        Some(ResponseTo::RimExchangeCapability),
        2,
        0,
        &ClientPdu::RimExchangeCapabilityResponse {
            capability_value: 1,
            result: 0,
        },
    );
    client(
        "01000040 00000000 00010000 01000000 15160500 00000000 e2070000 00000000",
        None,
        1,
        0,
        &ClientPdu::PlaybackAck {
            stream_id: 1,
            data_duration: 0x5_1615,
            cb_data: 0x7e2,
        },
    );
    client(
        "01000040 00000000 01010000 00000000 c9000000 00000000",
        None,
        1,
        0,
        &ClientPdu::ClientEventNotification {
            stream_id: 0,
            event_id: client_event::START_COMPLETED,
            data: Vec::new(),
        },
    );
}

#[test]
fn messages_without_a_dump_use_the_field_tables() {
    // DERIVED from 2.2.5.2.10 (the table puts the function id at 0x116 in its table of 2.2.1; the
    // text of 2.2.5.2.10 says REMOVE_STREAM, a typo), MS-RDPEXPS 2.2.2.1 and 2.2.2.2, and 2.2.5.3.5.
    server(
        &format!("{H_PROXY} 16010000 {G_NEW} 00000000 0000803f 0000003f 0000803f"),
        &ServerPdu::SetSourceVideoRect {
            presentation_id: guid(G_NEW),
            left: 0.0,
            top: 1.0,
            right: 0.5,
            bottom: 1.0,
        },
        0,
        0,
    );
    // The field-table form of the rate change has no stream id.
    server(
        &format!("{H_PROXY} 0d010000 {G_PREROLL} 0000a040"),
        &ServerPdu::OnPlaybackRateChanged {
            presentation_id: guid(G_PREROLL),
            stream_id: None,
            new_rate: 5.0,
        },
        0,
        0,
    );
    server(
        "05000040 07000000 02000000 11223344 55667788 99aabbcc ddeeff00",
        &ServerPdu::QueryInterface {
            interface_guid: guid("11223344 55667788 99aabbcc ddeeff00"),
        },
        5,
        7,
    );
    server(
        "05000040 08000000 01000000",
        &ServerPdu::ReleaseInterface,
        5,
        8,
    );
    client(
        "05000080 07000000",
        Some(ResponseTo::QueryInterface),
        5,
        7,
        &ClientPdu::QueryInterfaceResponse {
            new_interface_id: None,
        },
    );
    client(
        "05000080 07000000 09000000",
        Some(ResponseTo::QueryInterface),
        5,
        7,
        &ClientPdu::QueryInterfaceResponse {
            new_interface_id: Some(9),
        },
    );
    // A geometry with the optional padding (numGeometryInfo 0x30) and no visible rectangles.
    let g = GeometryInfo {
        video_window_id: 1,
        video_window_state: 1,
        width: 2,
        height: 3,
        left: 4,
        top: 5,
        reserved: 0,
        client_left: 6,
        client_top: 7,
        padding: Some(0xdead_beef),
    };
    let m = ServerMessage::new(
        3,
        ServerPdu::UpdateGeometryInfo {
            presentation_id: guid(G_NEW),
            geometry: g,
            visible: Vec::new(),
        },
    );
    let b = m.encode().unwrap();
    assert_eq!(b.len(), 12 + 16 + 4 + 48 + 4);
    assert_eq!(&b[28..32], &hex("30000000")[..]);
    assert_eq!(ServerMessage::decode(&b).unwrap(), m);
}

#[test]
fn malformed_messages_are_errors_not_panics() {
    let good = hex(&format!("{H_PROXY} 01010000 {G_PARAMS} 00000000"));
    for n in 0..good.len() {
        assert!(ServerMessage::decode(&good[..n]).is_err(), "cut at {n}");
    }
    let mut extra = good.clone();
    extra.push(0);
    assert_eq!(
        ServerMessage::decode(&extra),
        Err(Error::Invalid("octets after the last field"))
    );
    // A response mask from a server, the reserved mask 3, mask none off the capabilities interface.
    assert!(ServerMessage::decode(&hex("00000080 00000000 01010000")).is_err());
    assert!(ServerMessage::decode(&hex("000000c0 00000000 01010000")).is_err());
    assert!(ServerMessage::decode(&hex("00000000 00000000 00010000 01000000")).is_err());
    // An unknown function and an unknown interface value are unsupported, not invalid.
    assert_eq!(
        ServerMessage::decode(&hex("00000040 00000000 ff010000")),
        Err(Error::Unsupported("function id"))
    );
    assert_eq!(
        ServerMessage::decode(&hex(&format!(
            "07000040 00000000 01010000 {G_PARAMS} 00000000"
        ))),
        Err(Error::Unsupported("interface"))
    );
    // A media type whose numMediaType or cbFormat disagrees with the octets.
    let ok = format!("{H_PROXY} 08010000 01000000 01000000 64000000 {AUDIO_MT}");
    assert!(ServerMessage::decode(&hex(&ok)).is_ok());
    let bad_num = ok.replacen("64000000", "63000000", 1);
    assert_eq!(
        ServerMessage::decode(&hex(&bad_num)),
        Err(Error::Invalid("numMediaType"))
    );
    let bad_fmt = ok.replacen("24000000", "23000000", 1);
    assert_eq!(
        ServerMessage::decode(&hex(&bad_fmt)),
        Err(Error::Invalid("cbFormat"))
    );
    // numGeometryInfo that is neither 44 nor 48; a visible-rect count not a multiple of 16.
    let geo = ServerMessage::new(
        0,
        ServerPdu::UpdateGeometryInfo {
            presentation_id: [0; 16],
            geometry: GeometryInfo {
                video_window_id: 0,
                video_window_state: 0,
                width: 0,
                height: 0,
                left: 0,
                top: 0,
                reserved: 0,
                client_left: 0,
                client_top: 0,
                padding: None,
            },
            visible: vec![Rect {
                top: 0,
                left: 0,
                bottom: 0,
                right: 0,
            }],
        },
    )
    .encode()
    .unwrap();
    let mut a = geo.clone();
    a[28] = 45;
    assert!(ServerMessage::decode(&a).is_err());
    let mut b = geo.clone();
    let at = 28 + 4 + 44;
    b[at] = 15;
    assert!(ServerMessage::decode(&b).is_err());
    // Every prefix and every single-octet corruption of a rich message decodes without a panic.
    let rich = ServerMessage::new(
        0,
        ServerPdu::CheckFormatSupportReq {
            platform_cookie: 1,
            no_rollover_flags: 0,
            media_type: audio_mt(0),
        },
    )
    .encode()
    .unwrap();
    for n in 0..rich.len() {
        let _ = ServerMessage::decode(&rich[..n]);
        for v in [0u8, 0xff, 0x80] {
            let mut c = rich.clone();
            c[n] = v;
            let _ = ServerMessage::decode(&c);
        }
    }
    // The ack and the event decoders refuse a wrong mask and a blob count that disagrees.
    assert!(ClientMessage::decode_request(&hex("01000080 00000000 00010000 01000000")).is_err());
    assert!(
        ClientMessage::decode_request(&hex(
            "01000040 00000000 01010000 00000000 c9000000 05000000 00"
        ))
        .is_err()
    );
}

#[test]
fn encoding_refuses_what_the_layout_cannot_carry() {
    let mut m = ServerMessage::new(0, ServerPdu::ReleaseInterface);
    m.interface_value = 1 << 30;
    assert_eq!(m.encode(), Err(Error::Invalid("interface value")));
    let mut rim = ServerMessage::new(
        0,
        ServerPdu::RimExchangeCapabilityRequest {
            capability_value: 1,
        },
    );
    rim.interface_value = 0;
    assert!(rim.encode().is_err());
    let caps = ServerMessage::new(
        0,
        ServerPdu::ExchangeCapabilitiesReq {
            capabilities: vec![Capability::new(1, 1); 65],
        },
    );
    assert_eq!(caps.encode(), Err(Error::TooLong("capabilities")));
    let mut big = audio_mt(0);
    big.format = vec![0; 64 * 1024 + 1];
    assert!(
        ServerMessage::new(
            0,
            ServerPdu::AddStream {
                presentation_id: [0; 16],
                stream_id: 0,
                media_type: big
            }
        )
        .encode()
        .is_err()
    );
}

// ----------------------------------------------------------------------------------------------
// The driver
// ----------------------------------------------------------------------------------------------

#[derive(Default)]
struct Log {
    calls: Vec<String>,
}

struct Mock {
    log: Rc<RefCell<Log>>,
    outcome: SampleOutcome,
    fail_stream: Option<u32>,
}

impl Mock {
    fn note(&self, s: String) {
        self.log.borrow_mut().calls.push(s);
    }
}

impl VideoBackend for Mock {
    fn platforms(&self) -> u32 {
        capability::PLATFORM_MF | capability::PLATFORM_DSHOW
    }
    fn audio_supported(&self) -> bool {
        true
    }
    fn check_format(&mut self, mt: &MediaType, preferred: u32, no_rollover: bool) -> FormatSupport {
        self.note(format!(
            "check {preferred} {no_rollover} {}",
            mt.format.len()
        ));
        if mt.sub_type[0] == 0x62 {
            FormatSupport::Supported(Platform::MediaFoundation)
        } else {
            FormatSupport::Unsupported
        }
    }
    fn new_presentation(&mut self, _id: &[u8; 16], cookie: u32) -> Result<(), u32> {
        self.note(format!("new {cookie}"));
        Ok(())
    }
    fn add_stream(&mut self, _id: &[u8; 16], stream_id: u32, _mt: &MediaType) -> Result<(), u32> {
        self.note(format!("add {stream_id}"));
        if self.fail_stream == Some(stream_id) {
            Err(0x8007_000e)
        } else {
            Ok(())
        }
    }
    fn remove_stream(&mut self, _id: &[u8; 16], stream_id: u32) {
        self.note(format!("remove {stream_id}"));
    }
    fn shutdown_presentation(&mut self, _id: &[u8; 16]) {
        self.note("shutdown".into());
    }
    fn playback(&mut self, _id: &[u8; 16], c: PlaybackCommand) {
        self.note(format!("playback {c:?}"));
    }
    fn set_allocator(&mut self, _id: &[u8; 16], s: u32, a: Allocator) {
        self.note(format!("allocator {s} {} {}", a.buffers, a.buffer_size));
    }
    fn sample(&mut self, _id: &[u8; 16], s: u32, sample: &DataSample) -> SampleOutcome {
        self.note(format!("sample {s} {}", sample.data.len()));
        self.outcome
    }
    fn flush(&mut self, _id: &[u8; 16], s: u32) {
        self.note(format!("flush {s}"));
    }
    fn set_source_rect(&mut self, _id: &[u8; 16], l: f32, _t: f32, r: f32, _b: f32) {
        self.note(format!("rect {l} {r}"));
    }
    fn stream_volume(&mut self, _id: &[u8; 16], v: u32, muted: bool) {
        self.note(format!("volume {v} {muted}"));
    }
}

struct Rig {
    manager: DvcManager,
    client: VideoClient,
    log: Rc<RefCell<Log>>,
}

const CTRL: u32 = 1;
const S1: u32 = 2;

fn data_of(pdu: &[u8]) -> Option<Vec<u8>> {
    match DvcPdu::decode(pdu, Sender::Client).unwrap() {
        DvcPdu::Data { data, .. } => Some(data),
        _ => None,
    }
}

impl Rig {
    fn with(
        outcome: SampleOutcome,
        fail_stream: Option<u32>,
        config: VideoConfig,
        limits: VideoLimits,
    ) -> Self {
        let log = Rc::new(RefCell::new(Log::default()));
        let client = VideoClient::with_config(
            Box::new(Mock {
                log: Rc::clone(&log),
                outcome,
                fail_stream,
            }),
            config,
            limits,
        );
        let mut manager = DvcManager::new(DvcLimits::default());
        manager.register(CHANNEL_NAME, client.handler()).unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        let mut r = Self {
            manager,
            client,
            log,
        };
        r.open(CTRL);
        r.open(S1);
        r
    }

    fn new(outcome: SampleOutcome) -> Self {
        Self::with(
            outcome,
            None,
            VideoConfig::default(),
            VideoLimits::default(),
        )
    }

    fn open(&mut self, channel_id: u32) {
        let rsp = self
            .manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id,
                    priority: 0,
                    name: CHANNEL_NAME.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse { status: 0, .. }
        ));
    }

    fn send(&mut self, channel_id: u32, m: &ServerMessage) -> Vec<Vec<u8>> {
        let pdu = DvcPdu::Data {
            channel_id,
            data: m.encode().unwrap(),
        }
        .encode()
        .unwrap();
        self.manager
            .handle(&pdu)
            .unwrap()
            .iter()
            .filter_map(|p| data_of(p))
            .collect()
    }

    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.log.borrow_mut().calls)
    }
}

const P: [u8; 16] = *b"presentation-id!";

fn setup(r: &mut Rig) {
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::SetChannelParams {
                presentation_id: P,
                stream_id: 0,
            },
        ),
    );
    assert!(rsp.is_empty());
    let rsp = r.send(
        S1,
        &ServerMessage::new(
            0,
            ServerPdu::SetChannelParams {
                presentation_id: P,
                stream_id: 1,
            },
        ),
    );
    assert!(rsp.is_empty());
    r.send(
        CTRL,
        &ServerMessage::new(
            1,
            ServerPdu::NewPresentation {
                presentation_id: P,
                platform_cookie: 1,
            },
        ),
    );
    r.send(
        CTRL,
        &ServerMessage::new(
            2,
            ServerPdu::AddStream {
                presentation_id: P,
                stream_id: 1,
                media_type: audio_mt(0),
            },
        ),
    );
}

fn sample(n: usize, throttle: u64) -> ServerPdu {
    ServerPdu::OnSample {
        presentation_id: P,
        stream_id: 1,
        sample: DataSample {
            start_time: 1,
            end_time: 2,
            throttle_duration: throttle,
            sample_flags: 0,
            sample_extensions: 1,
            data: vec![7; n],
        },
    }
}

#[test]
fn capability_exchanges_are_answered_on_every_channel() {
    let mut r = Rig::new(SampleOutcome::Played);
    // 4.3: the RIM response echoes interface and message id with mask none.
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::RimExchangeCapabilityRequest {
                capability_value: 1,
            },
        ),
    );
    assert_eq!(rsp, vec![hex("02000000 00000000 01000000 00000000")]);
    // 4.1.1: version 2, platforms MF | DSHOW, then the audio capability; message id echoed.
    let rsp = r.send(
        S1,
        &ServerMessage::new(
            9,
            ServerPdu::ExchangeCapabilitiesReq {
                capabilities: vec![
                    Capability::new(1, 2),
                    Capability::new(2, 1),
                    Capability::new(77, 5),
                ],
            },
        ),
    );
    assert_eq!(
        rsp,
        vec![hex(
            "00000080 09000000 03000000 01000000 04000000 02000000 \
             02000000 04000000 03000000 03000000 04000000 01000000 00000000"
        )]
    );
    let ev = r.client.take_events();
    assert!(matches!(&ev[0], Event::ServerCapabilities(c) if c.len() == 3));
    // The latency capability is added when configured.
    let mut r2 = Rig::with(
        SampleOutcome::Played,
        None,
        VideoConfig {
            version: 2,
            latency_ms: Some(40),
        },
        VideoLimits::default(),
    );
    let rsp = r2.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::ExchangeCapabilitiesReq {
                capabilities: vec![],
            },
        ),
    );
    let m = ClientMessage::decode_response(&rsp[0], ResponseTo::ExchangeCapabilities).unwrap();
    let ClientPdu::ExchangeCapabilitiesResponse { capabilities, .. } = m.pdu else {
        panic!()
    };
    assert_eq!(capabilities.len(), 4);
    assert_eq!(capabilities[3], Capability::new(4, 40));
    // An interface query is answered with the failure form.
    let rsp = r.send(
        CTRL,
        &ServerMessage {
            interface_value: 5,
            message_id: 3,
            pdu: ServerPdu::QueryInterface {
                interface_guid: [1; 16],
            },
        },
    );
    assert_eq!(rsp, vec![hex("05000080 03000000")]);
}

#[test]
fn format_check_presentation_setup_and_topology() {
    let mut r = Rig::new(SampleOutcome::Played);
    let check = |mt: MediaType| {
        ServerMessage::new(
            4,
            ServerPdu::CheckFormatSupportReq {
                platform_cookie: 2,
                no_rollover_flags: 1,
                media_type: mt,
            },
        )
    };
    // Supported: FormatSupported 1 with the platform MF; the answer carries the request's ids.
    let rsp = r.send(CTRL, &check(audio_mt(0)));
    assert_eq!(
        rsp,
        vec![hex("00000080 04000000 01000000 01000000 00000000")]
    );
    // Unsupported: FormatSupported 0 and no platform.
    let mut other = audio_mt(0);
    other.sub_type[0] = 0x11;
    let rsp = r.send(CTRL, &check(other));
    assert_eq!(
        rsp,
        vec![hex("00000080 04000000 00000000 00000000 00000000")]
    );
    assert_eq!(r.calls(), vec!["check 2 true 36", "check 2 true 36"]);

    setup(&mut r);
    assert_eq!(r.calls(), vec!["new 1", "add 1"]);
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(5, ServerPdu::SetTopologyReq { presentation_id: P }),
    );
    assert_eq!(rsp, vec![hex("00000080 05000000 01000000 00000000")]);

    // A stream the backend refused: not ready, with that HRESULT.
    let mut r = Rig::with(
        SampleOutcome::Played,
        Some(1),
        VideoConfig::default(),
        VideoLimits::default(),
    );
    setup(&mut r);
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(5, ServerPdu::SetTopologyReq { presentation_id: P }),
    );
    assert_eq!(rsp, vec![hex("00000080 05000000 00000000 0e000780")]);
    // An unknown presentation: not ready, E_FAIL.
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(
            6,
            ServerPdu::SetTopologyReq {
                presentation_id: [9; 16],
            },
        ),
    );
    let m = ClientMessage::decode_response(&rsp[0], ResponseTo::SetTopology).unwrap();
    assert_eq!(
        m.pdu,
        ClientPdu::SetTopologyResponse {
            topology_ready: 0,
            result: E_FAIL
        }
    );
    // A duplicate stream id is an error stored for the topology response.
    let mut r = Rig::new(SampleOutcome::Played);
    setup(&mut r);
    r.send(
        CTRL,
        &ServerMessage::new(
            3,
            ServerPdu::AddStream {
                presentation_id: P,
                stream_id: 1,
                media_type: audio_mt(0),
            },
        ),
    );
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(5, ServerPdu::SetTopologyReq { presentation_id: P }),
    );
    let m = ClientMessage::decode_response(&rsp[0], ResponseTo::SetTopology).unwrap();
    assert!(matches!(
        m.pdu,
        ClientPdu::SetTopologyResponse {
            topology_ready: 0,
            ..
        }
    ));
}

#[test]
fn samples_are_acknowledged_on_the_channel_they_arrived_on() {
    let mut r = Rig::new(SampleOutcome::Played);
    setup(&mut r);
    r.calls();
    // Played at once: the ack (2.2.4.1) is the reply, DataDuration = ThrottleDuration, cbData = size.
    let rsp = r.send(S1, &ServerMessage::new(0, sample(0x7e2, 0x5_1615)));
    assert_eq!(
        rsp,
        vec![hex(
            "01000040 00000000 00010000 01000000 15160500 00000000 e2070000 00000000"
        )]
    );
    assert_eq!(r.calls(), vec!["sample 1 2018"]);

    // Queued: no reply; sample_played queues the ack for the stream's channel; the message ids of
    // the client's own messages count up.
    let mut r = Rig::new(SampleOutcome::Queued);
    setup(&mut r);
    assert!(
        r.send(S1, &ServerMessage::new(0, sample(10, 99)))
            .is_empty()
    );
    assert!(
        r.send(S1, &ServerMessage::new(0, sample(20, 98)))
            .is_empty()
    );
    assert!(r.client.take_outgoing().is_empty());
    r.client.sample_played(&P, 1).unwrap();
    r.client.sample_played(&P, 1).unwrap();
    let out = r.client.take_outgoing();
    assert_eq!(out.len(), 2);
    let a = ClientMessage::decode_request(&out[0].1).unwrap();
    let b = ClientMessage::decode_request(&out[1].1).unwrap();
    assert_eq!(out[0].0, S1);
    assert_eq!(
        a.pdu,
        ClientPdu::PlaybackAck {
            stream_id: 1,
            data_duration: 99,
            cb_data: 10
        }
    );
    assert_eq!(
        b.pdu,
        ClientPdu::PlaybackAck {
            stream_id: 1,
            data_duration: 98,
            cb_data: 20
        }
    );
    assert_eq!(b.message_id, a.message_id + 1);
    assert!(r.client.sample_played(&P, 1).is_err());

    // A flush drops the queued acknowledgments (they are not played).
    assert!(r.send(S1, &ServerMessage::new(0, sample(5, 1))).is_empty());
    r.send(
        S1,
        &ServerMessage::new(
            0,
            ServerPdu::OnFlush {
                presentation_id: P,
                stream_id: 1,
            },
        ),
    );
    assert!(r.client.sample_played(&P, 1).is_err());

    // Dropped: no acknowledgment. Unknown stream and presentation: ignored.
    let mut r = Rig::new(SampleOutcome::Dropped);
    setup(&mut r);
    assert!(r.send(S1, &ServerMessage::new(0, sample(5, 1))).is_empty());
    assert!(r.client.sample_played(&P, 1).is_err());
    let _ = r.client.take_events();
    let mut other = sample(5, 1);
    if let ServerPdu::OnSample { stream_id, .. } = &mut other {
        *stream_id = 77;
    }
    assert!(r.send(S1, &ServerMessage::new(0, other)).is_empty());
    assert_eq!(
        r.client.take_events(),
        vec![Event::Ignored("sample for an unknown stream")]
    );
}

#[test]
fn playback_events_geometry_and_volume_reach_the_backend() {
    let mut r = Rig::new(SampleOutcome::Played);
    setup(&mut r);
    r.calls();
    // Started and stopped answer with a client event (2.2.14, 3.3.5.2.2); StreamId 0 as in 4.2.
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::OnPlaybackStarted {
                presentation_id: P,
                playback_start_offset: 5,
                is_seek: 1,
            },
        ),
    );
    let m = ClientMessage::decode_request(&rsp[0]).unwrap();
    assert_eq!(
        m.pdu,
        ClientPdu::ClientEventNotification {
            stream_id: 0,
            event_id: client_event::START_COMPLETED,
            data: vec![]
        }
    );
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(0, ServerPdu::OnPlaybackStopped { presentation_id: P }),
    );
    let m2 = ClientMessage::decode_request(&rsp[0]).unwrap();
    assert!(matches!(
        m2.pdu,
        ClientPdu::ClientEventNotification { event_id: 0xC8, .. }
    ));
    assert_eq!(m2.message_id, m.message_id + 1);
    assert!(
        r.send(
            CTRL,
            &ServerMessage::new(0, ServerPdu::OnPlaybackPaused { presentation_id: P })
        )
        .is_empty()
    );
    assert!(
        r.send(
            CTRL,
            &ServerMessage::new(0, ServerPdu::OnPlaybackRestarted { presentation_id: P })
        )
        .is_empty()
    );
    r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::OnPlaybackRateChanged {
                presentation_id: P,
                stream_id: None,
                new_rate: 2.0,
            },
        ),
    );
    r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::SetAllocator {
                presentation_id: P,
                stream_id: 1,
                c_buffers: 100,
                cb_buffer: 65541,
                cb_align: 1,
                cb_prefix: 0,
            },
        ),
    );
    r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::OnStreamVolume {
                presentation_id: P,
                new_volume: 10,
                muted: 1,
            },
        ),
    );
    r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::RemoveStream {
                presentation_id: P,
                stream_id: 1,
            },
        ),
    );
    assert_eq!(
        r.calls(),
        vec![
            "playback Start { offset: 5, seek: true }",
            "playback Stop",
            "playback Pause",
            "playback Restart",
            "playback Rate(2.0)",
            "allocator 1 100 65541",
            "volume 10 true",
            "remove 1",
        ]
    );
    // Set Source Video Rectangle is ignored at version 2 (3.3.5.3.2.10) and delivered above it.
    let rect = ServerMessage::new(
        0,
        ServerPdu::SetSourceVideoRect {
            presentation_id: P,
            left: 0.25,
            top: 0.0,
            right: 0.75,
            bottom: 1.0,
        },
    );
    r.send(CTRL, &rect);
    assert!(r.calls().is_empty());
    let mut r3 = Rig::with(
        SampleOutcome::Played,
        None,
        VideoConfig {
            version: 3,
            latency_ms: None,
        },
        VideoLimits::default(),
    );
    setup(&mut r3);
    r3.calls();
    r3.send(CTRL, &rect);
    assert_eq!(r3.calls(), vec!["rect 0.25 0.75"]);
}

#[test]
fn shutdown_ends_the_presentation_and_a_closed_owner_channel_shuts_it_down() {
    let mut r = Rig::new(SampleOutcome::Played);
    setup(&mut r);
    r.calls();
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(8, ServerPdu::ShutdownPresentationReq { presentation_id: P }),
    );
    assert_eq!(rsp, vec![hex("00000080 08000000 00000000")]);
    assert_eq!(r.calls(), vec!["shutdown"]);
    assert!(r.client.presentations().is_empty());
    // Further messages for it are ignored (3.3.5.3.2.8).
    let _ = r.client.take_events();
    assert!(r.send(S1, &ServerMessage::new(0, sample(4, 1))).is_empty());
    assert_eq!(
        r.client.take_events(),
        vec![Event::Ignored("sample for an unknown presentation")]
    );
    // A second shutdown still gets its response, with no second backend call.
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(9, ServerPdu::ShutdownPresentationReq { presentation_id: P }),
    );
    assert_eq!(rsp.len(), 1);
    assert!(r.calls().is_empty());

    // The presentation's channel closes: the backend shuts it down.
    let mut r = Rig::new(SampleOutcome::Queued);
    setup(&mut r);
    r.calls();
    r.send(S1, &ServerMessage::new(0, sample(4, 1)));
    r.manager
        .handle(&DvcPdu::Close { channel_id: S1 }.encode().unwrap())
        .unwrap();
    // The stream's channel is gone: its queued ack cannot be sent.
    assert!(r.client.sample_played(&P, 1).is_err());
    assert_eq!(r.client.presentations(), vec![P]);
    r.manager
        .handle(&DvcPdu::Close { channel_id: CTRL }.encode().unwrap())
        .unwrap();
    assert_eq!(r.calls(), vec!["sample 1 4", "shutdown"]);
    assert!(r.client.presentations().is_empty());
}

#[test]
fn client_events_are_queued_for_the_presentations_control_channel() {
    let mut r = Rig::new(SampleOutcome::Played);
    setup(&mut r);
    r.client
        .notify_event(&P, 1, client_event::END_OF_STREAM, &[])
        .unwrap();
    r.client
        .notify_event(&P, 0, client_event::MONITOR_CHANGED, &[1, 2])
        .unwrap();
    let out = r.client.take_outgoing();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].0, CTRL);
    assert_eq!(
        ClientMessage::decode_request(&out[1].1).unwrap().pdu,
        ClientPdu::ClientEventNotification {
            stream_id: 0,
            event_id: 0x12C,
            data: vec![1, 2]
        }
    );
    assert!(r.client.notify_event(&[0; 16], 0, 1, &[]).is_err());
    assert_eq!(
        r.client.notify_event(&P, 0, 1, &vec![0; 64 * 1024 + 1]),
        Err(Error::TooLong("blob"))
    );
}

#[test]
fn malformed_and_misdirected_messages_are_events_and_bounds_hold() {
    let mut r = Rig::new(SampleOutcome::Played);
    // Garbage is dropped with an event, nothing is sent, nothing panics.
    let pdu = DvcPdu::Data {
        channel_id: CTRL,
        data: hex("00000040 00000000 01010000 0000"),
    }
    .encode()
    .unwrap();
    assert!(r.manager.handle(&pdu).unwrap().is_empty());
    assert_eq!(r.client.take_events(), vec![Event::Malformed("truncated")]);
    // A message for a presentation that was never announced.
    assert!(
        r.send(
            CTRL,
            &ServerMessage::new(
                0,
                ServerPdu::OnFlush {
                    presentation_id: P,
                    stream_id: 1
                }
            )
        )
        .is_empty()
    );
    assert_eq!(
        r.client.take_events(),
        vec![Event::Ignored("unknown presentation")]
    );
    // The presentation, stream and sample bounds.
    let limits = VideoLimits {
        max_presentations: 1,
        max_streams: 1,
        max_sample: 8,
        ..VideoLimits::default()
    };
    let mut r = Rig::with(SampleOutcome::Played, None, VideoConfig::default(), limits);
    setup(&mut r);
    let _ = r.client.take_events();
    r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::NewPresentation {
                presentation_id: [3; 16],
                platform_cookie: 1,
            },
        ),
    );
    assert_eq!(r.client.take_events(), vec![Event::Ignored("presentation")]);
    assert!(r.send(S1, &ServerMessage::new(0, sample(9, 1))).is_empty());
    assert_eq!(
        r.client.take_events(),
        vec![Event::Ignored("sample too large")]
    );
    assert_eq!(r.send(S1, &ServerMessage::new(0, sample(8, 1))).len(), 1);
    // A second stream goes beyond max_streams and fails the topology.
    r.send(
        CTRL,
        &ServerMessage::new(
            0,
            ServerPdu::AddStream {
                presentation_id: P,
                stream_id: 2,
                media_type: audio_mt(0),
            },
        ),
    );
    let rsp = r.send(
        CTRL,
        &ServerMessage::new(0, ServerPdu::SetTopologyReq { presentation_id: P }),
    );
    let m = ClientMessage::decode_response(&rsp[0], ResponseTo::SetTopology).unwrap();
    assert!(matches!(
        m.pdu,
        ClientPdu::SetTopologyResponse {
            topology_ready: 0,
            ..
        }
    ));
    // Channels beyond the limit are refused at the create response.
    let limits = VideoLimits {
        max_channels: 1,
        ..VideoLimits::default()
    };
    let client = VideoClient::with_config(
        Box::new(Mock {
            log: Rc::new(RefCell::new(Log::default())),
            outcome: SampleOutcome::Played,
            fail_stream: None,
        }),
        VideoConfig::default(),
        limits,
    );
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(CHANNEL_NAME, client.handler()).unwrap();
    m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
        .unwrap();
    let create = |id| {
        DvcPdu::CreateRequest {
            channel_id: id,
            priority: 0,
            name: CHANNEL_NAME.to_vec(),
        }
        .encode()
        .unwrap()
    };
    assert!(matches!(
        DvcPdu::decode(&m.handle(&create(1)).unwrap()[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse { status: 0, .. }
    ));
    assert!(matches!(
        DvcPdu::decode(&m.handle(&create(2)).unwrap()[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse { status, .. } if status != 0
    ));
}

#[test]
#[ignore = "not implemented: no live-server capture of the TSMF channels; every vector is a specification dump or derived"]
fn live_server_exchange() {}
