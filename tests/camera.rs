//! Rows `rdp.camera.*`: MS-RDPECAM. The PDU vectors are the annotated dumps of MS-RDPECAM 4.1 to 4.8
//! (the 4.2.1 and 4.3.1 annotations name the channels `Camera_Device_n` while their octets spell
//! `RDCamera_Device_n`; the octets are used). The driver is exercised through a real `DvcManager`;
//! the replies it must give where the specification says "SHOULD" or nothing (the codes of the
//! state and range checks) are CHOSEN readings, marked in `docs/notes/camera.md`.

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::camera::{
    CameraBackend, CameraClient, CameraDevice, CameraLimits, DeviceState, ENUMERATOR_CHANNEL_NAME,
    ErrorCode, Event, Format, MEDIA_FLAG_DECODING_REQUIRED, MediaType, Message, PROPERTY_CAP_AUTO,
    PROPERTY_CAP_MANUAL, PROPERTY_MODE_AUTO, PROPERTY_MODE_MANUAL, PROPERTY_SET_VIDEO_PROC_AMP,
    Pdu, PropertyDescription, PropertyValue, SampleOutcome, StartStreamInfo, StreamDescription,
    StreamInfo,
};
use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn mt(w: u32, h: u32) -> MediaType {
    MediaType {
        format: Format::H264,
        width: w,
        height: h,
        frame_rate_numerator: 30,
        frame_rate_denominator: 1,
        pixel_aspect_ratio_numerator: 1,
        pixel_aspect_ratio_denominator: 1,
        flags: MEDIA_FLAG_DECODING_REQUIRED,
    }
}

const MT_1080: &str = "01 80070000 38040000 1e000000 01000000 01000000 01000000 01";

fn round_trip(version: u8, bytes: &str, pdu: &Pdu) {
    let raw = hex(bytes);
    let m = Message::decode(&raw).unwrap();
    assert_eq!(
        m,
        Message {
            version,
            pdu: pdu.clone()
        }
    );
    assert_eq!(m.encode().unwrap(), raw);
}

#[test]
#[allow(clippy::too_many_lines)]
fn spec_dumps_decode_and_encode_to_the_same_octets() {
    round_trip(2, "0203", &Pdu::SelectVersionRequest);
    round_trip(2, "0204", &Pdu::SelectVersionResponse);
    let mut added = vec![0x02, 0x05];
    added.extend(utf16z("Mock Camera 1"));
    added.extend(b"RDCamera_Device_0\0");
    let m = Message::decode(&added).unwrap();
    assert_eq!(
        m.pdu,
        Pdu::DeviceAdded {
            device_name: "Mock Camera 1".into(),
            channel_name: "RDCamera_Device_0".into()
        }
    );
    assert_eq!(m.encode().unwrap(), added);
    let mut removed = vec![0x02, 0x06];
    removed.extend(b"RDCamera_Device_1\0");
    assert_eq!(
        Message::decode(&removed).unwrap().pdu,
        Pdu::DeviceRemoved {
            channel_name: "RDCamera_Device_1".into()
        }
    );
    round_trip(
        2,
        "020a 0100 01 01 01  0100 01 00 01",
        &Pdu::StreamListResponse(vec![
            StreamDescription {
                frame_source_types: 1,
                stream_category: 1,
                selected: true,
                can_be_shared: true,
            },
            StreamDescription {
                frame_source_types: 1,
                stream_category: 1,
                selected: false,
                can_be_shared: true,
            },
        ]),
    );
    // 4.4.6: the four H.264 formats, 640x480 to 1920x1080.
    let dump = "020c \
        01 80020000 e0010000 1e000000 01000000 01000000 01000000 01 \
        01 20030000 58020000 1e000000 01000000 01000000 01000000 01 \
        01 00050000 d0020000 1e000000 01000000 01000000 01000000 01 \
        01 80070000 38040000 1e000000 01000000 01000000 01000000 01";
    round_trip(
        2,
        dump,
        &Pdu::MediaTypeListResponse(vec![
            mt(640, 480),
            mt(800, 600),
            mt(1280, 720),
            mt(1920, 1080),
        ]),
    );
    round_trip(
        2,
        &format!("020e {MT_1080}"),
        &Pdu::CurrentMediaTypeResponse(mt(1920, 1080)),
    );
    round_trip(
        2,
        &format!("020f 00 {MT_1080}"),
        &Pdu::StartStreams(vec![StartStreamInfo {
            stream_index: 0,
            media_type: mt(1920, 1080),
        }]),
    );
    round_trip(2, "021100", &Pdu::SampleRequest { stream_index: 0 });
    round_trip(
        2,
        "0212 00 00000001093000",
        &Pdu::SampleResponse {
            stream_index: 0,
            sample: hex("00000001093000"),
        },
    );
    round_trip(
        2,
        "0215 01 02 03 00000000 fa000000 05000000 00000000 \
              02 02 01 00000000 ff000000 01000000 80000000",
        &Pdu::PropertyListResponse(vec![
            PropertyDescription {
                property_set: 1,
                property_id: 2,
                capabilities: 3,
                min_value: 0,
                max_value: 250,
                step: 5,
                default_value: 0,
            },
            PropertyDescription {
                property_set: 2,
                property_id: 2,
                capabilities: 1,
                min_value: 0,
                max_value: 255,
                step: 1,
                default_value: 128,
            },
        ]),
    );
    round_trip(
        2,
        "0216 02 02",
        &Pdu::PropertyValueRequest {
            property_set: 2,
            property_id: 2,
        },
    );
    round_trip(
        2,
        "0217 01 64000000",
        &Pdu::PropertyValueResponse(PropertyValue {
            mode: 1,
            value: 100,
        }),
    );
    round_trip(
        2,
        "0218 02 02 01 64000000",
        &Pdu::SetPropertyValue {
            property_set: 2,
            property_id: 2,
            value: PropertyValue {
                mode: 1,
                value: 100,
            },
        },
    );
    round_trip(
        2,
        "0202 03000000",
        &Pdu::ErrorResponse {
            code: ErrorCode::NOT_INITIALIZED,
        },
    );
}

#[test]
fn messages_without_a_dump_use_the_field_tables() {
    // DERIVED from 2.2.3.1, 2.2.3.3 to 2.2.3.5, 2.2.3.7, 2.2.3.9, 2.2.3.12, 2.2.3.15, 2.2.3.16.
    round_trip(1, "0101", &Pdu::Success);
    round_trip(2, "0207", &Pdu::ActivateDevice);
    round_trip(2, "0208", &Pdu::DeactivateDevice);
    round_trip(2, "0209", &Pdu::StreamListRequest);
    round_trip(2, "0210", &Pdu::StopStreams);
    round_trip(2, "020b 01", &Pdu::MediaTypeListRequest { stream_index: 1 });
    round_trip(
        2,
        "020d 01",
        &Pdu::CurrentMediaTypeRequest { stream_index: 1 },
    );
    round_trip(
        2,
        "0213 01 04000000",
        &Pdu::SampleError {
            stream_index: 1,
            code: ErrorCode::INVALID_REQUEST,
        },
    );
    round_trip(2, "0214", &Pdu::PropertyListRequest);
    round_trip(2, "0215", &Pdu::PropertyListResponse(vec![]));
    assert!(Pdu::PropertyListRequest.version_2_only());
    assert!(!Pdu::ActivateDevice.version_2_only());
}

#[test]
fn malformed_messages_are_errors_not_panics() {
    let bad: &[(&str, &str)] = &[
        ("", "empty"),
        ("02", "no id"),
        ("0303", "version 3"),
        ("0003", "version 0"),
        ("02ff", "unknown id"),
        ("020b", "missing stream index"),
        ("020b0000", "trailing octet"),
        ("0207aa", "trailing octet on a header-only message"),
        ("020a", "empty stream list"),
        ("020a0100010101ff", "stream list not a multiple of five"),
        ("020a 0100 01 02 01", "Selected is not 0 or 1"),
        ("020c", "empty media type list"),
        ("020c0102", "media type list not a multiple of 26"),
        ("020f", "empty start streams"),
        ("0202 0300", "short error code"),
        ("0215 01", "property list not a multiple of 19"),
        ("0217 01 6400", "short property value"),
        ("0206 5252", "channel name without its terminator"),
        ("0206 00", "empty channel name"),
        ("0206 c3a9 00", "non-ASCII channel name"),
    ];
    for (h, why) in bad {
        let r = Message::decode(&hex(h));
        assert!(r.is_err(), "{why}: {r:?}");
    }
    // 256 stream entries is one too many; 255 is accepted.
    let mut v = vec![2, 0x0a];
    for _ in 0..256 {
        v.extend_from_slice(&[1, 0, 1, 0, 1]);
    }
    assert!(Message::decode(&v).is_err());
    v.truncate(2 + 255 * 5);
    assert!(Message::decode(&v).is_ok());
    // An unpaired surrogate in the device name, and a name over the bound.
    let mut s = vec![2, 5, 0x00, 0xd8, 0, 0];
    s.extend(b"x\0");
    assert!(Message::decode(&s).is_err());
    let mut long = vec![2, 5];
    for _ in 0..513 {
        long.extend_from_slice(&[b'a', 0]);
    }
    long.extend_from_slice(&[0, 0]);
    long.extend(b"x\0");
    assert!(Message::decode(&long).is_err());
}

#[test]
fn encoding_refuses_what_the_layout_cannot_carry() {
    let enc = |version, pdu| Message { version, pdu }.encode();
    assert!(enc(0, Pdu::Success).is_err());
    assert!(enc(3, Pdu::Success).is_err());
    assert!(enc(2, Pdu::StreamListResponse(vec![])).is_err());
    assert!(enc(2, Pdu::MediaTypeListResponse(vec![])).is_err());
    assert!(enc(2, Pdu::StartStreams(vec![])).is_err());
    assert!(
        enc(
            2,
            Pdu::DeviceRemoved {
                channel_name: String::new()
            }
        )
        .is_err()
    );
    assert!(
        enc(
            2,
            Pdu::DeviceRemoved {
                channel_name: "a\0b".into()
            }
        )
        .is_err()
    );
    assert!(
        enc(
            2,
            Pdu::DeviceRemoved {
                channel_name: "é".into()
            }
        )
        .is_err()
    );
    assert!(
        enc(
            2,
            Pdu::DeviceRemoved {
                channel_name: "a".repeat(257)
            }
        )
        .is_err()
    );
    assert!(
        enc(
            2,
            Pdu::DeviceRemoved {
                channel_name: "a".repeat(256)
            }
        )
        .is_ok()
    );
    assert!(
        enc(
            2,
            Pdu::DeviceAdded {
                device_name: "a\0".into(),
                channel_name: "c".into()
            }
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------------------------
// The driver through a DvcManager
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Log {
    calls: Vec<String>,
    samples: Vec<SampleOutcome>,
    fail_activate: Option<ErrorCode>,
    fail_start: Option<ErrorCode>,
    prop: i32,
}

struct Mock(Rc<RefCell<Log>>);

impl CameraBackend for Mock {
    fn activate(&mut self) -> Result<(), ErrorCode> {
        let mut l = self.0.borrow_mut();
        l.calls.push("activate".into());
        l.fail_activate.map_or(Ok(()), Err)
    }
    fn deactivate(&mut self) {
        self.0.borrow_mut().calls.push("deactivate".into());
    }
    fn start(&mut self, streams: &[StartStreamInfo]) -> Result<(), ErrorCode> {
        let mut l = self.0.borrow_mut();
        l.calls.push(format!("start {}", streams.len()));
        l.fail_start.map_or(Ok(()), Err)
    }
    fn stop(&mut self) -> Result<(), ErrorCode> {
        self.0.borrow_mut().calls.push("stop".into());
        Ok(())
    }
    fn sample(&mut self, stream_index: u8) -> SampleOutcome {
        let mut l = self.0.borrow_mut();
        l.calls.push(format!("sample {stream_index}"));
        if l.samples.is_empty() {
            SampleOutcome::Pending
        } else {
            l.samples.remove(0)
        }
    }
    fn property(&mut self, _set: u8, _id: u8) -> Result<PropertyValue, ErrorCode> {
        Ok(PropertyValue {
            mode: PROPERTY_MODE_MANUAL,
            value: self.0.borrow().prop,
        })
    }
    fn set_property(&mut self, _set: u8, _id: u8, value: PropertyValue) -> Result<(), ErrorCode> {
        let mut l = self.0.borrow_mut();
        l.calls.push(format!("set {} {}", value.mode, value.value));
        l.prop = value.value;
        Ok(())
    }
}

fn device(channel: &str) -> CameraDevice {
    let stream = |sel| StreamInfo {
        description: StreamDescription {
            frame_source_types: 1,
            stream_category: 1,
            selected: sel,
            can_be_shared: true,
        },
        media_types: vec![mt(640, 480), mt(1920, 1080)],
        current: 0,
    };
    CameraDevice {
        name: "Mock Camera 1".into(),
        channel_name: channel.into(),
        streams: vec![stream(true), stream(false)],
        properties: vec![
            PropertyDescription {
                property_set: 2,
                property_id: 2,
                capabilities: PROPERTY_CAP_MANUAL | PROPERTY_CAP_AUTO,
                min_value: 0,
                max_value: 255,
                step: 1,
                default_value: 128,
            },
            PropertyDescription {
                property_set: 1,
                property_id: 2,
                capabilities: PROPERTY_CAP_MANUAL,
                min_value: 0,
                max_value: 250,
                step: 5,
                default_value: 0,
            },
        ],
    }
}

const ENUM: u32 = 1;
const DEV: u32 = 2;
const CH: &str = "RDCamera_Device_0";

struct Rig {
    manager: DvcManager,
    client: CameraClient,
    log: Rc<RefCell<Log>>,
}

fn data_of(pdu: &[u8]) -> Option<Vec<u8>> {
    match DvcPdu::decode(pdu, Sender::Client).unwrap() {
        DvcPdu::Data { data, .. } => Some(data),
        _ => None,
    }
}

impl Rig {
    fn new(max_version: u8) -> (Self, Vec<Vec<u8>>) {
        let client = CameraClient::new(max_version).unwrap();
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(ENUMERATOR_CHANNEL_NAME, client.enumerator_handler())
            .unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        let rsp = manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id: ENUM,
                    priority: 0,
                    name: ENUMERATOR_CHANNEL_NAME.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse { status: 0, .. }
        ));
        let initial = rsp[1..].iter().filter_map(|p| data_of(p)).collect();
        (
            Self {
                manager,
                client,
                log: Rc::new(RefCell::new(Log::default())),
            },
            initial,
        )
    }

    fn enum_send(&mut self, m: &Message) -> Vec<Message> {
        let pdu = DvcPdu::Data {
            channel_id: ENUM,
            data: m.encode().unwrap(),
        }
        .encode()
        .unwrap();
        self.manager
            .handle(&pdu)
            .unwrap()
            .iter()
            .filter_map(|p| data_of(p))
            .map(|d| Message::decode(&d).unwrap())
            .collect()
    }

    fn register_device(&mut self, channel: &str, channel_id: u32) {
        let h = self
            .client
            .add_device(device(channel), Box::new(Mock(Rc::clone(&self.log))))
            .unwrap();
        self.manager.register(channel.as_bytes(), h).unwrap();
        let rsp = self
            .manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id,
                    priority: 0,
                    name: channel.as_bytes().to_vec(),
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

    /// Negotiate version 2 and open the device channel with id `DEV`.
    fn ready() -> Self {
        let (mut r, initial) = Self::new(2);
        assert_eq!(initial, vec![hex("0203")]);
        // The device is added before the negotiation: its notification follows the response.
        let h = r
            .client
            .add_device(device(CH), Box::new(Mock(Rc::clone(&r.log))))
            .unwrap();
        r.manager.register(CH.as_bytes(), h).unwrap();
        let out = r.enum_send(&Message {
            version: 2,
            pdu: Pdu::SelectVersionResponse,
        });
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].version, 2);
        let rsp = r
            .manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id: DEV,
                    priority: 0,
                    name: CH.as_bytes().to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse { status: 0, .. }
        ));
        r
    }

    fn ask(&mut self, version: u8, pdu: Pdu) -> Option<Pdu> {
        self.ask_raw(&Message { version, pdu }.encode().unwrap())
    }

    fn ask_raw(&mut self, raw: &[u8]) -> Option<Pdu> {
        let pdu = DvcPdu::Data {
            channel_id: DEV,
            data: raw.to_vec(),
        }
        .encode()
        .unwrap();
        let out: Vec<Vec<u8>> = self
            .manager
            .handle(&pdu)
            .unwrap()
            .iter()
            .filter_map(|p| data_of(p))
            .collect();
        assert!(out.len() <= 1);
        out.first().map(|d| Message::decode(d).unwrap().pdu)
    }
}

#[allow(clippy::unnecessary_wraps)]
fn error(code: ErrorCode) -> Option<Pdu> {
    Some(Pdu::ErrorResponse { code })
}

fn start_1080(stream: u8) -> Pdu {
    Pdu::StartStreams(vec![StartStreamInfo {
        stream_index: stream,
        media_type: mt(1920, 1080),
    }])
}

#[test]
fn version_negotiation_and_device_announcement() {
    let (mut r, initial) = Rig::new(2);
    // 3.2.5.1: the Select Version Request carries the highest version, 4.1.1.
    assert_eq!(initial, vec![hex("0203")]);
    assert_eq!(r.client.version(), None);
    let h = r
        .client
        .add_device(device(CH), Box::new(Mock(Rc::clone(&r.log))))
        .unwrap();
    r.manager.register(CH.as_bytes(), h).unwrap();
    // Nothing is announced before the negotiation.
    assert_eq!(r.client.take_enumerator_outgoing().len(), 0);
    let out = r.enum_send(&Message {
        version: 2,
        pdu: Pdu::SelectVersionResponse,
    });
    assert_eq!(
        out,
        vec![Message {
            version: 2,
            pdu: Pdu::DeviceAdded {
                device_name: "Mock Camera 1".into(),
                channel_name: CH.into()
            }
        }]
    );
    assert_eq!(r.client.version(), Some(2));
    assert_eq!(r.client.enumerator_channel_id(), Some(ENUM));
    assert!(r.client.take_events().contains(&Event::VersionSelected(2)));
    // A repeated response is ignored; a message of another type is discarded without an answer.
    assert_eq!(
        r.enum_send(&Message {
            version: 2,
            pdu: Pdu::SelectVersionResponse
        })
        .len(),
        0
    );
    assert_eq!(
        r.enum_send(&Message {
            version: 2,
            pdu: Pdu::Success
        })
        .len(),
        0
    );
}

#[test]
fn a_lower_version_is_accepted_and_used_for_every_message() {
    let (mut r, _) = Rig::new(2);
    let h = r
        .client
        .add_device(device(CH), Box::new(Mock(Rc::clone(&r.log))))
        .unwrap();
    r.manager.register(CH.as_bytes(), h).unwrap();
    let out = r.enum_send(&Message {
        version: 1,
        pdu: Pdu::SelectVersionResponse,
    });
    assert_eq!(out[0].version, 1);
    r.manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: DEV,
                priority: 0,
                name: CH.as_bytes().to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert_eq!(r.ask(1, Pdu::ActivateDevice), Some(Pdu::Success));
    // The reply carries version 1 in its header.
    let pdu = DvcPdu::Data {
        channel_id: DEV,
        data: Message {
            version: 1,
            pdu: Pdu::StreamListRequest,
        }
        .encode()
        .unwrap(),
    }
    .encode()
    .unwrap();
    let raw = data_of(&r.manager.handle(&pdu).unwrap()[0]).unwrap();
    assert_eq!(raw[0], 1);
    // Version 2 messages and the property messages are not part of version 1.
    assert_eq!(
        r.ask(2, Pdu::StreamListRequest),
        error(ErrorCode::INVALID_MESSAGE)
    );
    assert_eq!(
        r.ask(1, Pdu::PropertyListRequest),
        error(ErrorCode::INVALID_MESSAGE)
    );
}

#[test]
fn a_version_above_the_clients_ends_the_negotiation() {
    let (mut r, _) = Rig::new(1);
    let out = r.enum_send(&Message {
        version: 2,
        pdu: Pdu::SelectVersionResponse,
    });
    assert_eq!(out.len(), 0);
    assert!(r.client.is_failed());
    assert!(r.client.take_events().contains(&Event::VersionRefused));
    assert_eq!(r.client.version(), None);
}

#[test]
fn an_unannounced_device_cannot_be_opened_before_the_negotiation() {
    let (mut r, _) = Rig::new(2);
    let h = r
        .client
        .add_device(device(CH), Box::new(Mock(Rc::clone(&r.log))))
        .unwrap();
    r.manager.register(CH.as_bytes(), h).unwrap();
    let rsp = r
        .manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: DEV,
                priority: 0,
                name: CH.as_bytes().to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert!(
        matches!(DvcPdu::decode(&rsp[0], Sender::Client).unwrap(), DvcPdu::CreateResponse { status, .. } if status != 0)
    );
}

#[test]
fn devices_added_and_removed_later_are_queued_for_the_enumerator() {
    let mut r = Rig::ready();
    r.register_device("RDCamera_Device_1", 3);
    let q = r.client.take_enumerator_outgoing();
    assert_eq!(q.len(), 1);
    assert_eq!(
        Message::decode(&q[0]).unwrap().pdu,
        Pdu::DeviceAdded {
            device_name: "Mock Camera 1".into(),
            channel_name: "RDCamera_Device_1".into()
        }
    );
    // The manager can send it on the enumerator channel.
    assert!(
        r.manager
            .send(r.client.enumerator_channel_id().unwrap(), &q[0])
            .is_ok()
    );
    assert_eq!(r.client.device_channel_id("RDCamera_Device_1"), Some(3));
    r.client.remove_device("RDCamera_Device_1").unwrap();
    let q = r.client.take_enumerator_outgoing();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0], [&[2u8, 6][..], b"RDCamera_Device_1\0"].concat());
    assert_eq!(
        r.client.remove_device("RDCamera_Device_1"),
        Err(Error::Invalid("unknown device"))
    );
    // A message on the removed device's channel gets no answer.
    let pdu = DvcPdu::Data {
        channel_id: 3,
        data: hex("0207"),
    }
    .encode()
    .unwrap();
    assert_eq!(r.manager.handle(&pdu).unwrap().len(), 0);
}

#[test]
fn the_state_machine_follows_3_1_1() {
    let mut r = Rig::ready();
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Deactivated));
    // Deactivated: everything but Activate fails with NotInitialized; a sample request with a Sample Error.
    for pdu in [
        Pdu::StreamListRequest,
        Pdu::MediaTypeListRequest { stream_index: 0 },
        Pdu::CurrentMediaTypeRequest { stream_index: 0 },
        start_1080(0),
        Pdu::StopStreams,
        Pdu::DeactivateDevice,
        Pdu::PropertyListRequest,
    ] {
        assert_eq!(
            r.ask(2, pdu.clone()),
            error(ErrorCode::NOT_INITIALIZED),
            "{pdu:?}"
        );
    }
    assert_eq!(
        r.ask(2, Pdu::SampleRequest { stream_index: 0 }),
        Some(Pdu::SampleError {
            stream_index: 0,
            code: ErrorCode::NOT_INITIALIZED
        })
    );
    assert_eq!(r.ask(2, Pdu::ActivateDevice), Some(Pdu::Success));
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Activated));
    // Activated: no sample requests.
    assert_eq!(
        r.ask(2, Pdu::SampleRequest { stream_index: 0 }),
        Some(Pdu::SampleError {
            stream_index: 0,
            code: ErrorCode::INVALID_REQUEST
        })
    );
    assert_eq!(r.ask(2, start_1080(0)), Some(Pdu::Success));
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Streaming));
    assert_eq!(
        r.ask(2, start_1080(1)),
        error(ErrorCode::INVALID_REQUEST),
        "second start while streaming"
    );
    assert_eq!(r.ask(2, Pdu::StopStreams), Some(Pdu::Success));
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Activated));
    assert_eq!(r.ask(2, Pdu::DeactivateDevice), Some(Pdu::Success));
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Deactivated));
    assert_eq!(
        r.log.borrow().calls,
        ["activate", "start 1", "stop", "deactivate"]
    );
    let ev = r.client.take_events();
    for e in [
        Event::Activated(CH.into()),
        Event::StreamsStarted(CH.into()),
        Event::StreamsStopped(CH.into()),
        Event::Deactivated(CH.into()),
    ] {
        assert!(ev.contains(&e), "{e:?}");
    }
}

#[test]
fn activations_are_counted_and_deactivate_while_streaming_stops_first() {
    let mut r = Rig::ready();
    assert_eq!(r.ask(2, Pdu::ActivateDevice), Some(Pdu::Success));
    assert_eq!(r.ask(2, Pdu::ActivateDevice), Some(Pdu::Success));
    assert_eq!(r.ask(2, start_1080(0)), Some(Pdu::Success));
    assert_eq!(r.ask(2, Pdu::DeactivateDevice), Some(Pdu::Success));
    assert_eq!(
        r.client.device_state(CH),
        Some(DeviceState::Streaming),
        "one activation remains"
    );
    assert_eq!(r.ask(2, Pdu::DeactivateDevice), Some(Pdu::Success));
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Deactivated));
    assert_eq!(
        r.log.borrow().calls,
        ["activate", "start 1", "stop", "deactivate"]
    );
}

#[test]
fn enumeration_requests_are_answered_from_the_description() {
    let mut r = Rig::ready();
    r.ask(2, Pdu::ActivateDevice);
    let Some(Pdu::StreamListResponse(s)) = r.ask(2, Pdu::StreamListRequest) else {
        panic!()
    };
    assert_eq!(s.len(), 2);
    assert!(s[0].selected && !s[1].selected);
    assert_eq!(
        r.ask(2, Pdu::MediaTypeListRequest { stream_index: 1 }),
        Some(Pdu::MediaTypeListResponse(vec![
            mt(640, 480),
            mt(1920, 1080)
        ]))
    );
    assert_eq!(
        r.ask(2, Pdu::MediaTypeListRequest { stream_index: 2 }),
        error(ErrorCode::INVALID_STREAM_NUMBER)
    );
    assert_eq!(
        r.ask(2, Pdu::CurrentMediaTypeRequest { stream_index: 9 }),
        error(ErrorCode::INVALID_STREAM_NUMBER)
    );
    assert_eq!(
        r.ask(2, Pdu::CurrentMediaTypeRequest { stream_index: 0 }),
        Some(Pdu::CurrentMediaTypeResponse(mt(640, 480)))
    );
    // Starting a format makes it the current one.
    r.ask(2, start_1080(0));
    assert_eq!(
        r.ask(2, Pdu::CurrentMediaTypeRequest { stream_index: 0 }),
        Some(Pdu::CurrentMediaTypeResponse(mt(1920, 1080)))
    );
}

#[test]
fn start_streams_checks_index_format_and_duplicates_before_the_backend() {
    let mut r = Rig::ready();
    r.ask(2, Pdu::ActivateDevice);
    assert_eq!(
        r.ask(2, start_1080(5)),
        error(ErrorCode::INVALID_STREAM_NUMBER)
    );
    let odd = Pdu::StartStreams(vec![StartStreamInfo {
        stream_index: 0,
        media_type: mt(123, 45),
    }]);
    assert_eq!(r.ask(2, odd), error(ErrorCode::INVALID_MEDIA_TYPE));
    let mut other_format = mt(1920, 1080);
    other_format.format = Format(0x7f);
    let unlisted = Pdu::StartStreams(vec![StartStreamInfo {
        stream_index: 0,
        media_type: other_format,
    }]);
    assert_eq!(r.ask(2, unlisted), error(ErrorCode::INVALID_MEDIA_TYPE));
    let dup = Pdu::StartStreams(vec![
        StartStreamInfo {
            stream_index: 0,
            media_type: mt(1920, 1080),
        },
        StartStreamInfo {
            stream_index: 0,
            media_type: mt(640, 480),
        },
    ]);
    assert_eq!(r.ask(2, dup), error(ErrorCode::INVALID_REQUEST));
    assert_eq!(
        r.log.borrow().calls,
        ["activate"],
        "the backend saw none of them"
    );
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Activated));
    // A backend refusal is an Error Response and the device stays Activated.
    r.log.borrow_mut().fail_start = Some(ErrorCode::OUT_OF_MEMORY);
    assert_eq!(r.ask(2, start_1080(0)), error(ErrorCode::OUT_OF_MEMORY));
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Activated));
    // Two streams at once.
    r.log.borrow_mut().fail_start = None;
    let both = Pdu::StartStreams(vec![
        StartStreamInfo {
            stream_index: 0,
            media_type: mt(1920, 1080),
        },
        StartStreamInfo {
            stream_index: 1,
            media_type: mt(640, 480),
        },
    ]);
    assert_eq!(r.ask(2, both), Some(Pdu::Success));
    assert!(r.log.borrow().calls.contains(&"start 2".to_string()));
}

#[test]
fn a_failed_activation_leaves_the_device_deactivated() {
    let mut r = Rig::ready();
    r.log.borrow_mut().fail_activate = Some(ErrorCode::UNEXPECTED_ERROR);
    assert_eq!(
        r.ask(2, Pdu::ActivateDevice),
        error(ErrorCode::UNEXPECTED_ERROR)
    );
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Deactivated));
    r.log.borrow_mut().fail_activate = None;
    assert_eq!(r.ask(2, Pdu::ActivateDevice), Some(Pdu::Success));
}

#[test]
fn samples_ready_pending_and_failed() {
    let mut r = Rig::ready();
    r.ask(2, Pdu::ActivateDevice);
    r.ask(2, start_1080(0));
    r.log.borrow_mut().samples = vec![
        SampleOutcome::Ready(vec![1, 2, 3]),
        SampleOutcome::Failed(ErrorCode::UNEXPECTED_ERROR),
    ];
    assert_eq!(
        r.ask(2, Pdu::SampleRequest { stream_index: 0 }),
        Some(Pdu::SampleResponse {
            stream_index: 0,
            sample: vec![1, 2, 3]
        })
    );
    assert_eq!(
        r.ask(2, Pdu::SampleRequest { stream_index: 0 }),
        Some(Pdu::SampleError {
            stream_index: 0,
            code: ErrorCode::UNEXPECTED_ERROR
        })
    );
    // A stream that exists but was not started, and one that does not exist.
    assert_eq!(
        r.ask(2, Pdu::SampleRequest { stream_index: 1 }),
        Some(Pdu::SampleError {
            stream_index: 1,
            code: ErrorCode::INVALID_REQUEST
        })
    );
    assert_eq!(
        r.ask(2, Pdu::SampleRequest { stream_index: 7 }),
        Some(Pdu::SampleError {
            stream_index: 7,
            code: ErrorCode::INVALID_STREAM_NUMBER
        })
    );
    // Nothing ready: the request is held, and the sample pushed later is queued for the channel.
    assert_eq!(r.ask(2, Pdu::SampleRequest { stream_index: 0 }), None);
    assert_eq!(
        r.client.push_sample(CH, 1, vec![9]),
        Ok(false),
        "no request for stream 1"
    );
    assert_eq!(r.client.push_sample(CH, 0, vec![9, 9]), Ok(true));
    assert_eq!(
        r.client.push_sample(CH, 0, vec![9, 9]),
        Ok(false),
        "the request was used up"
    );
    let q = r.client.take_outgoing(CH);
    assert_eq!(q.len(), 1);
    assert_eq!(
        Message::decode(&q[0]).unwrap().pdu,
        Pdu::SampleResponse {
            stream_index: 0,
            sample: vec![9, 9]
        }
    );
    assert!(r.manager.send(DEV, &q[0]).is_ok());
    // A held request can be failed, and Stop drops the rest.
    assert_eq!(r.ask(2, Pdu::SampleRequest { stream_index: 0 }), None);
    assert_eq!(
        r.client.fail_sample(CH, 0, ErrorCode::UNEXPECTED_ERROR),
        Ok(true)
    );
    assert_eq!(
        Message::decode(&r.client.take_outgoing(CH)[0]).unwrap().pdu,
        Pdu::SampleError {
            stream_index: 0,
            code: ErrorCode::UNEXPECTED_ERROR
        }
    );
    assert_eq!(r.ask(2, Pdu::SampleRequest { stream_index: 0 }), None);
    r.ask(2, Pdu::StopStreams);
    assert_eq!(r.client.push_sample(CH, 0, vec![1]), Ok(false));
    assert_eq!(r.client.take_outgoing(CH).len(), 0);
    assert_eq!(
        r.client.push_sample("nope", 0, vec![]),
        Err(Error::Invalid("unknown device"))
    );
}

#[test]
fn sample_and_queue_bounds() {
    let limits = CameraLimits {
        max_pending_samples: 2,
        max_sample: 4,
        ..CameraLimits::default()
    };
    let client = CameraClient::with_limits(2, limits).unwrap();
    let log = Rc::new(RefCell::new(Log::default()));
    let mut manager = DvcManager::new(DvcLimits::default());
    manager
        .register(ENUMERATOR_CHANNEL_NAME, client.enumerator_handler())
        .unwrap();
    manager
        .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
        .unwrap();
    manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: ENUM,
                priority: 0,
                name: ENUMERATOR_CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let h = client
        .add_device(device(CH), Box::new(Mock(Rc::clone(&log))))
        .unwrap();
    manager.register(CH.as_bytes(), h).unwrap();
    manager
        .handle(
            &DvcPdu::Data {
                channel_id: ENUM,
                data: hex("0204"),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: DEV,
                priority: 0,
                name: CH.as_bytes().to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let mut ask = |p: Pdu| -> Option<Pdu> {
        let raw = Message { version: 2, pdu: p }.encode().unwrap();
        let out = manager
            .handle(
                &DvcPdu::Data {
                    channel_id: DEV,
                    data: raw,
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        out.first()
            .and_then(|d| data_of(d))
            .map(|d| Message::decode(&d).unwrap().pdu)
    };
    ask(Pdu::ActivateDevice);
    ask(start_1080(0));
    assert_eq!(ask(Pdu::SampleRequest { stream_index: 0 }), None);
    assert_eq!(ask(Pdu::SampleRequest { stream_index: 0 }), None);
    assert_eq!(
        ask(Pdu::SampleRequest { stream_index: 0 }),
        Some(Pdu::SampleError {
            stream_index: 0,
            code: ErrorCode::INVALID_REQUEST
        }),
        "a third request over the bound"
    );
    assert_eq!(
        client.push_sample(CH, 0, vec![0; 5]),
        Err(Error::TooLong("sample"))
    );
    assert_eq!(client.push_sample(CH, 0, vec![0; 4]), Ok(true));
    // A sample the backend returns over the bound is an error, not a message.
    log.borrow_mut().samples = vec![SampleOutcome::Ready(vec![0; 5])];
    assert_eq!(
        ask(Pdu::SampleRequest { stream_index: 0 }),
        Some(Pdu::SampleError {
            stream_index: 0,
            code: ErrorCode::OUT_OF_MEMORY
        })
    );
}

#[test]
fn the_outgoing_queue_is_bounded() {
    let limits = CameraLimits {
        max_pending_samples: 2,
        max_outgoing: 1,
        ..CameraLimits::default()
    };
    let client = CameraClient::with_limits(2, limits).unwrap();
    let log = Rc::new(RefCell::new(Log::default()));
    let mut manager = DvcManager::new(DvcLimits::default());
    manager
        .register(ENUMERATOR_CHANNEL_NAME, client.enumerator_handler())
        .unwrap();
    manager
        .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
        .unwrap();
    manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: ENUM,
                priority: 0,
                name: ENUMERATOR_CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let h = client
        .add_device(device(CH), Box::new(Mock(Rc::clone(&log))))
        .unwrap();
    manager.register(CH.as_bytes(), h).unwrap();
    manager
        .handle(
            &DvcPdu::Data {
                channel_id: ENUM,
                data: hex("0204"),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: DEV,
                priority: 0,
                name: CH.as_bytes().to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let mut ask = |p: Pdu| -> Option<Pdu> {
        let raw = Message { version: 2, pdu: p }.encode().unwrap();
        let out = manager
            .handle(
                &DvcPdu::Data {
                    channel_id: DEV,
                    data: raw,
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        out.first()
            .and_then(|d| data_of(d))
            .map(|d| Message::decode(&d).unwrap().pdu)
    };
    ask(Pdu::ActivateDevice);
    ask(start_1080(0));
    assert_eq!(ask(Pdu::SampleRequest { stream_index: 0 }), None);
    assert_eq!(ask(Pdu::SampleRequest { stream_index: 0 }), None);
    // Mutation audit (camera.rs 1712): with one message queued for the channel the next sample is held back and
    // its request stays held; once the queue is drained it goes out.
    assert_eq!(client.push_sample(CH, 0, vec![1]), Ok(true));
    assert_eq!(client.push_sample(CH, 0, vec![2]), Ok(false), "queue full");
    assert_eq!(client.take_outgoing(CH).len(), 1);
    assert_eq!(client.push_sample(CH, 0, vec![2]), Ok(true));
    assert_eq!(client.take_outgoing(CH).len(), 1);
}

#[test]
fn a_second_enumeration_channel_is_refused() {
    // Mutation audit (camera.rs 1091): the enumerator accepts one channel at a time.
    let (mut r, _) = Rig::new(2);
    let rsp = r
        .manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: ENUM + 1,
                priority: 0,
                name: ENUMERATOR_CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert!(matches!(
        DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse { status, .. } if status != 0
    ));
}

#[test]
fn properties_are_version_2_and_checked_against_the_description() {
    let mut r = Rig::ready();
    r.ask(2, Pdu::ActivateDevice);
    let Some(Pdu::PropertyListResponse(l)) = r.ask(2, Pdu::PropertyListRequest) else {
        panic!()
    };
    assert_eq!(l.len(), 2);
    let get = |set, id| Pdu::PropertyValueRequest {
        property_set: set,
        property_id: id,
    };
    r.log.borrow_mut().prop = 100;
    assert_eq!(
        r.ask(2, get(PROPERTY_SET_VIDEO_PROC_AMP, 2)),
        Some(Pdu::PropertyValueResponse(PropertyValue {
            mode: PROPERTY_MODE_MANUAL,
            value: 100
        }))
    );
    assert_eq!(
        r.ask(2, get(2, 3)),
        error(ErrorCode::ITEM_NOT_FOUND),
        "set listed, id not"
    );
    assert_eq!(r.ask(2, get(9, 1)), error(ErrorCode::SET_NOT_FOUND));
    let set = |set, id, mode, value| Pdu::SetPropertyValue {
        property_set: set,
        property_id: id,
        value: PropertyValue { mode, value },
    };
    assert_eq!(
        r.ask(2, set(2, 2, PROPERTY_MODE_MANUAL, 64)),
        Some(Pdu::Success)
    );
    assert_eq!(
        r.ask(2, set(2, 2, PROPERTY_MODE_MANUAL, 256)),
        error(ErrorCode::INVALID_REQUEST),
        "above MaxValue"
    );
    assert_eq!(
        r.ask(2, set(2, 2, PROPERTY_MODE_MANUAL, -1)),
        error(ErrorCode::INVALID_REQUEST),
        "below MinValue"
    );
    assert_eq!(
        r.ask(2, set(2, 2, PROPERTY_MODE_AUTO, 12345)),
        Some(Pdu::Success),
        "Value is ignored in Auto"
    );
    assert_eq!(
        r.ask(2, set(1, 2, PROPERTY_MODE_AUTO, 0)),
        error(ErrorCode::OPERATION_NOT_SUPPORTED),
        "no Auto capability"
    );
    assert_eq!(
        r.ask(2, set(2, 2, 7, 0)),
        error(ErrorCode::INVALID_REQUEST),
        "unknown mode"
    );
    assert_eq!(
        r.ask(2, set(2, 9, PROPERTY_MODE_MANUAL, 0)),
        error(ErrorCode::ITEM_NOT_FOUND)
    );
    assert!(r.log.borrow().calls.contains(&"set 1 64".to_string()));
}

#[test]
fn malformed_and_misdirected_device_messages_get_invalid_message() {
    let mut r = Rig::ready();
    r.ask(2, Pdu::ActivateDevice);
    for raw in [
        hex(""),
        hex("02"),
        hex("0207aa"),  // trailing octet
        hex("03 07"),   // version 3
        hex("02 ff"),   // unknown id
        hex("020b"),    // truncated
        hex("020c 01"), // truncated media type list
    ] {
        assert_eq!(
            r.ask_raw(&raw),
            error(ErrorCode::INVALID_MESSAGE),
            "{raw:02x?}"
        );
    }
    // A response id sent by the server, and a header version other than the negotiated one.
    assert_eq!(r.ask(2, Pdu::Success), error(ErrorCode::INVALID_MESSAGE));
    assert_eq!(
        r.ask(
            2,
            Pdu::SampleResponse {
                stream_index: 0,
                sample: vec![]
            }
        ),
        error(ErrorCode::INVALID_MESSAGE)
    );
    assert_eq!(
        r.ask(1, Pdu::ActivateDevice),
        error(ErrorCode::INVALID_MESSAGE)
    );
    assert!(
        r.client
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Rejected(_, ErrorCode::INVALID_MESSAGE)))
    );
    // The device is unharmed.
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Activated));
}

#[test]
fn a_closed_device_channel_stops_and_deactivates_the_backend() {
    let mut r = Rig::ready();
    r.ask(2, Pdu::ActivateDevice);
    r.ask(2, start_1080(0));
    let close = DvcPdu::Close { channel_id: DEV }.encode().unwrap();
    r.manager.handle(&close).unwrap();
    assert_eq!(r.client.device_state(CH), Some(DeviceState::Deactivated));
    assert_eq!(
        r.log.borrow().calls,
        ["activate", "start 1", "stop", "deactivate"]
    );
    assert_eq!(r.client.device_channel_id(CH), None);
    assert!(
        r.client
            .take_events()
            .contains(&Event::DeviceChannelClosed(CH.into()))
    );
}

#[test]
fn removing_a_streaming_device_stops_its_backend() {
    let mut r = Rig::ready();
    r.ask(2, Pdu::ActivateDevice);
    r.ask(2, start_1080(0));
    r.client.remove_device(CH).unwrap();
    assert_eq!(
        r.log.borrow().calls,
        ["activate", "start 1", "stop", "deactivate"]
    );
}

#[test]
fn add_device_validates_the_description() {
    let client = CameraClient::with_limits(
        2,
        CameraLimits {
            max_devices: 2,
            ..CameraLimits::default()
        },
    )
    .unwrap();
    let add = |d: CameraDevice| client.add_device(d, Box::new(Mock(Rc::default()))).err();
    let mut d = device("a");
    d.streams.clear();
    assert_eq!(add(d), Some(Error::Invalid("stream count")));
    let mut d = device("a");
    d.streams[0].media_types.clear();
    assert_eq!(add(d), Some(Error::Invalid("media types")));
    let mut d = device("a");
    d.streams[0].current = 2;
    assert_eq!(add(d), Some(Error::Invalid("media types")));
    let mut d = device("a");
    d.streams = vec![d.streams[0].clone(); 17];
    assert_eq!(add(d), Some(Error::Invalid("stream count")));
    let mut d = device("a");
    d.properties[0].property_id = 6;
    assert_eq!(add(d), Some(Error::Invalid("properties")));
    let mut d = device("a");
    d.properties[0].min_value = 300;
    assert_eq!(add(d), Some(Error::Invalid("properties")));
    let mut d = device("a");
    d.properties[0].capabilities = 0;
    assert_eq!(add(d), Some(Error::Invalid("properties")));
    assert_eq!(add(device("")), Some(Error::Invalid("channel name")));
    assert_eq!(add(device("é")), Some(Error::Invalid("channel name")));
    let mut d = device("a");
    d.name = "x\0".into();
    assert_eq!(add(d), Some(Error::Invalid("device name")));
    assert_eq!(add(device("a")), None);
    assert_eq!(
        add(device("a")),
        Some(Error::Invalid("duplicate channel name"))
    );
    assert_eq!(add(device("b")), None);
    assert_eq!(add(device("c")), Some(Error::TooLong("device count")));
    assert_eq!(CameraClient::new(0).err(), Some(Error::Invalid("version")));
    assert_eq!(CameraClient::new(3).err(), Some(Error::Invalid("version")));
}

#[test]
fn enumerator_channel_close_reannounces_on_reopen() {
    let mut r = Rig::ready();
    r.manager
        .handle(&DvcPdu::Close { channel_id: ENUM }.encode().unwrap())
        .unwrap();
    assert_eq!(r.client.version(), None);
    let rsp = r
        .manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: 7,
                priority: 0,
                name: ENUMERATOR_CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert_eq!(data_of(&rsp[1]).unwrap(), hex("0203"));
    let pdu = DvcPdu::Data {
        channel_id: 7,
        data: hex("0204"),
    }
    .encode()
    .unwrap();
    let out = r.manager.handle(&pdu).unwrap();
    assert_eq!(out.len(), 1);
}

#[test]
fn a_camera_client_is_read_back_from_a_registered_handler() {
    struct Plain;
    impl rdpkit::dvc_manager::DvcHandler for Plain {
        fn open(&mut self, _: u32, _: u8) -> bool {
            true
        }
        fn message(&mut self, _: u32, _: &[u8]) -> Vec<Vec<u8>> {
            Vec::new()
        }
        fn closed(&mut self, _: u32) {}
    }
    let (mut r, _initial) = Rig::new(2);
    let h = r
        .client
        .add_device(device(CH), Box::new(Mock(Rc::clone(&r.log))))
        .unwrap();
    r.manager.register(CH.as_bytes(), h).unwrap();
    r.manager.register(b"plain", Box::new(Plain)).unwrap();
    for name in [CH.as_bytes(), ENUMERATOR_CHANNEL_NAME] {
        let back = CameraClient::from_handler(r.manager.handler(name).unwrap()).unwrap();
        // It shares the driver: the device added through the original is visible.
        assert!(back.device_state(CH).is_some());
    }
    assert!(CameraClient::from_handler(r.manager.handler(b"plain").unwrap()).is_none());
    // And it is the same driver both ways: removing through the clone shows in the original.
    let back = CameraClient::from_handler(r.manager.handler(CH.as_bytes()).unwrap()).unwrap();
    back.remove_device(CH).unwrap();
    assert!(r.client.device_state(CH).is_none());
}

// ---- rows kept open ----

#[test]
#[ignore = "not implemented: no live-peer capture of the camera channels; every vector is a specification dump or derived"]
fn live_server_exchange() {}

#[test]
fn a_started_stream_is_listed_as_selected() {
    // Mutation audit (camera.rs 1416): Start Streams marks the stream selected in the description the Stream
    // List Response reports.
    let mut r = Rig::ready();
    r.ask(2, Pdu::ActivateDevice);
    let before = r.ask(2, Pdu::StreamListRequest);
    let Some(Pdu::StreamListResponse(l)) = before else {
        panic!()
    };
    assert!(!l[1].selected);
    assert_eq!(r.ask(2, start_1080(1)), Some(Pdu::Success));
    let Some(Pdu::StreamListResponse(l)) = r.ask(2, Pdu::StreamListRequest) else {
        panic!()
    };
    assert!(l[1].selected);
}
