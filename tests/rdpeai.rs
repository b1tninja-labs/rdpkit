//! Rows `rdp.rdpeai.*`: MS-RDPEAI. The PDU vectors are the annotated dumps of 4.1 to 4.3; the
//! driver is exercised through a real `DvcManager`. Where the specification says "SHOULD" or
//! nothing (the codes of refusals, what an unexpected PDU does), the behaviour is a CHOSEN
//! reading, marked in `docs/notes/rdpeai.md`.

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::rdpeai::{
    AudioInputBackend, AudioInputClient, AudioInputLimits, CHANNEL_NAME, E_FAIL, E_INVALIDARG,
    Event, Formats, KSDATAFORMAT_SUBTYPE_PCM, MAX_DATA, MAX_FORMATS, Open, OpenRequest, Pdu, S_OK,
    Samples, WAVE_FORMAT_EXTENSIBLE, WaveFormatExtensible,
};
use rdpkit::rdpsnd::AudioFormat;

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// The Sound Formats PDU of 4.1.3: 21 formats, `cbSizeFormatsPacket` 0x80000000.
const SERVER_FORMATS: &str = "
02 15 00 00 00 00 00 00 80 01 00 02 00 44 ac 00
00 10 b1 02 00 04 00 10 00 00 00 02 00 02 00 44
ac 00 00 47 ad 00 00 00 08 04 00 20 00 f4 07 07
00 00 01 00 00 00 02 00 ff 00 00 00 00 c0 00 40
00 f0 00 00 00 cc 01 30 ff 88 01 18 ff 11 00 02
00 44 ac 00 00 db ac 00 00 00 08 04 00 02 00 f9
07 02 00 02 00 22 56 00 00 27 57 00 00 00 04 04
00 20 00 f4 03 07 00 00 01 00 00 00 02 00 ff 00
00 00 00 c0 00 40 00 f0 00 00 00 cc 01 30 ff 88
01 18 ff 11 00 02 00 22 56 00 00 b9 56 00 00 00
04 04 00 02 00 f9 03 02 00 01 00 44 ac 00 00 a3
56 00 00 00 04 04 00 20 00 f4 07 07 00 00 01 00
00 00 02 00 ff 00 00 00 00 c0 00 40 00 f0 00 00
00 cc 01 30 ff 88 01 18 ff 11 00 01 00 44 ac 00
00 6d 56 00 00 00 04 04 00 02 00 f9 07 02 00 02
00 11 2b 00 00 19 2c 00 00 00 02 04 00 20 00 f4
01 07 00 00 01 00 00 00 02 00 ff 00 00 00 00 c0
00 40 00 f0 00 00 00 cc 01 30 ff 88 01 18 ff 11
00 02 00 11 2b 00 00 a9 2b 00 00 00 02 04 00 02
00 f9 01 02 00 01 00 22 56 00 00 93 2b 00 00 00
02 04 00 20 00 f4 03 07 00 00 01 00 00 00 02 00
ff 00 00 00 00 c0 00 40 00 f0 00 00 00 cc 01 30
ff 88 01 18 ff 11 00 01 00 22 56 00 00 5c 2b 00
00 00 02 04 00 02 00 f9 03 31 00 01 00 44 ac 00
00 fd 22 00 00 41 00 00 00 02 00 40 01 02 00 02
00 40 1f 00 00 00 20 00 00 00 02 04 00 20 00 f4
01 07 00 00 01 00 00 00 02 00 ff 00 00 00 00 c0
00 40 00 f0 00 00 00 cc 01 30 ff 88 01 18 ff 11
00 02 00 40 1f 00 00 ae 1f 00 00 00 02 04 00 02
00 f9 01 02 00 01 00 11 2b 00 00 0c 16 00 00 00
01 04 00 20 00 f4 01 07 00 00 01 00 00 00 02 00
ff 00 00 00 00 c0 00 40 00 f0 00 00 00 cc 01 30
ff 88 01 18 ff 11 00 01 00 11 2b 00 00 d4 15 00
00 00 01 04 00 02 00 f9 01 31 00 01 00 22 56 00
00 7e 11 00 00 41 00 00 00 02 00 40 01 02 00 01
00 40 1f 00 00 00 10 00 00 00 01 04 00 20 00 f4
01 07 00 00 01 00 00 00 02 00 ff 00 00 00 00 c0
00 40 00 f0 00 00 00 cc 01 30 ff 88 01 18 ff 11
00 01 00 40 1f 00 00 d7 0f 00 00 00 01 04 00 02
00 f9 01 31 00 01 00 11 2b 00 00 bf 08 00 00 41
00 00 00 02 00 40 01 31 00 01 00 40 1f 00 00 59
06 00 00 41 00 00 00 02 00 40 01";

/// The Open PDU of 4.1.6.
const OPEN: &str = "03 9d 08 00 00 0b 00 00 00 fe ff 02 00 44 ac 00
00 10 b1 02 00 04 00 10 00 16 00 10 00 03 00 00
00 01 00 00 00 00 00 10 00 80 00 00 aa 00 38 9b
71";

fn pcm(channels: u16, rate: u32) -> AudioFormat {
    AudioFormat::pcm(channels, rate, 16).unwrap()
}

fn open_pdu() -> Open {
    match Pdu::decode(&hex(OPEN)).unwrap() {
        Pdu::Open(o) => o,
        other => panic!("not an Open PDU: {other:?}"),
    }
}

fn server_formats() -> Formats {
    match Pdu::decode(&hex(SERVER_FORMATS)).unwrap() {
        Pdu::Formats(f) => f,
        other => panic!("not a Sound Formats PDU: {other:?}"),
    }
}

#[test]
fn spec_dumps_decode_and_encode_to_the_same_octets() {
    // 4.1.1, 4.1.2: Version 1.
    let raw = hex("01 01 00 00 00");
    let version = Pdu::decode(&raw).unwrap();
    assert_eq!(version, Pdu::Version(1));
    assert_eq!(version.encode().unwrap(), raw);
    // 4.1.4, 4.2.1: Incoming Data.
    assert_eq!(Pdu::decode(&hex("05")).unwrap(), Pdu::DataIncoming);
    assert_eq!(Pdu::DataIncoming.encode().unwrap(), hex("05"));
    // 4.1.3: the server's Sound Formats PDU.
    let raw = hex(SERVER_FORMATS);
    assert_eq!(raw.len(), 0x29b);
    let f = server_formats();
    assert_eq!(f.cb_size_formats_packet, 0x8000_0000);
    assert_eq!(f.formats.len(), 21);
    assert_eq!(f.extra_data, vec![]);
    assert_eq!(f.formats[0], pcm(2, 44100));
    assert_eq!(f.formats[1].format_tag, 2);
    assert_eq!(f.formats[1].extra.len(), 32);
    assert_eq!(f.formats[2].format_tag, 0x11);
    assert_eq!(f.formats[11].format_tag, 0x31);
    assert_eq!(f.formats[20].samples_per_sec, 8000);
    assert_eq!(Pdu::Formats(f).encode().unwrap(), raw);
    // 4.1.5: the client's PDU, the same body with cbSizeFormatsPacket 0x29b (the size without
    // ExtraData) and zero ExtraData up to 0x400 octets.
    let mut client = raw.clone();
    client[5..9].copy_from_slice(&0x29bu32.to_le_bytes());
    client.resize(0x400, 0);
    let Pdu::Formats(f) = Pdu::decode(&client).unwrap() else {
        panic!("not a Sound Formats PDU");
    };
    assert_eq!(f.cb_size_formats_packet, 0x29b);
    assert_eq!(f.formats.len(), 21);
    assert_eq!(f.extra_data, vec![0; 0x400 - 0x29b]);
    assert_eq!(Pdu::Formats(f.clone()).encode().unwrap(), client);
    // `for_client` computes the size as 3.2.5.1.5 and 2.2.2.2 ask.
    let built = Formats::for_client(f.formats).unwrap();
    assert_eq!(built.cb_size_formats_packet, 0x29b);
    assert_eq!(Pdu::Formats(built).encode().unwrap(), &client[..0x29b]);
    // 4.1.6: Open with a WAVEFORMAT_EXTENSIBLE.
    let raw = hex(OPEN);
    let o = open_pdu();
    assert_eq!(o.frames_per_packet, 2205);
    assert_eq!(o.initial_format, 11);
    assert_eq!(o.capture_format.format_tag, WAVE_FORMAT_EXTENSIBLE);
    assert_eq!(o.capture_format.channels, 2);
    assert_eq!(o.capture_format.samples_per_sec, 44100);
    assert_eq!(o.capture_format.avg_bytes_per_sec, 176_400);
    assert_eq!(o.capture_format.block_align, 4);
    assert_eq!(o.capture_format.bits_per_sample, 16);
    let w = o.extensible().unwrap().unwrap();
    assert_eq!(w.valid_bits_or_samples_per_block, 16);
    assert_eq!(w.channel_mask, 3);
    assert_eq!(w.sub_format, KSDATAFORMAT_SUBTYPE_PCM);
    assert_eq!(w.encode(), o.capture_format.extra);
    assert_eq!(o.expected_packet_len(), Some(2 * 2 * 2205));
    assert_eq!(Pdu::Open(o).encode().unwrap(), raw);
    // 4.1.7, 4.3.1, 4.3.2: Format Change to 11.
    assert_eq!(
        Pdu::decode(&hex("07 0b 00 00 00")).unwrap(),
        Pdu::FormatChange(11)
    );
    assert_eq!(
        Pdu::FormatChange(11).encode().unwrap(),
        hex("07 0b 00 00 00")
    );
    // 4.1.8: Open Reply S_OK.
    assert_eq!(
        Pdu::decode(&hex("04 00 00 00 00")).unwrap(),
        Pdu::OpenReply(S_OK)
    );
    assert_eq!(
        Pdu::OpenReply(S_OK).encode().unwrap(),
        hex("04 00 00 00 00")
    );
    // 4.2.2: a Data PDU is the header and the audio, whatever the length.
    let data = hex("06 d6 38 99 59 05 ac 56 93 24 05 d4 df 13 5a c6");
    let Pdu::Data(s) = Pdu::decode(&data).unwrap() else {
        panic!("not a Data PDU");
    };
    assert_eq!(s.0, data[1..]);
    assert_eq!(Pdu::Data(s).encode().unwrap(), data);
    assert_eq!(Pdu::decode(&hex("06")).unwrap(), Pdu::Data(Samples(vec![])));
}

#[test]
fn a_data_pdu_debug_output_never_shows_the_audio() {
    let shown = format!("{:?}", Pdu::Data(Samples(vec![0xAB, 0xCD, 0xEF])));
    assert!(shown.contains("3 octets"), "{shown}");
    assert!(!shown.to_lowercase().contains("ab"), "{shown}");
    assert!(!shown.contains("171"), "{shown}");
}

#[test]
fn malformed_messages_are_errors_not_panics() {
    // Every prefix of the structured vectors decodes to an error or a valid shorter message;
    // never a panic.
    for v in [SERVER_FORMATS, OPEN, "07 0b 00 00 00", "04 00 00 00 00"] {
        let raw = hex(v);
        for n in 0..raw.len() {
            let _ = Pdu::decode(&raw[..n]);
        }
    }
    assert_eq!(Pdu::decode(&[]), Err(Error::Truncated));
    assert!(Pdu::decode(&hex("00")).is_err());
    assert!(Pdu::decode(&hex("08 00 00 00 00")).is_err());
    // Fixed-size messages are read exactly.
    assert!(Pdu::decode(&hex("01 01 00 00")).is_err());
    assert!(Pdu::decode(&hex("01 01 00 00 00 00")).is_err());
    assert!(Pdu::decode(&hex("05 00")).is_err());
    assert!(Pdu::decode(&hex("07 0b 00 00 00 00")).is_err());
    assert!(Pdu::decode(&hex("04 00 00 00 00 00")).is_err());
    // NumFormats beyond the data, and beyond the bound.
    let mut raw = hex(SERVER_FORMATS);
    raw[1..5].copy_from_slice(&22u32.to_le_bytes());
    assert!(Pdu::decode(&raw).is_err());
    raw[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(Pdu::decode(&raw), Err(Error::TooLong("NumFormats")));
    // A format whose cbSize runs past the end.
    let mut raw = hex(SERVER_FORMATS);
    raw.truncate(9 + 18 + 18 + 10);
    raw[1..5].copy_from_slice(&2u32.to_le_bytes());
    assert!(Pdu::decode(&raw).is_err());
    // An Open that names WAVE_FORMAT_EXTENSIBLE with cbSize other than 22 (2.2.2.3).
    let mut raw = hex(OPEN);
    raw[25..27].copy_from_slice(&21u16.to_le_bytes());
    raw.pop();
    assert!(Pdu::decode(&raw).is_err());
    // An Open with octets after the format.
    let mut raw = hex(OPEN);
    raw.push(0);
    assert!(Pdu::decode(&raw).is_err());
    // A Data PDU above the bound.
    let mut big = vec![6u8];
    big.resize(1 + MAX_DATA + 1, 0);
    assert_eq!(Pdu::decode(&big), Err(Error::TooLong("audio data")));
}

#[test]
fn encoding_refuses_what_the_layout_cannot_carry() {
    let too_many = vec![pcm(1, 8000); MAX_FORMATS + 1];
    assert!(Formats::for_client(too_many.clone()).is_err());
    assert!(
        Pdu::Formats(Formats::for_server(too_many))
            .encode()
            .is_err()
    );
    let mut f = pcm(1, 8000);
    f.extra = vec![0; 65_536];
    assert_eq!(
        Pdu::Formats(Formats::for_server(vec![f])).encode(),
        Err(Error::TooLong("cbSize"))
    );
    let mut cap = pcm(2, 44100);
    cap.format_tag = WAVE_FORMAT_EXTENSIBLE;
    cap.extra = vec![0; 21];
    let open = Open {
        frames_per_packet: 1,
        initial_format: 0,
        capture_format: cap,
    };
    assert!(Pdu::Open(open).encode().is_err());
    assert_eq!(
        Pdu::Data(Samples(vec![0; MAX_DATA + 1])).encode(),
        Err(Error::TooLong("audio data"))
    );
    // Exactly MAX_DATA octets encodes, and decodes back (the bound is chosen; the specification states
    // none, so only the comparison is pinned. Unverified against the specification).
    let raw = Pdu::Data(Samples(vec![0; MAX_DATA])).encode().unwrap();
    assert_eq!(raw.len(), 1 + MAX_DATA);
    assert!(matches!(Pdu::decode(&raw), Ok(Pdu::Data(_))));
}

#[test]
fn the_extensible_structure_is_checked() {
    let good = hex("10 00 03 00 00 00 01 00 00 00 00 00 10 00 80 00 00 aa 00 38 9b 71");
    assert!(WaveFormatExtensible::decode(&good).is_ok());
    assert!(WaveFormatExtensible::decode(&good[..21]).is_err());
    // A channel mask bit that is not a speaker position.
    let mut bad = good.clone();
    bad[4] = 0x04;
    assert_eq!(
        WaveFormatExtensible::decode(&bad),
        Err(Error::Invalid("dwChannelMask"))
    );
    // A SubFormat that is not PCM.
    let mut bad = good.clone();
    bad[6] = 3;
    assert_eq!(
        WaveFormatExtensible::decode(&bad),
        Err(Error::Invalid("SubFormat"))
    );
    // wValidBitsPerSample above wBitsPerSample (2.2.2.3.1).
    let mut o = open_pdu();
    o.capture_format.extra[0] = 17;
    assert_eq!(o.extensible(), Err(Error::Invalid("wValidBitsPerSample")));
    // wValidBitsPerSample equal to wBitsPerSample (16) is allowed: "less than or equal" (2.2.2.3.1).
    let mut e = open_pdu();
    e.capture_format.extra[0] = 16;
    assert!(matches!(e.extensible(), Ok(Some(_))));
    e.capture_format.extra[0] = 15;
    assert!(matches!(e.extensible(), Ok(Some(_))));
    // A plain format has no extensible structure.
    o.capture_format.format_tag = 1;
    assert_eq!(o.extensible(), Ok(None));
}

// ---------------------------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------------------------

const CH: u32 = 7;

#[derive(Default)]
struct Log {
    opens: Vec<(u32, u32, u16)>,
    closes: u32,
    changes: Vec<u32>,
    refuse: Option<u32>,
}

struct Mock(Rc<RefCell<Log>>);

impl AudioInputBackend for Mock {
    fn open(&mut self, r: &OpenRequest<'_>) -> Result<(), u32> {
        let mut l = self.0.borrow_mut();
        l.opens.push((
            r.frames_per_packet,
            r.initial_format,
            r.capture_format.channels,
        ));
        match l.refuse {
            Some(c) => Err(c),
            None => Ok(()),
        }
    }
    fn close(&mut self) {
        self.0.borrow_mut().closes += 1;
    }
    fn format_changed(&mut self, index: u32, _f: &AudioFormat) {
        self.0.borrow_mut().changes.push(index);
    }
}

struct Rig {
    manager: DvcManager,
    client: AudioInputClient,
    log: Rc<RefCell<Log>>,
}

fn data_of(pdu: &[u8]) -> Option<Vec<u8>> {
    match DvcPdu::decode(pdu, Sender::Client).unwrap() {
        DvcPdu::Data { data, .. } => Some(data),
        _ => None,
    }
}

impl Rig {
    /// The client supports the ADPCM stereo 44100 format and the PCM stereo 44100 format of the
    /// server's list, and a PCM mono 8000 format that is not in it; the channel is open.
    fn new(limits: AudioInputLimits) -> Self {
        let log = Rc::new(RefCell::new(Log::default()));
        let server = server_formats();
        let supported = vec![
            server.formats[1].clone(),
            pcm(1, 8000),
            server.formats[0].clone(),
        ];
        let client =
            AudioInputClient::with_limits(2, supported, Box::new(Mock(Rc::clone(&log))), limits)
                .unwrap();
        let mut manager = DvcManager::new(DvcLimits::default());
        manager.register(CHANNEL_NAME, client.handler()).unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        let rsp = manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id: CH,
                    priority: 0,
                    name: CHANNEL_NAME.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            rsp.len(),
            1,
            "the server speaks first: nothing is sent at open"
        );
        assert!(matches!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse { status: 0, .. }
        ));
        Self {
            manager,
            client,
            log,
        }
    }

    /// Send a server message; the replies, and whether the manager closed the channel.
    fn send_raw(&mut self, data: Vec<u8>) -> (Vec<Pdu>, bool) {
        let pdu = DvcPdu::Data {
            channel_id: CH,
            data,
        }
        .encode()
        .unwrap();
        let out = self.manager.handle(&pdu).unwrap();
        let closed = out
            .iter()
            .any(|p| matches!(DvcPdu::decode(p, Sender::Client), Ok(DvcPdu::Close { .. })));
        let replies = out
            .iter()
            .filter_map(|p| data_of(p))
            .map(|d| Pdu::decode(&d).unwrap())
            .collect();
        (replies, closed)
    }

    fn send(&mut self, p: &Pdu) -> Vec<Pdu> {
        self.send_raw(p.encode().unwrap()).0
    }

    fn negotiate(&mut self) {
        let r = self.send(&Pdu::Version(2));
        assert_eq!(r, vec![Pdu::Version(2)]);
        let r = self.send(&Pdu::Formats(server_formats()));
        assert_eq!(r.len(), 2);
    }

    fn open(&mut self) -> Vec<Pdu> {
        let mut o = open_pdu();
        o.initial_format = 1;
        self.send(&Pdu::Open(o))
    }
}

#[test]
fn the_initialization_sequence_follows_3_2_5() {
    let mut r = Rig::new(AudioInputLimits::default());
    // Version PDU first; the client answers with its own (3.2.5.1.2).
    assert_eq!(r.send(&Pdu::Version(1)), vec![Pdu::Version(2)]);
    assert_eq!(r.client.server_version(), Some(1));
    // Sound Formats: an Incoming Data PDU, then the client's list, a subset of the server's in the
    // client's order, with cbSizeFormatsPacket the size without ExtraData (3.2.5.1.4, 3.2.5.1.5).
    let server = server_formats();
    let replies = r.send(&Pdu::Formats(server.clone()));
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0], Pdu::DataIncoming);
    let Pdu::Formats(mine) = &replies[1] else {
        panic!("not a Sound Formats PDU");
    };
    // pcm(1, 8000) is not in the server's list, so it is left out.
    assert_eq!(
        mine.formats,
        vec![server.formats[1].clone(), server.formats[0].clone()]
    );
    let encoded = Pdu::Formats(mine.clone()).encode().unwrap();
    assert_eq!(mine.cb_size_formats_packet as usize, encoded.len());
    assert_eq!(mine.extra_data, vec![]);
    assert_eq!(r.client.agreed_formats(), mine.formats);
    // Open: a Format Change for the initial format precedes the Open Reply (3.2.5.1.7).
    let replies = r.open();
    assert_eq!(replies, vec![Pdu::FormatChange(1), Pdu::OpenReply(S_OK)]);
    assert!(r.client.is_open());
    assert_eq!(r.client.current_format(), Some(1));
    assert_eq!(r.client.open_request().unwrap().frames_per_packet, 2205);
    assert_eq!(r.log.borrow().opens, vec![(2205, 1, 2)]);
    let events = r.client.take_events();
    assert_eq!(
        events,
        vec![
            Event::ServerVersion(1),
            Event::FormatsAgreed(2),
            Event::Opened(1)
        ]
    );
}

#[test]
fn audio_goes_out_as_incoming_data_then_data_and_formats_change_on_request() {
    let mut r = Rig::new(AudioInputLimits::default());
    r.negotiate();
    assert!(r.client.push_audio(vec![1, 2, 3]).is_err(), "not open yet");
    r.open();
    r.client.push_audio(vec![1, 2, 3]).unwrap();
    r.client.push_audio(vec![4]).unwrap();
    let out: Vec<Pdu> = r
        .client
        .take_outgoing()
        .iter()
        .map(|d| Pdu::decode(d).unwrap())
        .collect();
    assert_eq!(
        out,
        vec![
            Pdu::DataIncoming,
            Pdu::Data(Samples(vec![1, 2, 3])),
            Pdu::DataIncoming,
            Pdu::Data(Samples(vec![4])),
        ]
    );
    assert_eq!(r.client.take_outgoing(), Vec::<Vec<u8>>::new());
    // A Format Change is confirmed with the same index (3.2.5.3.1, 3.2.5.3.2).
    assert_eq!(r.send(&Pdu::FormatChange(0)), vec![Pdu::FormatChange(0)]);
    assert_eq!(r.client.current_format(), Some(0));
    assert_eq!(r.log.borrow().changes, vec![0]);
    // An index outside the agreed list changes nothing and is not confirmed (chosen).
    assert_eq!(r.send(&Pdu::FormatChange(2)), vec![]);
    assert_eq!(r.client.current_format(), Some(0));
    assert!(
        r.client
            .take_events()
            .contains(&Event::FormatChangeIgnored(2))
    );
}

#[test]
fn open_refusals_carry_an_error_hresult() {
    let mut r = Rig::new(AudioInputLimits::default());
    r.negotiate();
    let o = open_pdu();
    // initialFormat 11 is not in the agreed list of two.
    assert_eq!(
        r.send(&Pdu::Open(o.clone())),
        vec![Pdu::OpenReply(E_INVALIDARG)]
    );
    assert!(r.log.borrow().opens.is_empty(), "the device is not asked");
    // FramesPerPacket above the limit, and zero.
    for frames in [192_001, 0] {
        let mut big = o.clone();
        big.initial_format = 0;
        big.frames_per_packet = frames;
        assert_eq!(r.send(&Pdu::Open(big)), vec![Pdu::OpenReply(E_INVALIDARG)]);
    }
    // An extensible format that is not valid.
    let mut bad = o.clone();
    bad.initial_format = 0;
    bad.capture_format.extra[0] = 17;
    assert_eq!(r.send(&Pdu::Open(bad)), vec![Pdu::OpenReply(E_INVALIDARG)]);
    // The backend's own error code goes back unchanged; a code that is not an error becomes
    // E_FAIL.
    let mut ok = o;
    ok.initial_format = 0;
    r.log.borrow_mut().refuse = Some(0x8007_001F);
    assert_eq!(
        r.send(&Pdu::Open(ok.clone())),
        vec![Pdu::OpenReply(0x8007_001F)]
    );
    r.log.borrow_mut().refuse = Some(1);
    assert_eq!(r.send(&Pdu::Open(ok)), vec![Pdu::OpenReply(E_FAIL)]);
    assert!(!r.client.is_open());
    assert!(r.client.push_audio(vec![0]).is_err());
}

#[test]
fn a_second_open_releases_the_device_first_and_closing_the_channel_releases_it() {
    let mut r = Rig::new(AudioInputLimits::default());
    r.negotiate();
    r.open();
    r.open();
    assert_eq!(r.log.borrow().closes, 1);
    assert_eq!(r.log.borrow().opens.len(), 2);
    assert!(r.client.is_open());
    r.manager
        .handle(&DvcPdu::Close { channel_id: CH }.encode().unwrap())
        .unwrap();
    assert_eq!(r.log.borrow().closes, 2);
    assert!(!r.client.is_open());
    assert_eq!(r.client.channel_id(), None);
    assert!(r.client.take_events().contains(&Event::Closed));
}

#[test]
fn protocol_violations_close_the_channel_and_release_the_device() {
    // Anything but Version first.
    let mut r = Rig::new(AudioInputLimits::default());
    let (replies, closed) = r.send_raw(Pdu::DataIncoming.encode().unwrap());
    assert!(replies.is_empty() && closed);
    // The manager closed the channel, so the driver has been reset.
    assert!(!r.client.is_failed());
    assert!(
        r.client
            .take_events()
            .contains(&Event::Violation("the Version PDU must come first"))
    );
    // Version 0.
    let mut r = Rig::new(AudioInputLimits::default());
    assert!(r.send_raw(Pdu::Version(0).encode().unwrap()).1);
    // Open before the formats.
    let mut r = Rig::new(AudioInputLimits::default());
    r.send(&Pdu::Version(2));
    assert!(r.send_raw(Pdu::Open(open_pdu()).encode().unwrap()).1);
    // A PDU only the client sends, a second Version, undecodable octets.
    for bad in [
        Pdu::Data(Samples(vec![1])).encode().unwrap(),
        Pdu::OpenReply(0).encode().unwrap(),
        Pdu::Version(2).encode().unwrap(),
        vec![0xEE],
    ] {
        let mut r = Rig::new(AudioInputLimits::default());
        r.negotiate();
        r.open();
        let (_, closed) = r.send_raw(bad);
        assert!(closed);
        assert!(!r.client.is_open(), "the device is released");
        assert_eq!(r.log.borrow().closes, 1);
        assert!(
            r.client
                .take_events()
                .iter()
                .any(|e| matches!(e, Event::Violation(_)))
        );
    }
    // No format in common.
    let mut r = Rig::new(AudioInputLimits::default());
    r.send(&Pdu::Version(2));
    let (replies, closed) = r.send_raw(
        Pdu::Formats(Formats::for_server(vec![pcm(1, 11025)]))
            .encode()
            .unwrap(),
    );
    assert!(replies.is_empty() && closed);
}

#[test]
fn the_channel_can_be_reopened_and_the_sequence_starts_over() {
    let mut r = Rig::new(AudioInputLimits::default());
    r.negotiate();
    r.open();
    r.manager
        .handle(&DvcPdu::Close { channel_id: CH }.encode().unwrap())
        .unwrap();
    r.manager
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: 9,
                priority: 0,
                name: CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert_eq!(r.client.channel_id(), Some(9));
    assert_eq!(r.client.agreed_formats(), vec![]);
    // The Version PDU is expected again.
    let pdu = DvcPdu::Data {
        channel_id: 9,
        data: Pdu::Version(2).encode().unwrap(),
    }
    .encode()
    .unwrap();
    let out = r.manager.handle(&pdu).unwrap();
    assert_eq!(out.len(), 1);
}

#[test]
fn queue_and_packet_bounds() {
    let limits = AudioInputLimits {
        max_packet: 4,
        max_outgoing: 4,
        ..AudioInputLimits::default()
    };
    let mut r = Rig::new(limits);
    r.negotiate();
    r.open();
    assert_eq!(
        r.client.push_audio(vec![0; 5]),
        Err(Error::TooLong("audio packet"))
    );
    r.client.push_audio(vec![1]).unwrap();
    r.client.push_audio(vec![2]).unwrap();
    assert_eq!(
        r.client.push_audio(vec![3]),
        Err(Error::TooLong("outgoing queue"))
    );
    assert_eq!(r.client.take_outgoing().len(), 4);
    r.client.push_audio(vec![3]).unwrap();
    // The event queue drops its oldest.
    let limits = AudioInputLimits {
        max_events: 2,
        ..AudioInputLimits::default()
    };
    let mut r = Rig::new(limits);
    r.negotiate();
    r.open();
    assert_eq!(
        r.client.take_events(),
        vec![Event::FormatsAgreed(2), Event::Opened(1)]
    );
}

#[test]
fn construction_is_validated() {
    let mk = |v, formats: Vec<AudioFormat>| {
        AudioInputClient::new(v, formats, Box::new(Mock(Rc::default()))).map(|_| ())
    };
    assert!(mk(1, vec![pcm(2, 44100)]).is_ok());
    assert!(mk(2, vec![pcm(2, 44100)]).is_ok());
    assert!(mk(0, vec![pcm(2, 44100)]).is_err());
    assert!(mk(3, vec![pcm(2, 44100)]).is_err());
    assert!(mk(2, vec![]).is_err());
    let mut adpcm = pcm(2, 44100);
    adpcm.format_tag = 2;
    assert!(mk(2, vec![adpcm]).is_err(), "PCM is required");
    let too_many = vec![pcm(1, 8000); 257];
    assert!(mk(2, too_many).is_err());
}

#[test]
#[ignore = "not implemented: no live-peer capture of the audio input channel; every vector is a specification dump"]
fn live_server_exchange() {}
