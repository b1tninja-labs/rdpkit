//! Second reader, part 15: the structures the live run against Windows Server 2025 (2026-12-05) showed deviate from, or
//! go beyond, the specification text.
//!
//! The octets below are typed by hand from the pages read with `openspecs_read` (MS-RDPBCGR 2.2.6.1.1, 3.1.5.2.1,
//! 2.2.10.1.1, 2.2.10.1.1.2, 2.2.1.3.2, 5.3.6.2; MS-RDPEFS 2.2.1.3, 2.2.3.1; MS-RDPEGDI 2.2.2.5.1), not through the
//! crate's encoders. Each test says in its comment whether the crate follows the TEXT or the OBSERVED server, and
//! which note records the observation (`docs/notes/live-*.md`). Where the text is silent the test says so.

#![allow(clippy::too_many_lines, clippy::doc_markdown, clippy::similar_names)]

use rdpkit::channel::{encode_chunks, encode_chunks_with};
use rdpkit::info::{Mac, SEC_ENCRYPT, SecurityHeader};
use rdpkit::rdpdr::DeviceAnnounce;
use rdpkit::security::{
    EncryptionMethod, EncryptionPolicy, FIPS_IV, Role, SecurityContext, TripleDes,
    derive_fips_keys, fips_signature,
};
use rdpkit::update::SaveSessionInfo;

// ---- MS-RDPBCGR 2.2.6.1.1 and 3.1.5.2.1: the flags of the chunks --------------------------------------------------

/// 2.2.6.1.1: length (u32), flags (u32), little-endian. 3.1.5.2.1: a message that fits one chunk carries FIRST|LAST
/// (0x03); chunked data: FIRST on the first, LAST on the last, neither between, and SHOW_PROTOCOL (0x10) on EVERY
/// chunk of chunked data. The text says nothing of SHOW_PROTOCOL on a single chunk.
/// `encode_chunks` follows the TEXT.
#[test]
fn encode_chunks_follows_the_text() {
    let one = encode_chunks(&[0xAA, 0xBB], 4).unwrap();
    assert_eq!(one, vec![vec![2, 0, 0, 0, 0x03, 0, 0, 0, 0xAA, 0xBB]]);
    let three = encode_chunks(&[1, 2, 3, 4, 5], 2).unwrap();
    assert_eq!(
        three,
        vec![
            vec![5, 0, 0, 0, 0x11, 0, 0, 0, 1, 2],
            vec![5, 0, 0, 0, 0x10, 0, 0, 0, 3, 4],
            vec![5, 0, 0, 0, 0x12, 0, 0, 0, 5],
        ]
    );
}

/// OBSERVED (`docs/notes/live-channels.md` 1): the server's RDPDR application closed the channel when chunked
/// completions carried 0x10, and its CLIPRDR application answered nothing unless EVERY chunk, single ones included,
/// carried it. `encode_chunks_with(.., false)` leaves the flag off everywhere (contradicting 3.1.5.2.1 for chunked
/// data), `(.., true)` puts it on single chunks too (beyond the text).
#[test]
fn encode_chunks_with_follows_the_observed_server() {
    assert_eq!(
        encode_chunks_with(&[1, 2, 3], 2, false).unwrap(),
        vec![
            vec![3, 0, 0, 0, 0x01, 0, 0, 0, 1, 2],
            vec![3, 0, 0, 0, 0x02, 0, 0, 0, 3]
        ]
    );
    assert_eq!(
        encode_chunks_with(&[1, 2, 3], 2, true).unwrap(),
        vec![
            vec![3, 0, 0, 0, 0x11, 0, 0, 0, 1, 2],
            vec![3, 0, 0, 0, 0x12, 0, 0, 0, 3]
        ]
    );
    assert_eq!(
        encode_chunks_with(&[9], 4, false).unwrap(),
        vec![vec![1, 0, 0, 0, 0x03, 0, 0, 0, 9]]
    );
    assert_eq!(
        encode_chunks_with(&[9], 4, true).unwrap(),
        vec![vec![1, 0, 0, 0, 0x13, 0, 0, 0, 9]]
    );
    assert!(encode_chunks_with(&[9], 0, true).is_err());
}

// ---- MS-RDPEFS 2.2.1.3 / 2.2.3.1: DeviceData of a drive -----------------------------------------------------------

/// 2.2.3.1: "the full name MUST also be specified in the DeviceData field, as a null-terminated Unicode string".
/// OBSERVED (`docs/notes/live-channels.md` 2): the server read it as an 8-bit string (`Xyzzy` as UTF-16 became the
/// share `X`). The crate DECODES the text's form, and ENCODES an ASCII name as 8-bit octets (the observed form) and a
/// non-ASCII name as UTF-16 (the text; untried against a server).
#[test]
fn drive_device_data_text_form_decodes_and_the_encoder_follows_the_observed_server() {
    // The text's form, typed by hand: "Xyzzy" as UTF-16LE with its terminator.
    let text_form: Vec<u8> = vec![b'X', 0, b'y', 0, b'z', 0, b'z', 0, b'y', 0, 0, 0];
    let a = DeviceAnnounce {
        device_type: 8,
        device_id: 3,
        preferred_dos_name: *b"Xyzzy\0\0\0",
        device_data: text_form,
    };
    assert_eq!(a.full_name().unwrap().as_deref(), Some("Xyzzy"));
    // What the server accepted: 8-bit with one NUL.
    let seen = DeviceAnnounce::drive(3, "Xyzzy", Some("Xyzzy")).unwrap();
    assert_eq!(seen.device_data, b"Xyzzy\0".to_vec());
    // Non-ASCII: the text's form.
    let wide = DeviceAnnounce::drive(3, "Cafe", Some("Caf\u{e9}")).unwrap();
    assert_eq!(
        wide.device_data,
        vec![b'C', 0, b'a', 0, b'f', 0, 0xE9, 0, 0, 0]
    );
    assert_eq!(wide.full_name().unwrap().as_deref(), Some("Caf\u{e9}"));
    // 2.2.1.3: PreferredDosName is at most 8 characters, NUL-terminated, so 7 of name.
    assert_eq!(
        &DeviceAnnounce::drive(1, "rdpshare", None)
            .unwrap()
            .preferred_dos_name,
        b"rdpshar\0"
    );
}

// ---- MS-RDPBCGR 2.2.10.1.1 / 2.2.10.1.1.2: Logon Info Version 2 -----------------------------------------------------

fn logon_v2_octets(tail: &[u8]) -> Vec<u8> {
    // infoType 0x00000001 (INFOTYPE_LOGON_LONG); Version 1, Size 0x0000_0238 (2+4+4+4+4+558 = 576, the structure
    // without Domain and UserName), SessionId 7, cbDomain 8 ("DOM" + NUL in UTF-16), cbUserName 12 ("alice" would be
    // 12 with its NUL); Pad 558 octets; Domain; UserName.
    let mut v = vec![1, 0, 0, 0];
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&576u32.to_le_bytes());
    v.extend_from_slice(&7u32.to_le_bytes());
    v.extend_from_slice(&8u32.to_le_bytes());
    v.extend_from_slice(&12u32.to_le_bytes());
    v.extend_from_slice(&[0u8; 558]);
    for c in "DOM\0".encode_utf16() {
        v.extend_from_slice(&c.to_le_bytes());
    }
    for c in "alice\0".encode_utf16() {
        v.extend_from_slice(&c.to_le_bytes());
    }
    v.extend_from_slice(tail);
    v
}

/// 2.2.10.1.1.2 ends the structure at UserName. OBSERVED (`docs/notes/live-nla.md`): a Windows Server 2025 sends 562
/// zero octets after it. The crate follows the TEXT for the structure and tolerates trailing ZEROS (the observation);
/// a non-zero trailing octet is refused. "Pad ... MUST be ignored": the crate ignores it whatever it holds.
#[test]
fn logon_info_v2_follows_the_text_and_tolerates_the_observed_zero_tail() {
    let decode = |b: &[u8]| SaveSessionInfo::decode(b);
    match decode(&logon_v2_octets(&[])).unwrap() {
        SaveSessionInfo::LogonLong(v) => {
            assert_eq!(v.session_id, 7);
            assert_eq!(
                String::from_utf16(&v.domain)
                    .unwrap()
                    .trim_end_matches('\0'),
                "DOM"
            );
            assert_eq!(
                String::from_utf16(&v.user_name)
                    .unwrap()
                    .trim_end_matches('\0'),
                "alice"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(decode(&logon_v2_octets(&[0u8; 562])).is_ok());
    assert!(decode(&logon_v2_octets(&[0, 0, 1])).is_err());
    // Pad is ignored whatever it holds.
    let mut v = logon_v2_octets(&[]);
    v[4 + 18 + 100] = 0xEE;
    assert!(decode(&v).is_ok());
}

// ---- MS-RDPBCGR 5.3.6.2: FIPS ------------------------------------------------------------------------------------

/// A server-to-client packet built from the primitives (keys of 5.3.5.2, the IV of 5.3.6.2, `fips_signature`), not
/// through `SecurityContext::protect`: `iv` is the chaining value, `count` the EncryptionCount.
fn fips_packet(
    keys_hmac: &[u8; 20],
    tdes: &TripleDes,
    iv: [u8; 8],
    count: u32,
    data: &[u8],
    pad: usize,
) -> (Vec<u8>, [u8; 8]) {
    let sig = fips_signature(keys_hmac, data, count);
    let mut padded = data.to_vec();
    padded.resize(data.len() + pad, 0);
    let c = tdes.cbc_encrypt(iv, &padded).unwrap();
    let mut wire = Vec::new();
    SecurityHeader {
        flags: SEC_ENCRYPT,
        flags_hi: 0,
        mac: Mac::Fips {
            version: 1,
            pad_len: u8::try_from(pad).unwrap(),
            data_signature: sig,
        },
    }
    .encode_into(&mut wire);
    wire.extend_from_slice(&c);
    let last: [u8; 8] = c[c.len() - 8..].try_into().unwrap();
    (wire, last)
}

/// 5.3.6.2: the IV is {12 34 56 78 90 AB CD EF} "prior to performing an encryption or decryption operation"; the text
/// reads as a restart for every packet. OBSERVED (`docs/notes/live-std-security.md`): a Windows Server 2025 chains
/// the CBC state across packets (the fixed IV starts only the first packet of a direction). The crate follows the
/// OBSERVED server: the second packet is accepted when built chained and refused when built with the restart the
/// text reads as. The text is silent on padlen of an aligned payload; the server sends 8 and the crate accepts 0
/// to 8 on receipt.
#[test]
fn fips_chained_cbc_and_padlen_follow_the_observed_server() {
    let (cr, sr) = ([0x11u8; 32], [0x22u8; 32]);
    assert_eq!(FIPS_IV, [0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF]);
    let keys = derive_fips_keys(&cr, &sr);
    let tdes = TripleDes::new(&keys.server_to_client);
    let p1 = b"first packet".to_vec(); // 12 octets: pad 4
    let p2 = b"0123456789abcdef".to_vec(); // 16 octets: aligned
    let (w1, last1) = fips_packet(&keys.hmac, &tdes, FIPS_IV, 0, &p1, 4);

    // Chained, padlen 8 for the aligned payload (the observed server).
    let (w2_chained, _) = fips_packet(&keys.hmac, &tdes, last1, 1, &p2, 8);
    let mut rx = SecurityContext::new(Role::Client, EncryptionMethod::Fips, &cr, &sr).unwrap();
    assert_eq!(
        rx.unprotect_expecting(&w1, EncryptionPolicy::Required)
            .unwrap()
            .1,
        p1
    );
    assert_eq!(
        rx.unprotect_expecting(&w2_chained, EncryptionPolicy::Required)
            .unwrap()
            .1,
        p2
    );

    // Chained, padlen 0 (what this side sends).
    let (w2_zero, _) = fips_packet(&keys.hmac, &tdes, last1, 1, &p2, 0);
    let mut rx = SecurityContext::new(Role::Client, EncryptionMethod::Fips, &cr, &sr).unwrap();
    rx.unprotect_expecting(&w1, EncryptionPolicy::Required)
        .unwrap();
    assert_eq!(
        rx.unprotect_expecting(&w2_zero, EncryptionPolicy::Required)
            .unwrap()
            .1,
        p2
    );

    // The text's reading (restart per packet): refused for the second packet, and the context is unharmed.
    let (w2_restart, _) = fips_packet(&keys.hmac, &tdes, FIPS_IV, 1, &p2, 0);
    let mut rx = SecurityContext::new(Role::Client, EncryptionMethod::Fips, &cr, &sr).unwrap();
    rx.unprotect_expecting(&w1, EncryptionPolicy::Required)
        .unwrap();
    assert!(
        rx.unprotect_expecting(&w2_restart, EncryptionPolicy::Required)
            .is_err()
    );
    assert_eq!(
        rx.unprotect_expecting(&w2_chained, EncryptionPolicy::Required)
            .unwrap()
            .1,
        p2
    );

    // The first packet of a direction restarts from the fixed IV under either reading.
    let mut tx = SecurityContext::new(Role::Server, EncryptionMethod::Fips, &cr, &sr).unwrap();
    assert_eq!(tx.protect(0, &p1).unwrap(), w1);
}

// ---- MS-RDPBCGR 2.2.1.3.2: earlyCapabilityFlags ----------------------------------------------------------------------

/// 2.2.1.3.2: NETCHAR_AUTODETECT 0x0080, DYNVC_GFX_PROTOCOL 0x0100 ("setting this flag requires that the client
/// support network characteristics detection"), WANT_32BPP_SESSION 0x0002 (with highColorDepth SHOULD be 24).
/// OBSERVED (`docs/notes/live-dvc.md`): the server never created the graphics channel for a client that left 0x0100
/// out. The crate's constants are the text's values; a `ChannelHost` with the graphics handler asks for BOTH bits
/// (following the text's requirement), and for nothing without it.
#[test]
fn early_capability_flag_values_and_the_pair_the_graphics_pipeline_needs() {
    use rdpkit::channel_host::{
        ChannelHost, DvcChannel, RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL,
        RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT,
    };
    use rdpkit::dvc_manager::{DvcLimits, DvcManager};
    use rdpkit::egfx::{self, CAPS_FLAG_SMALL_CACHE, CapSet};
    use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
    assert_eq!(RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT, 0x0080);
    assert_eq!(RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL, 0x0100);
    let mut plain = ChannelHost::new();
    let m = DvcManager::new(DvcLimits::default());
    plain
        .attach("drdynvc", Box::new(DvcChannel::new(m)))
        .unwrap();
    assert_eq!(plain.early_capability_flags(), 0);
    let mut with_gfx = ChannelHost::new();
    let mut m = DvcManager::new(DvcLimits::default());
    let g = EgfxClient::new(EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE)]).unwrap());
    m.register(egfx::CHANNEL_NAME, g.handler()).unwrap();
    with_gfx
        .attach("drdynvc", Box::new(DvcChannel::new(m)))
        .unwrap();
    assert_eq!(with_gfx.early_capability_flags(), 0x0180);
}

// ---- EGFX planar row order -------------------------------------------------------------------------------

mod gfx {
    #![allow(dead_code, unused_imports, clippy::all, clippy::pedantic)]

    use rdpkit::dvc::{CapsRequest, DvcPdu, Sender, fragment};
    use rdpkit::dvc_manager;
    use rdpkit::dvc_manager::{DvcLimits, DvcManager};
    use rdpkit::egfx::{
        self, CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC420_ENABLED, CAPS_FLAG_SMALL_CACHE, CapSet,
        CodecId, Color32, Pdu, PixelFormat, Point16, Rect16, Segment, SegmentedData,
        WireToSurface1,
    };
    use rdpkit::egfx_client::{
        EgfxClient, EgfxConfig, EgfxLimits, Event, OutputRect, PersistentEntry, QueueDepthPolicy,
        WindowMapping,
    };

    const CHANNEL: u32 = 5;

    fn rect(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
        Rect16 {
            left,
            top,
            right,
            bottom,
        }
    }

    fn config() -> EgfxConfig {
        EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)]).unwrap()
    }

    /// The server wrapper of 2.1: one uncompressed single segment holding the PDUs.
    fn wrap(pdus: &[Pdu]) -> Vec<u8> {
        let mut payload = Vec::new();
        for p in pdus {
            payload.extend_from_slice(&p.encode().unwrap());
        }
        SegmentedData::Single(Segment {
            compressed: false,
            data: payload,
        })
        .encode()
        .unwrap()
    }

    struct Rig {
        manager: DvcManager,
        client: EgfxClient,
    }

    /// A negotiated manager with the graphics channel open and the advertisement sent; returns the
    /// advertisement octets the client produced.
    fn rig(cfg: EgfxConfig) -> (Rig, Vec<u8>) {
        let client = EgfxClient::new(cfg);
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(egfx::CHANNEL_NAME, client.handler())
            .unwrap();
        let caps = DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap();
        manager.handle(&caps).unwrap();
        let create = DvcPdu::CreateRequest {
            channel_id: CHANNEL,
            priority: 0,
            name: egfx::CHANNEL_NAME.to_vec(),
        }
        .encode()
        .unwrap();
        let rsp = manager.handle(&create).unwrap();
        assert_eq!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse {
                channel_id: CHANNEL,
                status: 0
            }
        );
        let out = client.take_outgoing();
        assert_eq!(out.len(), 1, "one advertisement");
        let sent = manager.send(CHANNEL, &out[0]).unwrap();
        let DvcPdu::Data { data, .. } = DvcPdu::decode(&sent[0], Sender::Client).unwrap() else {
            panic!("data PDU")
        };
        (Rig { manager, client }, data)
    }

    impl Rig {
        /// Deliver one channel message from the server; returns the graphics PDUs the client sent back.
        fn serve(&mut self, message: &[u8]) -> Vec<Vec<u8>> {
            let mut replies = Vec::new();
            for pdu in fragment(CHANNEL, message, 1600).unwrap() {
                for r in self.manager.handle(&pdu.encode().unwrap()).unwrap() {
                    let DvcPdu::Data { data, .. } = DvcPdu::decode(&r, Sender::Client).unwrap()
                    else {
                        panic!("reply is not a data PDU")
                    };
                    replies.push(data);
                }
            }
            replies
        }

        fn serve_pdus(&mut self, pdus: &[Pdu]) -> Vec<Vec<u8>> {
            self.serve(&wrap(pdus))
        }

        fn confirm(&mut self, set: CapSet) {
            let r = self.serve_pdus(&[Pdu::CapsConfirm { caps_set: set }]);
            assert_eq!(r.len(), 0);
        }
    }

    /// A rig with the confirmation accepted and a 64 x 64 output.
    fn ready(cfg: EgfxConfig) -> Rig {
        let (mut r, _) = rig(cfg);
        r.confirm(CapSet::V10(CAPS_FLAG_AVC_DISABLED));
        assert!(!r.client.is_failed());
        r.serve_pdus(&[Pdu::ResetGraphics {
            width: 64,
            height: 64,
            monitors: vec![],
        }]);
        let _ = r.client.take_events();
        r
    }

    fn create(id: u16, w: u16, h: u16) -> Pdu {
        Pdu::CreateSurface {
            surface_id: id,
            width: w,
            height: h,
            pixel_format: PixelFormat::Xrgb8888,
        }
    }

    /// DERIVED from 2.2.2.13: header (cmd 0x000D, flags 0, length 20), `queueDepth`, `frameId`,
    /// `totalFramesDecoded`, all little-endian (2.2).
    fn ack_bytes(queue_depth: u32, frame_id: u32, total: u32) -> Vec<u8> {
        let mut v = vec![0x0D, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00];
        v.extend_from_slice(&queue_depth.to_le_bytes());
        v.extend_from_slice(&frame_id.to_le_bytes());
        v.extend_from_slice(&total.to_le_bytes());
        v
    }

    fn pixel(r: &Rig, id: u16, x: usize, y: usize) -> [u8; 4] {
        r.client
            .with_surface(id, |s| {
                let i = (y * usize::from(s.width) + x) * 4;
                s.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }

    fn out_pixel(r: &Rig, x: usize, y: usize) -> [u8; 4] {
        r.client
            .with_output(|o| {
                let i = (y * o.width as usize + x) * 4;
                o.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }

    // ---- negotiation ----

    /// MS-RDPEGDI 2.2.2.5.1 defines the RDP6_BITMAP_STREAM (FormatHeader, planes, Pad) and is silent about the order of
    /// the rows: it is specified only inside a Bitmap Update, where rows run bottom-up. The octets below are typed from
    /// that structure: FormatHeader 0x20 (C = NA set: no alpha plane; B = RLE clear; CLL 0 = ARGB), a red plane of 2x2
    /// raw octets, green, blue, one Pad octet. OBSERVED (`docs/notes/live-pixels.md`, 716,800 pixels exact): inside a
    /// graphics pipeline WIRE_TO_SURFACE_PDU_1 the first row of the stream is the TOP row. The crate follows the
    /// OBSERVED server on this path and the usual bottom-up reading in `rdpkit::planar::decode`'s callers for the
    /// Bitmap Update path.
    #[test]
    fn planar_rows_in_a_pipeline_rectangle_follow_the_observed_server() {
        let stream = vec![
            0x20, // FormatHeader: NA
            10, 11, 12, 13, // red: row 0 = 10, 11; row 1 = 12, 13
            20, 21, 22, 23, // green
            30, 31, 32, 33,   // blue
            0x00, // Pad
        ];
        let mut r = ready(config());
        r.serve_pdus(&[
            create(1, 4, 4),
            Pdu::StartFrame {
                timestamp: 0,
                frame_id: 1,
            },
            Pdu::WireToSurface1(WireToSurface1 {
                surface_id: 1,
                codec: CodecId::Planar,
                pixel_format: PixelFormat::Argb8888,
                dest_rect: rect(0, 0, 2, 2),
                bitmap_data: stream,
            }),
            Pdu::EndFrame { frame_id: 1 },
        ]);
        // Surface pixels are B, G, R, A.
        assert_eq!(pixel(&r, 1, 0, 0), [30, 20, 10, 0xFF]);
        assert_eq!(pixel(&r, 1, 1, 0), [31, 21, 11, 0xFF]);
        assert_eq!(pixel(&r, 1, 0, 1), [32, 22, 12, 0xFF]);
        assert_eq!(pixel(&r, 1, 1, 1), [33, 23, 13, 0xFF]);
    }
}
