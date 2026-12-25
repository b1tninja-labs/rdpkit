//! Rows `rdp.rail.*`: Remote Programs (MS-RDPERP) channel PDUs, windowing orders, capability sets
//! and the client state machine.
//!
//! Vectors marked SPEC are the dumps of MS-RDPERP section 4 (read through `openspecs_read`,
//! 2026-12-04); vectors marked DERIVED are built from the field tables of 2.2.1 and 2.2.2 because
//! section 4 has no dump for them. Anomalies in the dumps are noted where they are used.

#![allow(clippy::too_many_lines)] // one assertion per annotated PDU
#![allow(clippy::assert_is_empty)] // the checks read as emptiness

use rdpkit::Error;
use rdpkit::rail::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Decode, check the value, encode again and expect the same octets.
fn cli_round(bytes: &str, want: &ClientPdu) {
    let raw = hex(bytes);
    assert_eq!(&ClientPdu::decode(&raw).unwrap(), want);
    assert_eq!(want.encode().unwrap(), raw);
}
fn srv_round(bytes: &str, want: &ServerPdu) {
    let raw = hex(bytes);
    assert_eq!(&ServerPdu::decode(&raw).unwrap(), want);
    assert_eq!(want.encode().unwrap(), raw);
}

fn ws(s: &str) -> WString {
    WString::from_text(s)
}

// ---------------------------------------------------------------------------------------------
// Initialization and launching: SPEC dumps 4.2.1, 4.2.2, 4.3.1, 4.3.2
// ---------------------------------------------------------------------------------------------

#[test]
fn handshake_dump_both_directions() {
    // SPEC 4.2.1: server to client and client to server are the same octets.
    let h = "05 00 08 00 71 17 00 00";
    cli_round(
        h,
        &ClientPdu::Handshake(Handshake {
            build_number: 0x1771,
        }),
    );
    srv_round(
        h,
        &ServerPdu::Handshake(Handshake {
            build_number: 0x1771,
        }),
    );
}

#[test]
fn handshake_ex_and_client_information() {
    // DERIVED from 2.2.2.2.3: header, buildNumber, railHandshakeFlags (HIDEF | SNAP_ARRANGE).
    srv_round(
        "13 00 0c 00 71 17 00 00 05 00 00 00",
        &ServerPdu::HandshakeEx(HandshakeEx {
            build_number: 0x1771,
            flags: handshake_ex::HIDEF | handshake_ex::SNAP_ARRANGE_SUPPORTED,
        }),
    );
    // SPEC 4.2.2.
    cli_round(
        "0b 00 08 00 01 00 00 00",
        &ClientPdu::Status(ClientStatus {
            flags: client_status::ALLOWLOCALMOVESIZE,
        }),
    );
}

#[test]
fn execute_dump_decodes_and_re_encodes() {
    // SPEC 4.3.1. The dump prints 96 octets for an orderLength of 94: the last two are a
    // tail the header does not count, so they are left out of the vector and tested below.
    let dump = "01 00 5e 00 08 00 14 00 26 00 18 00 7c 00 7c 00 \
        69 00 65 00 78 00 70 00 6c 00 6f 00 72 00 65 00 \
        66 00 3a 00 5c 00 77 00 69 00 6e 00 64 00 6f 00 \
        77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 \
        6d 00 33 00 32 00 77 00 77 00 77 00 2e 00 62 00 \
        69 00 6e 00 67 00 2e 00 63 00 6f 00 6d 00";
    let want = ClientPdu::Exec(ClientExec {
        flags: exec_flag::EXPAND_ARGUMENTS,
        exe_or_file: ws("||iexplore"),
        working_dir: ws(r"f:\windows\system32"),
        arguments: ws("www.bing.com"),
    });
    cli_round(dump, &want);
    let mut with_tail = hex(dump);
    with_tail.extend_from_slice(&[0, 0]);
    assert_eq!(
        ClientPdu::decode(&with_tail),
        Err(Error::Invalid("rail orderLength"))
    );
}

#[test]
fn execute_result_dump() {
    // SPEC 4.3.2.
    srv_round(
        "80 00 24 00 08 00 03 00 15 00 00 00 00 00 14 00 \
         7c 00 7c 00 57 00 72 00 6f 00 6e 00 67 00 41 00 70 00 70 00",
        &ServerPdu::ExecResult(ExecResult {
            flags: exec_flag::EXPAND_ARGUMENTS,
            exec_result: exec_result::E_NOT_IN_ALLOWLIST,
            raw_result: 0x15,
            exe_or_file: ws("||WrongApp"),
        }),
    );
}

#[test]
fn execute_limits_and_flag_rules() {
    let ok = ClientExec {
        flags: 0,
        exe_or_file: ws("a"),
        working_dir: WString::default(),
        arguments: WString::default(),
    };
    assert!(ClientPdu::Exec(ok.clone()).encode().is_ok());
    // ExeOrFile is required (2.2.2.3.1: the length MUST be nonzero).
    let empty = ClientExec {
        exe_or_file: WString::default(),
        ..ok.clone()
    };
    assert_eq!(
        ClientPdu::Exec(empty).encode(),
        Err(Error::Invalid("execute ExeOrFile empty"))
    );
    // 520 octets is the most for ExeOrFile and WorkingDir, 16000 for Arguments.
    let long = |n: usize| WString::new(vec![0x41; n]);
    let at_max = ClientExec {
        exe_or_file: long(260),
        working_dir: long(260),
        arguments: long(8000),
        ..ok.clone()
    };
    let bytes = ClientPdu::Exec(at_max.clone()).encode().unwrap();
    assert_eq!(ClientPdu::decode(&bytes).unwrap(), ClientPdu::Exec(at_max));
    for over in [
        ClientExec {
            exe_or_file: long(261),
            ..ok.clone()
        },
        ClientExec {
            working_dir: long(261),
            ..ok.clone()
        },
        ClientExec {
            arguments: long(8001),
            ..ok.clone()
        },
    ] {
        assert!(matches!(
            ClientPdu::Exec(over).encode(),
            Err(Error::TooLong(_))
        ));
    }
    // TRANSLATE_FILES needs FILE (2.2.2.3.1, flag B).
    let bad = ClientExec {
        flags: exec_flag::TRANSLATE_FILES,
        ..ok.clone()
    };
    assert!(ClientPdu::Exec(bad).encode().is_err());
    let good = ClientExec {
        flags: exec_flag::TRANSLATE_FILES | exec_flag::FILE,
        ..ok
    };
    assert!(ClientPdu::Exec(good).encode().is_ok());
    // An odd length field is refused on decode.
    let mut raw = ClientPdu::Exec(ClientExec {
        flags: 0,
        exe_or_file: ws("ab"),
        working_dir: WString::default(),
        arguments: WString::default(),
    })
    .encode()
    .unwrap();
    raw[6] = 3;
    assert!(ClientPdu::decode(&raw).is_err());
}

// ---------------------------------------------------------------------------------------------
// Local client events, window moves: SPEC dumps 4.5.x, 4.6.x, 4.7.1, 4.8.1
// ---------------------------------------------------------------------------------------------

#[test]
fn client_event_dumps() {
    // SPEC 4.5.1 Activate.
    cli_round(
        "02 00 09 00 4e 01 01 00 01",
        &ClientPdu::Activate {
            window_id: 0x1014e,
            enabled: true,
        },
    );
    // SPEC 4.5.2 System Menu, a negative Left.
    cli_round(
        "0c 00 0c 00 22 01 09 00 a4 ff 4a 02",
        &ClientPdu::SysMenu(SysMenu {
            window_id: 0x90122,
            left: -92,
            top: 0x024a,
        }),
    );
    // SPEC 4.5.3 System Command, SC_MINIMIZE.
    cli_round(
        "04 00 0a 00 52 00 02 00 20 f0",
        &ClientPdu::SysCommand(SysCommand {
            window_id: 0x20052,
            command: sys_command::SC_MINIMIZE,
        }),
    );
    // SPEC 4.5.4 Notify Event, NIN_BALLOONSHOW... the dump's Message is 0x0204 (WM_RBUTTONDOWN).
    cli_round(
        "06 00 10 00 aa 01 02 00 02 00 00 00 04 02 00 00",
        &ClientPdu::NotifyEvent(NotifyEvent {
            window_id: 0x201aa,
            notify_icon_id: 2,
            message: 0x204,
        }),
    );
    // SPEC 4.5.6 Get Application ID.
    cli_round(
        "0e 00 08 00 52 00 02 00",
        &ClientPdu::GetAppId { window_id: 0x20052 },
    );
    // SPEC 4.6.1 Window Move.
    cli_round(
        "08 00 10 00 20 00 02 00 09 03 00 01 db 05 88 01",
        &ClientPdu::WindowMove(WindowRect {
            window_id: 0x20020,
            left: 0x0309,
            top: 0x0100,
            right: 0x05db,
            bottom: 0x0188,
        }),
    );
}

#[test]
fn language_bar_dump_both_directions() {
    // SPEC 4.5.5 (the dump omits the offsets; the three fields are as printed).
    cli_round("0d 00 08 00 01 00 00 00", &ClientPdu::LangBar { status: 1 });
    srv_round("0d 00 08 00 01 00 00 00", &ServerPdu::LangBar { status: 1 });
}

#[test]
fn server_window_dumps() {
    // SPEC 4.6.2 Move/Size Start: BOTTOMRIGHT at (0x052c, 0x03e9).
    srv_round(
        "09 00 10 00 94 00 01 00 01 00 08 00 2c 05 e9 03",
        &ServerPdu::LocalMoveSize(LocalMoveSize {
            window_id: 0x10094,
            start: true,
            move_size_type: wmsz::BOTTOMRIGHT,
            x: 0x052c,
            y: 0x03e9,
        }),
    );
    // DERIVED from 2.2.2.7.3: the End PDU has IsMoveSizeStart 0.
    srv_round(
        "09 00 10 00 94 00 01 00 00 00 09 00 10 00 20 00",
        &ServerPdu::LocalMoveSize(LocalMoveSize {
            window_id: 0x10094,
            start: false,
            move_size_type: wmsz::MOVE,
            x: 16,
            y: 32,
        }),
    );
    // SPEC 4.6.3 Min Max Info.
    srv_round(
        "0a 00 18 00 94 00 01 00 48 06 b8 04 00 00 00 00 70 00 1b 00 4c 06 bc 04",
        &ServerPdu::MinMaxInfo(MinMaxInfo {
            window_id: 0x10094,
            max_width: 0x0648,
            max_height: 0x04b8,
            max_pos_x: 0,
            max_pos_y: 0,
            min_track_width: 0x70,
            min_track_height: 0x1b,
            max_track_width: 0x064c,
            max_track_height: 0x04bc,
        }),
    );
    // SPEC 4.7.1 Z-Order Sync.
    srv_round(
        "14 00 08 00 10 05 40 00",
        &ServerPdu::ZOrderSync {
            window_id_marker: 0x0040_0510,
        },
    );
    // SPEC 4.8.1 Power Display Request.
    srv_round(
        "16 00 08 00 01 00 00 00",
        &ServerPdu::PowerDisplayRequest { active: true },
    );
}

#[test]
fn move_size_type_and_power_state_are_checked() {
    for bad in [0u16, 12, 0x1000] {
        let mut raw = hex("09 00 10 00 94 00 01 00 01 00 08 00 2c 05 e9 03");
        raw[10..12].copy_from_slice(&bad.to_le_bytes());
        assert!(ServerPdu::decode(&raw).is_err(), "type {bad}");
    }
    assert!(ServerPdu::decode(&hex("16 00 08 00 02 00 00 00")).is_err());
}

#[test]
fn application_id_dump_and_widths() {
    // SPEC 4.5.7: a 512-octet ApplicationId, orderLength 520.
    let mut raw = hex("0f 00 08 02 52 00 02 00");
    let mut field: Vec<u8> = "microsoft.windows.notepad"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    field.resize(512, 0);
    raw.extend_from_slice(&field);
    let want = ServerPdu::AppId(AppIdResponse {
        window_id: 0x20052,
        application_id: ws("microsoft.windows.notepad"),
    });
    assert_eq!(ServerPdu::decode(&raw).unwrap(), want);
    assert_eq!(want.encode().unwrap(), raw);

    // 2.2.2.8.1 prints 520 octets for the same field; a PDU with that width is accepted too.
    let mut wide = hex("0f 00 10 02 52 00 02 00");
    field.resize(520, 0);
    wide.extend_from_slice(&field);
    assert_eq!(ServerPdu::decode(&wide).unwrap(), want);

    // Any other width is refused, and a string that cannot keep a NUL is not encoded.
    let mut odd = hex("0f 00 0a 02 52 00 02 00");
    odd.extend_from_slice(&[0; 514]);
    assert!(ServerPdu::decode(&odd).is_err());
    let too_long = ServerPdu::AppId(AppIdResponse {
        window_id: 1,
        application_id: WString::new(vec![0x41; 256]),
    });
    assert!(matches!(too_long.encode(), Err(Error::TooLong(_))));
}

#[test]
fn application_id_extended_round_trip() {
    // DERIVED from 2.2.2.8.2.
    let pdu = ServerPdu::AppIdEx(AppIdResponseEx {
        window_id: 7,
        application_id: ws("app.id"),
        process_id: 4242,
        process_image_name: ws(r"C:\Windows\notepad.exe"),
    });
    let raw = pdu.encode().unwrap();
    assert_eq!(raw.len(), 4 + 4 + 512 + 4 + 512);
    assert_eq!(&raw[..4], &[0x18, 0x00, 0x0c, 0x04]);
    assert_eq!(ServerPdu::decode(&raw).unwrap(), pdu);
}

// ---------------------------------------------------------------------------------------------
// System parameters
// ---------------------------------------------------------------------------------------------

#[test]
fn high_contrast_dump() {
    // SPEC 4.4.1: SPI_SETHIGHCONTRAST, Flags 0x7e, a ColorScheme of one NUL unit.
    cli_round(
        "03 00 12 00 43 00 00 00 7e 00 00 00 02 00 00 00 00 00",
        &ClientPdu::SysParam(ClientSysParam::HighContrast(HighContrast {
            flags: 0x7e,
            color_scheme: WString::new(vec![0]),
        })),
    );
}

#[test]
fn every_client_system_parameter_round_trips() {
    use ClientSysParam as P;
    let all = vec![
        P::DragFullWindows(true),
        P::KeyboardCues(false),
        P::KeyboardPref(true),
        P::MouseButtonSwap(true),
        P::WorkArea(Rect16 {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        }),
        P::DisplayChange(Rect16 {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        }),
        P::TaskbarPos(Rect16 {
            left: 0,
            top: 1040,
            right: 1920,
            bottom: 1080,
        }),
        P::CaretWidth(2),
        P::StickyKeys(0x1_00FF),
        P::ToggleKeys(0x13),
        P::FilterKeys(FilterKeys {
            flags: 0x7f,
            wait_time: 1,
            delay_time: 2,
            repeat_time: 3,
            bounce_time: 4,
        }),
        P::DisplayAnimationsEnabled(true),
        P::DisplayAdvancedEffectsEnabled(false),
        P::DisplayAutoHideScrollbars(true),
        P::DisplayMessageDuration(5),
        P::ClosedCaption {
            param: spi::RAIL_CLOSED_CAPTION_FONT_COLOR,
            value: 3,
        },
        P::ClosedCaption {
            param: spi::RAIL_CLOSED_CAPTION_REGION_OPACITY,
            value: 1,
        },
        P::AccentColor(AccentColor {
            fields_valid_flags: 0x0801,
            accent_color: 0xFF00_00FF,
            colorization_color: 1,
            colorization_color_balance: 2,
            colorization_afterglow: 3,
            colorization_afterglow_balance: 4,
            colorization_blur_balance: 5,
            colorization_glass_attribute: 6,
            color_prevalence: 7,
            enable_window_colorization: 8,
            accent_color_menu: 9,
            start_color_menu: 10,
            accent_palette: vec![1, 2, 3, 4, 5, 6, 7, 8],
        }),
        P::SystemUsesLightTheme(true),
        P::AppsUseLightTheme(false),
    ];
    for p in all {
        let pdu = ClientPdu::SysParam(p.clone());
        let raw = pdu.encode().unwrap();
        assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), order_type::SYSPARAM);
        assert_eq!(usize::from(u16::from_le_bytes([raw[2], raw[3]])), raw.len());
        assert_eq!(
            u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            p.param_id()
        );
        assert_eq!(ClientPdu::decode(&raw).unwrap(), pdu, "{p:?}");
    }
}

#[test]
fn system_parameter_body_sizes_follow_2_2_2_4_1() {
    // DERIVED: a boolean body is one octet, a rectangle eight, caret width four, filter keys 20.
    let size = |p: ClientSysParam| ClientPdu::SysParam(p).encode().unwrap().len() - 8;
    assert_eq!(size(ClientSysParam::DragFullWindows(true)), 1);
    assert_eq!(size(ClientSysParam::WorkArea(Rect16::default())), 8);
    assert_eq!(size(ClientSysParam::CaretWidth(1)), 4);
    assert_eq!(
        size(ClientSysParam::FilterKeys(FilterKeys {
            flags: 0,
            wait_time: 0,
            delay_time: 0,
            repeat_time: 0,
            bounce_time: 0
        })),
        20
    );
    assert_eq!(size(ClientSysParam::SystemUsesLightTheme(true)), 4);
    // The minimum caret width is 1; a closed-caption id outside 0xF006..=0xF00E is not one.
    assert!(
        ClientPdu::SysParam(ClientSysParam::CaretWidth(0))
            .encode()
            .is_err()
    );
    assert!(
        ClientPdu::SysParam(ClientSysParam::ClosedCaption {
            param: 0xF00F,
            value: 0
        })
        .encode()
        .is_err()
    );
    // A boolean body with an octet too many is refused, as is an unknown parameter.
    assert!(ClientPdu::decode(&hex("03 00 0a 00 25 00 00 00 01 00")).is_err());
    assert!(ClientPdu::decode(&hex("03 00 09 00 99 99 00 00 01")).is_err());
}

#[test]
fn server_system_parameters() {
    // DERIVED from 2.2.2.5.1: SPI_SETSCREENSAVEACTIVE 0x11 and SPI_SETSCREENSAVESECURE 0x77.
    srv_round(
        "03 00 09 00 11 00 00 00 01",
        &ServerPdu::SysParam(ServerSysParam::ScreenSaveActive(true)),
    );
    srv_round(
        "03 00 09 00 77 00 00 00 00",
        &ServerPdu::SysParam(ServerSysParam::ScreenSaveSecure(false)),
    );
    // The client reads 0x0003 differently: 0x11 is not a client parameter.
    assert!(ClientPdu::decode(&hex("03 00 09 00 11 00 00 00 01")).is_err());
}

#[test]
fn extended_parameters_name_the_handshake_flag_that_gates_them() {
    use ClientSysParam as P;
    assert_eq!(P::DragFullWindows(true).required_handshake_flag(), None);
    assert_eq!(
        P::CaretWidth(1).required_handshake_flag(),
        Some(handshake_ex::EXTENDED_SPI_SUPPORTED)
    );
    assert_eq!(
        P::FilterKeys(FilterKeys {
            flags: 0,
            wait_time: 0,
            delay_time: 0,
            repeat_time: 0,
            bounce_time: 0
        })
        .required_handshake_flag(),
        Some(handshake_ex::EXTENDED_SPI_SUPPORTED)
    );
    assert_eq!(
        P::DisplayAnimationsEnabled(true).required_handshake_flag(),
        Some(handshake_ex::EXTENDED_SPI_2_SUPPORTED)
    );
    assert_eq!(
        P::ClosedCaption {
            param: 0xF00E,
            value: 0
        }
        .required_handshake_flag(),
        Some(handshake_ex::EXTENDED_SPI_2_SUPPORTED)
    );
    assert_eq!(
        P::SystemUsesLightTheme(true).required_handshake_flag(),
        Some(handshake_ex::EXTENDED_SPI_3_SUPPORTED)
    );
}

// ---------------------------------------------------------------------------------------------
// Language, IME, cloak, taskbar, snap, accessibility: DERIVED from 2.2.2.x
// ---------------------------------------------------------------------------------------------

#[test]
fn language_profile_information() {
    // DERIVED from 2.2.2.10.1: type 1 (input processor), LANGID 0x0411, the Japanese IME CLSID,
    // the Microsoft Japanese IME profile, HKL 0xE0010411. GUIDs go on the wire as Data1 (LE),
    // Data2 (LE), Data3 (LE), then 8 octets.
    let pdu = ClientPdu::LanguageImeInfo(LanguageImeInfo {
        profile_type: TF_PROFILETYPE_INPUTPROCESSOR,
        language_id: 0x0411,
        language_profile_clsid: GUID_MSIME_JPN,
        profile_guid: GUID_PROFILE_MSIME_JPN,
        keyboard_layout: 0xE001_0411,
    });
    let want = "11 00 2e 00 01 00 00 00 11 04 \
        5f 83 b5 03 3c f0 1b 41 9c e2 aa 23 e1 17 1e 36 \
        d9 93 6c a7 23 55 90 4e aa fa 4d b1 12 f9 ac 76 \
        11 04 01 e0";
    assert_eq!(pdu.encode().unwrap(), hex(want));
    assert_eq!(ClientPdu::decode(&hex(want)).unwrap(), pdu);
    assert_eq!(hex(want).len(), 46);
}

#[test]
fn keyboard_layout_profiles_need_null_guids() {
    // 2.2.2.10.1: both GUIDs MUST be GUID_NULL for TF_PROFILETYPE_KEYBOARDLAYOUT.
    let layout = |clsid, guid| {
        ClientPdu::LanguageImeInfo(LanguageImeInfo {
            profile_type: TF_PROFILETYPE_KEYBOARDLAYOUT,
            language_id: 0x0409,
            language_profile_clsid: clsid,
            profile_guid: guid,
            keyboard_layout: 0x0409_0409,
        })
    };
    let good = layout(GUID_NULL, GUID_NULL).encode().unwrap();
    assert_eq!(
        ClientPdu::decode(&good).unwrap(),
        layout(GUID_NULL, GUID_NULL)
    );
    assert!(layout(GUID_CHSIME, GUID_NULL).encode().is_err());
    assert!(layout(GUID_NULL, GUID_PROFILE_PINYIN).encode().is_err());
    let mut raw = good;
    raw[10] = 1; // CLSID no longer null
    assert!(ClientPdu::decode(&raw).is_err());
}

#[test]
fn compartment_cloak_taskbar_and_the_small_ones() {
    let comp = Compartment {
        ime_state: 1,
        ime_conv_mode: 0x09,
        ime_sentence_mode: 0,
        kana_mode: 1,
    };
    let comp_bytes = "12 00 14 00 01 00 00 00 09 00 00 00 00 00 00 00 01 00 00 00";
    cli_round(comp_bytes, &ClientPdu::Compartment(comp));
    srv_round(comp_bytes, &ServerPdu::Compartment(comp));

    // Cloak: both directions, 0 or 1 only.
    cli_round(
        "15 00 09 00 05 00 00 00 01",
        &ClientPdu::Cloak {
            window_id: 5,
            cloaked: true,
        },
    );
    srv_round(
        "15 00 09 00 05 00 00 00 00",
        &ServerPdu::Cloak {
            window_id: 5,
            cloaked: false,
        },
    );
    assert!(ServerPdu::decode(&hex("15 00 09 00 05 00 00 00 02")).is_err());

    // Taskbar Tab Info: all five messages, others refused.
    for m in 1..=5u32 {
        let pdu = ServerPdu::TaskbarInfo(TaskbarInfo {
            message: m,
            window_id_tab: 0x30,
            body: 0x40,
        });
        let raw = pdu.encode().unwrap();
        assert_eq!(raw.len(), 16);
        assert_eq!(ServerPdu::decode(&raw).unwrap(), pdu);
    }
    for m in [0u32, 6] {
        assert!(
            ServerPdu::TaskbarInfo(TaskbarInfo {
                message: m,
                window_id_tab: 0,
                body: 0
            })
            .encode()
            .is_err()
        );
    }

    // Window Snap shares the Window Move body under orderType 0x0017.
    cli_round(
        "17 00 10 00 20 00 02 00 09 03 00 01 db 05 88 01",
        &ClientPdu::WindowSnap(WindowRect {
            window_id: 0x20020,
            left: 0x0309,
            top: 0x0100,
            right: 0x05db,
            bottom: 0x0188,
        }),
    );

    // Text scale 100..=225, caret blink with INFINITE.
    cli_round(
        "19 00 08 00 e1 00 00 00",
        &ClientPdu::TextScale { factor: 225 },
    );
    assert!(ClientPdu::TextScale { factor: 99 }.encode().is_err());
    assert!(ClientPdu::TextScale { factor: 226 }.encode().is_err());
    cli_round(
        "1a 00 08 00 ff ff ff ff",
        &ClientPdu::CaretBlink { rate: 0xFFFF_FFFF },
    );
}

#[test]
fn system_command_must_be_listed() {
    assert!(
        ClientPdu::SysCommand(SysCommand {
            window_id: 1,
            command: 0xF040
        })
        .encode()
        .is_err()
    );
    for c in [
        0xF000u16, 0xF010, 0xF020, 0xF030, 0xF060, 0xF100, 0xF120, 0xF160,
    ] {
        assert!(
            ClientPdu::SysCommand(SysCommand {
                window_id: 1,
                command: c
            })
            .encode()
            .is_ok()
        );
    }
}

#[test]
fn header_length_must_match_the_buffer() {
    let good = hex("05 00 08 00 71 17 00 00");
    assert!(ClientPdu::decode(&good).is_ok());
    assert_eq!(ClientPdu::decode(&good[..7]), Err(Error::Truncated));
    assert_eq!(ClientPdu::decode(&good[..3]), Err(Error::Truncated));
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(
        ClientPdu::decode(&longer),
        Err(Error::Invalid("rail orderLength"))
    );
    let mut short = good;
    short[2] = 3;
    assert_eq!(
        ClientPdu::decode(&short),
        Err(Error::Invalid("rail orderLength"))
    );
    // A fixed body with an octet too many inside a consistent length is refused too.
    assert!(ClientPdu::decode(&hex("05 00 09 00 71 17 00 00 00")).is_err());
    // A server orderType is not a client PDU and the other way round.
    assert!(ClientPdu::decode(&hex("80 00 04 00")).is_err());
    assert!(ServerPdu::decode(&hex("0b 00 08 00 01 00 00 00")).is_err());
}

// ---------------------------------------------------------------------------------------------
// Capability sets
// ---------------------------------------------------------------------------------------------

#[test]
fn capability_sets_round_trip_and_validate() {
    // DERIVED from 2.2.1.1.1: type 0x0017, length 8, SUPPORTED | HANDSHAKE_EX (0x81).
    let rp = RemoteProgramsCaps {
        rail_support_level: level::SUPPORTED | level::HANDSHAKE_EX_SUPPORTED,
    };
    assert_eq!(rp.encode().unwrap(), hex("17 00 08 00 81 00 00 00"));
    assert_eq!(
        RemoteProgramsCaps::decode(&hex("17 00 08 00 81 00 00 00")).unwrap(),
        rp
    );
    // Every other flag MUST be 0 when SUPPORTED is 0; bits above bit 7 are not defined.
    assert!(
        RemoteProgramsCaps {
            rail_support_level: level::DOCKED_LANGBAR_SUPPORTED
        }
        .encode()
        .is_err()
    );
    assert!(
        RemoteProgramsCaps {
            rail_support_level: 0x101
        }
        .encode()
        .is_err()
    );
    assert!(RemoteProgramsCaps::decode(&hex("18 00 08 00 01 00 00 00")).is_err());
    assert!(RemoteProgramsCaps::decode(&hex("17 00 09 00 01 00 00 00 00")).is_err());

    // DERIVED from 2.2.1.1.2: type 0x0018, length 11, level 2, 3 caches of 12 entries.
    let wl = WindowListCaps {
        wnd_support_level: window_level::SUPPORTED_EX,
        num_icon_caches: 3,
        num_icon_cache_entries: 12,
    };
    assert_eq!(
        wl.encode().unwrap(),
        hex("18 00 0b 00 02 00 00 00 03 0c 00")
    );
    assert_eq!(
        WindowListCaps::decode(&hex("18 00 0b 00 02 00 00 00 03 0c 00")).unwrap(),
        wl
    );
    assert!(WindowListCaps::decode(&hex("18 00 0b 00 03 00 00 00 03 0c 00")).is_err());
    assert_eq!(
        WindowListCaps::decode(&hex("18 00 0b 00 02 00 00 00 03 0c")),
        Err(Error::Truncated)
    );
}

#[test]
fn confirmed_window_caps_never_exceed_the_servers() {
    // 3.2.5.1.4: the minimum of the client's and the server's values.
    let server = WindowListCaps {
        wnd_support_level: window_level::SUPPORTED,
        num_icon_caches: 3,
        num_icon_cache_entries: 12,
    };
    let client = WindowListCaps {
        wnd_support_level: window_level::SUPPORTED_EX,
        num_icon_caches: 5,
        num_icon_cache_entries: 8,
    };
    assert_eq!(
        client.confirm(&server),
        WindowListCaps {
            wnd_support_level: window_level::SUPPORTED,
            num_icon_caches: 3,
            num_icon_cache_entries: 8,
        }
    );
}

// ---------------------------------------------------------------------------------------------
// Windowing orders
// ---------------------------------------------------------------------------------------------

/// SPEC 4.1.1.1, the 128 octets the dump shows.
const WINDOW_DUMP: &str = "2e 81 00 9e df 08 19 58 01 12 00 00 00 00 00 00 \
    00 cf 14 00 01 00 00 05 1a 00 46 00 69 00 6c 00 \
    65 00 20 00 45 00 78 00 70 00 6c 00 6f 00 72 00 \
    65 00 72 00 1b 01 00 00 34 01 00 00 07 00 00 00 \
    07 00 00 00 00 00 00 00 07 00 00 00 8d 00 00 00 \
    9a 00 00 00 8e 00 00 00 9a 00 00 00 e6 05 00 00 \
    42 03 00 00 01 00 00 00 00 00 e6 05 42 03 8d 00 \
    00 00 9a 00 00 00 01 00 00 00 00 00 e6 05 42 03";

fn explorer_window() -> WindowInfo {
    WindowInfo {
        window_id: 0x0012_0158,
        is_new: true,
        owner_window_id: Some(0),
        style: Some((0x14cf_0000, 0x100)),
        show_state: Some(5),
        title: Some(ws("File Explorer")),
        client_offset: Some((283, 308)),
        resize_margin_x: Some((7, 7)),
        resize_margin_y: Some((0, 7)),
        window_offset: Some((141, 154)),
        window_client_delta: Some((142, 154)),
        window_size: Some((1510, 834)),
        window_rects: Some(vec![Rect16 {
            left: 0,
            top: 0,
            right: 1510,
            bottom: 834,
        }]),
        visible_offset: Some((141, 154)),
        visibility_rects: Some(vec![Rect16 {
            left: 0,
            top: 0,
            right: 1510,
            bottom: 834,
        }]),
        enforce_server_zorder: Some(0),
        ..WindowInfo::default()
    }
}

#[test]
fn window_information_dump() {
    // The dump prints 128 octets and its OrderSize is 129: the flags (0x1908df9e) set
    // WINDOW_ORDER_FIELD_ENFORCE_SERVER_ZORDER, a one-octet field the dump does not show. The
    // vector appends 0, a value of this test's own.
    let mut raw = hex(WINDOW_DUMP);
    assert_eq!(raw.len(), 128);
    assert_eq!(
        WindowOrder::decode(&raw),
        Err(Error::Truncated),
        "the dump alone is shorter than its OrderSize"
    );
    raw.push(0);
    let (order, used) = WindowOrder::decode(&raw).unwrap();
    assert_eq!(used, 129);
    assert_eq!(order, WindowOrder::Window(explorer_window()));
    assert_eq!(order.encode().unwrap(), raw);
    // Octets inside OrderSize after the last defined field are skipped.
    let mut padded = raw.clone();
    padded[1] = 130;
    padded.push(0xEE);
    assert_eq!(WindowOrder::decode(&padded).unwrap(), (order, 130));
}

#[test]
fn deleted_window_dump() {
    // SPEC 4.1.1.2.
    let raw = hex("2e 0b 00 00 00 00 21 24 00 03 00");
    let want = WindowOrder::DeletedWindow { window_id: 0x30024 };
    assert_eq!(WindowOrder::decode(&raw).unwrap(), (want.clone(), 11));
    assert_eq!(want.encode().unwrap(), raw);
}

#[test]
fn window_fields_follow_their_flags() {
    // Every optional field alone and all at once, including the three that need
    // TS_WINDOW_LEVEL_SUPPORTED_EX.
    let all = WindowInfo {
        window_id: 9,
        is_new: false,
        owner_window_id: Some(8),
        style: Some((1, 2)),
        show_state: Some(3),
        title: Some(ws("t")),
        client_offset: Some((-1, -2)),
        client_area_size: Some((10, 20)),
        resize_margin_x: Some((1, 2)),
        resize_margin_y: Some((3, 4)),
        rp_content: Some(1),
        root_parent_handle: Some(0xABCD),
        window_offset: Some((-5, 6)),
        window_client_delta: Some((7, -8)),
        window_size: Some((30, 40)),
        window_rects: Some(vec![]),
        visible_offset: Some((9, 10)),
        visibility_rects: Some(vec![
            Rect16 {
                left: 1,
                top: 2,
                right: 3,
                bottom: 4
            };
            3
        ]),
        overlay_description: Some(ws("overlay")),
        icon_overlay_null: true,
        taskbar_button: Some(1),
        enforce_server_zorder: Some(1),
        app_bar_state: Some(1),
        app_bar_edge: Some(3),
    };
    assert!(all.needs_supported_ex());
    assert!(!explorer_window().needs_supported_ex());
    let order = WindowOrder::Window(all);
    let raw = order.encode().unwrap();
    assert_eq!(WindowOrder::decode(&raw).unwrap(), (order, raw.len()));

    // One field at a time: the flags word names exactly that field.
    let one = |w: WindowInfo, flag: u32| {
        let raw = WindowOrder::Window(WindowInfo { window_id: 1, ..w })
            .encode()
            .unwrap();
        let flags = u32::from_le_bytes([raw[3], raw[4], raw[5], raw[6]]);
        assert_eq!(flags, order_flag::TYPE_WINDOW | flag);
        assert_eq!(WindowOrder::decode(&raw).unwrap().1, raw.len());
    };
    one(
        WindowInfo {
            owner_window_id: Some(1),
            ..Default::default()
        },
        order_flag::FIELD_OWNER,
    );
    one(
        WindowInfo {
            style: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_STYLE,
    );
    one(
        WindowInfo {
            show_state: Some(0),
            ..Default::default()
        },
        order_flag::FIELD_SHOW,
    );
    one(
        WindowInfo {
            title: Some(ws("x")),
            ..Default::default()
        },
        order_flag::FIELD_TITLE,
    );
    one(
        WindowInfo {
            client_offset: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_CLIENTAREAOFFSET,
    );
    one(
        WindowInfo {
            client_area_size: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_CLIENTAREASIZE,
    );
    one(
        WindowInfo {
            resize_margin_x: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_RESIZE_MARGIN_X,
    );
    one(
        WindowInfo {
            resize_margin_y: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_RESIZE_MARGIN_Y,
    );
    one(
        WindowInfo {
            rp_content: Some(0),
            ..Default::default()
        },
        order_flag::FIELD_RPCONTENT,
    );
    one(
        WindowInfo {
            root_parent_handle: Some(1),
            ..Default::default()
        },
        order_flag::FIELD_ROOTPARENT,
    );
    one(
        WindowInfo {
            window_offset: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_WNDOFFSET,
    );
    one(
        WindowInfo {
            window_client_delta: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_CLIENTDELTA,
    );
    one(
        WindowInfo {
            window_size: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_WNDSIZE,
    );
    one(
        WindowInfo {
            window_rects: Some(vec![]),
            ..Default::default()
        },
        order_flag::FIELD_WNDRECTS,
    );
    one(
        WindowInfo {
            visible_offset: Some((1, 1)),
            ..Default::default()
        },
        order_flag::FIELD_VISOFFSET,
    );
    one(
        WindowInfo {
            visibility_rects: Some(vec![]),
            ..Default::default()
        },
        order_flag::FIELD_VISIBILITY,
    );
    one(
        WindowInfo {
            overlay_description: Some(ws("o")),
            ..Default::default()
        },
        order_flag::FIELD_OVERLAY_DESCRIPTION,
    );
    one(
        WindowInfo {
            icon_overlay_null: true,
            ..Default::default()
        },
        order_flag::FIELD_ICON_OVERLAY_NULL,
    );
    one(
        WindowInfo {
            taskbar_button: Some(0),
            ..Default::default()
        },
        order_flag::FIELD_TASKBAR_BUTTON,
    );
    one(
        WindowInfo {
            enforce_server_zorder: Some(0),
            ..Default::default()
        },
        order_flag::FIELD_ENFORCE_SERVER_ZORDER,
    );
    one(
        WindowInfo {
            app_bar_state: Some(0),
            ..Default::default()
        },
        order_flag::FIELD_APPBAR_STATE,
    );
    one(
        WindowInfo {
            app_bar_edge: Some(0),
            ..Default::default()
        },
        order_flag::FIELD_APPBAR_EDGE,
    );
}

#[test]
fn window_values_are_checked_both_ways() {
    let enc = |w: WindowInfo| WindowOrder::Window(w).encode();
    let base = WindowInfo {
        window_id: 1,
        ..Default::default()
    };
    assert!(
        enc(WindowInfo {
            show_state: Some(4),
            ..base.clone()
        })
        .is_err()
    );
    assert!(
        enc(WindowInfo {
            rp_content: Some(2),
            ..base.clone()
        })
        .is_err()
    );
    assert!(
        enc(WindowInfo {
            app_bar_edge: Some(4),
            ..base.clone()
        })
        .is_err()
    );
    // A title is at most 520 octets.
    assert!(
        enc(WindowInfo {
            title: Some(WString::new(vec![65; 260])),
            ..base.clone()
        })
        .is_ok()
    );
    assert!(
        enc(WindowInfo {
            title: Some(WString::new(vec![65; 261])),
            ..base.clone()
        })
        .is_err()
    );
    // Decoding: a show state outside the list, an unknown flag, a count the octets cannot hold.
    let mut raw = enc(WindowInfo {
        show_state: Some(5),
        ..base.clone()
    })
    .unwrap();
    *raw.last_mut().unwrap() = 4;
    assert!(WindowOrder::decode(&raw).is_err());
    let mut unknown = enc(base.clone()).unwrap();
    unknown[3] |= 0x20; // 0x20 is no window field
    assert_eq!(
        WindowOrder::decode(&unknown),
        Err(Error::Unsupported("window order flag"))
    );
    let mut rects = enc(WindowInfo {
        window_rects: Some(vec![]),
        ..base
    })
    .unwrap();
    let end = rects.len();
    rects[end - 2] = 0xFF;
    rects[end - 1] = 0xFF;
    assert_eq!(WindowOrder::decode(&rects), Err(Error::Truncated));
}

#[test]
fn window_icon_and_cached_icon() {
    // DERIVED from 2.2.1.3.1.2.2, 2.2.1.2.3: a 2x2 32-bit icon, no colour table.
    let icon = IconInfo {
        cache_entry: 1,
        cache_id: 0,
        bpp: 32,
        width: 2,
        height: 2,
        color_table: None,
        bits_mask: vec![0xC0, 0xC0],
        bits_color: (0..16).collect(),
    };
    let order = WindowOrder::Icon(WindowIcon {
        window_id: 0x20,
        is_new: true,
        big: true,
        overlay: false,
        icon: icon.clone(),
    });
    let raw = order.encode().unwrap();
    // flags: WINDOW | NEW | ICON | ICON_BIG.
    assert_eq!(&raw[3..7], &[0x00, 0x20, 0x00, 0x51]);
    assert_eq!(raw.len(), 11 + 4 + 2 + 2 + 2 + 2 + 2 + 16);
    assert_eq!(WindowOrder::decode(&raw).unwrap(), (order, raw.len()));

    // A 4-bit icon carries CbColorTable and the table sits between the two bitmaps.
    let paletted = IconInfo {
        bpp: 4,
        color_table: Some(vec![9; 8]),
        bits_color: vec![7; 2],
        ..icon.clone()
    };
    let p = WindowOrder::Icon(WindowIcon {
        window_id: 0x20,
        is_new: false,
        big: false,
        overlay: true,
        icon: paletted,
    });
    let pr = p.encode().unwrap();
    assert_eq!(WindowOrder::decode(&pr).unwrap(), (p, pr.len()));
    // Colour depth and table presence must agree.
    let bad_depth = IconInfo {
        bpp: 5,
        ..icon.clone()
    };
    let bad_table = IconInfo {
        color_table: Some(vec![]),
        ..icon
    };
    for i in [bad_depth, bad_table] {
        assert!(
            WindowOrder::Icon(WindowIcon {
                window_id: 1,
                is_new: false,
                big: false,
                overlay: false,
                icon: i
            })
            .encode()
            .is_err()
        );
    }

    // DERIVED from 2.2.1.3.1.2.3.
    let cached = WindowOrder::CachedIcon(WindowCachedIcon {
        window_id: 0x20,
        is_new: false,
        big: false,
        overlay: true,
        cached: CachedIconInfo {
            cache_entry: 0x0102,
            cache_id: 3,
        },
    });
    let cr = cached.encode().unwrap();
    assert_eq!(cr, hex("2e 0e 00 00 00 10 81 20 00 00 00 02 01 03"));
    assert_eq!(WindowOrder::decode(&cr).unwrap(), (cached, 14));
}

/// SPEC 4.1.1.3: the octets the dump prints (0x120 of the 1181); the icon data it elides is
/// continued with zeros in the test.
const NOTIFY_DUMP: &str = "2e 9d 04 01 00 00 52 8e 00 01 00 d2 9c 00 00 40 \
    00 2a 20 0e 20 43 00 6f 00 6d 00 6d 00 75 00 6e \
    00 69 00 63 00 61 00 74 00 6f 00 72 00 20 00 2d \
    00 20 00 4e 00 6f 00 74 00 20 00 73 00 69 00 67 \
    00 6e 00 65 00 64 00 20 00 69 00 6e 00 0e 20 2c \
    20 00 00 02 20 10 00 10 00 40 00 00 04 fe 03 00 \
    00 fc 01 00 00 fc 01 00 00 c0 01 00 00 80 00 00 \
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
    00 00 00 00 00 00 00 00 00 00 00 00 00 80 00 00 \
    00 80 01 00 00 f0 3f 00 00 f8 7f 00 00 00 00 00 \
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
    00 00 00 00 00 00 00 00 00 18 36 80 18 1e 38 7f \
    9c 19 35 96 ef 1a 3c b5 fe 1e 3e ad ee 15 34 8c \
    8d 14 30 77 1b 00 00 00 00 00 00 00 00 00 00 00 \
    00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
    00 00 00 00 00 1c 38 85 17 1a 34 87 c6 17 31 9d \
    ff 0d 2c af ff 15 39 cd ff 1a 42 e3 ff 22 49 e0 \
    fc 17 39 a4 c1 13 30 78 1b 00 00 00 00 00 00 00";

#[test]
fn notification_icon_dump() {
    let mut raw = hex(NOTIFY_DUMP);
    assert_eq!(raw.len(), 0x120);
    raw.resize(1181, 0);
    let (order, used) = WindowOrder::decode(&raw).unwrap();
    assert_eq!(used, 1181);
    let WindowOrder::NotifyIcon(n) = &order else {
        panic!("not a notification icon: {order:?}")
    };
    assert_eq!(n.window_id, 0x0001_008e);
    assert_eq!(n.notify_icon_id, 0x9cd2);
    assert!(n.is_new);
    assert_eq!(n.version, None);
    assert_eq!(n.info_tip, None);
    assert_eq!(n.state, None);
    assert_eq!(n.cached_icon, None);
    let tip = n.tool_tip.as_ref().unwrap();
    assert_eq!(tip.len(), 32);
    assert!(tip.to_string_lossy().contains("Communicator"));
    let icon = n.icon.as_ref().unwrap();
    assert_eq!(
        (
            icon.cache_entry,
            icon.cache_id,
            icon.bpp,
            icon.width,
            icon.height
        ),
        (0, 2, 32, 16, 16)
    );
    assert_eq!((icon.bits_mask.len(), icon.bits_color.len()), (64, 1024));
    assert_eq!(icon.color_table, None);
    assert_eq!(order.encode().unwrap(), raw);
}

#[test]
fn notification_icon_deleted_dump_and_fields() {
    // SPEC 4.1.1.4. The dump's flags (0x62000001) carry tooltip and icon bits besides NOTIFY and
    // DELETED; the text says a deleted order holds no other information, so they are ignored.
    let raw = hex("2e 0f 00 01 00 00 62 f4 01 03 00 00 00 00 00");
    let want = WindowOrder::DeletedNotifyIcon {
        window_id: 0x301f4,
        notify_icon_id: 0,
    };
    assert_eq!(WindowOrder::decode(&raw).unwrap(), (want.clone(), 15));
    assert_eq!(
        want.encode().unwrap(),
        hex("2e 0f 00 00 00 00 22 f4 01 03 00 00 00 00 00")
    );

    // Every optional field, with a cached icon in place of an icon.
    let full = WindowOrder::NotifyIcon(NotifyIconInfo {
        window_id: 5,
        notify_icon_id: 6,
        is_new: true,
        version: Some(4),
        tool_tip: Some(ws("tip")),
        info_tip: Some(InfoTip {
            timeout: 5000,
            info_flags: 1,
            text: ws("balloon"),
            title: ws("title"),
        }),
        state: Some(1),
        icon: None,
        cached_icon: Some(CachedIconInfo {
            cache_entry: 4,
            cache_id: 1,
        }),
    });
    let r = full.encode().unwrap();
    assert_eq!(WindowOrder::decode(&r).unwrap(), (full, r.len()));
}

#[test]
fn notification_icon_rules() {
    let base = NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 2,
        is_new: false,
        version: None,
        tool_tip: None,
        info_tip: None,
        state: None,
        icon: None,
        cached_icon: None,
    };
    let enc = |n: NotifyIconInfo| WindowOrder::NotifyIcon(n).encode();
    assert!(enc(base.clone()).is_ok());
    // A new icon needs an icon or a cached icon, never both.
    assert!(
        enc(NotifyIconInfo {
            is_new: true,
            ..base.clone()
        })
        .is_err()
    );
    let c = CachedIconInfo {
        cache_entry: 0,
        cache_id: 0,
    };
    let i = IconInfo {
        cache_entry: 0,
        cache_id: 0,
        bpp: 1,
        width: 1,
        height: 1,
        color_table: Some(vec![]),
        bits_mask: vec![],
        bits_color: vec![],
    };
    assert!(
        enc(NotifyIconInfo {
            icon: Some(i.clone()),
            cached_icon: Some(c),
            ..base.clone()
        })
        .is_err()
    );
    assert!(
        enc(NotifyIconInfo {
            is_new: true,
            icon: Some(i),
            ..base.clone()
        })
        .is_ok()
    );
    // Version 0, 3 or 4; balloon text 510 octets, balloon title 126.
    assert!(
        enc(NotifyIconInfo {
            version: Some(2),
            ..base.clone()
        })
        .is_err()
    );
    let tip = |n: usize, t: usize| InfoTip {
        timeout: 0,
        info_flags: 0,
        text: WString::new(vec![65; n]),
        title: WString::new(vec![65; t]),
    };
    assert!(
        enc(NotifyIconInfo {
            info_tip: Some(tip(255, 63)),
            ..base.clone()
        })
        .is_ok()
    );
    assert!(
        enc(NotifyIconInfo {
            info_tip: Some(tip(256, 0)),
            ..base.clone()
        })
        .is_err()
    );
    assert!(
        enc(NotifyIconInfo {
            info_tip: Some(tip(0, 64)),
            ..base
        })
        .is_err()
    );
}

#[test]
fn desktop_dumps() {
    // SPEC 4.1.1.5, with the window ids of the annotation (the hex row of the dump omits the
    // first one; 20 octets is what OrderSize says).
    let raw = hex("2e 14 00 30 00 00 04 a0 00 01 00 02 66 00 02 00 a0 00 01 00");
    let want = WindowOrder::Desktop(MonitoredDesktop {
        active_window_id: Some(0x1_00a0),
        window_ids: Some(vec![0x2_0066, 0x1_00a0]),
        ..MonitoredDesktop::default()
    });
    assert_eq!(WindowOrder::decode(&raw).unwrap(), (want.clone(), 20));
    assert_eq!(want.encode().unwrap(), raw);

    // SPEC 4.1.1.6.
    let raw = hex("2e 07 00 01 00 00 04");
    assert_eq!(
        WindowOrder::decode(&raw).unwrap(),
        (WindowOrder::NonMonitoredDesktop, 7)
    );
    assert_eq!(WindowOrder::NonMonitoredDesktop.encode().unwrap(), raw);
}

#[test]
fn desktop_synchronisation_flags() {
    // 1.3.2.3 and 2.2.1.3.3.2.1: ARC_BEGAN needs HOOKED; ARC_COMPLETED stands alone.
    let began = WindowOrder::Desktop(MonitoredDesktop {
        hooked: true,
        arc_began: true,
        ..MonitoredDesktop::default()
    });
    assert_eq!(began.encode().unwrap(), hex("2e 07 00 0a 00 00 04"));
    assert_eq!(
        WindowOrder::decode(&hex("2e 07 00 0a 00 00 04")).unwrap().0,
        began
    );
    let done = WindowOrder::Desktop(MonitoredDesktop {
        arc_completed: true,
        ..MonitoredDesktop::default()
    });
    assert_eq!(done.encode().unwrap(), hex("2e 07 00 04 00 00 04"));
    assert_eq!(
        WindowOrder::decode(&hex("2e 07 00 04 00 00 04")).unwrap().0,
        done
    );
    assert!(
        WindowOrder::Desktop(MonitoredDesktop {
            arc_began: true,
            ..Default::default()
        })
        .encode()
        .is_err()
    );
    assert!(
        WindowOrder::Desktop(MonitoredDesktop {
            hooked: true,
            arc_completed: true,
            ..Default::default()
        })
        .encode()
        .is_err()
    );
    assert!(WindowOrder::decode(&hex("2e 07 00 08 00 00 04")).is_err());
    assert!(WindowOrder::decode(&hex("2e 07 00 06 00 00 04")).is_err());
    // An id list is at most 255 long, and its count is checked against the octets.
    let many = WindowOrder::Desktop(MonitoredDesktop {
        window_ids: Some(vec![1; 256]),
        ..Default::default()
    });
    assert!(many.encode().is_err());
    assert_eq!(
        WindowOrder::decode(&hex("2e 08 00 10 00 00 04 05")),
        Err(Error::Truncated)
    );
}

#[test]
fn window_order_framing_is_checked() {
    assert!(WindowOrder::decode(&[]).is_err());
    assert!(WindowOrder::decode(&hex("2f 0b 00 00 00 00 21 24 00 03 00")).is_err());
    // OrderSize shorter than the common header.
    assert!(WindowOrder::decode(&hex("2e 0a 00 00 00 00 21 24 00 03 00")).is_err());
    // No type flag, or two.
    assert!(WindowOrder::decode(&hex("2e 0b 00 00 00 00 00 24 00 03 00")).is_err());
    assert!(WindowOrder::decode(&hex("2e 0f 00 00 00 00 03 24 00 03 00 00 00 00 00")).is_err());
    // Window icon and cached icon at once.
    assert!(WindowOrder::decode(&hex("2e 0e 00 00 00 00 c1 20 00 00 00 02 01 03")).is_err());
}

// ---------------------------------------------------------------------------------------------
// The client machine
// ---------------------------------------------------------------------------------------------

fn policy() -> Policy {
    Policy {
        build_number: 0x4a61,
        client_status: client_status::ALLOWLOCALMOVESIZE | client_status::ZORDER_SYNC,
        ..Policy::default()
    }
}

fn server_handshake() -> Vec<u8> {
    ServerPdu::Handshake(Handshake {
        build_number: 0x1771,
    })
    .encode()
    .unwrap()
}

fn started(p: Policy) -> RailClient {
    let mut c = RailClient::new(p);
    c.start(1_000).unwrap();
    c
}

fn active(p: Policy, ex_flags: Option<u32>) -> RailClient {
    let mut c = started(p);
    let hs = match ex_flags {
        None => server_handshake(),
        Some(f) => ServerPdu::HandshakeEx(HandshakeEx {
            build_number: 0x1771,
            flags: f,
        })
        .encode()
        .unwrap(),
    };
    c.receive(1_001, &hs).unwrap();
    assert_eq!(c.state(), ClientState::Active);
    c
}

fn exec(flags: u16, name: &str) -> ClientPdu {
    ClientPdu::Exec(ClientExec {
        flags,
        exe_or_file: ws(name),
        working_dir: WString::default(),
        arguments: WString::default(),
    })
}

fn result(flags: u16, name: &str, code: u16) -> Vec<u8> {
    ServerPdu::ExecResult(ExecResult {
        flags,
        exec_result: code,
        raw_result: 0,
        exe_or_file: ws(name),
    })
    .encode()
    .unwrap()
}

#[test]
fn handshake_answers_with_handshake_then_client_information() {
    let mut c = started(policy());
    assert_eq!(c.state(), ClientState::AwaitingHandshake);
    let out = c.receive(1_001, &server_handshake()).unwrap();
    assert_eq!(
        out.send,
        vec![
            ClientPdu::Handshake(Handshake {
                build_number: 0x4a61
            }),
            ClientPdu::Status(ClientStatus {
                flags: client_status::ALLOWLOCALMOVESIZE | client_status::ZORDER_SYNC
            }),
        ]
    );
    assert_eq!(
        out.events,
        vec![Event::Handshake {
            build_number: 0x1771,
            flags: None
        }]
    );
    assert_eq!(c.server_build_number(), Some(0x1771));
    assert_eq!(c.server_handshake_flags(), 0);
    assert!(!c.enhanced_remote_app());
    // A second handshake is refused and changes nothing.
    assert!(matches!(
        c.receive(1_002, &server_handshake()),
        Err(RailError::Unexpected(_))
    ));
    assert_eq!(c.state(), ClientState::Active);
}

#[test]
fn handshake_ex_records_flags_and_enhanced_remote_app() {
    let c = active(
        policy(),
        Some(handshake_ex::HIDEF | handshake_ex::TEXT_SCALE_SUPPORTED),
    );
    assert!(c.enhanced_remote_app());
    assert_eq!(
        c.server_handshake_flags(),
        handshake_ex::HIDEF | handshake_ex::TEXT_SCALE_SUPPORTED
    );
}

#[test]
fn nothing_is_processed_before_the_handshake() {
    // 3.1.5.2 and 3.2.5.2.1.2: no other PDU is processed until the handshake arrived.
    let mut c = RailClient::new(policy());
    assert_eq!(c.receive(0, &server_handshake()), Err(RailError::NotReady));
    assert_eq!(c.send(0, &exec(0, "a")), Err(RailError::NotReady));
    c.start(0).unwrap();
    assert!(c.start(0).is_err());
    let early = ServerPdu::ZOrderSync {
        window_id_marker: 1,
    }
    .encode()
    .unwrap();
    assert!(matches!(
        c.receive(1, &early),
        Err(RailError::Unexpected(_))
    ));
    assert_eq!(c.state(), ClientState::AwaitingHandshake);
    // Nor may the client send before it answered.
    assert_eq!(c.send(1, &exec(0, "a")), Err(RailError::NotReady));
    // Garbage does not change the state either.
    assert!(matches!(c.receive(1, &[1, 2, 3]), Err(RailError::Codec(_))));
    assert_eq!(c.state(), ClientState::AwaitingHandshake);
    c.receive(2, &server_handshake()).unwrap();
}

#[test]
fn handshake_timer_is_the_callers_clock() {
    let mut c = started(Policy {
        handshake_timeout_ms: Some(500),
        ..policy()
    });
    assert_eq!(c.poll(1_499), Vec::new());
    // A clock that moves backwards expires nothing.
    assert_eq!(c.poll(10), Vec::new());
    assert_eq!(c.poll(1_500), vec![Event::HandshakeTimedOut]);
    assert_eq!(c.state(), ClientState::Failed);
    assert!(c.receive(1_501, &server_handshake()).is_err());
    assert_eq!(c.poll(9_999), Vec::new());
    // With the handshake in time, the timer never fires.
    let mut ok = started(Policy {
        handshake_timeout_ms: Some(500),
        ..policy()
    });
    ok.receive(1_100, &server_handshake()).unwrap();
    assert_eq!(ok.poll(100_000), Vec::new());
    assert_eq!(ok.state(), ClientState::Active);
}

#[test]
fn execute_result_pairs_with_its_request() {
    let mut c = active(policy(), None);
    let bytes = c
        .send(2_000, &exec(exec_flag::EXPAND_ARGUMENTS, "||iexplore"))
        .unwrap();
    assert_eq!(&bytes[..2], &[0x01, 0x00]);
    c.send(2_001, &exec(0, "||notepad")).unwrap();
    assert_eq!(c.pending_executions(), 2);

    // A result for the second request, which names it by flags and ExeOrFile.
    let out = c
        .receive(2_100, &result(0, "||notepad", exec_result::S_OK))
        .unwrap();
    assert_eq!(
        out.events,
        vec![Event::ExecResult {
            flags: 0,
            status: ExecStatus::Ok,
            raw_result: 0,
            exe_or_file: ws("||notepad"),
        }]
    );
    assert_eq!(c.pending_executions(), 1);
    // The same result again, or one that matches nothing, is unsolicited.
    assert_eq!(
        c.receive(2_101, &result(0, "||notepad", 0)),
        Err(RailError::Unsolicited("execute result"))
    );
    assert_eq!(
        c.receive(2_102, &result(exec_flag::FILE, "||iexplore", 0)),
        Err(RailError::Unsolicited("execute result"))
    );
    let out = c
        .receive(
            2_103,
            &result(
                exec_flag::EXPAND_ARGUMENTS,
                "||iexplore",
                exec_result::E_NOT_IN_ALLOWLIST,
            ),
        )
        .unwrap();
    assert!(matches!(
        out.events[0],
        Event::ExecResult {
            status: ExecStatus::NotInAllowlist,
            ..
        }
    ));
    assert_eq!(c.pending_executions(), 0);
    // A value the text does not list is reported as it came.
    c.send(2_200, &exec(0, "x")).unwrap();
    let out = c.receive(2_201, &result(0, "x", 0x0042)).unwrap();
    assert!(matches!(
        out.events[0],
        Event::ExecResult {
            status: ExecStatus::Other(0x42),
            ..
        }
    ));
}

#[test]
fn identical_requests_are_answered_oldest_first() {
    let mut c = active(policy(), None);
    c.send(10, &exec(0, "a")).unwrap();
    c.send(20, &exec(0, "a")).unwrap();
    assert_eq!(c.pending_executions(), 2);
    c.receive(30, &result(0, "a", 0)).unwrap();
    assert_eq!(c.pending_executions(), 1);
    // The timeout belongs to the younger request now: sent at 20.
    let c2 = Policy {
        exec_timeout_ms: Some(100),
        ..policy()
    };
    let mut c = active(c2, None);
    c.send(10, &exec(0, "a")).unwrap();
    c.send(20, &exec(0, "a")).unwrap();
    c.receive(30, &result(0, "a", 0)).unwrap();
    assert_eq!(c.poll(115), Vec::new());
    assert_eq!(c.poll(120).len(), 1);
}

#[test]
fn pending_executes_are_bounded_and_expire() {
    let mut c = active(
        Policy {
            max_pending_exec: 2,
            exec_timeout_ms: Some(1_000),
            ..policy()
        },
        None,
    );
    c.send(0, &exec(0, "a")).unwrap();
    c.send(0, &exec(0, "b")).unwrap();
    assert_eq!(
        c.send(0, &exec(0, "c")),
        Err(RailError::LimitExceeded("pending execute requests"))
    );
    assert_eq!(c.pending_executions(), 2);
    let ev = c.poll(1_000);
    assert_eq!(
        ev,
        vec![
            Event::ExecTimedOut {
                flags: 0,
                exe_or_file: ws("a")
            },
            Event::ExecTimedOut {
                flags: 0,
                exe_or_file: ws("b")
            },
        ]
    );
    assert_eq!(c.pending_executions(), 0);
    c.send(1_000, &exec(0, "c")).unwrap();
    // A request that does not encode is not remembered.
    assert!(c.send(1_000, &exec(0, "")).is_err());
    assert_eq!(c.pending_executions(), 1);
}

#[test]
fn the_machine_sends_the_handshake_and_status_itself() {
    let mut c = active(policy(), None);
    assert!(matches!(
        c.send(0, &ClientPdu::Handshake(Handshake { build_number: 1 })),
        Err(RailError::Unexpected(_))
    ));
    assert!(matches!(
        c.send(0, &ClientPdu::Status(ClientStatus { flags: 0 })),
        Err(RailError::Unexpected(_))
    ));
}

#[test]
fn sending_is_gated_by_what_the_server_advertised() {
    // Without HandshakeEx flags: no extended parameters, no snap, no text scale, no caret blink.
    let mut c = active(policy(), None);
    let denied = |c: &mut RailClient, p: ClientPdu| {
        assert!(
            matches!(c.send(0, &p), Err(RailError::NotAllowed(_))),
            "{p:?}"
        );
    };
    denied(&mut c, ClientPdu::SysParam(ClientSysParam::CaretWidth(2)));
    denied(
        &mut c,
        ClientPdu::SysParam(ClientSysParam::DisplayAnimationsEnabled(true)),
    );
    denied(
        &mut c,
        ClientPdu::SysParam(ClientSysParam::SystemUsesLightTheme(true)),
    );
    denied(&mut c, ClientPdu::TextScale { factor: 150 });
    denied(&mut c, ClientPdu::CaretBlink { rate: 500 });
    denied(
        &mut c,
        ClientPdu::WindowSnap(WindowRect {
            window_id: 1,
            left: 0,
            top: 0,
            right: 1,
            bottom: 1,
        }),
    );
    // The language bar, IME and cloak PDUs need both ends' RailSupportLevel bits.
    denied(&mut c, ClientPdu::LangBar { status: 1 });
    denied(
        &mut c,
        ClientPdu::Compartment(Compartment {
            ime_state: 0,
            ime_conv_mode: 0,
            ime_sentence_mode: 0,
            kana_mode: 0,
        }),
    );
    denied(
        &mut c,
        ClientPdu::Cloak {
            window_id: 1,
            cloaked: true,
        },
    );
    // Ungated PDUs flow.
    for p in [
        ClientPdu::SysParam(ClientSysParam::DragFullWindows(true)),
        ClientPdu::Activate {
            window_id: 1,
            enabled: true,
        },
        ClientPdu::GetAppId { window_id: 1 },
        ClientPdu::WindowMove(WindowRect {
            window_id: 1,
            left: 0,
            top: 0,
            right: 1,
            bottom: 1,
        }),
    ] {
        assert!(c.send(0, &p).is_ok(), "{p:?}");
    }

    let everything = handshake_ex::EXTENDED_SPI_SUPPORTED
        | handshake_ex::EXTENDED_SPI_2_SUPPORTED
        | handshake_ex::EXTENDED_SPI_3_SUPPORTED
        | handshake_ex::SNAP_ARRANGE_SUPPORTED
        | handshake_ex::TEXT_SCALE_SUPPORTED
        | handshake_ex::CARET_BLINK_SUPPORTED;
    let rich = level::SUPPORTED
        | level::HANDSHAKE_EX_SUPPORTED
        | level::DOCKED_LANGBAR_SUPPORTED
        | level::LANGUAGE_IME_SYNC_SUPPORTED
        | level::WINDOW_CLOAKING_SUPPORTED;
    let mut c = active(
        Policy {
            rail_level: rich,
            server_rail_level: rich,
            ..policy()
        },
        Some(everything),
    );
    for p in [
        ClientPdu::SysParam(ClientSysParam::CaretWidth(2)),
        ClientPdu::SysParam(ClientSysParam::DisplayAnimationsEnabled(true)),
        ClientPdu::SysParam(ClientSysParam::SystemUsesLightTheme(true)),
        ClientPdu::TextScale { factor: 150 },
        ClientPdu::CaretBlink { rate: 500 },
        ClientPdu::WindowSnap(WindowRect {
            window_id: 1,
            left: 0,
            top: 0,
            right: 1,
            bottom: 1,
        }),
        ClientPdu::LangBar { status: 1 },
        ClientPdu::Compartment(Compartment {
            ime_state: 0,
            ime_conv_mode: 0,
            ime_sentence_mode: 0,
            kana_mode: 0,
        }),
        ClientPdu::Cloak {
            window_id: 1,
            cloaked: true,
        },
    ] {
        assert!(c.send(0, &p).is_ok(), "{p:?}");
    }
    // One end alone is not enough for the language bar.
    let mut half = active(
        Policy {
            rail_level: rich,
            server_rail_level: level::SUPPORTED,
            ..policy()
        },
        None,
    );
    assert!(half.send(0, &ClientPdu::LangBar { status: 1 }).is_err());
}

#[test]
fn receiving_is_gated_by_what_the_client_advertised() {
    let mut c = active(
        Policy {
            client_status: 0,
            ..policy()
        },
        None,
    );
    for pdu in [
        ServerPdu::ZOrderSync {
            window_id_marker: 1,
        },
        ServerPdu::PowerDisplayRequest { active: true },
        ServerPdu::Cloak {
            window_id: 1,
            cloaked: true,
        },
        ServerPdu::TaskbarInfo(TaskbarInfo {
            message: 1,
            window_id_tab: 1,
            body: 1,
        }),
        ServerPdu::LangBar { status: 1 },
    ] {
        assert!(
            matches!(
                c.receive(0, &pdu.encode().unwrap()),
                Err(RailError::NotAllowed(_))
            ),
            "{pdu:?}"
        );
    }
    // Move/size PDUs are valid but ignored by a client that did not ask for local move/size.
    let mm = ServerPdu::MinMaxInfo(MinMaxInfo {
        window_id: 1,
        max_width: 1,
        max_height: 1,
        max_pos_x: 0,
        max_pos_y: 0,
        min_track_width: 1,
        min_track_height: 1,
        max_track_width: 1,
        max_track_height: 1,
    });
    let out = c.receive(0, &mm.encode().unwrap()).unwrap();
    assert_eq!(
        out.events,
        vec![Event::Ignored("local move/size not supported")]
    );
    let ms = ServerPdu::LocalMoveSize(LocalMoveSize {
        window_id: 1,
        start: true,
        move_size_type: wmsz::MOVE,
        x: 0,
        y: 0,
    });
    assert!(matches!(
        c.receive(0, &ms.encode().unwrap()).unwrap().events[0],
        Event::Ignored(_)
    ));

    // A client that advertised them takes them all.
    let all = client_status::ALLOWLOCALMOVESIZE
        | client_status::ZORDER_SYNC
        | client_status::POWER_DISPLAY_REQUEST_SUPPORTED
        | client_status::BIDIRECTIONAL_CLOAK_SUPPORTED;
    let rich = level::SUPPORTED
        | level::SHELL_INTEGRATION_SUPPORTED
        | level::DOCKED_LANGBAR_SUPPORTED
        | level::LANGUAGE_IME_SYNC_SUPPORTED;
    let mut c = active(
        Policy {
            client_status: all,
            rail_level: rich,
            server_rail_level: rich,
            ..policy()
        },
        None,
    );
    let marker = ServerPdu::ZOrderSync {
        window_id_marker: 0x0040_0510,
    };
    let out = c.receive(0, &marker.encode().unwrap()).unwrap();
    assert_eq!(
        out.events,
        vec![Event::ZOrderSync {
            window_id_marker: 0x0040_0510
        }]
    );
    assert_eq!(c.marker_window_id(), Some(0x0040_0510));
    for pdu in [
        ServerPdu::PowerDisplayRequest { active: false },
        ServerPdu::Cloak {
            window_id: 1,
            cloaked: true,
        },
        ServerPdu::TaskbarInfo(TaskbarInfo {
            message: 4,
            window_id_tab: 1,
            body: 2,
        }),
        ServerPdu::LangBar { status: 2 },
        ServerPdu::Compartment(Compartment {
            ime_state: 1,
            ime_conv_mode: 1,
            ime_sentence_mode: 0,
            kana_mode: 0,
        }),
        ServerPdu::SysParam(ServerSysParam::ScreenSaveActive(true)),
        mm,
        ms,
    ] {
        let out = c.receive(0, &pdu.encode().unwrap()).unwrap();
        assert_eq!(out.events.len(), 1, "{pdu:?}");
        assert!(!matches!(out.events[0], Event::Ignored(_)), "{pdu:?}");
    }
}

#[test]
fn a_message_longer_than_its_pdu_is_read_as_the_pdu() {
    // The 4.3.1 dump shows two octets after orderLength; the machine reads the PDU and ignores
    // the tail.
    let mut c = active(policy(), None);
    let mut bytes = ServerPdu::ZOrderSync {
        window_id_marker: 9,
    }
    .encode()
    .unwrap();
    bytes.extend_from_slice(&[0, 0]);
    let out = c.receive(0, &bytes).unwrap();
    assert_eq!(
        out.events,
        vec![Event::ZOrderSync {
            window_id_marker: 9
        }]
    );
    let (pdu, rest) = split_pdu(&bytes).unwrap();
    assert_eq!((pdu.len(), rest.len()), (8, 2));
}

#[test]
fn application_ids_reach_the_caller() {
    let mut c = active(policy(), None);
    let pdu = ServerPdu::AppId(AppIdResponse {
        window_id: 4,
        application_id: ws("a.b"),
    });
    let out = c.receive(0, &pdu.encode().unwrap()).unwrap();
    assert!(matches!(&out.events[0], Event::AppId(a) if a.window_id == 4));
}

// ---------------------------------------------------------------------------------------------
// Robustness and redaction
// ---------------------------------------------------------------------------------------------

#[test]
fn strings_and_secrets_stay_out_of_debug_output() {
    let secret = "hunter2-token";
    let pdu = ClientPdu::Exec(ClientExec {
        flags: 0,
        exe_or_file: ws("app.exe"),
        working_dir: WString::default(),
        arguments: ws(&format!("--password {secret}")),
    });
    let shown = format!("{pdu:?}");
    assert!(!shown.contains(secret), "{shown}");
    assert!(shown.contains("redacted"));
    let title = WindowOrder::Window(WindowInfo {
        window_id: 1,
        title: Some(ws("Inbox - secret subject")),
        ..Default::default()
    });
    assert!(!format!("{title:?}").contains("secret subject"));
    // Errors carry static text only.
    let e = ClientPdu::decode(&hex("03 00 09 00 99 99 00 00 01")).unwrap_err();
    assert!(!format!("{e} {e:?}").contains("99"));
    // The unpaired surrogate survives a round trip.
    let odd = WString::new(vec![0xD800, 0x41]);
    assert_eq!(odd.to_string_lossy(), "\u{FFFD}A");
    let raw = ClientPdu::Exec(ClientExec {
        flags: 0,
        exe_or_file: odd.clone(),
        working_dir: WString::default(),
        arguments: WString::default(),
    })
    .encode()
    .unwrap();
    let ClientPdu::Exec(back) = ClientPdu::decode(&raw).unwrap() else {
        panic!()
    };
    assert_eq!(back.exe_or_file, odd);
}

fn corpus() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = vec![
        hex("05 00 08 00 71 17 00 00"),
        hex("0b 00 08 00 01 00 00 00"),
        hex("03 00 12 00 43 00 00 00 7e 00 00 00 02 00 00 00 00 00"),
        hex("09 00 10 00 94 00 01 00 01 00 08 00 2c 05 e9 03"),
        hex(
            "80 00 24 00 08 00 03 00 15 00 00 00 00 00 14 00 7c 00 7c 00 57 00 72 00 6f 00 6e 00 67 00 41 00 70 00 70 00",
        ),
        hex("2e 14 00 30 00 00 04 a0 00 01 00 02 66 00 02 00 a0 00 01 00"),
        hex("2e 0f 00 01 00 00 62 f4 01 03 00 00 00 00 00"),
        hex(WINDOW_DUMP),
    ];
    let mut raw = hex(NOTIFY_DUMP);
    raw.resize(1181, 0);
    v.push(raw);
    v.push(
        ServerPdu::AppIdEx(AppIdResponseEx {
            window_id: 1,
            application_id: ws("x"),
            process_id: 2,
            process_image_name: ws("y"),
        })
        .encode()
        .unwrap(),
    );
    v
}

#[test]
fn truncation_and_corruption_never_panic() {
    for v in corpus() {
        for n in 0..v.len() {
            let cut = &v[..n];
            let _ = ClientPdu::decode(cut);
            let _ = ServerPdu::decode(cut);
            let _ = WindowOrder::decode(cut);
            let _ = split_pdu(cut);
        }
        // Flip each octet in turn (a few values) and decode again.
        for i in 0..v.len() {
            for x in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                let mut m = v.clone();
                m[i] ^= x;
                let _ = ClientPdu::decode(&m);
                let _ = ServerPdu::decode(&m);
                let _ = WindowOrder::decode(&m);
                let mut c = active(policy(), None);
                let _ = c.receive(0, &m);
            }
        }
    }
    let _ = RemoteProgramsCaps::decode(&[0x17, 0, 8, 0, 1]);
    let _ = WindowListCaps::decode(&[]);
}

#[test]
fn counts_larger_than_the_data_are_errors() {
    // 65535 rectangles claimed with no octets behind them.
    let w = WindowOrder::Window(WindowInfo {
        window_id: 1,
        window_rects: Some(vec![]),
        ..Default::default()
    });
    let mut raw = w.encode().unwrap();
    let n = raw.len();
    raw[n - 2..].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(WindowOrder::decode(&raw), Err(Error::Truncated));
    // A claimed high-contrast scheme length beyond the PDU.
    let hc = hex("03 00 12 00 43 00 00 00 7e 00 00 00 ff ff ff ff 00 00");
    assert!(ClientPdu::decode(&hc).is_err());
    // An accent palette length beyond the PDU.
    let mut acc = ClientPdu::SysParam(ClientSysParam::AccentColor(AccentColor {
        fields_valid_flags: 0,
        accent_color: 0,
        colorization_color: 0,
        colorization_color_balance: 0,
        colorization_afterglow: 0,
        colorization_afterglow_balance: 0,
        colorization_blur_balance: 0,
        colorization_glass_attribute: 0,
        color_prevalence: 0,
        enable_window_colorization: 0,
        accent_color_menu: 0,
        start_color_menu: 0,
        accent_palette: vec![],
    }))
    .encode()
    .unwrap();
    let n = acc.len();
    acc[n - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(ClientPdu::decode(&acc).is_err());
}

// ---------------------------------------------------------------------------------------------
// Open rows
// ---------------------------------------------------------------------------------------------

// LIVE: Windows Server 2025 Datacenter Evaluation (10.0.26100), 2026-12-05, `tools/rdpconnect --rail`,
// `docs/notes/live-rail.md`. The octets are the RAIL channel messages of that run as logged in `rail.txt`.

/// What a Windows Server 2025 session host sent on the `RAIL` channel, and what this client answered.
#[test]
fn live_windows_server_2025_handshake_and_system_parameters() {
    // The server speaks first with a HandshakeEx (type 0x0013, length 12): build number 0 and the flags 0x7e, which are
    // EXTENDED_SPI_SUPPORTED, SNAP_ARRANGE_SUPPORTED, TEXT_SCALE_SUPPORTED, CARET_BLINK_SUPPORTED, EXTENDED_SPI_2 and
    // EXTENDED_SPI_3 without HIDEF. When the client had set INFO_HIDEF_RAIL_SUPPORTED the same server sent 0x7f.
    srv_round(
        "13 00 0c 00 00 00 00 00 7e 00 00 00",
        &ServerPdu::HandshakeEx(HandshakeEx {
            build_number: 0,
            flags: 0x7e,
        }),
    );
    srv_round(
        "13 00 0c 00 00 00 00 00 7f 00 00 00",
        &ServerPdu::HandshakeEx(HandshakeEx {
            build_number: 0,
            flags: 0x7f,
        }),
    );
    // Right after the client's Client Information the server sent two system parameters, each a nine-octet PDU: the
    // parameter number and ONE octet of body (the one-octet reading of 2.2.2.4.1 holds for the server's two).
    srv_round(
        "03 00 09 00 77 00 00 00 00",
        &ServerPdu::SysParam(ServerSysParam::ScreenSaveSecure(false)),
    );
    srv_round(
        "03 00 09 00 11 00 00 00 00",
        &ServerPdu::SysParam(ServerSysParam::ScreenSaveActive(false)),
    );
    // The capability sets of its Demand Active (RAIL level 0xff, windowing level 2, 3 icon caches of 12 entries).
    assert_eq!(
        RemoteProgramsCaps::decode(&hex("17 00 08 00 ff 00 00 00")).unwrap(),
        RemoteProgramsCaps {
            rail_support_level: 0xff
        }
    );
    assert_eq!(
        WindowListCaps::decode(&hex("18 00 0b 00 02 00 00 00 03 0c 00")).unwrap(),
        WindowListCaps {
            wnd_support_level: 2,
            num_icon_caches: 3,
            num_icon_cache_entries: 12
        }
    );
}

#[test]
fn live_windows_server_2025_session_through_the_client_machine() {
    let mut c = RailClient::new(Policy {
        client_status: client_status::ALLOWLOCALMOVESIZE | client_status::ZORDER_SYNC,
        ..Policy::default()
    });
    c.set_server_rail_level(0xff);
    c.start(0).unwrap();
    let out = c
        .receive_octets(1, &hex("13 00 0c 00 00 00 00 00 7e 00 00 00"))
        .unwrap();
    // The Handshake and the Client Information this client sent, which the server accepted (it answered with the
    // two system parameters; it never answered the Client Execute below, see the notes).
    assert_eq!(
        out.send,
        vec![
            hex("05 00 08 00 00 00 00 00"),
            hex("0b 00 08 00 05 00 00 00")
        ]
    );
    assert!(!c.enhanced_remote_app());
    assert_eq!(c.server_handshake_flags(), 0x7e);
    for (octets, want) in [
        (
            "03 00 09 00 77 00 00 00 00",
            ServerSysParam::ScreenSaveSecure(false),
        ),
        (
            "03 00 09 00 11 00 00 00 00",
            ServerSysParam::ScreenSaveActive(false),
        ),
    ] {
        let out = c.receive_octets(2, &hex(octets)).unwrap();
        assert!(out.send.is_empty());
        assert_eq!(out.events, vec![Event::SysParam(want)]);
    }
    // The Client Execute sent for notepad.exe in System32 (lengths 0x3e, 0, 0).
    let exec = ClientPdu::Exec(ClientExec {
        flags: 0,
        exe_or_file: ws(r"C:\Windows\System32\notepad.exe"),
        working_dir: ws(""),
        arguments: ws(""),
    });
    assert_eq!(
        c.send(3, &exec).unwrap(),
        hex(
            "01 00 4a 00 00 00 3e 00 00 00 00 00 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00              53 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 6e 00 6f 00 74 00 65 00 70 00 61 00 64 00 2e 00              65 00 78 00 65 00"
        )
    );
    assert_eq!(c.pending_executions(), 1);
}

#[test]
#[ignore = "not implemented: the application-ID field width and the 2.2.2.4.1 body sizes are unverified against a real peer"]
fn application_id_width_is_confirmed_by_a_real_peer() {
    unreachable!("no real-peer capture");
}

// ---------------------------------------------------------------------------------------------
// The client's window table (MS-RDPERP 3.1.1.2, 3.2.5.1.6 to 3.2.5.1.8). The server is this crate's own
// encoder, so these show that the table follows the text, not that Windows agrees.
// ---------------------------------------------------------------------------------------------

fn caps(level: u32, caches: u8, entries: u16) -> WindowListCaps {
    WindowListCaps {
        wnd_support_level: level,
        num_icon_caches: caches,
        num_icon_cache_entries: entries,
    }
}

fn table() -> WindowTable {
    let mut t = WindowTable::default();
    t.set_caps(&caps(window_level::SUPPORTED_EX, 3, 4));
    t
}

fn new_window(id: u32) -> WindowInfo {
    WindowInfo {
        window_id: id,
        is_new: true,
        owner_window_id: Some(0),
        style: Some((0x00CF_0000, 0x100)),
        show_state: Some(5),
        title: Some(ws("one")),
        window_offset: Some((10, 20)),
        window_size: Some((300, 200)),
        window_rects: Some(vec![Rect16 {
            left: 0,
            top: 0,
            right: 300,
            bottom: 200,
        }]),
        ..WindowInfo::default()
    }
}

fn icon(cache_id: u8, entry: u16, fill: u8) -> IconInfo {
    IconInfo {
        cache_entry: entry,
        cache_id,
        bpp: 32,
        width: 2,
        height: 2,
        color_table: None,
        bits_mask: vec![0; 2],
        bits_color: vec![fill; 16],
    }
}

fn win_icon(id: u32, big: bool, i: IconInfo) -> WindowOrder {
    WindowOrder::Icon(WindowIcon {
        window_id: id,
        is_new: false,
        big,
        overlay: false,
        icon: i,
    })
}

fn cached(id: u32, big: bool, cache_id: u8, entry: u16) -> WindowOrder {
    WindowOrder::CachedIcon(WindowCachedIcon {
        window_id: id,
        is_new: false,
        big,
        overlay: false,
        cached: CachedIconInfo {
            cache_entry: entry,
            cache_id,
        },
    })
}

#[test]
fn window_order_processing_is_modelled() {
    let mut t = table();
    let ev = t.apply(&WindowOrder::Window(new_window(7))).unwrap();
    assert_eq!(ev, vec![Event::WindowCreated { window_id: 7 }]);
    let w = t.window(7).unwrap();
    assert_eq!(w.info.title, Some(ws("one")));
    assert_eq!(w.info.window_size, Some((300, 200)));
    assert!(!w.info.is_new, "is_new is not state");

    // An update merges: the fields it carries replace, the others stay.
    let upd = WindowInfo {
        window_id: 7,
        window_size: Some((640, 480)),
        title: Some(ws("two")),
        resize_margin_x: Some((4, 5)),
        app_bar_edge: Some(2),
        ..WindowInfo::default()
    };
    let ev = t.apply(&WindowOrder::Window(upd)).unwrap();
    assert_eq!(ev, vec![Event::WindowUpdated { window_id: 7 }]);
    let w = &t.window(7).unwrap().info;
    assert_eq!(w.title, Some(ws("two")));
    assert_eq!(w.window_size, Some((640, 480)));
    assert_eq!(w.window_offset, Some((10, 20)), "untouched field kept");
    assert_eq!(w.show_state, Some(5));
    assert_eq!(w.resize_margin_x, Some((4, 5)));
    assert_eq!(w.app_bar_edge, Some(2));

    // An update for a window the table does not hold is ignored (3.2.5.1.6), not an error.
    let ghost = WindowInfo {
        window_id: 99,
        title: Some(ws("x")),
        ..WindowInfo::default()
    };
    let ev = t.apply(&WindowOrder::Window(ghost)).unwrap();
    assert!(matches!(ev.as_slice(), [Event::Ignored(_)]));
    assert!(t.window(99).is_none());

    // A new order for a held id replaces the window and its icons.
    t.apply(&win_icon(7, false, icon(0, 0, 1))).unwrap();
    t.apply(&WindowOrder::Window(new_window(7))).unwrap();
    let w = t.window(7).unwrap();
    assert_eq!(w.info.title, Some(ws("one")));
    assert!(w.icon_small.is_none());
    assert_eq!(t.window_count(), 1);

    // Delete.
    let ev = t
        .apply(&WindowOrder::DeletedWindow { window_id: 7 })
        .unwrap();
    assert_eq!(ev, vec![Event::WindowDeleted { window_id: 7 }]);
    assert_eq!(t.window_count(), 0);
    let ev = t
        .apply(&WindowOrder::DeletedWindow { window_id: 7 })
        .unwrap();
    assert!(matches!(ev.as_slice(), [Event::Ignored(_)]));

    // Overlay null clears the overlay description and icon.
    t.apply(&WindowOrder::Window(WindowInfo {
        overlay_description: Some(ws("badge")),
        ..new_window(8)
    }))
    .unwrap();
    t.apply(&WindowOrder::Icon(WindowIcon {
        window_id: 8,
        is_new: false,
        big: false,
        overlay: true,
        icon: icon(1, 1, 9),
    }))
    .unwrap();
    assert!(t.window(8).unwrap().icon_overlay.is_some());
    t.apply(&WindowOrder::Window(WindowInfo {
        window_id: 8,
        icon_overlay_null: true,
        ..WindowInfo::default()
    }))
    .unwrap();
    let w = t.window(8).unwrap();
    assert!(w.icon_overlay.is_none());
    assert!(w.info.overlay_description.is_none());
}

#[test]
fn window_orders_in_a_buffer_apply_in_order_and_decode_first() {
    let mut c = RailClient::new(Policy::default());
    c.set_window_caps(&caps(window_level::SUPPORTED_EX, 1, 1));
    let a = WindowOrder::Window(new_window(1)).encode().unwrap();
    let b = WindowOrder::Window(WindowInfo {
        window_id: 1,
        title: Some(ws("later")),
        ..WindowInfo::default()
    })
    .encode()
    .unwrap();
    let mut buf = a.clone();
    buf.extend_from_slice(&b);
    let ev = c.window_orders(&buf).unwrap();
    assert_eq!(
        ev,
        vec![
            Event::WindowCreated { window_id: 1 },
            Event::WindowUpdated { window_id: 1 }
        ]
    );
    assert_eq!(c.windows().window(1).unwrap().info.title, Some(ws("later")));

    // A buffer whose second order does not decode applies nothing.
    let mut d = RailClient::new(Policy::default());
    let mut bad = a;
    bad.extend_from_slice(&[0x2E, 0x05]);
    assert!(d.window_orders(&bad).is_err());
    assert_eq!(d.windows().window_count(), 0);

    // The table needs no handshake: orders come in the graphics stream.
    assert_eq!(d.state(), ClientState::Idle);
    d.window_order(&WindowOrder::Window(new_window(3))).unwrap();
    assert_eq!(d.windows().window_count(), 1);
}

#[test]
fn windowing_not_supported_refuses_orders() {
    let mut t = table();
    t.set_caps(&caps(window_level::NOT_SUPPORTED, 0, 0));
    assert_eq!(
        t.apply(&WindowOrder::Window(new_window(1))),
        Err(RailError::NotAllowed("windowing not negotiated"))
    );
    assert_eq!(t.window_count(), 0);
}

#[test]
fn icon_caches_and_notification_icons() {
    let mut t = table();
    t.apply(&WindowOrder::Window(new_window(1))).unwrap();
    t.apply(&WindowOrder::Window(new_window(2))).unwrap();

    // A full icon is stored on the window and at its cache location.
    let ev = t.apply(&win_icon(1, true, icon(2, 3, 0xAA))).unwrap();
    assert_eq!(
        ev,
        vec![Event::WindowIcon {
            window_id: 1,
            slot: IconSlot::Big
        }]
    );
    assert_eq!(t.window(1).unwrap().icon_big, Some(icon(2, 3, 0xAA)));
    assert_eq!(t.cached_icon(2, 3), Some(&icon(2, 3, 0xAA)));
    assert_eq!(t.cached_icon_count(), 1);

    // A cached icon order for another window takes it from the cache, into the slot asked for.
    t.apply(&cached(2, false, 2, 3)).unwrap();
    assert_eq!(t.window(2).unwrap().icon_small, Some(icon(2, 3, 0xAA)));
    assert!(t.window(2).unwrap().icon_big.is_none());

    // A cached icon the cache does not hold is an error and changes nothing.
    assert_eq!(
        t.apply(&cached(2, true, 1, 1)),
        Err(RailError::Unsolicited("cached icon"))
    );
    assert!(t.window(2).unwrap().icon_big.is_none());

    // A location outside NumIconCaches or NumIconCacheEntries is refused; nothing is stored.
    assert_eq!(
        t.apply(&win_icon(1, false, icon(3, 0, 1))),
        Err(RailError::LimitExceeded("icon cache location"))
    );
    assert_eq!(
        t.apply(&win_icon(1, false, icon(0, 4, 1))),
        Err(RailError::LimitExceeded("icon cache location"))
    );
    assert!(t.window(1).unwrap().icon_small.is_none());
    assert_eq!(t.cached_icon_count(), 1);

    // CacheId 0xFF means do not cache: kept on the window only.
    t.apply(&win_icon(1, false, icon(0xFF, 0xFFFF, 7))).unwrap();
    assert!(t.window(1).unwrap().icon_small.is_some());
    assert_eq!(t.cached_icon_count(), 1);

    // An icon for an unknown window is ignored.
    let ev = t.apply(&win_icon(42, false, icon(0, 0, 1))).unwrap();
    assert!(matches!(ev.as_slice(), [Event::Ignored(_)]));
    assert_eq!(t.cached_icon_count(), 1);

    // Shrinking the caches (a new capability set) drops what lies outside.
    t.set_caps(&caps(window_level::SUPPORTED_EX, 2, 4));
    assert_eq!(t.cached_icon_count(), 0);

    // Notification icons: new with an icon, update with a cached icon, a balloon tip, delete.
    t.apply(&win_icon(1, false, icon(1, 1, 5))).unwrap();
    let n = NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 9,
        is_new: true,
        version: Some(4),
        tool_tip: Some(ws("tip")),
        info_tip: None,
        state: None,
        icon: Some(icon(0, 2, 6)),
        cached_icon: None,
    };
    let ev = t.apply(&WindowOrder::NotifyIcon(n)).unwrap();
    assert_eq!(
        ev,
        vec![Event::NotifyIconCreated {
            window_id: 1,
            notify_icon_id: 9
        }]
    );
    assert_eq!(t.cached_icon(0, 2), Some(&icon(0, 2, 6)));
    let st = t.notify_icon(1, 9).unwrap();
    assert_eq!(st.version, Some(4));
    assert_eq!(st.tool_tip, Some(ws("tip")));

    let upd = NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 9,
        is_new: false,
        version: None,
        tool_tip: None,
        info_tip: Some(InfoTip {
            timeout: 5000,
            info_flags: 1,
            text: ws("body"),
            title: ws("head"),
        }),
        state: Some(1),
        icon: None,
        cached_icon: Some(CachedIconInfo {
            cache_entry: 1,
            cache_id: 1,
        }),
    };
    let ev = t.apply(&WindowOrder::NotifyIcon(upd)).unwrap();
    assert_eq!(
        ev,
        vec![
            Event::NotifyIconUpdated {
                window_id: 1,
                notify_icon_id: 9
            },
            Event::NotifyBalloon {
                window_id: 1,
                notify_icon_id: 9
            }
        ]
    );
    let st = t.notify_icon(1, 9).unwrap();
    assert_eq!(st.tool_tip, Some(ws("tip")), "untouched field kept");
    assert_eq!(st.state, Some(1));
    assert_eq!(st.icon, Some(icon(1, 1, 5)));
    assert_eq!(st.info_tip.as_ref().unwrap().timeout, 5000);

    // An update for an unknown icon is ignored; a delete removes; a second delete is ignored.
    let ghost = NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 77,
        is_new: false,
        version: Some(3),
        tool_tip: None,
        info_tip: None,
        state: None,
        icon: None,
        cached_icon: None,
    };
    let ev = t.apply(&WindowOrder::NotifyIcon(ghost)).unwrap();
    assert!(matches!(ev.as_slice(), [Event::Ignored(_)]));
    let del = WindowOrder::DeletedNotifyIcon {
        window_id: 1,
        notify_icon_id: 9,
    };
    let ev = t.apply(&del).unwrap();
    assert_eq!(
        ev,
        vec![Event::NotifyIconDeleted {
            window_id: 1,
            notify_icon_id: 9
        }]
    );
    assert_eq!(t.notify_icon_count(), 0);
    assert!(matches!(
        t.apply(&del).unwrap().as_slice(),
        [Event::Ignored(_)]
    ));
}

#[test]
fn desktop_orders_reset_order_and_activate() {
    let mut t = table();
    for id in [1, 2, 3] {
        t.apply(&WindowOrder::Window(new_window(id))).unwrap();
    }
    t.apply(&WindowOrder::NotifyIcon(NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 1,
        is_new: true,
        version: None,
        tool_tip: None,
        info_tip: None,
        state: None,
        icon: Some(icon(0, 0, 1)),
        cached_icon: None,
    }))
    .unwrap();

    // Z-order and the active window.
    let d = MonitoredDesktop {
        hooked: true,
        active_window_id: Some(2),
        window_ids: Some(vec![3, 2, 1]),
        ..MonitoredDesktop::default()
    };
    let ev = t.apply(&WindowOrder::Desktop(d)).unwrap();
    assert_eq!(
        ev,
        vec![
            Event::DesktopHooked,
            Event::ZOrder {
                window_ids: vec![3, 2, 1]
            },
            Event::ActiveWindow { window_id: 2 }
        ]
    );
    assert_eq!(t.z_order(), &[3, 2, 1]);
    assert_eq!(t.active_window(), Some(2));
    assert!(t.desktop_hooked());

    // Deleting a window removes it from the order and from the active slot.
    t.apply(&WindowOrder::DeletedWindow { window_id: 2 })
        .unwrap();
    assert_eq!(t.z_order(), &[3, 1]);
    assert_eq!(t.active_window(), None);

    // An active window the table does not hold is not activated.
    let d = MonitoredDesktop {
        active_window_id: Some(50),
        ..MonitoredDesktop::default()
    };
    let ev = t.apply(&WindowOrder::Desktop(d)).unwrap();
    assert!(matches!(ev.as_slice(), [Event::Ignored(_)]));
    assert_eq!(t.active_window(), None);

    // Hooked without ARC_BEGAN does not discard; with it everything but the icon caches goes.
    t.apply(&win_icon(1, false, icon(1, 1, 3))).unwrap();
    let d = MonitoredDesktop {
        hooked: true,
        ..MonitoredDesktop::default()
    };
    t.apply(&WindowOrder::Desktop(d)).unwrap();
    assert_eq!(t.window_count(), 2);
    let d = MonitoredDesktop {
        hooked: true,
        arc_began: true,
        ..MonitoredDesktop::default()
    };
    let ev = t.apply(&WindowOrder::Desktop(d)).unwrap();
    assert_eq!(ev, vec![Event::DesktopReset, Event::DesktopHooked]);
    assert_eq!(t.window_count(), 0);
    assert_eq!(t.notify_icon_count(), 0);
    assert!(t.z_order().is_empty());
    assert_eq!(t.cached_icon_count(), 2, "the caches are not discarded");

    // ARC_COMPLETED is reported; a non-monitored desktop discards and unhooks.
    let d = MonitoredDesktop {
        arc_completed: true,
        ..MonitoredDesktop::default()
    };
    let ev = t.apply(&WindowOrder::Desktop(d)).unwrap();
    assert_eq!(ev, vec![Event::DesktopSyncCompleted]);
    t.apply(&WindowOrder::Window(new_window(5))).unwrap();
    let ev = t.apply(&WindowOrder::NonMonitoredDesktop).unwrap();
    assert_eq!(ev, vec![Event::DesktopReset]);
    assert_eq!(t.window_count(), 0);
    assert!(!t.desktop_hooked());
}

#[test]
fn window_table_bounds_are_enforced() {
    let mut t = table();
    t.set_limits(WindowLimits {
        max_windows: 2,
        max_notify_icons: 1,
        max_icon_octets: 40,
    });
    t.apply(&WindowOrder::Window(new_window(1))).unwrap();
    t.apply(&WindowOrder::Window(new_window(2))).unwrap();
    assert_eq!(
        t.apply(&WindowOrder::Window(new_window(3))),
        Err(RailError::LimitExceeded("windows"))
    );
    // Re-creating a held id is not a new window.
    t.apply(&WindowOrder::Window(new_window(2))).unwrap();
    assert_eq!(t.window_count(), 2);

    // An icon is 18 octets; cached it counts twice (window and cache): 36 of 40.
    t.apply(&win_icon(1, false, icon(0, 0, 1))).unwrap();
    assert_eq!(t.icon_octets(), 36);
    assert_eq!(
        t.apply(&win_icon(2, false, icon(0, 1, 2))),
        Err(RailError::LimitExceeded("icon octets"))
    );
    assert!(t.window(2).unwrap().icon_small.is_none());
    assert_eq!(t.cached_icon_count(), 1);
    // Replacing the icon in the same slot gives the old one back.
    t.apply(&win_icon(1, false, icon(0, 0, 9))).unwrap();
    assert_eq!(t.icon_octets(), 36);

    let n = |id| {
        WindowOrder::NotifyIcon(NotifyIconInfo {
            window_id: 1,
            notify_icon_id: id,
            is_new: true,
            version: None,
            tool_tip: None,
            info_tip: None,
            state: Some(0),
            icon: None,
            cached_icon: None,
        })
    };
    t.apply(&n(1)).unwrap();
    assert_eq!(
        t.apply(&n(2)),
        Err(RailError::LimitExceeded("notification icons"))
    );

    // A cached icon is held twice (owner and cache): 36 octets do not fit a bound of 30, while the
    // same icon marked do-not-cache (18 octets) does.
    let mut t = table();
    t.set_limits(WindowLimits {
        max_windows: 4,
        max_notify_icons: 4,
        max_icon_octets: 30,
    });
    t.apply(&WindowOrder::Window(new_window(1))).unwrap();
    assert_eq!(
        t.apply(&win_icon(1, false, icon(0, 0, 1))),
        Err(RailError::LimitExceeded("icon octets"))
    );
    t.apply(&win_icon(1, false, icon(0xFF, 0, 1))).unwrap();
    assert_eq!(t.icon_octets(), 18);
}

#[test]
fn the_icon_octet_bound_is_inclusive() {
    // An icon is 18 octets; cached it is held twice (owner and cache). A total equal to the bound is
    // within it, one more is not.
    let limited = |max_icon_octets| {
        let mut t = table();
        t.set_limits(WindowLimits {
            max_windows: 4,
            max_notify_icons: 4,
            max_icon_octets,
        });
        t.apply(&WindowOrder::Window(new_window(1))).unwrap();
        t.apply(&WindowOrder::Window(new_window(2))).unwrap();
        t
    };
    let mut t = limited(36);
    t.apply(&win_icon(1, false, icon(0, 0, 1))).unwrap();
    assert_eq!(t.icon_octets(), 36);
    let mut t = limited(35);
    assert_eq!(
        t.apply(&win_icon(1, false, icon(0, 0, 1))),
        Err(RailError::LimitExceeded("icon octets"))
    );
    // Not cached: one copy.
    let mut t = limited(18);
    t.apply(&win_icon(1, false, icon(0xFF, 0, 1))).unwrap();
    assert_eq!(t.icon_octets(), 18);
    let mut t = limited(17);
    assert_eq!(
        t.apply(&win_icon(1, false, icon(0xFF, 0, 1))),
        Err(RailError::LimitExceeded("icon octets"))
    );
    // A second owner of a cached icon adds one copy: 36 + 18.
    let mut t = limited(54);
    t.apply(&win_icon(1, false, icon(0, 0, 1))).unwrap();
    t.apply(&cached(2, false, 0, 0)).unwrap();
    assert_eq!(t.icon_octets(), 54);
    let mut t = limited(53);
    t.apply(&win_icon(1, false, icon(0, 0, 1))).unwrap();
    assert_eq!(
        t.apply(&cached(2, false, 0, 0)),
        Err(RailError::LimitExceeded("icon octets"))
    );
    assert_eq!(t.icon_octets(), 36);
}

// ---------------------------------------------------------------------------------------------
// Local windows (MS-RDPERP 3.2.5.1.6, 1.3.4, 2.2.1.3.1.2.1, 2.2.2.7.4): the association with the table, resize
// margins, boundaries. The backend is a recorder; the crate makes no windows.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Rec {
    log: Vec<String>,
    next: u32,
    refuse: bool,
}

impl LocalWindowBackend for Rec {
    type Handle = u32;
    fn create_window(
        &mut self,
        window_id: u32,
        window: &WindowState,
        geometry: Option<&LocalGeometry>,
    ) -> Option<u32> {
        if self.refuse {
            self.log.push(format!("refused {window_id}"));
            return None;
        }
        self.next += 1;
        let g = geometry.map(|g| (g.visible, g.outer));
        self.log.push(format!(
            "create {window_id} -> {} title={} {:?}",
            self.next,
            window.info.title.as_ref().map_or(0, WString::len),
            g
        ));
        Some(self.next)
    }
    fn update_window(
        &mut self,
        handle: &u32,
        window_id: u32,
        _window: &WindowState,
        geometry: Option<&LocalGeometry>,
    ) {
        self.log.push(format!(
            "update {window_id} h{handle} {:?}",
            geometry.map(|g| g.outer)
        ));
    }
    fn window_icon_changed(
        &mut self,
        handle: &u32,
        window_id: u32,
        slot: IconSlot,
        _window: &WindowState,
    ) {
        self.log
            .push(format!("icon {window_id} h{handle} {slot:?}"));
    }
    fn destroy_window(&mut self, handle: u32) {
        self.log.push(format!("destroy h{handle}"));
    }
    fn register_toolbar(&mut self, handle: &u32, edge: Option<u8>) {
        self.log.push(format!("toolbar+ h{handle} {edge:?}"));
    }
    fn deregister_toolbar(&mut self, handle: &u32) {
        self.log.push(format!("toolbar- h{handle}"));
    }
    fn toolbar_edge(&mut self, handle: &u32, edge: u8) {
        self.log.push(format!("edge h{handle} {edge}"));
    }
    fn move_window(&mut self, handle: &u32, window_id: u32, x: i16, y: i16) {
        self.log
            .push(format!("move h{handle} w{window_id} {x},{y}"));
    }
}

fn margined(id: u32) -> WindowInfo {
    WindowInfo {
        resize_margin_x: Some((5, 7)),
        resize_margin_y: Some((3, 9)),
        ..new_window(id)
    }
}

fn locals(policy: LocalWindowPolicy) -> LocalWindows<Rec> {
    LocalWindows::new(Rec::default(), policy)
}

fn rect(x: i32, y: i32, width: u32, height: u32) -> LocalRect {
    LocalRect {
        x,
        y,
        width,
        height,
    }
}

#[test]
fn local_window_association_and_resize_margins() {
    let mut t = table();
    let mut lw = locals(LocalWindowPolicy::default());

    // A new window makes a local one, with the margins extending the reported geometry (3.2.5.1.6).
    let (ev, local) = lw.apply(&mut t, &WindowOrder::Window(margined(1))).unwrap();
    assert_eq!(ev, vec![Event::WindowCreated { window_id: 1 }]);
    assert_eq!(local, vec![LocalEvent::Created { window_id: 1 }]);
    assert_eq!(lw.handle(1), Some(&1));
    assert_eq!(lw.count(), 1);
    assert_eq!(
        lw.backend().log,
        vec![
            "create 1 -> 1 title=3 Some((LocalRect { x: 10, y: 20, width: 300, height: 200 }, \
             LocalRect { x: 5, y: 17, width: 312, height: 212 }))"
                .to_owned()
        ]
    );

    // An update goes to the local window with the merged state; the margins are kept.
    let upd = WindowInfo {
        window_id: 1,
        title: Some(ws("renamed")),
        window_offset: Some((40, 50)),
        ..WindowInfo::default()
    };
    let (_, local) = lw.apply(&mut t, &WindowOrder::Window(upd)).unwrap();
    assert_eq!(local, vec![LocalEvent::Updated { window_id: 1 }]);
    assert_eq!(
        lw.backend().log[1],
        "update 1 h1 Some(LocalRect { x: 35, y: 47, width: 312, height: 212 })"
    );

    // An order for a window nobody made is ignored (SHOULD ignore).
    let ghost = WindowInfo {
        window_id: 9,
        title: Some(ws("x")),
        ..WindowInfo::default()
    };
    let (_, local) = lw.apply(&mut t, &WindowOrder::Window(ghost)).unwrap();
    assert_eq!(
        local,
        vec![LocalEvent::Ignored(
            "window information for an unknown window"
        )]
    );

    // An icon is passed on with its slot.
    let (_, local) = lw
        .apply(&mut t, &win_icon(1, true, icon(0xFF, 0, 1)))
        .unwrap();
    assert_eq!(
        local,
        vec![LocalEvent::IconUpdated {
            window_id: 1,
            slot: IconSlot::Big
        }]
    );
    assert_eq!(lw.backend().log[2], "icon 1 h1 Big");

    // A new order for a held id replaces the window: the old local window goes, a new one is made.
    let (_, local) = lw
        .apply(&mut t, &WindowOrder::Window(new_window(1)))
        .unwrap();
    assert_eq!(local, vec![LocalEvent::Created { window_id: 1 }]);
    assert_eq!(lw.backend().log[3], "destroy h1");
    assert!(lw.backend().log[4].starts_with("create 1 -> 2"));
    assert_eq!(lw.handle(1), Some(&2));
    assert_eq!(lw.count(), 1);

    // A deleted window destroys its local window; deleting it again is ignored.
    let (_, local) = lw
        .apply(&mut t, &WindowOrder::DeletedWindow { window_id: 1 })
        .unwrap();
    assert_eq!(local, vec![LocalEvent::Destroyed { window_id: 1 }]);
    assert_eq!(lw.backend().log[5], "destroy h2");
    assert_eq!(lw.handle(1), None);
    let (_, local) = lw
        .apply(&mut t, &WindowOrder::DeletedWindow { window_id: 1 })
        .unwrap();
    assert_eq!(local, vec![LocalEvent::Ignored("deleted window not held")]);

    // The begin of a desktop synchronisation discards every local window (3.2.5.1.8).
    for id in [1, 2] {
        lw.apply(&mut t, &WindowOrder::Window(new_window(id)))
            .unwrap();
    }
    assert_eq!(lw.count(), 2);
    let begin = WindowOrder::Desktop(MonitoredDesktop {
        hooked: true,
        arc_began: true,
        ..MonitoredDesktop::default()
    });
    let (_, local) = lw.apply(&mut t, &begin).unwrap();
    assert_eq!(local, vec![LocalEvent::Reset { destroyed: 2 }]);
    assert_eq!(
        &lw.backend().log[lw.backend().log.len() - 2..],
        ["destroy h3", "destroy h4"]
    );
    assert_eq!(lw.count(), 0);

    // The backend could not make a window: no association, later orders for it are ignored.
    let mut lw = locals(LocalWindowPolicy::default());
    lw.backend_mut().refuse = true;
    let mut t = table();
    let (_, local) = lw
        .apply(&mut t, &WindowOrder::Window(new_window(1)))
        .unwrap();
    assert_eq!(local, vec![LocalEvent::CreateFailed { window_id: 1 }]);
    assert_eq!(lw.count(), 0);
    let upd = WindowInfo {
        window_id: 1,
        title: Some(ws("t")),
        ..WindowInfo::default()
    };
    let (_, local) = lw.apply(&mut t, &WindowOrder::Window(upd)).unwrap();
    assert_eq!(local, vec![LocalEvent::Ignored("no local window")]);

    // The cap on local windows.
    let mut lw = locals(LocalWindowPolicy {
        max_windows: 1,
        ..LocalWindowPolicy::default()
    });
    let mut t = table();
    lw.apply(&mut t, &WindowOrder::Window(new_window(1)))
        .unwrap();
    let (_, local) = lw
        .apply(&mut t, &WindowOrder::Window(new_window(2)))
        .unwrap();
    assert_eq!(local, vec![LocalEvent::CreateFailed { window_id: 2 }]);
    assert_eq!(lw.count(), 1);
    // The table still holds the window the cap refused (the table is the server's state).
    assert!(t.window(2).is_some());

    // A table that refuses the order leaves the local windows alone.
    let mut lw = locals(LocalWindowPolicy::default());
    let mut t = table();
    t.set_caps(&caps(window_level::NOT_SUPPORTED, 0, 0));
    assert!(
        lw.apply(&mut t, &WindowOrder::Window(new_window(1)))
            .is_err()
    );
    assert_eq!(lw.count(), 0);
    assert!(lw.backend().log.is_empty());

    // A client that drives the table itself reconciles with the events it got.
    let mut c = RailClient::new(Policy::default());
    c.set_window_caps(&caps(window_level::SUPPORTED_EX, 3, 4));
    let mut lw = locals(LocalWindowPolicy::default());
    let o = WindowOrder::Window(margined(4));
    let ev = c.window_order(&o).unwrap();
    assert_eq!(
        lw.reconcile(c.windows(), &o, &ev),
        vec![LocalEvent::Created { window_id: 4 }]
    );
    assert_eq!(
        lw.geometry(c.windows(), 4).unwrap().outer,
        rect(5, 17, 312, 212)
    );
}

#[test]
fn resize_margins_extend_the_geometry_for_hit_testing() {
    let g = LocalGeometry::of(&margined(1), true).unwrap();
    assert_eq!(g.visible, rect(10, 20, 300, 200));
    assert_eq!(
        g.margins,
        ResizeMargins {
            left: 5,
            right: 7,
            top: 3,
            bottom: 9
        }
    );
    assert_eq!(g.outer, rect(5, 17, 312, 212));
    let edges = |l: bool, r: bool, t: bool, b: bool| {
        HitTest::Margin(Edges {
            left: l,
            right: r,
            top: t,
            bottom: b,
        })
    };
    // Inside the visible area, edges included on the left and top and excluded on the right and bottom.
    assert_eq!(g.hit_test(10, 20), HitTest::Window);
    assert_eq!(g.hit_test(309, 219), HitTest::Window);
    assert_eq!(g.hit_test(100, 100), HitTest::Window);
    // The margins: left 5, right 7, top 3, bottom 9 (input in them is sent to the server, 1.3.4).
    assert_eq!(g.hit_test(5, 100), edges(true, false, false, false));
    assert_eq!(g.hit_test(9, 100), edges(true, false, false, false));
    assert_eq!(g.hit_test(310, 100), edges(false, true, false, false));
    assert_eq!(g.hit_test(316, 100), edges(false, true, false, false));
    assert_eq!(g.hit_test(100, 17), edges(false, false, true, false));
    assert_eq!(g.hit_test(100, 19), edges(false, false, true, false));
    assert_eq!(g.hit_test(100, 220), edges(false, false, false, true));
    assert_eq!(g.hit_test(100, 228), edges(false, false, false, true));
    // Corners are two edges.
    assert_eq!(g.hit_test(6, 18), edges(true, false, true, false));
    assert_eq!(g.hit_test(315, 225), edges(false, true, false, true));
    assert_eq!(g.hit_test(7, 222), edges(true, false, false, true));
    assert_eq!(g.hit_test(312, 18), edges(false, true, true, false));
    // Just beyond the margins is outside.
    for (x, y) in [(4, 100), (317, 100), (100, 16), (100, 229), (-1000, -1000)] {
        assert_eq!(g.hit_test(x, y), HitTest::Outside, "{x},{y}");
    }

    // Without the margins advertised they count as zero: the geometry is the visible area.
    let g0 = LocalGeometry::of(&margined(1), false).unwrap();
    assert_eq!(g0.margins, ResizeMargins::NONE);
    assert_eq!(g0.outer, g0.visible);
    assert_eq!(g0.hit_test(7, 100), HitTest::Outside);
    // Margins the server has not sent are zero; no geometry until offset and size are both known.
    let plain = LocalGeometry::of(&new_window(1), true).unwrap();
    assert_eq!(plain.outer, plain.visible);
    let no_size = WindowInfo {
        window_size: None,
        ..new_window(1)
    };
    assert_eq!(LocalGeometry::of(&no_size, true), None);
    let no_off = WindowInfo {
        window_offset: None,
        ..new_window(1)
    };
    assert_eq!(LocalGeometry::of(&no_off, true), None);

    // The policy applies them through the association, from the table.
    let mut t = table();
    t.apply(&WindowOrder::Window(margined(1))).unwrap();
    let lw = locals(LocalWindowPolicy::default());
    assert_eq!(
        lw.hit_test(&t, 1, 7, 100),
        Some(HitTest::Margin(Edges {
            left: true,
            ..Edges::default()
        }))
    );
    assert_eq!(lw.hit_test(&t, 2, 7, 100), None);
    let lw = locals(LocalWindowPolicy {
        resize_margins: false,
        ..LocalWindowPolicy::default()
    });
    assert_eq!(lw.hit_test(&t, 1, 7, 100), Some(HitTest::Outside));

    // Values that do not fit saturate instead of wrapping.
    let huge = ResizeMargins {
        left: u32::MAX,
        right: u32::MAX,
        top: u32::MAX,
        bottom: u32::MAX,
    };
    let big = rect(i32::MIN + 1, 0, u32::MAX, 10).expand(&huge);
    assert_eq!(
        (big.x, big.width, big.height),
        (i32::MIN, u32::MAX, u32::MAX)
    );
    assert!(rect(0, 0, 5, 5).contains(4, 4) && !rect(0, 0, 5, 5).contains(5, 4));
    assert!(!rect(0, 0, 5, 5).contains(4, -1));
}

#[test]
fn window_move_and_snap_include_the_margins_and_need_not_match_the_reported_boundaries() {
    let mut t = table();
    let mut lw = locals(LocalWindowPolicy::default());
    lw.apply(&mut t, &WindowOrder::Window(margined(1))).unwrap();

    // 2.2.2.7.4: the Window Move PDU carries the local window's rectangle with its margins. The right and bottom are
    // left plus width and top plus height (a reading, unverified).
    let outer = lw.geometry(&t, 1).unwrap().outer;
    let want = WindowRect {
        window_id: 1,
        left: 5,
        top: 17,
        right: 317,
        bottom: 229,
    };
    assert_eq!(
        lw.window_move(1, outer).unwrap(),
        ClientPdu::WindowMove(want)
    );
    assert_eq!(
        lw.window_snap(1, outer).unwrap(),
        ClientPdu::WindowSnap(want)
    );
    assert_eq!(LocalRect::from_window_rect(&want), Some(outer));
    assert_eq!(
        LocalRect::from_window_rect(&WindowRect { right: 4, ..want }),
        None
    );
    // A coordinate over 16 bits cannot be sent; an unknown window has no local window.
    assert_eq!(
        lw.window_move(1, rect(0, 0, 40_000, 5)),
        Err(RailError::LimitExceeded("window coordinate over 16 bits"))
    );
    assert_eq!(
        lw.window_move(1, rect(-40_000, 0, 5, 5)),
        Err(RailError::LimitExceeded("window coordinate over 16 bits"))
    );
    assert_eq!(
        lw.window_move(7, outer),
        Err(RailError::Unexpected("no local window"))
    );

    // Nothing was sent yet (the failures above recorded nothing): nothing differs.
    let r = lw.reconcile_boundaries(&t, 1).unwrap();
    assert_eq!(r.target, outer);
    assert!(!r.differs_from_last_move);
    // The rectangle just sent is the reported visible area plus the margins: nothing to reconcile.
    lw.window_move(1, outer).unwrap();
    assert!(
        !lw.reconcile_boundaries(&t, 1)
            .unwrap()
            .differs_from_last_move
    );

    // The user moves the local window (margins included) and the Move PDU is sent. The server then reports its
    // own boundaries, which are the visible area without margins and need not match (3.2.5.1.6): the target is the
    // reported area plus margins, and the difference is information.
    lw.window_move(1, rect(100, 100, 400, 300)).unwrap();
    let r = lw.reconcile_boundaries(&t, 1).unwrap();
    assert!(r.differs_from_last_move);
    assert_eq!(r.target, outer);
    let moved = WindowInfo {
        window_id: 1,
        window_offset: Some((105, 103)),
        window_size: Some((388, 288)),
        ..WindowInfo::default()
    };
    lw.apply(&mut t, &WindowOrder::Window(moved)).unwrap();
    let r = lw.reconcile_boundaries(&t, 1).unwrap();
    assert_eq!(r.target, rect(100, 100, 400, 300));
    assert!(
        !r.differs_from_last_move,
        "margins made the rectangles agree again"
    );
    // No association: nothing to reconcile.
    assert_eq!(lw.reconcile_boundaries(&t, 9), None);

    // The snap PDU goes through the client machine, which wants the server's HandshakeEx flag for it.
    let pdu = lw.window_snap(1, outer).unwrap();
    let mut c = active(
        Policy::default(),
        Some(handshake_ex::SNAP_ARRANGE_SUPPORTED),
    );
    assert!(c.send(2_000, &pdu).is_ok());
    let mut c = active(Policy::default(), Some(0));
    assert_eq!(
        c.send(2_000, &pdu),
        Err(RailError::NotAllowed("window snap not advertised"))
    );
}

#[test]
fn local_windows_register_application_desktop_toolbars() {
    let mut t = table();
    let mut lw = locals(LocalWindowPolicy::default());
    let bar = |state: Option<u8>, edge: Option<u8>| {
        WindowOrder::Window(WindowInfo {
            window_id: 1,
            app_bar_state: state,
            app_bar_edge: edge,
            ..WindowInfo::default()
        })
    };
    // Registered when created as a toolbar.
    let create = WindowInfo {
        app_bar_state: Some(1),
        app_bar_edge: Some(3),
        ..new_window(1)
    };
    let (_, local) = lw.apply(&mut t, &WindowOrder::Window(create)).unwrap();
    assert_eq!(
        local,
        vec![
            LocalEvent::Created { window_id: 1 },
            LocalEvent::ToolbarRegistered { window_id: 1 }
        ]
    );
    assert_eq!(lw.backend().log[1], "toolbar+ h1 Some(3)");
    // An edge update.
    let (_, local) = lw.apply(&mut t, &bar(None, Some(0))).unwrap();
    assert_eq!(
        local,
        vec![
            LocalEvent::Updated { window_id: 1 },
            LocalEvent::ToolbarEdge {
                window_id: 1,
                edge: 0
            }
        ]
    );
    assert_eq!(lw.backend().log[3], "edge h1 0");
    // Deregistered.
    let (_, local) = lw.apply(&mut t, &bar(Some(0), None)).unwrap();
    assert_eq!(
        local,
        vec![
            LocalEvent::Updated { window_id: 1 },
            LocalEvent::ToolbarDeregistered { window_id: 1 }
        ]
    );
    assert_eq!(lw.backend().log[5], "toolbar- h1");
    // Deregistering a window that is no toolbar, and an edge for one, do nothing more.
    let (_, local) = lw.apply(&mut t, &bar(Some(0), None)).unwrap();
    assert_eq!(local, vec![LocalEvent::Updated { window_id: 1 }]);
    let (_, local) = lw.apply(&mut t, &bar(None, Some(2))).unwrap();
    assert_eq!(local, vec![LocalEvent::Updated { window_id: 1 }]);
    // Registered by an update.
    let (_, local) = lw.apply(&mut t, &bar(Some(1), Some(2))).unwrap();
    assert_eq!(
        local,
        vec![
            LocalEvent::Updated { window_id: 1 },
            LocalEvent::ToolbarRegistered { window_id: 1 }
        ]
    );
    assert_eq!(lw.backend().log.last().unwrap(), "toolbar+ h1 Some(2)");
}

fn end_pdu(window_id: u32, x: i16, y: i16) -> LocalMoveSize {
    LocalMoveSize {
        window_id,
        start: false,
        move_size_type: wmsz::MOVE,
        x,
        y,
    }
}

#[test]
fn move_size_end_moves_the_local_window_to_the_top_left_corner() {
    // 3.2.5.2.7.4: the client moves the local window to TopLeftX and TopLeftY. The position goes to the
    // backend as it came, negative values included; nothing else about the window is touched.
    let mut t = table();
    let mut lw = locals(LocalWindowPolicy::default());
    lw.apply(&mut t, &WindowOrder::Window(new_window(1)))
        .unwrap();
    let before = lw.backend().log.len();

    assert_eq!(
        lw.move_size_end(&end_pdu(1, -30, 44)),
        LocalEvent::MovedToEnd {
            window_id: 1,
            x: -30,
            y: 44
        }
    );
    assert_eq!(lw.backend().log.len(), before + 1);
    assert_eq!(lw.backend().log.last().unwrap(), "move h1 w1 -30,44");

    // No local window for the id: ignored (3.2.5.2.7.4), and the backend hears nothing.
    assert_eq!(
        lw.move_size_end(&end_pdu(9, 1, 2)),
        LocalEvent::Ignored("no local window")
    );
    // A Start PDU is not an End PDU.
    let start = LocalMoveSize {
        start: true,
        ..end_pdu(1, 5, 6)
    };
    assert_eq!(
        lw.move_size_end(&start),
        LocalEvent::Ignored("not a move/size end")
    );
    assert_eq!(lw.backend().log.len(), before + 1);

    // Once the window is destroyed there is nothing to move.
    lw.apply(&mut t, &WindowOrder::DeletedWindow { window_id: 1 })
        .unwrap();
    assert_eq!(
        lw.move_size_end(&end_pdu(1, 0, 0)),
        LocalEvent::Ignored("no local window")
    );
}

#[test]
fn desktop_hit_testing_follows_the_z_order_list() {
    let mut t = table();
    let mut lw = locals(LocalWindowPolicy::default());
    // Window 1 covers x 10..310, y 20..220; window 2 covers x 100..400, y 100..300, margins none;
    // window 3 has margins (5, 7, 3, 9) around the same area as window 1 moved to the right.
    lw.apply(&mut t, &WindowOrder::Window(new_window(1)))
        .unwrap();
    lw.apply(
        &mut t,
        &WindowOrder::Window(WindowInfo {
            window_offset: Some((100, 100)),
            ..new_window(2)
        }),
    )
    .unwrap();
    lw.apply(
        &mut t,
        &WindowOrder::Window(WindowInfo {
            window_offset: Some((500, 20)),
            ..margined(3)
        }),
    )
    .unwrap();
    let desk = |ids: &[u32]| {
        WindowOrder::Desktop(MonitoredDesktop {
            window_ids: Some(ids.to_vec()),
            ..MonitoredDesktop::default()
        })
    };

    // No list yet: nothing is hit.
    assert_eq!(lw.hit_test_desktop(&t, 150, 150, ZOrderFront::First), None);

    lw.apply(&mut t, &desk(&[2, 1, 3, 77])).unwrap();
    // The overlap belongs to whichever end the caller says is in front.
    assert_eq!(
        lw.hit_test_desktop(&t, 150, 150, ZOrderFront::First),
        Some((2, HitTest::Window))
    );
    assert_eq!(
        lw.hit_test_desktop(&t, 150, 150, ZOrderFront::Last),
        Some((1, HitTest::Window))
    );
    // A point in one window only is that window's either way.
    assert_eq!(
        lw.hit_test_desktop(&t, 12, 25, ZOrderFront::First),
        Some((1, HitTest::Window))
    );
    assert_eq!(
        lw.hit_test_desktop(&t, 390, 290, ZOrderFront::Last),
        Some((2, HitTest::Window))
    );
    // Window 3's margin is hit-testable and reports its edge; 77 is named but not held and is skipped.
    assert_eq!(
        lw.hit_test_desktop(&t, 497, 100, ZOrderFront::First),
        Some((
            3,
            HitTest::Margin(Edges {
                left: true,
                right: false,
                top: false,
                bottom: false
            })
        ))
    );
    // Outside every window.
    assert_eq!(
        lw.hit_test_desktop(&t, 5000, 5000, ZOrderFront::First),
        None
    );

    // A window the list does not name is not tested, though the table holds it.
    lw.apply(&mut t, &desk(&[1])).unwrap();
    assert_eq!(lw.hit_test_desktop(&t, 390, 290, ZOrderFront::First), None);
    assert_eq!(
        lw.hit_test_desktop(&t, 150, 150, ZOrderFront::Last),
        Some((1, HitTest::Window))
    );
}

#[test]
fn server_level_and_octet_output() {
    // The level is learned after construction and gates the language bar PDU.
    let mut c = active(
        Policy {
            server_rail_level: level::SUPPORTED,
            rail_level: level::SUPPORTED | level::DOCKED_LANGBAR_SUPPORTED,
            ..Policy::default()
        },
        None,
    );
    let lb = ClientPdu::LangBar { status: 0 };
    assert!(matches!(
        c.send(2_000, &lb),
        Err(RailError::NotAllowed("language bar not negotiated"))
    ));
    c.set_server_rail_level(level::SUPPORTED | level::DOCKED_LANGBAR_SUPPORTED);
    assert_eq!(
        c.server_rail_level(),
        level::SUPPORTED | level::DOCKED_LANGBAR_SUPPORTED
    );
    assert!(c.send(2_000, &lb).is_ok());

    // receive_octets returns what receive returns, encoded.
    let mut a = started(Policy {
        build_number: 0x55,
        client_status: 0x3,
        ..Policy::default()
    });
    let mut b = a.clone();
    let hs = server_handshake();
    let want = a.receive(1_001, &hs).unwrap();
    let got = b.receive_octets(1_001, &hs).unwrap();
    assert_eq!(got.events, want.events);
    assert_eq!(got.send.len(), 2);
    for (octets, pdu) in got.send.iter().zip(&want.send) {
        assert_eq!(octets, &pdu.encode().unwrap());
    }
    assert!(b.receive_octets(1_002, &hs).is_err());
}
