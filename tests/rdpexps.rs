//! Rows `rdp.rdpexps.*`: MS-RDPEXPS. The PDU vectors are the annotated sequences of MS-RDPEXPS 4; where
//! a dump is cut ("skipped") in the specification the missing octets are synthesised and the test
//! checks only the stated fields. The 4 annotations call the octets after `OutputDevModeSize` of an
//! Async Document Properties Request `NumCallbacks` and `Callback`, where the field table says
//! `Reserved` (1) and `Callback`; the octets are the same. The driver runs through a real
//! `DvcManager`; the answers the text leaves to the client are CHOSEN readings, marked in
//! `docs/notes/rdpexps.md`.
#![allow(clippy::assert_is_empty)] // `assert!(x.is_empty())` reads better than a comparison with a typed empty value
#![allow(clippy::too_many_lines)] // one assertion per annotated message or sequence
#![allow(clippy::many_single_char_names)] // r, m, c, k and v are the usual short names here
#![allow(clippy::doc_markdown)] // the specification's own names appear in prose

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::rdpexps::{
    CallbackAck, DRIVER_CHANNEL_NAME, DeviceCapabilities, Event, Interface, Outcome,
    PrinterProperty, Request, Response, ResponseKind, TICKET_CHANNEL_NAME, XpsBackend, XpsClient,
    XpsLimits, hresult, peek_request_header, property_type,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

// ---- vectors ----------------------------------------------------------------------------------

const INIT_REQ: &str = "00000000 00000000 00010000 0d000000";
const INIT_RSP: &str = "00000000 00000000 00000000";
const ALL_CAPS_REQ: &str = "00000000 00000000 01010000";
const CONVERT_REQ_1: &str = "00000000 00000000 02010000 04000000 00000000 00000000 00000000";
const CONVERT_RSP_1: &str = "00000000 00000000 00000000 481f0000 00000000 7a000000 00000000";
const CONVERT_REQ_2: &str = "00000000 00000000 02010000 04000000 00000000 00000000 481f0000";
const DOC_REQ_1: &str = "00000000 00000000 05010000 00000000 0000000000000000 00000000 00000000";
const DOC_RSP_1: &str = "00000000 00000000 481f0000 00000000 00000000 00000000";
const DOC_REQ_2: &str = "00000000 00000000 05010000 02000000 0000000000000000 00000000 00000100";
const ASYNC_PRINTER_REQ: &str =
    "00000000 00000000 07010000 01000000 1601210000000000 01000000 01000000";
const OK_RSP: &str = "00000000 00000000 00000000";
const PRINTER_CALLBACK_REQ: &str = "01000000 00000000 00010000 01000000 00000000";
const CALLBACK_ACK: &str = "01000000 00000000 00000000";
const RELEASE_1: &str = "01000000 00000000 01000000";
const CANCEL_DOC_REQ: &str = "00000000 00000000 09010000";
const CANCEL_PRINTER_REQ: &str = "00000000 00000000 0a010000";
const GET_VERSIONS_REQ: &str = "00000000 00000000 00010000 0d000000";
const GET_VERSIONS_RSP: &str = "00000000 00000000 01000000 01000000 00000000";
const BIND_REQ: &str = "00000000 00000000 01010000 0d000000 01000000";
const BIND_RSP: &str = "00000000 00000000 00000000 0ff68003 00000000 00000000";
const QUERY_NS_REQ: &str = "00000000 00000000 02010000";
const CAP_REQ: &str = "00000000 00000000 04010000 00000000 0b00 00000000";
const CAP_RSP: &str = "00000000 00000000 00060000 00000000 00000000";

#[test]
fn driver_interface_dumps() {
    let req = |dump: &str, r: Request| {
        let b = hex(dump);
        let (i, m, got) = Request::decode(&b, Interface::PrinterDriver).unwrap();
        assert_eq!((i, m), (0, 0));
        assert_eq!(got, r);
        assert_eq!(r.encode(0, 0).unwrap(), b);
    };
    req(
        INIT_REQ,
        Request::InitPrinter {
            client_printer_id: 13,
        },
    );
    req(ALL_CAPS_REQ, Request::GetAllDevCaps);
    req(
        CONVERT_REQ_1,
        Request::ConvertDevmode {
            f_mode: 4,
            devmode_in: vec![],
            devmode_out: vec![],
            cb_provided: 0,
        },
    );
    req(
        CONVERT_REQ_2,
        Request::ConvertDevmode {
            f_mode: 4,
            devmode_in: vec![],
            devmode_out: vec![],
            cb_provided: 0x1f48,
        },
    );
    req(
        DOC_REQ_1,
        Request::DocProperties {
            f_mode: 0,
            h_server_window: 0,
            devmode_in: vec![],
            output_devmode_size_provided: 0,
        },
    );
    req(
        DOC_REQ_2,
        Request::DocProperties {
            f_mode: 2,
            h_server_window: 0,
            devmode_in: vec![],
            // The 4 annotation says 0x100000; the octets 00 00 01 00 are 0x10000.
            output_devmode_size_provided: 0x0001_0000,
        },
    );
    req(
        ASYNC_PRINTER_REQ,
        Request::AsyncPrinterProps {
            flags: 1,
            h_server_window: 0x0021_0116,
            reserved: 1,
            callback: 1,
        },
    );
    req(CANCEL_DOC_REQ, Request::CancelAsyncDocProps);
    req(CANCEL_PRINTER_REQ, Request::CancelAsyncPrinterProps);
    req(
        "00000000 00000000 04010000 00000000 0b00 00000000",
        Request::GetDeviceCap {
            devmode_in: vec![],
            device_cap: 0x0b,
            input_buffer_size: 0,
        },
    );

    let rsp = |dump: &str, kind: ResponseKind, r: Response| {
        let b = hex(dump);
        let (i, m, got) = Response::decode(&b, kind).unwrap();
        assert_eq!((i, m), (0, 0));
        assert_eq!(got, r);
        assert_eq!(r.encode(0, 0).unwrap(), b);
    };
    rsp(
        INIT_RSP,
        ResponseKind::InitPrinter,
        Response::InitPrinter { result: 0 },
    );
    rsp(
        CONVERT_RSP_1,
        ResponseKind::ConvertDevmode,
        Response::ConvertDevmode {
            output_buffer: vec![],
            cb_needed: 0x1f48,
            return_value: 0,
            error_code: 0x7a,
            result: 0,
        },
    );
    rsp(
        DOC_RSP_1,
        ResponseKind::DocProperties,
        Response::DocProperties {
            return_value: 0x1f48,
            error_code: 0,
            out_devmode: vec![],
            result: 0,
        },
    );
    rsp(
        CAP_RSP,
        ResponseKind::GetDeviceCap,
        Response::GetDeviceCap {
            return_value: 0x600,
            output_buffer: vec![],
            result: 0,
        },
    );
    rsp(
        OK_RSP,
        ResponseKind::AsyncPrinterProps,
        Response::AsyncPrinterProps { result: 0 },
    );
    // The same octets answer the other result-only requests.
    for (kind, r) in [
        (
            ResponseKind::CancelAsyncPrinterProps,
            Response::CancelAsyncPrinterProps { result: 0 },
        ),
        (
            ResponseKind::AsyncDocProps,
            Response::AsyncDocProps { result: 0 },
        ),
        (
            ResponseKind::CancelAsyncDocProps,
            Response::CancelAsyncDocProps { result: 0 },
        ),
        (
            ResponseKind::MoveDocProperties,
            Response::MoveDocProperties { result: 0 },
        ),
    ] {
        rsp(OK_RSP, kind, r);
    }
}

#[test]
fn the_synthesised_parts_of_the_cut_dumps() {
    // 4 (8): the second Convert Devmode response: the full buffer and its size, ReturnValue 1.
    let devmode = vec![0x5c; 0x1f48];
    let r = Response::ConvertDevmode {
        output_buffer: devmode.clone(),
        cb_needed: 0x1f48,
        return_value: 1,
        error_code: 0,
        result: 0,
    };
    let b = r.encode(0, 0).unwrap();
    assert_eq!(&b[..12], hex("00000000 00000000 481f0000").as_slice());
    assert_eq!(
        &b[b.len() - 16..],
        hex("481f0000 01000000 00000000 00000000").as_slice()
    );
    assert_eq!(
        Response::decode(&b, ResponseKind::ConvertDevmode)
            .unwrap()
            .2,
        r
    );

    // The Document Properties Response (6): ReturnValue 1, ErrorCode 0x7a, 0x1f48 octets.
    let r = Response::DocProperties {
        return_value: 1,
        error_code: 0x7a,
        out_devmode: devmode.clone(),
        result: 0,
    };
    let b = r.encode(0, 0).unwrap();
    assert_eq!(
        &b[..20],
        hex("00000000 00000000 01000000 7a000000 481f0000").as_slice()
    );
    assert_eq!(
        Response::decode(&b, ResponseKind::DocProperties).unwrap().2,
        r
    );

    // The Async Document Properties Request (7).
    let r = Request::AsyncDocProps {
        f_mode: 0x4e,
        h_server_window: 0x6022c,
        devmode_in: devmode.clone(),
        output_devmode_size: 0x0010_0000,
        reserved: 1,
        callback: 1,
    };
    let b = r.encode(0, 0).unwrap();
    assert_eq!(
        &b[..24],
        hex("00000000 00000000 06010000 4e000000 2c02060000000000 481f0000")
            .as_slice()
            .get(..24)
            .unwrap()
    );
    assert_eq!(
        &b[b.len() - 12..],
        hex("00001000 01000000 01000000").as_slice()
    );
    assert_eq!(Request::decode(&b, Interface::PrinterDriver).unwrap().2, r);

    // The Document Properties Callback Request (9) on interface 1, and its acknowledgement (10) and
    // the client's Interface Release (11).
    let cb = Request::DocPropsCallback {
        return_value: 1,
        error_code: 0,
        devmode: devmode.clone(),
    };
    let b = cb.encode(1, 0).unwrap();
    assert_eq!(
        &b[..24],
        hex("01000000 00000000 00010000 01000000 00000000 481f0000").as_slice()
    );
    assert_eq!(
        Request::decode(&b, Interface::DocPropsCallback).unwrap(),
        (1, 0, cb)
    );
    let ack = CallbackAck::decode(&hex(CALLBACK_ACK)).unwrap();
    assert_eq!(
        ack,
        CallbackAck {
            interface_id: 1,
            message_id: 0,
            reserved: 0
        }
    );
    assert_eq!(ack.encode(), hex(CALLBACK_ACK));
    assert_eq!(Request::Release.encode(1, 0).unwrap(), hex(RELEASE_1));
    assert_eq!(
        Request::decode(&hex(RELEASE_1), Interface::DocPropsCallback).unwrap(),
        (1, 0, Request::Release)
    );

    // The printer properties callback (3 of that sequence).
    let b = Request::PrinterPropsCallback {
        return_value: 1,
        error_code: 0,
    }
    .encode(1, 0)
    .unwrap();
    assert_eq!(b, hex(PRINTER_CALLBACK_REQ));
}

#[test]
fn ticket_interface_dumps() {
    let (i, m, r) = Request::decode(&hex(GET_VERSIONS_REQ), Interface::PrinterTicket).unwrap();
    assert_eq!(
        (i, m, r.clone()),
        (
            0,
            0,
            Request::GetSupportedVersions {
                client_printer_id: 13
            }
        )
    );
    assert_eq!(r.encode(0, 0).unwrap(), hex(GET_VERSIONS_REQ));

    let rsp = Response::GetSupportedVersions {
        versions: vec![1],
        result: 0,
    };
    assert_eq!(rsp.encode(0, 0).unwrap(), hex(GET_VERSIONS_RSP));
    assert_eq!(
        Response::decode(&hex(GET_VERSIONS_RSP), ResponseKind::GetSupportedVersions)
            .unwrap()
            .2,
        rsp
    );

    let r = Request::BindPrinter {
        client_printer_id: 13,
        version: 1,
    };
    assert_eq!(r.encode(0, 0).unwrap(), hex(BIND_REQ));
    assert_eq!(
        Request::decode(&hex(BIND_REQ), Interface::PrinterTicket)
            .unwrap()
            .2,
        r
    );
    let rsp = Response::BindPrinter {
        options: 0,
        devmode_flags: 0x0380_f60f,
        namespaces: vec![],
        result: 0,
    };
    assert_eq!(rsp.encode(0, 0).unwrap(), hex(BIND_RSP));
    assert_eq!(
        Response::decode(&hex(BIND_RSP), ResponseKind::BindPrinter)
            .unwrap()
            .2,
        rsp
    );

    assert_eq!(
        Request::decode(&hex(QUERY_NS_REQ), Interface::PrinterTicket)
            .unwrap()
            .2,
        Request::QueryDevNs
    );
    // The 83-octet Query Device Namespace response: is_null_flag 0, the string with its NUL, Result.
    let mut dump = hex("00000000 00000000 00");
    dump.extend_from_slice(&utf16("http://www.hp.com/printschema/2005"));
    dump.extend_from_slice(&[0, 0]);
    dump.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(dump.len(), 83);
    let rsp = Response::QueryDevNs {
        default_namespace: Some("http://www.hp.com/printschema/2005".into()),
        result: 0,
    };
    assert_eq!(rsp.encode(0, 0).unwrap(), dump);
    assert_eq!(
        Response::decode(&dump, ResponseKind::QueryDevNs).unwrap().2,
        rsp
    );
    let none = Response::QueryDevNs {
        default_namespace: None,
        result: 0,
    };
    let b = none.encode(0, 0).unwrap();
    assert_eq!(b, hex("00000000 00000000 01 00000000"));
    assert_eq!(
        Response::decode(&b, ResponseKind::QueryDevNs).unwrap().2,
        none
    );

    // Devmode to Print Ticket (9) and its response (10), with a synthesised devmode and ticket.
    let xml = b"<?xml version=\"1.0\"?><psf:PrintTicket/>".to_vec();
    let req = Request::DevmodeToPrintTicket {
        devmode_in: vec![1, 2, 3],
        print_ticket: xml.clone(),
    };
    let b = req.encode(0, 0).unwrap();
    assert_eq!(
        &b[..16],
        hex("00000000 00000000 04010000 03000000").as_slice()
    );
    assert_eq!(
        Request::decode(&b, Interface::PrinterTicket).unwrap().2,
        req
    );
    let rsp = Response::DevmodeToPrintTicket {
        print_ticket: Some(xml.clone()),
        result: 0,
    };
    let b = rsp.encode(0, 0).unwrap();
    assert_eq!(b[8], 0); // is_null_flag
    assert_eq!(&b[9..13], &u32::try_from(xml.len()).unwrap().to_le_bytes());
    assert_eq!(
        Response::decode(&b, ResponseKind::DevmodeToPrintTicket)
            .unwrap()
            .2,
        rsp
    );
    // The other XML bearers share the shape.
    for (k, r) in [
        (
            ResponseKind::PrintCaps,
            Response::PrintCaps {
                capabilities: Some(xml.clone()),
                result: 0,
            },
        ),
        (
            ResponseKind::PrintCapsFromPrintTicket,
            Response::PrintCapsFromPrintTicket {
                capabilities: None,
                result: 5,
            },
        ),
        (
            ResponseKind::ValidatePrintTicket,
            Response::ValidatePrintTicket {
                print_ticket: Some(vec![]),
                result: 0,
            },
        ),
    ] {
        let b = r.encode(7, 9).unwrap();
        assert_eq!(Response::decode(&b, k).unwrap(), (7, 9, r));
    }
    // The three ticket requests with a PrintTicket, and Print Ticket to Devmode.
    for r in [
        Request::PrintTicketToDevmode {
            print_ticket: xml.clone(),
            devmode_in: vec![9; 4],
        },
        Request::PrintCapsFromPrintTicket {
            print_ticket: xml.clone(),
        },
        Request::ValidatePrintTicket { print_ticket: xml },
        Request::PrintCaps,
    ] {
        let b = r.encode(0, 3).unwrap();
        assert_eq!(
            Request::decode(&b, Interface::PrinterTicket).unwrap(),
            (0, 3, r)
        );
    }
    let r = Response::PrintTicketToDevmode {
        devmode_out: vec![1, 2],
        result: 0,
    };
    let b = r.encode(0, 3).unwrap();
    assert_eq!(
        Response::decode(&b, ResponseKind::PrintTicketToDevmode)
            .unwrap()
            .2,
        r
    );
}

#[test]
fn embedded_structures() {
    // TSDEVICE_CAPABILITIES with the first entries of the 4 (4) dump.
    let caps = vec![
        DeviceCapabilities {
            return_value: 0xffff_ffff,
            error_code: 0,
            data: vec![],
        },
        DeviceCapabilities {
            return_value: 0x0381_ff53,
            error_code: 0,
            data: vec![],
        },
        DeviceCapabilities {
            return_value: 0x19,
            error_code: 0,
            data: hex(
                "0100 0500 0600 0700 0800 0900 0b00 0c00 0d00 1100 1400 1800 1b00 1c00 2200 2500 4200
                 5200 8100 8400 8700 9400 5e01 d701 ff7f",
            ),
        },
    ];
    assert_eq!(caps[2].data.len(), 0x32);
    let mut dump = hex("00000000 00000000 03000000");
    dump.extend_from_slice(&hex("ffffffff 00000000 0000 0000"));
    dump.extend_from_slice(&hex("53ff8103 00000000 0000 0000"));
    dump.extend_from_slice(&hex("19000000 00000000 3200"));
    dump.extend_from_slice(&caps[2].data);
    dump.extend_from_slice(&hex("3200"));
    dump.extend_from_slice(&hex("00000000"));
    let r = Response::GetAllDevCaps {
        caps: caps.clone(),
        result: 0,
    };
    assert_eq!(r.encode(0, 0).unwrap(), dump);
    assert_eq!(
        Response::decode(&dump, ResponseKind::GetAllDevCaps)
            .unwrap()
            .2,
        r
    );
    // numBytes2 must equal numBytes.
    let mut bad = dump.clone();
    let at = bad.len() - 4 - 2;
    bad[at] = 0x31;
    assert_eq!(
        Response::decode(&bad, ResponseKind::GetAllDevCaps),
        Err(Error::Invalid("numBytes2"))
    );
    // A forged count.
    let mut bad = dump.clone();
    bad[8..12].copy_from_slice(&0x0100_0000u32.to_le_bytes());
    assert_eq!(
        Response::decode(&bad, ResponseKind::GetAllDevCaps),
        Err(Error::Invalid("numCaps"))
    );
    // Too much data for a 16-bit count.
    assert!(
        Response::GetAllDevCaps {
            caps: vec![DeviceCapabilities {
                return_value: 0,
                error_code: 0,
                data: vec![0; 70_000]
            }],
            result: 0
        }
        .encode(0, 0)
        .is_err()
    );

    // TSPRINTER_PROPERTY in the device adjustment messages.
    let props = vec![
        PrinterProperty {
            property_type: property_type::INT32,
            name: utf16("Dpi"),
            value: vec![0x58, 0x02, 0, 0],
        },
        PrinterProperty {
            property_type: property_type::INT64,
            name: utf16("Big"),
            value: vec![1; 8],
        },
        PrinterProperty {
            property_type: property_type::INT8,
            name: utf16("Byte"),
            value: vec![7],
        },
        PrinterProperty {
            property_type: property_type::BUFFER,
            name: utf16("Blob"),
            value: vec![1, 2, 3, 4, 5],
        },
    ];
    let rsp = Response::GetDeviceAdjustment {
        out_props: props.clone(),
        result: 0,
    };
    let b = rsp.encode(0, 4).unwrap();
    assert_eq!(
        Response::decode(&b, ResponseKind::GetDeviceAdjustment)
            .unwrap()
            .2,
        rsp
    );
    let req = Request::GetDeviceAdjustment {
        devmode_in: vec![1],
        in_buffer: vec![2, 3],
        in_props: props.clone(),
    };
    let b = req.encode(0, 4).unwrap();
    assert_eq!(
        Request::decode(&b, Interface::PrinterDriver).unwrap().2,
        req
    );
    // A type and a size that disagree, an unknown type, a forged count.
    let mut bad = props[0].clone();
    bad.value = vec![1, 2];
    assert_eq!(
        Response::GetDeviceAdjustment {
            out_props: vec![bad],
            result: 0
        }
        .encode(0, 0),
        Err(Error::Invalid("cbPropertyValue"))
    );
    let mut bad = props[0].clone();
    bad.property_type = 9;
    assert!(
        Response::GetDeviceAdjustment {
            out_props: vec![bad],
            result: 0
        }
        .encode(0, 0)
        .is_err()
    );
    let mut b = rsp.encode(0, 0).unwrap();
    b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        Response::decode(&b, ResponseKind::GetDeviceAdjustment),
        Err(Error::Invalid("property count"))
    );
    let mut b = rsp.encode(0, 0).unwrap();
    b[12] = 9; // the first property's PropertyType
    assert!(Response::decode(&b, ResponseKind::GetDeviceAdjustment).is_err());
}

#[test]
fn bind_response_namespaces_and_version_lists() {
    let r = Response::BindPrinter {
        options: 1,
        devmode_flags: 2,
        namespaces: vec!["a".into(), "http://x".into()],
        result: 0,
    };
    let b = r.encode(0, 0).unwrap();
    assert_eq!(
        &b[8..],
        hex(
            "01000000 02000000 02000000 6100 0000 68007400 74007000 3a002f00 2f007800 0000 00000000"
        )
        .as_slice()
    );
    assert_eq!(
        Response::decode(&b, ResponseKind::BindPrinter).unwrap().2,
        r
    );
    // Two namespaces announced, one present.
    let mut bad = b.clone();
    bad.drain(14 + 8 - 2..14 + 8 + 20);
    assert!(Response::decode(&bad, ResponseKind::BindPrinter).is_err());
    // A string holding NUL cannot be encoded.
    assert!(
        Response::BindPrinter {
            options: 0,
            devmode_flags: 0,
            namespaces: vec!["a\0b".into()],
            result: 0
        }
        .encode(0, 0)
        .is_err()
    );
    // NumVersions beyond the octets.
    assert_eq!(
        Response::decode(
            &hex("00000000 00000000 ffffffff 01000000 00000000"),
            ResponseKind::GetSupportedVersions
        ),
        Err(Error::Invalid("NumVersions"))
    );
}

#[test]
fn headers_and_failure_forms() {
    // A request's header, and the header-only failure answer (3.1.5.1).
    assert_eq!(
        peek_request_header(&hex(CONVERT_REQ_1)).unwrap(),
        (0, 0, 0x102)
    );
    assert!(peek_request_header(&hex("00000000 00000000")).is_err());
    let (i, m, r) = Response::decode(&hex("05000000 06000000"), ResponseKind::InitPrinter).unwrap();
    assert_eq!((i, m, r), (5, 6, Response::Unsupported));
    assert_eq!(
        Response::Unsupported.encode(5, 6).unwrap(),
        hex("05000000 06000000")
    );
    // For Query Interface the header-only form means "not supported".
    assert_eq!(
        Response::decode(&hex("00000000 00000001"), ResponseKind::QueryInterface)
            .unwrap()
            .2,
        Response::QueryInterface {
            new_interface_id: None
        }
    );
    let (_, _, r) = Response::decode(
        &hex("00000000 00000001 07000000"),
        ResponseKind::QueryInterface,
    )
    .unwrap();
    assert_eq!(
        r,
        Response::QueryInterface {
            new_interface_id: Some(7)
        }
    );
    // The Query Interface request.
    let q = Request::QueryInterface { guid: [3; 16] };
    let b = q.encode(0, 8).unwrap();
    assert_eq!(&b[..12], hex("00000000 08000000 02000000").as_slice());
    assert_eq!(Request::decode(&b, Interface::PrinterDriver).unwrap().2, q);
    // A function the interface does not list.
    assert_eq!(
        Request::decode(&hex("00000000 00000000 00020000"), Interface::PrinterDriver),
        Err(Error::Invalid("FunctionId"))
    );
    // The same function id means another message on the other interface: 0x104 is Get Device
    // Capability on the driver interface and Devmode to Print Ticket on the ticket interface, so the
    // 4 (11) octets do not parse as the latter; 0x100 has one four-octet payload on both.
    assert!(Request::decode(&hex(CAP_REQ), Interface::PrinterTicket).is_err());
    assert_eq!(
        Request::decode(&hex(INIT_REQ), Interface::PrinterTicket)
            .unwrap()
            .2,
        Request::GetSupportedVersions {
            client_printer_id: 13
        }
    );
    // Failure results.
    assert_eq!(
        Response::failure(ResponseKind::InitPrinter, hresult::E_FAIL).result(),
        Some(hresult::E_FAIL)
    );
    for k in [
        ResponseKind::GetSupportedVersions,
        ResponseKind::BindPrinter,
        ResponseKind::QueryDevNs,
        ResponseKind::PrintTicketToDevmode,
        ResponseKind::DevmodeToPrintTicket,
        ResponseKind::PrintCaps,
        ResponseKind::PrintCapsFromPrintTicket,
        ResponseKind::ValidatePrintTicket,
        ResponseKind::GetAllDevCaps,
        ResponseKind::ConvertDevmode,
        ResponseKind::GetDeviceCap,
        ResponseKind::DocProperties,
        ResponseKind::GetDeviceAdjustment,
        ResponseKind::AsyncPrinterProps,
        ResponseKind::CancelAsyncPrinterProps,
        ResponseKind::AsyncDocProps,
        ResponseKind::CancelAsyncDocProps,
        ResponseKind::MoveDocProperties,
    ] {
        let f = Response::failure(k, hresult::E_INVALIDARG);
        assert_eq!(f.kind(), Some(k));
        assert_eq!(f.result(), Some(hresult::E_INVALIDARG));
        let b = f.encode(0, 0).unwrap();
        assert_eq!(Response::decode(&b, k).unwrap().2, f);
    }
}

#[test]
fn malformed_messages_are_errors() {
    for (dump, iface) in [
        (CONVERT_REQ_1, Interface::PrinterDriver),
        (DOC_REQ_2, Interface::PrinterDriver),
        (ASYNC_PRINTER_REQ, Interface::PrinterDriver),
        (BIND_REQ, Interface::PrinterTicket),
        (CAP_REQ, Interface::PrinterDriver),
    ] {
        let b = hex(dump);
        for n in 0..b.len() {
            assert!(Request::decode(&b[..n], iface).is_err(), "{dump} {n}");
        }
        let mut longer = b.clone();
        longer.push(0);
        assert!(Request::decode(&longer, iface).is_err(), "{dump} longer");
    }
    for (dump, kind) in [
        (CONVERT_RSP_1, ResponseKind::ConvertDevmode),
        (DOC_RSP_1, ResponseKind::DocProperties),
        (BIND_RSP, ResponseKind::BindPrinter),
        (GET_VERSIONS_RSP, ResponseKind::GetSupportedVersions),
        (CAP_RSP, ResponseKind::GetDeviceCap),
    ] {
        let b = hex(dump);
        for n in 9..b.len() {
            assert!(Response::decode(&b[..n], kind).is_err(), "{dump} {n}");
        }
        let mut longer = b.clone();
        longer.push(0);
        assert!(Response::decode(&longer, kind).is_err(), "{dump} longer");
    }
    // is_null_flag is 0 or 1.
    assert_eq!(
        Response::decode(
            &hex("00000000 00000000 02 00000000"),
            ResponseKind::DevmodeToPrintTicket
        ),
        Err(Error::Invalid("is_null_flag"))
    );
    assert!(CallbackAck::decode(&hex("01000000 00000000")).is_err());
    assert!(CallbackAck::decode(&hex("01000000 00000000 00000000 00")).is_err());
}

// ---- the driver through a DvcManager ---------------------------------------------------------

#[derive(Default)]
struct Log {
    calls: Vec<(u32, String)>,
    script: VecDeque<Outcome>,
    closed: Vec<u32>,
}

type Shared = Rc<RefCell<Log>>;

struct Mock(Shared);

impl XpsBackend for Mock {
    fn handle(&mut self, printer_id: u32, request: &Request) -> Outcome {
        let mut l = self.0.borrow_mut();
        l.calls.push((printer_id, format!("{request:?}")));
        l.script.pop_front().unwrap_or(Outcome::Unsupported)
    }

    fn closed(&mut self, printer_id: u32) {
        self.0.borrow_mut().closed.push(printer_id);
    }
}

const XPSRD: u32 = 1;
const TSVCTKT: u32 = 2;

struct Rig {
    manager: DvcManager,
    client: XpsClient,
    log: Shared,
}

impl Rig {
    fn new(limits: XpsLimits) -> Self {
        let log = Shared::default();
        let client = XpsClient::with_limits(Box::new(Mock(log.clone())), limits);
        client.add_printer(13).unwrap();
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(DRIVER_CHANNEL_NAME, client.driver_handler())
            .unwrap();
        manager
            .register(TICKET_CHANNEL_NAME, client.ticket_handler())
            .unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        for (id, name) in [(XPSRD, DRIVER_CHANNEL_NAME), (TSVCTKT, TICKET_CHANNEL_NAME)] {
            let rsp = manager
                .handle(
                    &DvcPdu::CreateRequest {
                        channel_id: id,
                        priority: 0,
                        name: name.to_vec(),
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
        Self {
            manager,
            client,
            log,
        }
    }

    fn script(&self, o: Outcome) {
        self.log.borrow_mut().script.push_back(o);
    }

    fn send(&mut self, ch: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let pdus = self
            .manager
            .handle(
                &DvcPdu::Data {
                    channel_id: ch,
                    data: data.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        // Reassemble: a long response goes out as a Data First and Data PDUs.
        let mut out = Vec::new();
        let mut cur: Option<Vec<u8>> = None;
        for p in &pdus {
            match DvcPdu::decode(p, Sender::Client).unwrap() {
                DvcPdu::DataFirst { data, .. } => cur = Some(data),
                DvcPdu::Data { data, .. } => match cur.as_mut() {
                    Some(c) => c.extend_from_slice(&data),
                    None => out.push(data),
                },
                _ => {}
            }
        }
        out.extend(cur);
        out
    }

    /// Initialize the printer on the driver channel.
    fn init(&mut self) {
        self.script(Outcome::Response(Response::InitPrinter { result: 0 }));
        assert_eq!(self.send(XPSRD, &hex(INIT_REQ)), vec![hex(INIT_RSP)]);
    }
}

#[test]
fn driver_channel_follows_the_printer_setup_sequence() {
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    // Get All Dev Caps: the backend's list is the response.
    r.script(Outcome::Response(Response::GetAllDevCaps {
        caps: vec![DeviceCapabilities {
            return_value: 1,
            error_code: 0,
            data: vec![1, 2],
        }],
        result: 0,
    }));
    let rsp = r.send(XPSRD, &hex(ALL_CAPS_REQ));
    assert_eq!(
        Response::decode(&rsp[0], ResponseKind::GetAllDevCaps)
            .unwrap()
            .2,
        Response::GetAllDevCaps {
            caps: vec![DeviceCapabilities {
                return_value: 1,
                error_code: 0,
                data: vec![1, 2]
            }],
            result: 0
        }
    );
    // Convert Devmode: the first call has no room, the answer says what is needed (4 (6)).
    r.script(Outcome::Response(Response::ConvertDevmode {
        output_buffer: vec![],
        cb_needed: 0x1f48,
        return_value: 0,
        error_code: 0x7a,
        result: 0,
    }));
    assert_eq!(r.send(XPSRD, &hex(CONVERT_REQ_1)), vec![hex(CONVERT_RSP_1)]);
    // The second, with room for 0x1f48 octets.
    r.script(Outcome::Response(Response::ConvertDevmode {
        output_buffer: vec![7; 0x1f48],
        cb_needed: 0x1f48,
        return_value: 1,
        error_code: 0,
        result: 0,
    }));
    let rsp = r.send(XPSRD, &hex(CONVERT_REQ_2));
    assert_eq!(rsp[0].len(), 8 + 4 + 0x1f48 + 16);
    // Every call named printer 13, the one the channel is bound to.
    assert!(r.log.borrow().calls.iter().all(|(p, _)| *p == 13));
    assert_eq!(r.log.borrow().calls.len(), 4);
    assert!(r.client.take_events().contains(&Event::Bound {
        channel_id: XPSRD,
        printer_id: 13
    }));
    // Closing the channel tells the backend.
    r.manager
        .handle(&DvcPdu::Close { channel_id: XPSRD }.encode().unwrap())
        .unwrap();
    assert_eq!(r.log.borrow().closed, vec![13]);
}

#[test]
fn the_message_ids_of_the_request_come_back() {
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    r.script(Outcome::Response(Response::GetDeviceCap {
        return_value: 0x600,
        output_buffer: vec![],
        result: 0,
    }));
    let mut req = hex(CAP_REQ);
    req[4..8].copy_from_slice(&0x77u32.to_le_bytes());
    let rsp = r.send(XPSRD, &req);
    let (i, m, _) = Response::decode(&rsp[0], ResponseKind::GetDeviceCap).unwrap();
    assert_eq!((i, m), (0, 0x77));
}

#[test]
fn driver_channel_order_and_printer_checks() {
    // The first message must be Initialize Printer.
    let mut r = Rig::new(XpsLimits::default());
    assert!(r.send(XPSRD, &hex(ALL_CAPS_REQ)).is_empty());
    assert!(!r.manager.is_open(XPSRD));
    assert_eq!(
        r.client.take_events(),
        vec![Event::ProtocolError {
            channel_id: XPSRD,
            reason: "first message is not Initialize Printer"
        }]
    );
    assert!(r.log.borrow().calls.is_empty());

    // Twice.
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    r.script(Outcome::Response(Response::InitPrinter { result: 0 }));
    r.send(XPSRD, &hex(INIT_REQ));
    assert!(!r.manager.is_open(XPSRD));

    // A printer the client does not have: an error result, the channel stays unbound.
    let mut r = Rig::new(XpsLimits::default());
    let mut req = hex(INIT_REQ);
    req[12] = 99;
    let rsp = r.send(XPSRD, &req);
    assert_eq!(
        Response::decode(&rsp[0], ResponseKind::InitPrinter)
            .unwrap()
            .2,
        Response::InitPrinter {
            result: hresult::E_INVALIDARG
        }
    );
    assert!(r.log.borrow().calls.is_empty());
    r.send(XPSRD, &hex(ALL_CAPS_REQ));
    assert!(!r.manager.is_open(XPSRD));

    // A backend that refuses the initialization leaves the channel unbound too.
    let mut r = Rig::new(XpsLimits::default());
    r.script(Outcome::Response(Response::InitPrinter {
        result: hresult::E_FAIL,
    }));
    r.send(XPSRD, &hex(INIT_REQ));
    assert!(r.client.take_events().is_empty());
    r.send(XPSRD, &hex(ALL_CAPS_REQ));
    assert!(!r.manager.is_open(XPSRD));
}

#[test]
fn ticket_channel_follows_the_ticket_sequence() {
    let mut r = Rig::new(XpsLimits::default());
    // Get Supported Versions needs no bind.
    r.script(Outcome::Response(Response::GetSupportedVersions {
        versions: vec![1],
        result: 0,
    }));
    assert_eq!(
        r.send(TSVCTKT, &hex(GET_VERSIONS_REQ)),
        vec![hex(GET_VERSIONS_RSP)]
    );
    // Calls that need a printer, before Bind Printer, are not supported yet.
    assert_eq!(
        r.send(TSVCTKT, &hex(QUERY_NS_REQ)),
        vec![hex("00000000 00000000")]
    );
    assert!(r.manager.is_open(TSVCTKT));
    // Bind Printer.
    r.script(Outcome::Response(Response::BindPrinter {
        options: 0,
        devmode_flags: 0x0380_f60f,
        namespaces: vec![],
        result: 0,
    }));
    assert_eq!(r.send(TSVCTKT, &hex(BIND_REQ)), vec![hex(BIND_RSP)]);
    // Then Query Device Namespace.
    r.script(Outcome::Response(Response::QueryDevNs {
        default_namespace: Some("urn:ns".into()),
        result: 0,
    }));
    let rsp = r.send(TSVCTKT, &hex(QUERY_NS_REQ));
    assert_eq!(
        Response::decode(&rsp[0], ResponseKind::QueryDevNs)
            .unwrap()
            .2,
        Response::QueryDevNs {
            default_namespace: Some("urn:ns".into()),
            result: 0
        }
    );
    let calls = r.log.borrow().calls.clone();
    assert!(calls.iter().all(|(p, _)| *p == 13));
    assert_eq!(calls.len(), 3);
    // An unknown printer in Bind Printer.
    let mut req = hex(BIND_REQ);
    req[12] = 50;
    let rsp = r.send(TSVCTKT, &req);
    assert_eq!(
        Response::decode(&rsp[0], ResponseKind::BindPrinter)
            .unwrap()
            .2,
        Response::failure(ResponseKind::BindPrinter, hresult::E_INVALIDARG)
    );
}

#[test]
fn unknown_functions_and_interface_queries_get_the_failure_forms() {
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    // A function id of a newer protocol version: the header-only failure with the same ids.
    let mut req = hex("00000000 00000000 00020000");
    req[4..8].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(r.send(XPSRD, &req), vec![hex("00000000 09000000")]);
    assert!(r.manager.is_open(XPSRD));
    // The ticket-interface id 0x103 on the driver channel is not a driver function.
    assert_eq!(
        r.send(XPSRD, &hex("00000000 00000000 03010000")),
        vec![hex("00000000 00000000")]
    );
    // A Query Interface Request is answered with the failure form of the response (3.1.5.2.1.2).
    let q = Request::QueryInterface { guid: [1; 16] }
        .encode(0, 4)
        .unwrap();
    assert_eq!(r.send(XPSRD, &q), vec![hex("00000000 04000000")]);
    assert_eq!(r.log.borrow().calls.len(), 1); // only the initialization reached the backend
}

#[test]
fn protocol_violations_drop_the_channel() {
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("short", hex("0000"), "message shorter than a header"),
        (
            "unissued interface",
            hex("09000000 00000000 00000000"),
            "InterfaceId that was not issued",
        ),
        (
            "bad payload",
            hex("00000000 00000000 02010000 04000000 ffffffff"),
            "payload does not parse",
        ),
        (
            "release of the default interface",
            hex("00000000 00000000 01000000"),
            "release of the default interface",
        ),
        (
            "callback request from the server",
            hex("00000000 00000000 00010000"),
            "payload does not parse",
        ),
    ];
    for (name, msg, why) in cases {
        let mut r = Rig::new(XpsLimits::default());
        r.init();
        r.send(XPSRD, &msg);
        assert!(!r.manager.is_open(XPSRD), "{name}");
        assert!(
            r.client.take_events().iter().any(|e| matches!(
                e,
                Event::ProtocolError { reason, .. } if *reason == why
            )),
            "{name}"
        );
    }
}

#[test]
fn printer_properties_sequence() {
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    r.script(Outcome::Response(Response::AsyncPrinterProps { result: 0 }));
    assert_eq!(r.send(XPSRD, &hex(ASYNC_PRINTER_REQ)), vec![hex(OK_RSP)]);
    // The dialog ends: the callback request waits for the caller (4, printer properties (3)).
    r.client.finish_printer_props(XPSRD, 1, 1, 0).unwrap();
    assert_eq!(
        r.client.take_outgoing(XPSRD),
        vec![hex(PRINTER_CALLBACK_REQ)]
    );
    // Once only, and not as the other dialog.
    assert_eq!(
        r.client.finish_printer_props(XPSRD, 1, 1, 0),
        Err(Error::Invalid("callback already sent"))
    );
    assert_eq!(
        r.client.finish_doc_props(XPSRD, 1, 1, 0, vec![]),
        Err(Error::Invalid("callback interface of another dialog"))
    );
    // The server acknowledges; the client releases the interface (4, printer properties (4), (5)).
    assert_eq!(r.send(XPSRD, &hex(CALLBACK_ACK)), vec![hex(RELEASE_1)]);
    assert_eq!(
        r.client.finish_printer_props(XPSRD, 1, 1, 0),
        Err(Error::Invalid("no such callback interface"))
    );
    // The interface is gone: a message on it drops the channel.
    r.send(XPSRD, &hex(CALLBACK_ACK));
    assert!(!r.manager.is_open(XPSRD));
}

#[test]
fn a_cancelled_printer_dialog_still_calls_back() {
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    r.script(Outcome::Response(Response::AsyncPrinterProps { result: 0 }));
    r.send(XPSRD, &hex(ASYNC_PRINTER_REQ));
    // The cancel reaches the backend, which closes the dialog and answers.
    r.script(Outcome::Response(Response::CancelAsyncPrinterProps {
        result: 0,
    }));
    assert_eq!(r.send(XPSRD, &hex(CANCEL_PRINTER_REQ)), vec![hex(OK_RSP)]);
    assert!(
        r.log
            .borrow()
            .calls
            .last()
            .unwrap()
            .1
            .contains("CancelAsyncPrinterProps")
    );
    r.client.finish_printer_props(XPSRD, 1, 1, 0).unwrap();
    assert_eq!(
        r.client.take_outgoing(XPSRD),
        vec![hex(PRINTER_CALLBACK_REQ)]
    );
    assert_eq!(r.send(XPSRD, &hex(CALLBACK_ACK)), vec![hex(RELEASE_1)]);
}

#[test]
fn document_properties_sequence_and_its_bounds() {
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    let req = Request::AsyncDocProps {
        f_mode: 0x4e,
        h_server_window: 0x6022c,
        devmode_in: vec![0; 16],
        output_devmode_size: 8,
        reserved: 1,
        callback: 1,
    }
    .encode(0, 0)
    .unwrap();
    r.script(Outcome::Response(Response::AsyncDocProps { result: 0 }));
    assert_eq!(r.send(XPSRD, &req), vec![hex(OK_RSP)]);
    // A devmode longer than OutputDevModeSize cannot be sent (2.2.4.3.2.1).
    assert_eq!(
        r.client.finish_doc_props(XPSRD, 1, 1, 0, vec![0; 9]),
        Err(Error::TooLong("callback devmode"))
    );
    r.client
        .finish_doc_props(XPSRD, 1, 1, 0, vec![5; 8])
        .unwrap();
    let out = r.client.take_outgoing(XPSRD);
    assert_eq!(
        Request::decode(&out[0], Interface::DocPropsCallback).unwrap(),
        (
            1,
            0,
            Request::DocPropsCallback {
                return_value: 1,
                error_code: 0,
                devmode: vec![5; 8]
            }
        )
    );
    assert_eq!(r.send(XPSRD, &hex(CALLBACK_ACK)), vec![hex(RELEASE_1)]);

    // A second dialog gets the next message id on the channel.
    let mut req2 = req.clone();
    let n = req2.len();
    req2[n - 4..].copy_from_slice(&2u32.to_le_bytes()); // Callback 2
    r.script(Outcome::Response(Response::AsyncDocProps { result: 0 }));
    r.send(XPSRD, &req2);
    r.client.finish_doc_props(XPSRD, 2, 1, 0, vec![]).unwrap();
    let out = r.client.take_outgoing(XPSRD);
    assert_eq!(&out[0][..8], hex("02000000 01000000").as_slice());
    // An acknowledgement carrying another message id is not one.
    r.send(XPSRD, &hex("02000000 00000000 00000000"));
    assert!(!r.manager.is_open(XPSRD));
}

#[test]
fn callback_interface_ids_are_checked() {
    let mut r = Rig::new(XpsLimits {
        max_interfaces: 1,
        ..XpsLimits::default()
    });
    r.init();
    // Callback 0 is the default interface.
    let mut zero = hex(ASYNC_PRINTER_REQ);
    let n = zero.len();
    zero[n - 4..].copy_from_slice(&0u32.to_le_bytes());
    let rsp = r.send(XPSRD, &zero);
    assert_eq!(
        Response::decode(&rsp[0], ResponseKind::AsyncPrinterProps)
            .unwrap()
            .2,
        Response::AsyncPrinterProps {
            result: hresult::E_INVALIDARG
        }
    );
    assert_eq!(r.log.borrow().calls.len(), 1); // the backend was not asked
    // A good one, then a repeat of the same id, and one more than the bound.
    r.script(Outcome::Response(Response::AsyncPrinterProps { result: 0 }));
    assert_eq!(r.send(XPSRD, &hex(ASYNC_PRINTER_REQ)), vec![hex(OK_RSP)]);
    let rsp = r.send(XPSRD, &hex(ASYNC_PRINTER_REQ));
    assert_eq!(
        Response::decode(&rsp[0], ResponseKind::AsyncPrinterProps)
            .unwrap()
            .2
            .result(),
        Some(hresult::E_INVALIDARG)
    );
    let mut two = hex(ASYNC_PRINTER_REQ);
    let n = two.len();
    two[n - 4..].copy_from_slice(&2u32.to_le_bytes());
    let rsp = r.send(XPSRD, &two);
    assert_eq!(
        Response::decode(&rsp[0], ResponseKind::AsyncPrinterProps)
            .unwrap()
            .2
            .result(),
        Some(hresult::E_INVALIDARG)
    );
    // A dialog the backend refused leaves no interface behind: callback 3 after a failure.
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    r.script(Outcome::Response(Response::AsyncPrinterProps {
        result: hresult::E_FAIL,
    }));
    r.send(XPSRD, &hex(ASYNC_PRINTER_REQ));
    assert_eq!(
        r.client.finish_printer_props(XPSRD, 1, 1, 0),
        Err(Error::Invalid("no such callback interface"))
    );
    // The server may release a callback interface itself.
    r.script(Outcome::Response(Response::AsyncPrinterProps { result: 0 }));
    r.send(XPSRD, &hex(ASYNC_PRINTER_REQ));
    assert!(r.send(XPSRD, &hex(RELEASE_1)).is_empty());
    assert!(r.manager.is_open(XPSRD));
    assert_eq!(
        r.client.finish_printer_props(XPSRD, 1, 1, 0),
        Err(Error::Invalid("no such callback interface"))
    );
}

#[test]
fn a_backend_that_breaks_the_size_rules_is_not_passed_on() {
    let mut r = Rig::new(XpsLimits::default());
    r.init();
    // A response of another kind.
    r.script(Outcome::Response(Response::InitPrinter { result: 0 }));
    assert_eq!(
        r.send(XPSRD, &hex(ALL_CAPS_REQ)),
        vec![hex("00000000 00000000")]
    );
    // Output larger than cbProvided.
    r.script(Outcome::Response(Response::ConvertDevmode {
        output_buffer: vec![0; 5],
        cb_needed: 5,
        return_value: 1,
        error_code: 0,
        result: 0,
    }));
    assert_eq!(
        r.send(XPSRD, &hex(CONVERT_REQ_1)),
        vec![hex("00000000 00000000")]
    );
    // cbNeeded below the size returned.
    r.script(Outcome::Response(Response::ConvertDevmode {
        output_buffer: vec![0; 2],
        cb_needed: 1,
        return_value: 1,
        error_code: 0,
        result: 0,
    }));
    let mut req = hex(CONVERT_REQ_2);
    assert_eq!(r.send(XPSRD, &req), vec![hex("00000000 00000000")]);
    // A capability larger than InputBufferSize.
    r.script(Outcome::Response(Response::GetDeviceCap {
        return_value: 0,
        output_buffer: vec![0; 1],
        result: 0,
    }));
    assert_eq!(r.send(XPSRD, &hex(CAP_REQ)), vec![hex("00000000 00000000")]);
    // A document properties output larger than the room provided, with ReturnValue 0.
    r.script(Outcome::Response(Response::DocProperties {
        return_value: 0,
        error_code: 0,
        out_devmode: vec![0; 1],
        result: 0,
    }));
    assert_eq!(
        r.send(XPSRD, &hex(DOC_REQ_1)),
        vec![hex("00000000 00000000")]
    );
    let errors = r
        .client
        .take_events()
        .iter()
        .filter(|e| matches!(e, Event::BackendError { .. }))
        .count();
    assert_eq!(errors, 5);
    // The backend declining is not an error.
    r.script(Outcome::Unsupported);
    req[8] = 0x02;
    assert_eq!(r.send(XPSRD, &req), vec![hex("00000000 00000000")]);
    assert!(r.manager.is_open(XPSRD));
}

#[test]
fn channels_are_bounded_and_debug_is_redacted() {
    let log = Shared::default();
    let c = XpsClient::with_limits(
        Box::new(Mock(log)),
        XpsLimits {
            max_channels: 1,
            max_message: 16,
            ..XpsLimits::default()
        },
    );
    c.add_printer(1).unwrap();
    c.remove_printer(1).unwrap();
    assert!(format!("{c:?}").starts_with("XpsClient"));
    let mut manager = DvcManager::new(DvcLimits::default());
    manager
        .register(DRIVER_CHANNEL_NAME, c.driver_handler())
        .unwrap();
    manager
        .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
        .unwrap();
    let open = |m: &mut DvcManager, id| {
        let rsp = m
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id: id,
                    priority: 0,
                    name: DRIVER_CHANNEL_NAME.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        matches!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse { status: 0, .. }
        )
    };
    assert!(open(&mut manager, 1));
    assert!(!open(&mut manager, 2));
    // A message over the bound drops the channel.
    manager
        .handle(
            &DvcPdu::Data {
                channel_id: 1,
                data: vec![0; 17],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert!(!manager.is_open(1));
    assert!(matches!(
        c.take_events().as_slice(),
        [Event::ProtocolError {
            reason: "message too large",
            ..
        }]
    ));

    let secret = Request::ValidatePrintTicket {
        print_ticket: b"SECRETDOC".to_vec(),
    };
    assert!(!format!("{secret:?}").contains("SECRET"));
    let secret = Response::DevmodeToPrintTicket {
        print_ticket: Some(b"SECRETDOC".to_vec()),
        result: 0,
    };
    assert!(!format!("{secret:?}").contains("SECRET"));
    let props = PrinterProperty {
        property_type: property_type::BUFFER,
        name: utf16("SECRET"),
        value: b"SECRET".to_vec(),
    };
    assert!(!format!("{props:?}").contains("SECRET"));
}

#[test]
fn corrupted_messages_never_panic() {
    let dumps: [(&str, Interface); 8] = [
        (CONVERT_REQ_1, Interface::PrinterDriver),
        (DOC_REQ_2, Interface::PrinterDriver),
        (ASYNC_PRINTER_REQ, Interface::PrinterDriver),
        (BIND_REQ, Interface::PrinterTicket),
        (GET_VERSIONS_REQ, Interface::PrinterTicket),
        (CAP_REQ, Interface::PrinterDriver),
        (PRINTER_CALLBACK_REQ, Interface::PrinterPropsCallback),
        (CANCEL_DOC_REQ, Interface::PrinterDriver),
    ];
    for (dump, iface) in dumps {
        let b = hex(dump);
        for i in 0..b.len() {
            for v in [0x00, 0x01, 0x7F, 0xFF] {
                let mut m = b.clone();
                m[i] = v;
                let _ = Request::decode(&m, iface);
                let mut r = Rig::new(XpsLimits::default());
                r.init();
                r.send(XPSRD, &m);
                let mut r = Rig::new(XpsLimits::default());
                r.send(TSVCTKT, &m);
            }
        }
    }
    for (dump, kind) in [
        (CONVERT_RSP_1, ResponseKind::ConvertDevmode),
        (BIND_RSP, ResponseKind::BindPrinter),
        (DOC_RSP_1, ResponseKind::DocProperties),
    ] {
        let b = hex(dump);
        for i in 0..b.len() {
            for v in [0x00, 0x01, 0x7F, 0xFF] {
                let mut m = b.clone();
                m[i] = v;
                let _ = Response::decode(&m, kind);
            }
        }
    }
}

#[test]
#[ignore = "not implemented: a live Windows server; the answers the text leaves open (order checks, refusals) are unconfirmed"]
fn live_server_exchange() {}
