//! Row `rdp.usb`: MS-RDPEUSB message payloads. Vectors are the dumps in MS-RDPEUSB 4.1.1 to 4.1.5;
//! `ADD_DEVICE`, the capability exchange and `REGISTER_REQUEST_CALLBACK` have no dump in the
//! specification, so their vectors here are DERIVED from the field tables (2.2.3, 2.2.4.2, 2.2.6.2).

use rdpkit::Error;
use rdpkit::usb::{
    AddDevice, AddVirtualChannel, CancelRequest, CapabilityRequest, CapabilityResponse,
    ChannelCreated, IOCTL_TSUSBGD_IOCTL_USBDI_QUERY_BUS_TIME, IoControl, IoControlCompletion,
    QueryDeviceText, QueryDeviceTextResponse, RegisterRequestCallback, RetractDevice,
    STREAM_ID_PROXY, SharedHeader, TransferRequest, TsUrb, TsUrbBody, TsUrbHeader, TsUrbKind,
    TsUrbResult, TsUrbResultBody, TsUrbResultHeader, TsUrbResultKind,
    USB_RETRACT_REASON_BLOCKED_BY_POLICY, UrbCompletion, UsbDeviceCapabilities,
    UsbdInterfaceInformation, UsbdInterfaceResult, UsbdPipeInformation, UsbdPipeResult,
    is_query_bus_time, parse_bus_time_output,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

const CREATED_SERVER: &str = "02000040 00000000 00010000 01000000 00000000 00000000";
const CREATED_CLIENT: &str = "03000040 00000000 00010000 01000000 00000000 00000000";
const INTERNAL_IOCTL: &str = "00000040 00000000 03010000 00402200 00000000 04000000 00000000";
const IOCTL_COMPLETION: &str =
    "00000040 00000000 00010000 00000000 00000000 04000000 04000000 534b5f1a";
const TRANSFER_IN: &str = "00000040 00000000 05010000 10000000 10000900 02000000 0200ffff \
                           03000000 32000000";
const URB_COMPLETION: &str = "00000040 00000000 01010000 02000000 08000000 08000900 00000000 \
    00000000 32000000 00000000 01000000 02000000 03000000 04000000 05000000 06000000 \
    07000000 08000000 09000000 0a000000 0b000000 0000";

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn derived_add_device() -> AddDevice {
    AddDevice {
        message_id: 0,
        usb_device: 0x10,
        device_instance_id: utf16("USB\\VID_046D&PID_C52B\\5&1"),
        hardware_ids: {
            let mut v = utf16("USB\\VID_046D&PID_C52B");
            v.push(0);
            v
        },
        compatibility_ids: Vec::new(),
        container_id: utf16("{00000000-0000-0000-0000-00000000abcd}"),
        capabilities: UsbDeviceCapabilities {
            usb_bus_interface_version: 2,
            usbdi_version: 0x600,
            supported_usb_version: 0x200,
            hcd_capabilities: 0,
            device_is_high_speed: 1,
            no_ack_isoch_write_jitter_buffer_size_in_ms: 0,
        },
    }
}

#[test]
fn channel_created_matches_spec_dumps() {
    for (dump, id) in [(CREATED_SERVER, 2), (CREATED_CLIENT, 3)] {
        let bytes = hex(dump);
        let m = ChannelCreated::decode(&bytes).unwrap();
        assert_eq!(
            (
                m.interface_id,
                m.major_version,
                m.minor_version,
                m.capabilities
            ),
            (id, 1, 0, 0)
        );
        assert_eq!(m.encode().unwrap(), bytes);
    }
}

#[test]
fn header_packs_mask_in_top_bits() {
    let raw = hex("02000040 07000000 00010000 aa");
    let (h, rest) = SharedHeader::decode(&raw, true).unwrap();
    assert_eq!(h.interface_id, 2);
    assert_eq!(h.mask, STREAM_ID_PROXY);
    assert_eq!(h.message_id, 7);
    assert_eq!(h.function_id, Some(0x100));
    assert_eq!(rest, [0xaa]);
    let mut out = Vec::new();
    h.encode_into(&mut out).unwrap();
    assert_eq!(out, hex("02000040 07000000 00010000"));
    // A response header has no function id.
    let (r, _) = SharedHeader::decode(&hex("05000080 01000000"), false).unwrap();
    assert_eq!((r.interface_id, r.mask, r.function_id), (5, 2, None));
    assert!(SharedHeader::decode(&hex("000000c0 00000000"), false).is_err());
    let too_big = SharedHeader {
        interface_id: 0x4000_0000,
        mask: 0,
        message_id: 0,
        function_id: None,
    };
    assert!(too_big.encode_into(&mut Vec::new()).is_err());
}

#[test]
fn internal_io_control_and_completion_match_spec_dumps() {
    let bytes = hex(INTERNAL_IOCTL);
    let m = IoControl::decode(&bytes).unwrap();
    assert!(m.internal);
    assert_eq!(m.io_control_code, 0x0022_4000);
    assert_eq!(m.input.len(), 0);
    assert_eq!((m.output_buffer_size, m.request_id), (4, 0));
    assert_eq!(m.encode().unwrap(), bytes);

    let bytes = hex(IOCTL_COMPLETION);
    let c = IoControlCompletion::decode(&bytes).unwrap();
    assert_eq!(c.request_id, m.request_id);
    assert_eq!((c.hresult, c.information), (0, 4));
    assert_eq!(c.output, [0x53, 0x4b, 0x5f, 0x1a]);
    assert_eq!(c.encode().unwrap(), bytes);
}

#[test]
fn transfer_in_and_urb_completion_match_spec_dumps() {
    let bytes = hex(TRANSFER_IN);
    let t = TransferRequest::decode(&bytes).unwrap();
    assert!(t.out_data.is_none());
    assert_eq!(t.output_buffer_size, 0x32);
    assert_eq!(t.ts_urb.len(), 0x10);
    let u = TsUrbHeader::parse(&t.ts_urb).unwrap();
    assert_eq!(
        (u.size, u.urb_function, u.request_id, u.no_ack),
        (0x10, 9, 2, false)
    );
    assert_eq!(t.encode().unwrap(), bytes);

    let bytes = hex(URB_COMPLETION);
    assert_eq!(bytes.len(), 0x56);
    let c = UrbCompletion::decode(&bytes).unwrap();
    assert_eq!(c.request_id, u.request_id);
    let res = TsUrbResultHeader::parse(&c.ts_urb_result).unwrap();
    assert_eq!((res.size, res.usbd_status), (8, 0));
    assert_eq!(c.data.as_ref().unwrap().len(), 0x32);
    assert_eq!(c.encode().unwrap(), bytes);
}

#[test]
fn transfer_out_and_no_data_completion_round_trip() {
    // DERIVED: layouts from 2.2.6.8 and 2.2.7.3, no dump exists.
    let t = TransferRequest {
        interface_id: 0x10,
        message_id: 5,
        ts_urb: hex("10000900 03000080 0100ffff 00000000"),
        out_data: Some(vec![1, 2, 3]),
        output_buffer_size: 3,
    };
    let bytes = t.encode().unwrap();
    assert_eq!(TransferRequest::decode(&bytes).unwrap(), t);
    assert!(TsUrbHeader::parse(&t.ts_urb).unwrap().no_ack);
    let c = UrbCompletion {
        interface_id: 0x11,
        message_id: 6,
        request_id: 3,
        ts_urb_result: hex("08000000 00000000"),
        hresult: 0,
        data: None,
        output_buffer_size: 3,
    };
    assert_eq!(UrbCompletion::decode(&c.encode().unwrap()).unwrap(), c);
    let mut bad = t.clone();
    bad.output_buffer_size = 4;
    assert_eq!(
        bad.encode(),
        Err(Error::Invalid("OutputBufferSize differs from data length"))
    );
}

#[test]
fn capability_exchange_round_trips() {
    // DERIVED from 2.2.3.1 and 2.2.3.2; the response header omits FunctionId (2.2.1).
    let req = CapabilityRequest {
        message_id: 1,
        capability_value: 1,
    };
    let b = req.encode().unwrap();
    assert_eq!(b, hex("00000000 01000000 00010000 01000000"));
    assert_eq!(CapabilityRequest::decode(&b).unwrap(), req);
    let rsp = CapabilityResponse {
        interface_id: 0,
        message_id: 1,
        capability_value: 1,
        result: 0,
    };
    let b = rsp.encode().unwrap();
    assert_eq!(b, hex("00000000 01000000 01000000 00000000"));
    assert_eq!(CapabilityResponse::decode(&b).unwrap(), rsp);
}

#[test]
fn add_virtual_channel_is_header_only() {
    let b = AddVirtualChannel { message_id: 0 }.encode().unwrap();
    assert_eq!(b, hex("01000040 00000000 00010000"));
    assert_eq!(AddVirtualChannel::decode(&b).unwrap().message_id, 0);
}

#[test]
fn truncated_and_trailing_input_is_rejected() {
    let bytes = hex(TRANSFER_IN);
    assert_eq!(
        TransferRequest::decode(&bytes[..bytes.len() - 1]),
        Err(Error::Truncated)
    );
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(
        TransferRequest::decode(&long),
        Err(Error::Invalid("trailing octets"))
    );
    // A length field pointing past the buffer must not allocate or panic.
    let mut huge = hex("00000040 00000000 02010000 00000000 ffffffff");
    assert_eq!(IoControl::decode(&huge), Err(Error::Truncated));
    huge[8] = 0x05;
    assert!(IoControl::decode(&huge).is_err());
}

#[test]
fn device_announced_and_requests_forwarded() {
    // 1. Both sides announce the channel (4.1.1 dumps).
    assert_eq!(
        ChannelCreated::decode(&hex(CREATED_SERVER))
            .unwrap()
            .interface_id,
        2
    );
    assert_eq!(
        ChannelCreated::decode(&hex(CREATED_CLIENT))
            .unwrap()
            .interface_id,
        3
    );

    // 2. The client announces a device (DERIVED vector; no dump in the specification).
    let add = derived_add_device();
    let wire = add.encode().unwrap();
    let (h, _) = SharedHeader::decode(&wire, true).unwrap();
    assert_eq!(
        (h.interface_id, h.mask, h.function_id),
        (1, STREAM_ID_PROXY, Some(0x101))
    );
    assert_eq!(AddDevice::decode(&wire).unwrap(), add);
    // Layout check: NumUsbDevice, UsbDevice, then cchDeviceInstanceId counts units, not octets.
    assert_eq!(&wire[12..16], &1u32.to_le_bytes());
    assert_eq!(&wire[16..20], &0x10u32.to_le_bytes());
    assert_eq!(
        u32::from_le_bytes(wire[20..24].try_into().unwrap()) as usize,
        add.device_instance_id.len()
    );
    let units = add.device_instance_id.len() + add.hardware_ids.len() + add.container_id.len();
    assert_eq!(wire.len(), 12 + 8 + 4 * 4 + 2 * units + 28);

    // 3. The server registers a completion interface on the device interface.
    let reg = RegisterRequestCallback {
        interface_id: add.usb_device,
        message_id: 0,
        request_completion: Some(0x11),
    };
    assert_eq!(
        RegisterRequestCallback::decode(&reg.encode().unwrap()).unwrap(),
        reg
    );

    // 4. The server forwards a transfer-in on the device interface (4.1.4 body, device id moved).
    let mut req_bytes = hex(TRANSFER_IN);
    req_bytes[..4].copy_from_slice(&(add.usb_device | 0x4000_0000).to_le_bytes());
    let req = TransferRequest::decode(&req_bytes).unwrap();
    assert_eq!(req.interface_id, add.usb_device);
    let urb = TsUrbHeader::parse(&req.ts_urb).unwrap();

    // 5. The client completes it on the registered interface (4.1.5 body, interface moved).
    let mut done_bytes = hex(URB_COMPLETION);
    done_bytes[..4].copy_from_slice(&(0x11u32 | 0x4000_0000).to_le_bytes());
    let done = UrbCompletion::decode(&done_bytes).unwrap();
    assert_eq!(done.interface_id, reg.request_completion.unwrap());
    assert_eq!(done.request_id, urb.request_id);
    assert_eq!(
        done.data.as_ref().unwrap().len(),
        req.output_buffer_size as usize
    );
}

#[test]
fn cancel_query_text_and_retract_messages_round_trip() {
    // DERIVED from 2.2.6.1, 2.2.6.5, 2.2.6.6 and 2.2.6.9; no dump exists for them.
    let c = CancelRequest {
        interface_id: 0x10,
        message_id: 9,
        request_id: 3,
    };
    let b = c.encode().unwrap();
    assert_eq!(b, hex("10000040 09000000 00010000 03000000"));
    assert_eq!(CancelRequest::decode(&b).unwrap(), c);

    let q = QueryDeviceText {
        interface_id: 0x10,
        message_id: 10,
        text_type: 1,
        locale_id: 0x409,
    };
    let b = q.encode().unwrap();
    assert_eq!(b, hex("10000040 0a000000 04010000 01000000 09040000"));
    assert_eq!(QueryDeviceText::decode(&b).unwrap(), q);

    // The response is a STUB message: 8-octet header, no function id (2.2.1).
    let rsp = QueryDeviceTextResponse {
        interface_id: 0x10,
        message_id: 10,
        description: utf16("Hi"),
        hresult: 0,
    };
    let b = rsp.encode().unwrap();
    assert_eq!(b, hex("10000080 0a000000 03000000 48006900 0000 00000000"));
    assert_eq!(QueryDeviceTextResponse::decode(&b).unwrap(), rsp);
    // A response carrying the PROXY mask is rejected, as is one with a count past the buffer.
    assert!(QueryDeviceTextResponse::decode(&hex("10000040 0a000000 00000000 00000000")).is_err());
    assert_eq!(
        QueryDeviceTextResponse::decode(&hex("10000080 0a000000 ffffffff 0000")),
        Err(Error::Truncated)
    );

    let r = RetractDevice {
        interface_id: 0x10,
        message_id: 11,
        reason: USB_RETRACT_REASON_BLOCKED_BY_POLICY,
    };
    let b = r.encode().unwrap();
    assert_eq!(b, hex("10000040 0b000000 07010000 01000000"));
    assert_eq!(RetractDevice::decode(&b).unwrap(), r);

    // Wrong function id and trailing octets.
    assert!(CancelRequest::decode(&hex("10000040 09000000 07010000 03000000")).is_err());
    let mut long = b.clone();
    long.push(0);
    assert_eq!(
        RetractDevice::decode(&long),
        Err(Error::Invalid("trailing octets"))
    );
    assert_eq!(
        CancelRequest::decode(&hex("10000040 09000000 00010000 0300")),
        Err(Error::Truncated)
    );
}

#[test]
fn bus_time_ioctl_matches_spec_dump() {
    // 4.1.2 dump and 4.1.3 completion (2.2.13.1).
    let m = IoControl::decode(&hex(INTERNAL_IOCTL)).unwrap();
    assert_eq!(m.io_control_code, IOCTL_TSUSBGD_IOCTL_USBDI_QUERY_BUS_TIME);
    assert!(is_query_bus_time(&m));
    let c = IoControlCompletion::decode(&hex(IOCTL_COMPLETION)).unwrap();
    assert_eq!(parse_bus_time_output(&c.output), Ok(Some(0x1a5f_4b53)));
    assert_eq!(parse_bus_time_output(&[]), Ok(None));
    assert!(parse_bus_time_output(&[1, 2, 3]).is_err());
    let mut not = m.clone();
    not.output_buffer_size = 8;
    assert!(!is_query_bus_time(&not));
}

#[test]
fn bulk_urb_matches_spec_dump_and_typed_bodies_round_trip() {
    // 4.1.4 TS_URB: size 0x10, function 9, request id 2, PipeHandle 0xffff0002, flags 3.
    let t = TransferRequest::decode(&hex(TRANSFER_IN)).unwrap();
    let u = TsUrb::decode_by_function(&t.ts_urb).unwrap();
    assert_eq!(
        u,
        TsUrb {
            urb_function: 9,
            request_id: 2,
            no_ack: false,
            body: TsUrbBody::BulkOrInterruptTransfer {
                pipe_handle: 0xffff_0002,
                transfer_flags: 3,
            },
        }
    );
    assert_eq!(u.encode().unwrap(), t.ts_urb);

    // 4.1.5 TS_URB_RESULT: size 8, status 0, no body.
    let c = UrbCompletion::decode(&hex(URB_COMPLETION)).unwrap();
    let r = TsUrbResult::decode(&c.ts_urb_result, TsUrbResultKind::HeaderOnly).unwrap();
    assert_eq!(r.usbd_status, 0);
    // The dump's padding octets (09 00) are ignored on decode and written as zero.
    assert_eq!(r.encode().unwrap(), hex("08000000 00000000"));
}

/// DERIVED vectors for every `TS_URB` body (no dump exists for them).
#[allow(clippy::too_many_lines)] // a table of vectors
fn urb_cases() -> Vec<(TsUrbKind, TsUrbBody)> {
    let iface = UsbdInterfaceInformation {
        length: 0x24,
        number_of_pipes_expected: 2,
        interface_number: 1,
        alternate_setting: 0,
        pipes: vec![
            UsbdPipeInformation {
                maximum_packet_size: 512,
                maximum_transfer_size: 0x10000,
                pipe_flags: 0,
            },
            UsbdPipeInformation {
                maximum_packet_size: 64,
                maximum_transfer_size: 0x1000,
                pipe_flags: 1,
            },
        ],
    };
    [
        (
            TsUrbKind::SelectConfiguration,
            TsUrbBody::SelectConfiguration {
                interfaces: vec![iface.clone()],
                configuration_descriptor: Some(vec![9, 2, 0x19, 0, 1, 1, 0, 0x80, 50]),
            },
        ),
        (
            TsUrbKind::SelectConfiguration,
            TsUrbBody::SelectConfiguration {
                interfaces: vec![],
                configuration_descriptor: None,
            },
        ),
        (
            TsUrbKind::SelectInterface,
            TsUrbBody::SelectInterface {
                configuration_handle: 0xabcd,
                interface: iface,
            },
        ),
        (
            TsUrbKind::PipeRequest,
            TsUrbBody::PipeRequest { pipe_handle: 7 },
        ),
        (
            TsUrbKind::GetCurrentFrameNumber,
            TsUrbBody::GetCurrentFrameNumber,
        ),
        (
            TsUrbKind::ControlTransfer,
            TsUrbBody::ControlTransfer {
                pipe_handle: 1,
                transfer_flags: 2,
                setup_packet: [0x80, 6, 0, 1, 0, 0, 0x12, 0],
            },
        ),
        (
            TsUrbKind::BulkOrInterruptTransfer,
            TsUrbBody::BulkOrInterruptTransfer {
                pipe_handle: 1,
                transfer_flags: 3,
            },
        ),
        (
            TsUrbKind::IsochTransfer,
            TsUrbBody::IsochTransfer {
                pipe_handle: 1,
                transfer_flags: 3,
                start_frame: 100,
                number_of_packets: 2,
                error_count: 0,
                iso_packets: vec![0xaa; 24],
            },
        ),
        (
            TsUrbKind::ControlDescriptorRequest,
            TsUrbBody::ControlDescriptorRequest {
                index: 0,
                descriptor_type: 1,
                language_id: 0x409,
            },
        ),
        (
            TsUrbKind::ControlFeatureRequest,
            TsUrbBody::ControlFeatureRequest {
                feature_selector: 1,
                index: 2,
            },
        ),
        (
            TsUrbKind::ControlGetStatusRequest,
            TsUrbBody::ControlGetStatusRequest { index: 3 },
        ),
        (
            TsUrbKind::ControlVendorOrClassRequest,
            TsUrbBody::ControlVendorOrClassRequest {
                transfer_flags: 1,
                request_type_reserved_bits: 0,
                request: 0x20,
                value: 0x1234,
                index: 5,
            },
        ),
        (
            TsUrbKind::ControlGetConfigurationRequest,
            TsUrbBody::ControlGetConfigurationRequest,
        ),
        (
            TsUrbKind::ControlGetInterfaceRequest,
            TsUrbBody::ControlGetInterfaceRequest { interface: 4 },
        ),
        (
            TsUrbKind::OsFeatureDescriptorRequest,
            TsUrbBody::OsFeatureDescriptorRequest {
                recipient: 0x01,
                interface_number: 2,
                ms_page_index: 0,
                ms_feature_descriptor_index: 4,
            },
        ),
        (
            TsUrbKind::ControlTransferEx,
            TsUrbBody::ControlTransferEx {
                pipe_handle: 1,
                transfer_flags: 2,
                timeout: 5000,
                setup_packet: [0; 8],
            },
        ),
    ]
    .into()
}

#[test]
fn typed_urb_bodies_round_trip() {
    for (kind, body) in urb_cases() {
        let urb = TsUrb {
            urb_function: 0x55,
            request_id: 0x1234,
            no_ack: false,
            body,
        };
        let bytes = urb.encode().unwrap();
        assert_eq!(
            u16::from_le_bytes([bytes[0], bytes[1]]) as usize,
            bytes.len()
        );
        assert_eq!(TsUrb::decode(&bytes, kind).unwrap(), urb, "{kind:?}");
        // Every strict prefix is rejected, never a panic.
        for n in 0..bytes.len() {
            assert!(TsUrb::decode(&bytes[..n], kind).is_err(), "{kind:?} {n}");
        }
    }
}

#[test]
fn urb_fixed_layouts_and_inconsistencies() {
    // Octet-exact DERIVED layouts (field tables 2.2.9.x), including the bit-packed OS feature
    // request: Recipient in the low 5 bits, then InterfaceNumber, MS_PageIndex, the index, and
    // three padding octets.
    let os = TsUrb {
        urb_function: 0x2a,
        request_id: 5,
        no_ack: false,
        body: TsUrbBody::OsFeatureDescriptorRequest {
            recipient: 0xE1,
            interface_number: 2,
            ms_page_index: 3,
            ms_feature_descriptor_index: 0x0405,
        },
    };
    assert_eq!(
        os.encode().unwrap(),
        hex("10002a00 05000000 01020305 04000000")
    );
    // The top 3 bits of the recipient octet are ignored on decode.
    let got = TsUrb::decode(
        &hex("10002a00 05000000 e1020305 04ffffff"),
        TsUrbKind::OsFeatureDescriptorRequest,
    )
    .unwrap();
    assert!(matches!(
        got.body,
        TsUrbBody::OsFeatureDescriptorRequest { recipient: 1, .. }
    ));
    // NoAck is the top bit of the second word.
    let noack = TsUrb {
        urb_function: 9,
        request_id: 7,
        no_ack: true,
        body: TsUrbBody::BulkOrInterruptTransfer {
            pipe_handle: 1,
            transfer_flags: 0,
        },
    };
    let b = noack.encode().unwrap();
    assert_eq!(&b[4..8], hex("07000080"));
    assert!(
        TsUrb::decode(&b, TsUrbKind::BulkOrInterruptTransfer)
            .unwrap()
            .no_ack
    );
    // Size must equal the buffer length.
    let mut bad = b.clone();
    bad[0] = 0x11;
    assert_eq!(
        TsUrb::decode(&bad, TsUrbKind::BulkOrInterruptTransfer),
        Err(Error::Invalid("TS_URB Size"))
    );
    // Trailing octets inside a fixed body, and a 32-bit request id, are rejected.
    let mut long = b.clone();
    long.push(0);
    long[0] = 0x11;
    assert_eq!(
        TsUrb::decode(&long, TsUrbKind::BulkOrInterruptTransfer),
        Err(Error::Invalid("trailing octets"))
    );
    let mut wide = noack.clone();
    wide.request_id = 0x8000_0000;
    assert!(wide.encode().is_err());
    // A descriptor with ConfigurationDescriptorIsValid zero is trailing data.
    let sel = hex("11000000 01000000 00000000 00000000 aa");
    assert!(TsUrb::decode(&sel, TsUrbKind::SelectConfiguration).is_err());
    // NumInterfaces / NumberOfPipes far beyond the buffer: error, no large allocation.
    let huge = hex("10000000 01000000 00000000 ffffffff");
    assert_eq!(
        TsUrb::decode(&huge, TsUrbKind::SelectConfiguration),
        Err(Error::Truncated)
    );
    let huge = hex("18000000 01000000 01000000 10000100 00000000 ffffffff");
    assert!(TsUrb::decode(&huge, TsUrbKind::SelectInterface).is_err());
    // An unmapped function keeps its octets.
    let unk = TsUrb::decode_by_function(&hex("0c003300 01000000 deadbeef")).unwrap();
    assert_eq!(unk.body, TsUrbBody::Unknown(hex("deadbeef")));
    assert_eq!(unk.encode().unwrap(), hex("0c003300 01000000 deadbeef"));
}

#[test]
fn urb_result_bodies_round_trip() {
    // DERIVED from 2.2.10.2 to 2.2.10.5 and the 2.2.10.1.x structures (no dumps).
    let iface = UsbdInterfaceResult {
        length: 0x38,
        interface_number: 0,
        alternate_setting: 0,
        class: 8,
        sub_class: 6,
        protocol: 0x50,
        interface_handle: 0x1111,
        pipes: vec![UsbdPipeResult {
            maximum_packet_size: 512,
            endpoint_address: 0x81,
            interval: 0,
            pipe_type: 2,
            pipe_handle: 0x2222,
            maximum_transfer_size: 0x10000,
            pipe_flags: 0,
        }],
    };
    let cases = [
        (TsUrbResultKind::HeaderOnly, TsUrbResultBody::HeaderOnly),
        (
            TsUrbResultKind::SelectConfiguration,
            TsUrbResultBody::SelectConfiguration {
                configuration_handle: 0x9999,
                interfaces: vec![iface.clone(), iface.clone()],
            },
        ),
        (
            TsUrbResultKind::SelectInterface,
            TsUrbResultBody::SelectInterface { interface: iface },
        ),
        (
            TsUrbResultKind::GetCurrentFrameNumber,
            TsUrbResultBody::GetCurrentFrameNumber {
                frame_number: 12345,
            },
        ),
        (
            TsUrbResultKind::IsochTransfer,
            TsUrbResultBody::IsochTransfer {
                start_frame: 9,
                number_of_packets: 1,
                error_count: 0,
                iso_packets: vec![1; 12],
            },
        ),
    ];
    for (kind, body) in cases {
        let r = TsUrbResult {
            usbd_status: 0x8000_0300,
            body,
        };
        let bytes = r.encode().unwrap();
        assert_eq!(
            u16::from_le_bytes([bytes[0], bytes[1]]) as usize,
            bytes.len()
        );
        assert_eq!(TsUrbResult::decode(&bytes, kind).unwrap(), r, "{kind:?}");
        for n in 0..bytes.len() {
            assert!(
                TsUrbResult::decode(&bytes[..n], kind).is_err(),
                "{kind:?} {n}"
            );
        }
    }
    let f = TsUrbResult {
        usbd_status: 0,
        body: TsUrbResultBody::GetCurrentFrameNumber { frame_number: 1 },
    };
    assert_eq!(f.encode().unwrap(), hex("0c000000 00000000 01000000"));
    // Trailing octets and an inconsistent count are rejected.
    assert!(
        TsUrbResult::decode(
            &hex("0c000000 00000000 01000000"),
            TsUrbResultKind::HeaderOnly
        )
        .is_err()
    );
    assert!(
        TsUrbResult::decode(
            &hex("10000000 00000000 01000000 ffffffff"),
            TsUrbResultKind::SelectConfiguration
        )
        .is_err()
    );
}

#[test]
#[ignore = "unbuilt remainder: MS-RDPEUSB 2.2.12.1-2.2.12.7 give no numeric IO control code values (they come from the driver kit, not read), so only 2.2.13.1 is built; USBD_ISO_PACKET_DESCRIPTOR and the URB function numbers are driver-kit definitions, kept opaque"]
fn driver_kit_defined_values() {}
