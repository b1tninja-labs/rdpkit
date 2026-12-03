//! Row `rdp.usb`: MS-RDPEUSB message payloads. Vectors are the dumps in MS-RDPEUSB 4.1.1 to 4.1.5;
//! `ADD_DEVICE`, the capability exchange and `REGISTER_REQUEST_CALLBACK` have no dump in the
//! specification, so their vectors here are DERIVED from the field tables (2.2.3, 2.2.4.2, 2.2.6.2).

use rdpkit::Error;
use rdpkit::usb::{
    AddDevice, AddVirtualChannel, CapabilityRequest, CapabilityResponse, ChannelCreated, IoControl,
    IoControlCompletion, RegisterRequestCallback, STREAM_ID_PROXY, SharedHeader, TransferRequest,
    TsUrbHeader, TsUrbResultHeader, UrbCompletion, UsbDeviceCapabilities,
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
#[ignore = "not implemented: cancel request, query device text, retract device, TS_URB bodies"]
fn remaining_usb_messages_and_urb_bodies() {}
