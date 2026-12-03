//! USB devices virtual channel messages (MS-RDPEUSB), as payloads already reassembled from the
//! dynamic virtual channel.
//!
//! Layouts: MS-RDPEUSB 2.2.1 (`SHARED_MSG_HEADER`), 2.2.3 (capability exchange), 2.2.4
//! (`ADD_VIRTUAL_CHANNEL`, `ADD_DEVICE`), 2.2.5 (`CHANNEL_CREATED`), 2.2.6.2 to 2.2.6.4 and
//! 2.2.6.7 to 2.2.6.8 (request messages), 2.2.7 (completions), 2.2.9.1.1 and 2.2.10.1.1 (URB
//! headers) and 2.2.11 (`USB_DEVICE_CAPABILITIES`). The dumps in 4.1.1 to 4.1.5 are the vectors.
//!
//! All integers are little-endian. The first header word carries the 30-bit interface id in its
//! low bits and the 2-bit mask in its top bits (the 4.1.1 dump shows `02 00 00 40` for interface
//! 2 with `STREAM_ID_PROXY`). Also built: 2.2.6.1, 2.2.6.5, 2.2.6.6, 2.2.6.9, 2.2.8, the typed
//! `TS_URB` bodies (2.2.9.2 to 2.2.9.16) and `TS_URB_RESULT` bodies (2.2.10.2 to 2.2.10.5), and
//! the 2.2.13.1 bus-time code. `TransferRequest::ts_urb` and `UrbCompletion::ts_urb_result` stay
//! opaque octets (backward compatible); decode them with [`TsUrb`] and [`TsUrbResult`].

use alloc::vec::Vec;

use crate::Error;

/// `STREAM_ID_NONE` (2.2.1): capability exchange only.
pub const STREAM_ID_NONE: u8 = 0x0;
/// `STREAM_ID_PROXY` (2.2.1): a request, not a response.
pub const STREAM_ID_PROXY: u8 = 0x1;
/// `STREAM_ID_STUB` (2.2.1): a response.
pub const STREAM_ID_STUB: u8 = 0x2;

/// Largest 30-bit interface id.
pub const MAX_INTERFACE_ID: u32 = 0x3FFF_FFFF;

/// Interface id of the device sink interface (2.2.4.1, 2.2.4.2).
pub const INTERFACE_DEVICE_SINK: u32 = 0x0000_0001;
/// Interface id of the server's channel notification (2.2.5.1).
pub const INTERFACE_CHANNEL_NOTIFY_SERVER: u32 = 0x0000_0002;
/// Interface id of the client's channel notification (2.2.5.1).
pub const INTERFACE_CHANNEL_NOTIFY_CLIENT: u32 = 0x0000_0003;

/// `RIM_EXCHANGE_CAPABILITY_REQUEST` (2.2.1).
pub const FN_RIM_EXCHANGE_CAPABILITY_REQUEST: u32 = 0x100;
/// `CHANNEL_CREATED` (2.2.1).
pub const FN_CHANNEL_CREATED: u32 = 0x100;
/// `ADD_VIRTUAL_CHANNEL` (2.2.1).
pub const FN_ADD_VIRTUAL_CHANNEL: u32 = 0x100;
/// `ADD_DEVICE` (2.2.1).
pub const FN_ADD_DEVICE: u32 = 0x101;
/// `REGISTER_REQUEST_CALLBACK` (2.2.1).
pub const FN_REGISTER_REQUEST_CALLBACK: u32 = 0x101;
/// `IO_CONTROL` (2.2.1).
pub const FN_IO_CONTROL: u32 = 0x102;
/// `INTERNAL_IO_CONTROL` (2.2.1).
pub const FN_INTERNAL_IO_CONTROL: u32 = 0x103;
/// `TRANSFER_IN_REQUEST` (2.2.1).
pub const FN_TRANSFER_IN_REQUEST: u32 = 0x105;
/// `TRANSFER_OUT_REQUEST` (2.2.1).
pub const FN_TRANSFER_OUT_REQUEST: u32 = 0x106;
/// `IOCONTROL_COMPLETION` (2.2.1).
pub const FN_IOCONTROL_COMPLETION: u32 = 0x100;
/// `URB_COMPLETION` (2.2.1).
pub const FN_URB_COMPLETION: u32 = 0x101;
/// `URB_COMPLETION_NO_DATA` (2.2.1).
pub const FN_URB_COMPLETION_NO_DATA: u32 = 0x102;

/// `RIM_CAPABILITY_VERSION_01` (2.2.3.1).
pub const RIM_CAPABILITY_VERSION_01: u32 = 1;

/// Size of `USB_DEVICE_CAPABILITIES` (2.2.11), also its `CbSize` value.
pub const USB_DEVICE_CAPABILITIES_LEN: usize = 28;

/// The common header of every message (2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedHeader {
    /// 30-bit interface id.
    pub interface_id: u32,
    /// 2-bit mask: one of the `STREAM_ID_*` values.
    pub mask: u8,
    /// Pairs a request with its response, together with the interface id.
    pub message_id: u32,
    /// Present in every packet except responses; `None` for a response header.
    pub function_id: Option<u32>,
}

impl SharedHeader {
    /// Octets of the encoded header: 8, or 12 with a function id.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        if self.function_id.is_some() { 12 } else { 8 }
    }

    /// Append the header.
    ///
    /// # Errors
    /// `Invalid` when the interface id exceeds 30 bits or the mask exceeds 2 bits.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.interface_id > MAX_INTERFACE_ID {
            return Err(Error::Invalid("interface id exceeds 30 bits"));
        }
        if self.mask > 3 {
            return Err(Error::Invalid("mask exceeds 2 bits"));
        }
        put32(out, self.interface_id | (u32::from(self.mask) << 30));
        put32(out, self.message_id);
        if let Some(f) = self.function_id {
            put32(out, f);
        }
        Ok(())
    }

    /// Decode a header; `has_function_id` is false for a response, which the caller knows from
    /// context (a `STREAM_ID_STUB` header never carries one; the capability response also has
    /// none, see `docs/notes/usb.md`). Returns the header and the remaining payload.
    ///
    /// # Errors
    /// `Truncated`, or `Invalid` for mask 3.
    pub fn decode(buf: &[u8], has_function_id: bool) -> Result<(Self, &[u8]), Error> {
        let mut r = Reader::new(buf);
        let h = Self::read(&mut r, has_function_id)?;
        Ok((h, r.rest()))
    }

    fn read(r: &mut Reader<'_>, has_function_id: bool) -> Result<Self, Error> {
        let first = r.u32()?;
        let mask = u8::try_from(first >> 30).map_err(|_| Error::Invalid("mask"))?;
        if mask == 3 {
            return Err(Error::Invalid("mask value 3"));
        }
        let message_id = r.u32()?;
        let function_id = if has_function_id {
            Some(r.u32()?)
        } else {
            None
        };
        Ok(Self {
            interface_id: first & MAX_INTERFACE_ID,
            mask,
            message_id,
            function_id,
        })
    }
}

fn read_request_header(r: &mut Reader<'_>, mask: u8, function: u32) -> Result<SharedHeader, Error> {
    let h = SharedHeader::read(r, true)?;
    if h.mask != mask {
        return Err(Error::Invalid("mask"));
    }
    if h.function_id != Some(function) {
        return Err(Error::Invalid("function id"));
    }
    Ok(h)
}

fn put_request_header(
    out: &mut Vec<u8>,
    interface_id: u32,
    message_id: u32,
    function: u32,
) -> Result<(), Error> {
    SharedHeader {
        interface_id,
        mask: STREAM_ID_PROXY,
        message_id,
        function_id: Some(function),
    }
    .encode_into(out)
}

fn finish<T>(r: &Reader<'_>, v: T) -> Result<T, Error> {
    if r.rest().is_empty() {
        Ok(v)
    } else {
        Err(Error::Invalid("trailing octets"))
    }
}

/// `RIM_EXCHANGE_CAPABILITY_REQUEST` (2.2.3.1): server to client, interface 0, mask NONE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// `MessageId`.
    pub message_id: u32,
    /// `CapabilityValue`.
    pub capability_value: u32,
}

impl CapabilityRequest {
    /// Encode.
    ///
    /// # Errors
    /// Never in practice; the signature matches the other messages.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        SharedHeader {
            interface_id: 0,
            mask: STREAM_ID_NONE,
            message_id: self.message_id,
            function_id: Some(FN_RIM_EXCHANGE_CAPABILITY_REQUEST),
        }
        .encode_into(&mut out)?;
        put32(&mut out, self.capability_value);
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated` or `Invalid` for a wrong interface id, mask, function id or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_NONE, FN_RIM_EXCHANGE_CAPABILITY_REQUEST)?;
        if h.interface_id != 0 {
            return Err(Error::Invalid("interface id"));
        }
        let v = Self {
            message_id: h.message_id,
            capability_value: r.u32()?,
        };
        finish(&r, v)
    }
}

/// `RIM_EXCHANGE_CAPABILITY_RESPONSE` (2.2.3.2): client to server. Header is 8 octets (no
/// function id, per the response rule in 2.2.1; not confirmed by a dump).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityResponse {
    /// `InterfaceId`; SHOULD echo the request (0).
    pub interface_id: u32,
    /// `MessageId`; SHOULD echo the request.
    pub message_id: u32,
    /// `CapabilityValue`.
    pub capability_value: u32,
    /// `Result`, an HRESULT.
    pub result: u32,
}

impl CapabilityResponse {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` when the interface id exceeds 30 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        SharedHeader {
            interface_id: self.interface_id,
            mask: STREAM_ID_NONE,
            message_id: self.message_id,
            function_id: None,
        }
        .encode_into(&mut out)?;
        put32(&mut out, self.capability_value);
        put32(&mut out, self.result);
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated` or `Invalid` for a wrong mask or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = SharedHeader::read(&mut r, false)?;
        if h.mask != STREAM_ID_NONE {
            return Err(Error::Invalid("mask"));
        }
        let v = Self {
            interface_id: h.interface_id,
            message_id: h.message_id,
            capability_value: r.u32()?,
            result: r.u32()?,
        };
        finish(&r, v)
    }
}

/// `CHANNEL_CREATED` (2.2.5.1): sent by both sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelCreated {
    /// `InterfaceId`: 2 from the server, 3 from the client.
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `MajorVersion`; MUST be 1.
    pub major_version: u32,
    /// `MinorVersion`; MUST be 0.
    pub minor_version: u32,
    /// `Capabilities`; MUST be 0.
    pub capabilities: u32,
}

impl ChannelCreated {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` when the interface id exceeds 30 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_request_header(
            &mut out,
            self.interface_id,
            self.message_id,
            FN_CHANNEL_CREATED,
        )?;
        put32(&mut out, self.major_version);
        put32(&mut out, self.minor_version);
        put32(&mut out, self.capabilities);
        Ok(out)
    }

    /// Decode. Field values are not forced to their MUST values; an interface id other than 2
    /// or 3 is rejected.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_PROXY, FN_CHANNEL_CREATED)?;
        if h.interface_id != INTERFACE_CHANNEL_NOTIFY_SERVER
            && h.interface_id != INTERFACE_CHANNEL_NOTIFY_CLIENT
        {
            return Err(Error::Invalid("channel created interface id"));
        }
        let v = Self {
            interface_id: h.interface_id,
            message_id: h.message_id,
            major_version: r.u32()?,
            minor_version: r.u32()?,
            capabilities: r.u32()?,
        };
        finish(&r, v)
    }
}

/// `ADD_VIRTUAL_CHANNEL` (2.2.4.1): client to server, header only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddVirtualChannel {
    /// `MessageId`.
    pub message_id: u32,
}

impl AddVirtualChannel {
    /// Encode.
    ///
    /// # Errors
    /// Never in practice.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_request_header(
            &mut out,
            INTERFACE_DEVICE_SINK,
            self.message_id,
            FN_ADD_VIRTUAL_CHANNEL,
        )?;
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_PROXY, FN_ADD_VIRTUAL_CHANNEL)?;
        if h.interface_id != INTERFACE_DEVICE_SINK {
            return Err(Error::Invalid("interface id"));
        }
        finish(
            &r,
            Self {
                message_id: h.message_id,
            },
        )
    }
}

/// `USB_DEVICE_CAPABILITIES` (2.2.11); `CbSize` is implied (28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbDeviceCapabilities {
    /// `UsbBusInterfaceVersion`.
    pub usb_bus_interface_version: u32,
    /// `USBDI_Version`.
    pub usbdi_version: u32,
    /// `Supported_USB_Version`.
    pub supported_usb_version: u32,
    /// `HcdCapabilities`; MUST be 0.
    pub hcd_capabilities: u32,
    /// `DeviceIsHighSpeed`.
    pub device_is_high_speed: u32,
    /// `NoAckIsochWriteJitterBufferSizeInMs`.
    pub no_ack_isoch_write_jitter_buffer_size_in_ms: u32,
}

impl UsbDeviceCapabilities {
    fn encode_into(&self, out: &mut Vec<u8>) {
        put32(out, 28);
        put32(out, self.usb_bus_interface_version);
        put32(out, self.usbdi_version);
        put32(out, self.supported_usb_version);
        put32(out, self.hcd_capabilities);
        put32(out, self.device_is_high_speed);
        put32(out, self.no_ack_isoch_write_jitter_buffer_size_in_ms);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        if r.u32()? != 28 {
            return Err(Error::Invalid("USB_DEVICE_CAPABILITIES CbSize"));
        }
        Ok(Self {
            usb_bus_interface_version: r.u32()?,
            usbdi_version: r.u32()?,
            supported_usb_version: r.u32()?,
            hcd_capabilities: r.u32()?,
            device_is_high_speed: r.u32()?,
            no_ack_isoch_write_jitter_buffer_size_in_ms: r.u32()?,
        })
    }
}

/// `ADD_DEVICE` (2.2.4.2): client to server. The strings are UTF-16 code units exactly as sent,
/// terminator included, so that `cch*` equals the vector length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddDevice {
    /// `MessageId`.
    pub message_id: u32,
    /// `UsbDevice`: the interface id later request messages use.
    pub usb_device: u32,
    /// `DeviceInstanceId` (null-terminated).
    pub device_instance_id: Vec<u16>,
    /// `HardwareIds` (multi-sz); empty when `cchHwIds` is 0.
    pub hardware_ids: Vec<u16>,
    /// `CompatibilityIds` (multi-sz); empty when `cchCompatIds` is 0.
    pub compatibility_ids: Vec<u16>,
    /// `ContainerId` (null-terminated GUID string).
    pub container_id: Vec<u16>,
    /// `UsbDeviceCapabilities`.
    pub capabilities: UsbDeviceCapabilities,
}

impl AddDevice {
    /// Encode.
    ///
    /// # Errors
    /// `TooLong` for a string over `u32::MAX` units.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_request_header(
            &mut out,
            INTERFACE_DEVICE_SINK,
            self.message_id,
            FN_ADD_DEVICE,
        )?;
        put32(&mut out, 1);
        put32(&mut out, self.usb_device);
        for s in [
            &self.device_instance_id,
            &self.hardware_ids,
            &self.compatibility_ids,
            &self.container_id,
        ] {
            let n = u32::try_from(s.len()).map_err(|_| Error::TooLong("string"))?;
            put32(&mut out, n);
            for u in s {
                out.extend_from_slice(&u.to_le_bytes());
            }
        }
        self.capabilities.encode_into(&mut out);
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated`, or `Invalid` for a wrong header, `NumUsbDevice` other than 1, a bad
    /// `CbSize` or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_PROXY, FN_ADD_DEVICE)?;
        if h.interface_id != INTERFACE_DEVICE_SINK {
            return Err(Error::Invalid("interface id"));
        }
        if r.u32()? != 1 {
            return Err(Error::Invalid("NumUsbDevice"));
        }
        let usb_device = r.u32()?;
        let device_instance_id = r.utf16()?;
        let hardware_ids = r.utf16()?;
        let compatibility_ids = r.utf16()?;
        let container_id = r.utf16()?;
        let capabilities = UsbDeviceCapabilities::read(&mut r)?;
        finish(
            &r,
            Self {
                message_id: h.message_id,
                usb_device,
                device_instance_id,
                hardware_ids,
                compatibility_ids,
                container_id,
                capabilities,
            },
        )
    }
}

/// `REGISTER_REQUEST_CALLBACK` (2.2.6.2): server to client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterRequestCallback {
    /// Device interface id (the `UsbDevice` of `ADD_DEVICE`).
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `RequestCompletion`: interface id the client uses for completions, if any.
    pub request_completion: Option<u32>,
}

impl RegisterRequestCallback {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` when the interface id exceeds 30 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_request_header(
            &mut out,
            self.interface_id,
            self.message_id,
            FN_REGISTER_REQUEST_CALLBACK,
        )?;
        match self.request_completion {
            Some(id) => {
                put32(&mut out, 1);
                put32(&mut out, id);
            }
            None => put32(&mut out, 0),
        }
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_PROXY, FN_REGISTER_REQUEST_CALLBACK)?;
        let request_completion = if r.u32()? == 0 { None } else { Some(r.u32()?) };
        finish(
            &r,
            Self {
                interface_id: h.interface_id,
                message_id: h.message_id,
                request_completion,
            },
        )
    }
}

/// `IO_CONTROL` (2.2.6.3) or `INTERNAL_IO_CONTROL` (2.2.6.4): same layout, different function id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoControl {
    /// True for `INTERNAL_IO_CONTROL`.
    pub internal: bool,
    /// Device interface id.
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `IoControlCode`.
    pub io_control_code: u32,
    /// `InputBuffer`; its length is `InputBufferSize`.
    pub input: Vec<u8>,
    /// `OutputBufferSize`: most the client may return.
    pub output_buffer_size: u32,
    /// `RequestId`.
    pub request_id: u32,
}

impl IoControl {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` for an interface id over 30 bits; `TooLong` for an input over `u32::MAX`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let f = if self.internal {
            FN_INTERNAL_IO_CONTROL
        } else {
            FN_IO_CONTROL
        };
        let mut out = Vec::new();
        put_request_header(&mut out, self.interface_id, self.message_id, f)?;
        put32(&mut out, self.io_control_code);
        put32(
            &mut out,
            u32::try_from(self.input.len()).map_err(|_| Error::TooLong("input buffer"))?,
        );
        out.extend_from_slice(&self.input);
        put32(&mut out, self.output_buffer_size);
        put32(&mut out, self.request_id);
        Ok(out)
    }

    /// Decode either function; the function id selects `internal`.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = SharedHeader::read(&mut r, true)?;
        let internal = match h.function_id {
            Some(FN_IO_CONTROL) => false,
            Some(FN_INTERNAL_IO_CONTROL) => true,
            _ => return Err(Error::Invalid("function id")),
        };
        if h.mask != STREAM_ID_PROXY {
            return Err(Error::Invalid("mask"));
        }
        let io_control_code = r.u32()?;
        let n = r.u32()?;
        let input = r.take_len(n)?.to_vec();
        let v = Self {
            internal,
            interface_id: h.interface_id,
            message_id: h.message_id,
            io_control_code,
            input,
            output_buffer_size: r.u32()?,
            request_id: r.u32()?,
        };
        finish(&r, v)
    }
}

/// The fixed head of a `TS_URB` (2.2.9.1.1), read without interpreting the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TsUrbHeader {
    /// `Size`: octets of the whole `TS_URB`.
    pub size: u16,
    /// `URB Function`.
    pub urb_function: u16,
    /// `RequestId` (31 bits).
    pub request_id: u32,
    /// `NoAck`, the top bit of the second word.
    pub no_ack: bool,
}

impl TsUrbHeader {
    /// Read the first 8 octets of a `TS_URB`.
    ///
    /// # Errors
    /// `Truncated` when fewer than 8 octets.
    pub fn parse(ts_urb: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(ts_urb);
        let a = r.u32()?;
        let b = r.u32()?;
        Ok(Self {
            size: (a & 0xFFFF) as u16,
            urb_function: (a >> 16) as u16,
            request_id: b & 0x7FFF_FFFF,
            no_ack: b >> 31 != 0,
        })
    }
}

/// `TRANSFER_IN_REQUEST` (2.2.6.7) or `TRANSFER_OUT_REQUEST` (2.2.6.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRequest {
    /// Device interface id.
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `TsUrb`, opaque; its length is `CbTsUrb`.
    pub ts_urb: Vec<u8>,
    /// `Some(data)` for a transfer out (`OutputBuffer`), `None` for a transfer in.
    pub out_data: Option<Vec<u8>>,
    /// `OutputBufferSize`: bytes requested (in) or length of `out_data` (out).
    pub output_buffer_size: u32,
}

impl TransferRequest {
    /// Encode. For a transfer out `output_buffer_size` must equal the data length.
    ///
    /// # Errors
    /// `Invalid` for a mismatched out size or an interface id over 30 bits; `TooLong`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let f = if self.out_data.is_some() {
            FN_TRANSFER_OUT_REQUEST
        } else {
            FN_TRANSFER_IN_REQUEST
        };
        let mut out = Vec::new();
        put_request_header(&mut out, self.interface_id, self.message_id, f)?;
        put32(
            &mut out,
            u32::try_from(self.ts_urb.len()).map_err(|_| Error::TooLong("TsUrb"))?,
        );
        out.extend_from_slice(&self.ts_urb);
        put32(&mut out, self.output_buffer_size);
        if let Some(d) = &self.out_data {
            if usize::try_from(self.output_buffer_size).ok() != Some(d.len()) {
                return Err(Error::Invalid("OutputBufferSize differs from data length"));
            }
            out.extend_from_slice(d);
        }
        Ok(out)
    }

    /// Decode either function.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = SharedHeader::read(&mut r, true)?;
        let is_out = match h.function_id {
            Some(FN_TRANSFER_IN_REQUEST) => false,
            Some(FN_TRANSFER_OUT_REQUEST) => true,
            _ => return Err(Error::Invalid("function id")),
        };
        if h.mask != STREAM_ID_PROXY {
            return Err(Error::Invalid("mask"));
        }
        let n = r.u32()?;
        let ts_urb = r.take_len(n)?.to_vec();
        let output_buffer_size = r.u32()?;
        let out_data = if is_out {
            Some(r.take_len(output_buffer_size)?.to_vec())
        } else {
            None
        };
        finish(
            &r,
            Self {
                interface_id: h.interface_id,
                message_id: h.message_id,
                ts_urb,
                out_data,
                output_buffer_size,
            },
        )
    }
}

/// `IOCONTROL_COMPLETION` (2.2.7.1): client to server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoControlCompletion {
    /// The `RequestCompletion` interface id from `REGISTER_REQUEST_CALLBACK`.
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `RequestId` of the `IO_CONTROL` being completed.
    pub request_id: u32,
    /// `HResult`.
    pub hresult: u32,
    /// `Information`.
    pub information: u32,
    /// `OutputBuffer`; its length is `OutputBufferSize`.
    pub output: Vec<u8>,
}

impl IoControlCompletion {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` for an interface id over 30 bits; `TooLong`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_request_header(
            &mut out,
            self.interface_id,
            self.message_id,
            FN_IOCONTROL_COMPLETION,
        )?;
        put32(&mut out, self.request_id);
        put32(&mut out, self.hresult);
        put32(&mut out, self.information);
        put32(
            &mut out,
            u32::try_from(self.output.len()).map_err(|_| Error::TooLong("output"))?,
        );
        out.extend_from_slice(&self.output);
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_PROXY, FN_IOCONTROL_COMPLETION)?;
        let request_id = r.u32()?;
        let hresult = r.u32()?;
        let information = r.u32()?;
        let n = r.u32()?;
        let output = r.take_len(n)?.to_vec();
        finish(
            &r,
            Self {
                interface_id: h.interface_id,
                message_id: h.message_id,
                request_id,
                hresult,
                information,
                output,
            },
        )
    }
}

/// `URB_COMPLETION` (2.2.7.2, with data) or `URB_COMPLETION_NO_DATA` (2.2.7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrbCompletion {
    /// The `RequestCompletion` interface id.
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `RequestId` of the `TsUrb` being completed.
    pub request_id: u32,
    /// `TsUrbResult`, opaque; its length is `CbTsUrbResult`.
    pub ts_urb_result: Vec<u8>,
    /// `HResult`.
    pub hresult: u32,
    /// `Some(data)` for `URB_COMPLETION` (`OutputBuffer`), `None` for the no-data form.
    pub data: Option<Vec<u8>>,
    /// `OutputBufferSize`: data length with data; with no data, bytes sent to the device (0 for
    /// a transfer in).
    pub output_buffer_size: u32,
}

impl UrbCompletion {
    /// Encode. With data, `output_buffer_size` must equal the data length.
    ///
    /// # Errors
    /// `Invalid` for a mismatch or an interface id over 30 bits; `TooLong`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let f = if self.data.is_some() {
            FN_URB_COMPLETION
        } else {
            FN_URB_COMPLETION_NO_DATA
        };
        let mut out = Vec::new();
        put_request_header(&mut out, self.interface_id, self.message_id, f)?;
        put32(&mut out, self.request_id);
        put32(
            &mut out,
            u32::try_from(self.ts_urb_result.len()).map_err(|_| Error::TooLong("TsUrbResult"))?,
        );
        out.extend_from_slice(&self.ts_urb_result);
        put32(&mut out, self.hresult);
        put32(&mut out, self.output_buffer_size);
        if let Some(d) = &self.data {
            if usize::try_from(self.output_buffer_size).ok() != Some(d.len()) {
                return Err(Error::Invalid("OutputBufferSize differs from data length"));
            }
            out.extend_from_slice(d);
        }
        Ok(out)
    }

    /// Decode either function.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = SharedHeader::read(&mut r, true)?;
        let with_data = match h.function_id {
            Some(FN_URB_COMPLETION) => true,
            Some(FN_URB_COMPLETION_NO_DATA) => false,
            _ => return Err(Error::Invalid("function id")),
        };
        if h.mask != STREAM_ID_PROXY {
            return Err(Error::Invalid("mask"));
        }
        let request_id = r.u32()?;
        let n = r.u32()?;
        let ts_urb_result = r.take_len(n)?.to_vec();
        let hresult = r.u32()?;
        let output_buffer_size = r.u32()?;
        let data = if with_data {
            Some(r.take_len(output_buffer_size)?.to_vec())
        } else {
            None
        };
        finish(
            &r,
            Self {
                interface_id: h.interface_id,
                message_id: h.message_id,
                request_id,
                ts_urb_result,
                hresult,
                data,
                output_buffer_size,
            },
        )
    }
}

/// The fixed head of a `TS_URB_RESULT` (2.2.10.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TsUrbResultHeader {
    /// `Size`: octets of the whole `TS_URB_RESULT`.
    pub size: u16,
    /// `UsbdStatus`.
    pub usbd_status: u32,
}

impl TsUrbResultHeader {
    /// Read the first 8 octets of a `TS_URB_RESULT`; the padding is ignored.
    ///
    /// # Errors
    /// `Truncated` when fewer than 8 octets.
    pub fn parse(ts_urb_result: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(ts_urb_result);
        let a = r.u32()?;
        Ok(Self {
            size: (a & 0xFFFF) as u16,
            usbd_status: r.u32()?,
        })
    }
}

/// `CANCEL_REQUEST` (2.2.1).
pub const FN_CANCEL_REQUEST: u32 = 0x100;
/// `QUERY_DEVICE_TEXT` (2.2.1).
pub const FN_QUERY_DEVICE_TEXT: u32 = 0x104;
/// `RETRACT_DEVICE` (2.2.1).
pub const FN_RETRACT_DEVICE: u32 = 0x107;
/// `UsbRetractReason_BlockedByPolicy` (2.2.8).
pub const USB_RETRACT_REASON_BLOCKED_BY_POLICY: u32 = 1;
/// `IOCTL_TSUSBGD_IOCTL_USBDI_QUERY_BUS_TIME` (2.2.13.1): sent as `INTERNAL_IO_CONTROL`.
pub const IOCTL_TSUSBGD_IOCTL_USBDI_QUERY_BUS_TIME: u32 = 0x0022_4000;
/// The URB function value shown for a bulk or interrupt transfer in the 4.1.4 dump. The other
/// function values are defined by the Windows driver kit, not by MS-RDPEUSB, and are not held here.
pub const URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER: u16 = 0x0009;

/// `CANCEL_REQUEST` (2.2.6.1): server to client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancelRequest {
    /// Device interface id (the `UsbDevice` of `ADD_DEVICE`).
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `RequestId` of an earlier IO control or transfer request.
    pub request_id: u32,
}

impl CancelRequest {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` when the interface id exceeds 30 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_request_header(
            &mut out,
            self.interface_id,
            self.message_id,
            FN_CANCEL_REQUEST,
        )?;
        put32(&mut out, self.request_id);
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated` or `Invalid` (wrong mask or function id, trailing octets).
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_PROXY, FN_CANCEL_REQUEST)?;
        let v = Self {
            interface_id: h.interface_id,
            message_id: h.message_id,
            request_id: r.u32()?,
        };
        finish(&r, v)
    }
}

/// `QUERY_DEVICE_TEXT` (2.2.6.5): server to client. The meaning of the two fields is defined by
/// the Windows driver kit (not read; unverified).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryDeviceText {
    /// Device interface id.
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `TextType`.
    pub text_type: u32,
    /// `LocaleId`.
    pub locale_id: u32,
}

impl QueryDeviceText {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` when the interface id exceeds 30 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_request_header(
            &mut out,
            self.interface_id,
            self.message_id,
            FN_QUERY_DEVICE_TEXT,
        )?;
        put32(&mut out, self.text_type);
        put32(&mut out, self.locale_id);
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_PROXY, FN_QUERY_DEVICE_TEXT)?;
        let v = Self {
            interface_id: h.interface_id,
            message_id: h.message_id,
            text_type: r.u32()?,
            locale_id: r.u32()?,
        };
        finish(&r, v)
    }
}

/// `QUERY_DEVICE_TEXT_RSP` (2.2.6.6): client to server. Mask `STREAM_ID_STUB`, so the header has
/// no function id (2.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryDeviceTextResponse {
    /// Copied from the request.
    pub interface_id: u32,
    /// Copied from the request.
    pub message_id: u32,
    /// `DeviceDescription` as UTF-16 units, terminator included; its length is
    /// `cchDeviceDescription`.
    pub description: Vec<u16>,
    /// `HResult`.
    pub hresult: u32,
}

impl QueryDeviceTextResponse {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` for an interface id over 30 bits; `TooLong` for a description over `u32::MAX`
    /// units.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        SharedHeader {
            interface_id: self.interface_id,
            mask: STREAM_ID_STUB,
            message_id: self.message_id,
            function_id: None,
        }
        .encode_into(&mut out)?;
        put32(
            &mut out,
            u32::try_from(self.description.len()).map_err(|_| Error::TooLong("description"))?,
        );
        for u in &self.description {
            out.extend_from_slice(&u.to_le_bytes());
        }
        put32(&mut out, self.hresult);
        Ok(out)
    }

    /// Decode.
    ///
    /// # Errors
    /// `Truncated`, or `Invalid` for a mask other than `STREAM_ID_STUB` or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = SharedHeader::read(&mut r, false)?;
        if h.mask != STREAM_ID_STUB {
            return Err(Error::Invalid("mask"));
        }
        let description = r.utf16()?;
        let v = Self {
            interface_id: h.interface_id,
            message_id: h.message_id,
            description,
            hresult: r.u32()?,
        };
        finish(&r, v)
    }
}

/// `RETRACT_DEVICE` (2.2.6.9): server to client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetractDevice {
    /// Device interface id.
    pub interface_id: u32,
    /// `MessageId`.
    pub message_id: u32,
    /// `Reason`: `USB_RETRACT_REASON_BLOCKED_BY_POLICY` is the only value defined (2.2.8).
    pub reason: u32,
}

impl RetractDevice {
    /// Encode.
    ///
    /// # Errors
    /// `Invalid` when the interface id exceeds 30 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_request_header(
            &mut out,
            self.interface_id,
            self.message_id,
            FN_RETRACT_DEVICE,
        )?;
        put32(&mut out, self.reason);
        Ok(out)
    }

    /// Decode. An undefined reason value is kept, not rejected.
    ///
    /// # Errors
    /// `Truncated` or `Invalid`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        let h = read_request_header(&mut r, STREAM_ID_PROXY, FN_RETRACT_DEVICE)?;
        let v = Self {
            interface_id: h.interface_id,
            message_id: h.message_id,
            reason: r.u32()?,
        };
        finish(&r, v)
    }
}

/// Whether an `INTERNAL_IO_CONTROL` is the bus-time query (2.2.13.1): the code matches, the input
/// is empty and `OutputBufferSize` is 4.
#[must_use]
pub fn is_query_bus_time(m: &IoControl) -> bool {
    m.internal
        && m.io_control_code == IOCTL_TSUSBGD_IOCTL_USBDI_QUERY_BUS_TIME
        && m.input.is_empty()
        && m.output_buffer_size == 4
}

/// The frame number in the output of a bus-time completion (2.2.13.1): empty output means the
/// operation failed (`None`); otherwise exactly 4 octets.
///
/// # Errors
/// `Invalid` for any other output length.
pub fn parse_bus_time_output(output: &[u8]) -> Result<Option<u32>, Error> {
    match output {
        [] => Ok(None),
        [a, b, c, d] => Ok(Some(u32::from_le_bytes([*a, *b, *c, *d]))),
        _ => Err(Error::Invalid("bus time output length")),
    }
}

/// `TS_USBD_PIPE_INFORMATION` (2.2.9.1.3), 12 octets; the padding is written as zero and ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbdPipeInformation {
    /// `MaximumPacketSize`.
    pub maximum_packet_size: u16,
    /// `MaximumTransferSize`.
    pub maximum_transfer_size: u32,
    /// `PipeFlags`.
    pub pipe_flags: u32,
}

/// `TS_USBD_INTERFACE_INFORMATION` (2.2.9.1.2). `NumberOfPipes` is `pipes.len()`.
///
/// `length` and `number_of_pipes_expected` are carried as sent; the specification says only that
/// `Length` is the structure's size, so it is not cross-checked against the pipes (unverified).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbdInterfaceInformation {
    /// `Length`.
    pub length: u16,
    /// `NumberOfPipesExpected`.
    pub number_of_pipes_expected: u16,
    /// `InterfaceNumber`.
    pub interface_number: u8,
    /// `AlternateSetting`.
    pub alternate_setting: u8,
    /// The pipes, one per `NumberOfPipes`.
    pub pipes: Vec<UsbdPipeInformation>,
}

impl UsbdInterfaceInformation {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        put16(out, self.length);
        put16(out, self.number_of_pipes_expected);
        out.push(self.interface_number);
        out.push(self.alternate_setting);
        put16(out, 0);
        put32(
            out,
            u32::try_from(self.pipes.len()).map_err(|_| Error::TooLong("pipes"))?,
        );
        for p in &self.pipes {
            put16(out, p.maximum_packet_size);
            put16(out, 0);
            put32(out, p.maximum_transfer_size);
            put32(out, p.pipe_flags);
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let length = r.u16()?;
        let number_of_pipes_expected = r.u16()?;
        let interface_number = r.u8()?;
        let alternate_setting = r.u8()?;
        r.u16()?;
        let n = r.u32()?;
        let mut pipes = Vec::new();
        for _ in 0..n {
            let maximum_packet_size = r.u16()?;
            r.u16()?;
            pipes.push(UsbdPipeInformation {
                maximum_packet_size,
                maximum_transfer_size: r.u32()?,
                pipe_flags: r.u32()?,
            });
        }
        Ok(Self {
            length,
            number_of_pipes_expected,
            interface_number,
            alternate_setting,
            pipes,
        })
    }
}

/// The body of a `TS_URB` after its 8-octet header (2.2.9.2 to 2.2.9.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsUrbBody {
    /// `TS_URB_SELECT_CONFIGURATION` (2.2.9.2). The descriptor is present when
    /// `ConfigurationDescriptorIsValid` is non-zero and runs to the end of the structure.
    SelectConfiguration {
        /// The interfaces, one per `NumInterfaces`.
        interfaces: Vec<UsbdInterfaceInformation>,
        /// `USB_CONFIGURATION_DESCRIPTOR` octets.
        configuration_descriptor: Option<Vec<u8>>,
    },
    /// `TS_URB_SELECT_INTERFACE` (2.2.9.3).
    SelectInterface {
        /// `ConfigurationHandle`.
        configuration_handle: u32,
        /// The interface to select.
        interface: UsbdInterfaceInformation,
    },
    /// `TS_URB_PIPE_REQUEST` (2.2.9.4).
    PipeRequest {
        /// `PipeHandle`.
        pipe_handle: u32,
    },
    /// `TS_URB_GET_CURRENT_FRAME_NUMBER` (2.2.9.5): header only.
    GetCurrentFrameNumber,
    /// `TS_URB_CONTROL_TRANSFER` (2.2.9.6).
    ControlTransfer {
        /// `PipeHandle`.
        pipe_handle: u32,
        /// `TransferFlags`.
        transfer_flags: u32,
        /// `SetupPacket`.
        setup_packet: [u8; 8],
    },
    /// `TS_URB_BULK_OR_INTERRUPT_TRANSFER` (2.2.9.7).
    BulkOrInterruptTransfer {
        /// `PipeHandle`.
        pipe_handle: u32,
        /// `TransferFlags`.
        transfer_flags: u32,
    },
    /// `TS_URB_ISOCH_TRANSFER` (2.2.9.8). The `USBD_ISO_PACKET_DESCRIPTOR` layout is defined by
    /// the Windows driver kit, not by MS-RDPEUSB, so the packets stay opaque.
    IsochTransfer {
        /// `PipeHandle`.
        pipe_handle: u32,
        /// `TransferFlags`.
        transfer_flags: u32,
        /// `StartFrame`.
        start_frame: u32,
        /// `NumberOfPackets`.
        number_of_packets: u32,
        /// `ErrorCount`.
        error_count: u32,
        /// `IsoPacket` octets.
        iso_packets: Vec<u8>,
    },
    /// `TS_URB_CONTROL_DESCRIPTOR_REQUEST` (2.2.9.9).
    ControlDescriptorRequest {
        /// `Index`.
        index: u8,
        /// `DescriptorType`.
        descriptor_type: u8,
        /// `LanguageId`.
        language_id: u16,
    },
    /// `TS_URB_CONTROL_FEATURE_REQUEST` (2.2.9.10).
    ControlFeatureRequest {
        /// `FeatureSelector`.
        feature_selector: u16,
        /// `Index`.
        index: u16,
    },
    /// `TS_URB_CONTROL_GET_STATUS_REQUEST` (2.2.9.11).
    ControlGetStatusRequest {
        /// `Index`.
        index: u16,
    },
    /// `TS_URB_CONTROL_VENDOR_OR_CLASS_REQUEST` (2.2.9.12).
    ControlVendorOrClassRequest {
        /// `TransferFlags`.
        transfer_flags: u32,
        /// `RequestTypeReservedBits`.
        request_type_reserved_bits: u8,
        /// `Request`.
        request: u8,
        /// `Value`.
        value: u16,
        /// `Index`.
        index: u16,
    },
    /// `TS_URB_CONTROL_GET_CONFIGURATION_REQUEST` (2.2.9.13): header only.
    ControlGetConfigurationRequest,
    /// `TS_URB_CONTROL_GET_INTERFACE_REQUEST` (2.2.9.14).
    ControlGetInterfaceRequest {
        /// `Interface`.
        interface: u16,
    },
    /// `TS_URB_OS_FEATURE_DESCRIPTOR_REQUEST` (2.2.9.15).
    OsFeatureDescriptorRequest {
        /// `Recipient`, 5 bits (the low bits of the first octet); the top 3 bits are ignored on
        /// decode and written as zero.
        recipient: u8,
        /// `InterfaceNumber`.
        interface_number: u8,
        /// `MS_PageIndex`.
        ms_page_index: u8,
        /// `MS_FeatureDescriptorIndex`.
        ms_feature_descriptor_index: u16,
    },
    /// `TS_URB_CONTROL_TRANSFER_EX` (2.2.9.16).
    ControlTransferEx {
        /// `PipeHandle`.
        pipe_handle: u32,
        /// `TransferFlags`.
        transfer_flags: u32,
        /// `Timeout` in milliseconds; 0 means none.
        timeout: u32,
        /// `SetupPacket`.
        setup_packet: [u8; 8],
    },
    /// A URB function this crate does not map to a body: the octets after the header.
    Unknown(Vec<u8>),
}

/// Which `TS_URB` body to decode. MS-RDPEUSB does not list the URB function numbers (they come
/// from the Windows driver kit), so the caller names the kind, or uses
/// [`TsUrb::decode_by_function`] for the one function the specification's dump labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsUrbKind {
    /// 2.2.9.2.
    SelectConfiguration,
    /// 2.2.9.3.
    SelectInterface,
    /// 2.2.9.4.
    PipeRequest,
    /// 2.2.9.5.
    GetCurrentFrameNumber,
    /// 2.2.9.6.
    ControlTransfer,
    /// 2.2.9.7.
    BulkOrInterruptTransfer,
    /// 2.2.9.8.
    IsochTransfer,
    /// 2.2.9.9.
    ControlDescriptorRequest,
    /// 2.2.9.10.
    ControlFeatureRequest,
    /// 2.2.9.11.
    ControlGetStatusRequest,
    /// 2.2.9.12.
    ControlVendorOrClassRequest,
    /// 2.2.9.13.
    ControlGetConfigurationRequest,
    /// 2.2.9.14.
    ControlGetInterfaceRequest,
    /// 2.2.9.15.
    OsFeatureDescriptorRequest,
    /// 2.2.9.16.
    ControlTransferEx,
}

/// A typed `TS_URB` (2.2.9): header fields plus a [`TsUrbBody`]. `Size` is computed on encode and
/// must equal the buffer length on decode. Padding fields are written as zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsUrb {
    /// `URB Function` (not interpreted here).
    pub urb_function: u16,
    /// `RequestId` (31 bits).
    pub request_id: u32,
    /// `NoAck`.
    pub no_ack: bool,
    /// The body.
    pub body: TsUrbBody,
}

impl TsUrb {
    /// Encode: header, then the body.
    ///
    /// # Errors
    /// `Invalid` for a request id over 31 bits; `TooLong` when the structure exceeds 65535
    /// octets or a count overflows.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.request_id > 0x7FFF_FFFF {
            return Err(Error::Invalid("request id exceeds 31 bits"));
        }
        let mut b = Vec::new();
        self.body.encode_into(&mut b)?;
        let size = u16::try_from(b.len() + 8).map_err(|_| Error::TooLong("TS_URB"))?;
        let mut out = Vec::with_capacity(b.len() + 8);
        put16(&mut out, size);
        put16(&mut out, self.urb_function);
        put32(&mut out, self.request_id | (u32::from(self.no_ack) << 31));
        out.extend_from_slice(&b);
        Ok(out)
    }

    /// Decode a `TS_URB` of the named kind.
    ///
    /// # Errors
    /// `Truncated`, or `Invalid` when `Size` differs from the buffer length or the body is
    /// inconsistent (trailing octets, a descriptor with `ConfigurationDescriptorIsValid` zero).
    pub fn decode(buf: &[u8], kind: TsUrbKind) -> Result<Self, Error> {
        let (h, mut r) = Self::read_head(buf)?;
        let body = TsUrbBody::read(&mut r, kind)?;
        finish(
            &r,
            Self {
                urb_function: h.urb_function,
                request_id: h.request_id,
                no_ack: h.no_ack,
                body,
            },
        )
    }

    /// Decode choosing the body from `URB Function`: 0x0009 is the bulk or interrupt transfer
    /// the 4.1.4 dump labels; every other function yields [`TsUrbBody::Unknown`].
    ///
    /// # Errors
    /// As for [`TsUrb::decode`].
    pub fn decode_by_function(buf: &[u8]) -> Result<Self, Error> {
        let (h, mut r) = Self::read_head(buf)?;
        if h.urb_function == URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER {
            return Self::decode(buf, TsUrbKind::BulkOrInterruptTransfer);
        }
        let body = TsUrbBody::Unknown(r.take(r.rest().len())?.to_vec());
        Ok(Self {
            urb_function: h.urb_function,
            request_id: h.request_id,
            no_ack: h.no_ack,
            body,
        })
    }

    fn read_head(buf: &[u8]) -> Result<(TsUrbHeader, Reader<'_>), Error> {
        let h = TsUrbHeader::parse(buf)?;
        if usize::from(h.size) != buf.len() {
            return Err(Error::Invalid("TS_URB Size"));
        }
        let mut r = Reader::new(buf);
        r.take(8)?;
        Ok((h, r))
    }
}

impl TsUrbBody {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::SelectConfiguration {
                interfaces,
                configuration_descriptor,
            } => {
                out.push(u8::from(configuration_descriptor.is_some()));
                out.extend_from_slice(&[0; 3]);
                put32(
                    out,
                    u32::try_from(interfaces.len()).map_err(|_| Error::TooLong("interfaces"))?,
                );
                for i in interfaces {
                    i.encode_into(out)?;
                }
                if let Some(d) = configuration_descriptor {
                    out.extend_from_slice(d);
                }
            }
            Self::SelectInterface {
                configuration_handle,
                interface,
            } => {
                put32(out, *configuration_handle);
                interface.encode_into(out)?;
            }
            Self::PipeRequest { pipe_handle } => put32(out, *pipe_handle),
            Self::GetCurrentFrameNumber | Self::ControlGetConfigurationRequest => {}
            Self::ControlTransfer {
                pipe_handle,
                transfer_flags,
                setup_packet,
            } => {
                put32(out, *pipe_handle);
                put32(out, *transfer_flags);
                out.extend_from_slice(setup_packet);
            }
            Self::BulkOrInterruptTransfer {
                pipe_handle,
                transfer_flags,
            } => {
                put32(out, *pipe_handle);
                put32(out, *transfer_flags);
            }
            Self::IsochTransfer {
                pipe_handle,
                transfer_flags,
                start_frame,
                number_of_packets,
                error_count,
                iso_packets,
            } => {
                for v in [
                    *pipe_handle,
                    *transfer_flags,
                    *start_frame,
                    *number_of_packets,
                    *error_count,
                ] {
                    put32(out, v);
                }
                out.extend_from_slice(iso_packets);
            }
            other => other.encode_rest(out),
        }
        Ok(())
    }

    /// The control request bodies and the opaque fallback; the other variants are written by
    /// `encode_into`.
    fn encode_rest(&self, out: &mut Vec<u8>) {
        match self {
            Self::ControlDescriptorRequest {
                index,
                descriptor_type,
                language_id,
            } => {
                out.push(*index);
                out.push(*descriptor_type);
                put16(out, *language_id);
            }
            Self::ControlFeatureRequest {
                feature_selector,
                index,
            } => {
                put16(out, *feature_selector);
                put16(out, *index);
            }
            Self::ControlGetStatusRequest { index } => {
                put16(out, *index);
                put16(out, 0);
            }
            Self::ControlVendorOrClassRequest {
                transfer_flags,
                request_type_reserved_bits,
                request,
                value,
                index,
            } => {
                put32(out, *transfer_flags);
                out.push(*request_type_reserved_bits);
                out.push(*request);
                put16(out, *value);
                put16(out, *index);
                put16(out, 0);
            }
            Self::ControlGetInterfaceRequest { interface } => {
                put16(out, *interface);
                put16(out, 0);
            }
            Self::OsFeatureDescriptorRequest {
                recipient,
                interface_number,
                ms_page_index,
                ms_feature_descriptor_index,
            } => {
                out.push(recipient & 0x1F);
                out.push(*interface_number);
                out.push(*ms_page_index);
                put16(out, *ms_feature_descriptor_index);
                out.extend_from_slice(&[0; 3]);
            }
            Self::ControlTransferEx {
                pipe_handle,
                transfer_flags,
                timeout,
                setup_packet,
            } => {
                put32(out, *pipe_handle);
                put32(out, *transfer_flags);
                put32(out, *timeout);
                out.extend_from_slice(setup_packet);
            }
            Self::Unknown(b) => out.extend_from_slice(b),
            _ => {}
        }
    }

    fn read(r: &mut Reader<'_>, kind: TsUrbKind) -> Result<Self, Error> {
        Ok(match kind {
            TsUrbKind::SelectConfiguration => {
                let valid = r.u8()? != 0;
                r.take(3)?;
                let n = r.u32()?;
                let mut interfaces = Vec::new();
                for _ in 0..n {
                    interfaces.push(UsbdInterfaceInformation::read(r)?);
                }
                let configuration_descriptor = if valid {
                    Some(r.take(r.rest().len())?.to_vec())
                } else {
                    None
                };
                Self::SelectConfiguration {
                    interfaces,
                    configuration_descriptor,
                }
            }
            TsUrbKind::SelectInterface => Self::SelectInterface {
                configuration_handle: r.u32()?,
                interface: UsbdInterfaceInformation::read(r)?,
            },
            TsUrbKind::PipeRequest => Self::PipeRequest {
                pipe_handle: r.u32()?,
            },
            TsUrbKind::GetCurrentFrameNumber => Self::GetCurrentFrameNumber,
            TsUrbKind::ControlTransfer => Self::ControlTransfer {
                pipe_handle: r.u32()?,
                transfer_flags: r.u32()?,
                setup_packet: r.array8()?,
            },
            TsUrbKind::BulkOrInterruptTransfer => Self::BulkOrInterruptTransfer {
                pipe_handle: r.u32()?,
                transfer_flags: r.u32()?,
            },
            TsUrbKind::IsochTransfer => Self::IsochTransfer {
                pipe_handle: r.u32()?,
                transfer_flags: r.u32()?,
                start_frame: r.u32()?,
                number_of_packets: r.u32()?,
                error_count: r.u32()?,
                iso_packets: r.take(r.rest().len())?.to_vec(),
            },
            TsUrbKind::ControlDescriptorRequest => Self::ControlDescriptorRequest {
                index: r.u8()?,
                descriptor_type: r.u8()?,
                language_id: r.u16()?,
            },
            TsUrbKind::ControlFeatureRequest => Self::ControlFeatureRequest {
                feature_selector: r.u16()?,
                index: r.u16()?,
            },
            TsUrbKind::ControlGetStatusRequest => {
                let index = r.u16()?;
                r.u16()?;
                Self::ControlGetStatusRequest { index }
            }
            TsUrbKind::ControlVendorOrClassRequest => {
                let v = Self::ControlVendorOrClassRequest {
                    transfer_flags: r.u32()?,
                    request_type_reserved_bits: r.u8()?,
                    request: r.u8()?,
                    value: r.u16()?,
                    index: r.u16()?,
                };
                r.u16()?;
                v
            }
            TsUrbKind::ControlGetConfigurationRequest => Self::ControlGetConfigurationRequest,
            TsUrbKind::ControlGetInterfaceRequest => {
                let interface = r.u16()?;
                r.u16()?;
                Self::ControlGetInterfaceRequest { interface }
            }
            TsUrbKind::OsFeatureDescriptorRequest => {
                let recipient = r.u8()? & 0x1F;
                let v = Self::OsFeatureDescriptorRequest {
                    recipient,
                    interface_number: r.u8()?,
                    ms_page_index: r.u8()?,
                    ms_feature_descriptor_index: r.u16()?,
                };
                r.take(3)?;
                v
            }
            TsUrbKind::ControlTransferEx => Self::ControlTransferEx {
                pipe_handle: r.u32()?,
                transfer_flags: r.u32()?,
                timeout: r.u32()?,
                setup_packet: r.array8()?,
            },
        })
    }
}

/// `TS_USBD_PIPE_INFORMATION_RESULT` (2.2.10.1.3), 20 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbdPipeResult {
    /// `MaximumPacketSize`.
    pub maximum_packet_size: u16,
    /// `EndpointAddress`.
    pub endpoint_address: u8,
    /// `Interval`.
    pub interval: u8,
    /// `PipeType`.
    pub pipe_type: u32,
    /// `PipeHandle`.
    pub pipe_handle: u32,
    /// `MaximumTransferSize`.
    pub maximum_transfer_size: u32,
    /// `PipeFlags`.
    pub pipe_flags: u32,
}

/// `TS_USBD_INTERFACE_INFORMATION_RESULT` (2.2.10.1.2). `NumberOfPipes` is `pipes.len()`;
/// `length` is carried as sent and not cross-checked (unverified).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbdInterfaceResult {
    /// `Length`.
    pub length: u16,
    /// `InterfaceNumber`.
    pub interface_number: u8,
    /// `AlternateSetting`.
    pub alternate_setting: u8,
    /// `Class`.
    pub class: u8,
    /// `SubClass`.
    pub sub_class: u8,
    /// `Protocol`.
    pub protocol: u8,
    /// `InterfaceHandle`.
    pub interface_handle: u32,
    /// The pipes.
    pub pipes: Vec<UsbdPipeResult>,
}

impl UsbdInterfaceResult {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        put16(out, self.length);
        out.push(self.interface_number);
        out.push(self.alternate_setting);
        out.push(self.class);
        out.push(self.sub_class);
        out.push(self.protocol);
        out.push(0);
        put32(out, self.interface_handle);
        put32(
            out,
            u32::try_from(self.pipes.len()).map_err(|_| Error::TooLong("pipes"))?,
        );
        for p in &self.pipes {
            put16(out, p.maximum_packet_size);
            out.push(p.endpoint_address);
            out.push(p.interval);
            put32(out, p.pipe_type);
            put32(out, p.pipe_handle);
            put32(out, p.maximum_transfer_size);
            put32(out, p.pipe_flags);
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let length = r.u16()?;
        let interface_number = r.u8()?;
        let alternate_setting = r.u8()?;
        let class = r.u8()?;
        let sub_class = r.u8()?;
        let protocol = r.u8()?;
        r.u8()?;
        let interface_handle = r.u32()?;
        let n = r.u32()?;
        let mut pipes = Vec::new();
        for _ in 0..n {
            pipes.push(UsbdPipeResult {
                maximum_packet_size: r.u16()?,
                endpoint_address: r.u8()?,
                interval: r.u8()?,
                pipe_type: r.u32()?,
                pipe_handle: r.u32()?,
                maximum_transfer_size: r.u32()?,
                pipe_flags: r.u32()?,
            });
        }
        Ok(Self {
            length,
            interface_number,
            alternate_setting,
            class,
            sub_class,
            protocol,
            interface_handle,
            pipes,
        })
    }
}

/// The body of a `TS_URB_RESULT` after its 8-octet header (2.2.10.2 to 2.2.10.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsUrbResultBody {
    /// Header only (the 4.1.5 dump, and results of requests with no result body).
    HeaderOnly,
    /// `TS_URB_SELECT_CONFIGURATION_RESULT` (2.2.10.2).
    SelectConfiguration {
        /// `ConfigurationHandle`.
        configuration_handle: u32,
        /// The interfaces, one per `NumInterfaces`.
        interfaces: Vec<UsbdInterfaceResult>,
    },
    /// `TS_URB_SELECT_INTERFACE_RESULT` (2.2.10.3).
    SelectInterface {
        /// The selected interface.
        interface: UsbdInterfaceResult,
    },
    /// `TS_URB_GET_CURRENT_FRAME_NUMBER_RESULT` (2.2.10.4).
    GetCurrentFrameNumber {
        /// `FrameNumber`.
        frame_number: u32,
    },
    /// `TS_URB_ISOCH_TRANSFER_RESULT` (2.2.10.5); packets stay opaque as in the request.
    IsochTransfer {
        /// `StartFrame`.
        start_frame: u32,
        /// `NumberOfPackets`.
        number_of_packets: u32,
        /// `ErrorCount`.
        error_count: u32,
        /// `IsoPacket` octets.
        iso_packets: Vec<u8>,
    },
    /// Octets after the header, kind not known (encode only; never produced by `decode`).
    Unknown(Vec<u8>),
}

/// Which `TS_URB_RESULT` body to decode; the result header carries no function, so the caller
/// knows it from the request being completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsUrbResultKind {
    /// No body.
    HeaderOnly,
    /// 2.2.10.2.
    SelectConfiguration,
    /// 2.2.10.3.
    SelectInterface,
    /// 2.2.10.4.
    GetCurrentFrameNumber,
    /// 2.2.10.5.
    IsochTransfer,
}

/// A typed `TS_URB_RESULT` (2.2.10). `Size` is computed on encode and must equal the buffer
/// length on decode; the padding is written as zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsUrbResult {
    /// `UsbdStatus`.
    pub usbd_status: u32,
    /// The body.
    pub body: TsUrbResultBody,
}

impl TsUrbResult {
    /// Encode.
    ///
    /// # Errors
    /// `TooLong` when the structure exceeds 65535 octets or a count overflows.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut b = Vec::new();
        match &self.body {
            TsUrbResultBody::HeaderOnly => {}
            TsUrbResultBody::SelectConfiguration {
                configuration_handle,
                interfaces,
            } => {
                put32(&mut b, *configuration_handle);
                put32(
                    &mut b,
                    u32::try_from(interfaces.len()).map_err(|_| Error::TooLong("interfaces"))?,
                );
                for i in interfaces {
                    i.encode_into(&mut b)?;
                }
            }
            TsUrbResultBody::SelectInterface { interface } => interface.encode_into(&mut b)?,
            TsUrbResultBody::GetCurrentFrameNumber { frame_number } => put32(&mut b, *frame_number),
            TsUrbResultBody::IsochTransfer {
                start_frame,
                number_of_packets,
                error_count,
                iso_packets,
            } => {
                put32(&mut b, *start_frame);
                put32(&mut b, *number_of_packets);
                put32(&mut b, *error_count);
                b.extend_from_slice(iso_packets);
            }
            TsUrbResultBody::Unknown(x) => b.extend_from_slice(x),
        }
        let size = u16::try_from(b.len() + 8).map_err(|_| Error::TooLong("TS_URB_RESULT"))?;
        let mut out = Vec::with_capacity(b.len() + 8);
        put16(&mut out, size);
        put16(&mut out, 0);
        put32(&mut out, self.usbd_status);
        out.extend_from_slice(&b);
        Ok(out)
    }

    /// Decode a result of the named kind.
    ///
    /// # Errors
    /// `Truncated`, or `Invalid` when `Size` differs from the buffer length or octets trail.
    pub fn decode(buf: &[u8], kind: TsUrbResultKind) -> Result<Self, Error> {
        let h = TsUrbResultHeader::parse(buf)?;
        if usize::from(h.size) != buf.len() {
            return Err(Error::Invalid("TS_URB_RESULT Size"));
        }
        let mut r = Reader::new(buf);
        r.take(8)?;
        let body = match kind {
            TsUrbResultKind::HeaderOnly => TsUrbResultBody::HeaderOnly,
            TsUrbResultKind::SelectConfiguration => {
                let configuration_handle = r.u32()?;
                let n = r.u32()?;
                let mut interfaces = Vec::new();
                for _ in 0..n {
                    interfaces.push(UsbdInterfaceResult::read(&mut r)?);
                }
                TsUrbResultBody::SelectConfiguration {
                    configuration_handle,
                    interfaces,
                }
            }
            TsUrbResultKind::SelectInterface => TsUrbResultBody::SelectInterface {
                interface: UsbdInterfaceResult::read(&mut r)?,
            },
            TsUrbResultKind::GetCurrentFrameNumber => TsUrbResultBody::GetCurrentFrameNumber {
                frame_number: r.u32()?,
            },
            TsUrbResultKind::IsochTransfer => TsUrbResultBody::IsochTransfer {
                start_frame: r.u32()?,
                number_of_packets: r.u32()?,
                error_count: r.u32()?,
                iso_packets: r.take(r.rest().len())?.to_vec(),
            },
        };
        finish(
            &r,
            Self {
                usbd_status: h.usbd_status,
                body,
            },
        )
    }
}

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn rest(&self) -> &'a [u8] {
        self.buf
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.buf.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }

    fn take_len(&mut self, n: u32) -> Result<&'a [u8], Error> {
        self.take(usize::try_from(n).map_err(|_| Error::Truncated)?)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn array8(&mut self) -> Result<[u8; 8], Error> {
        let b = self.take(8)?;
        Ok([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A 32-bit unit count then that many UTF-16LE units.
    fn utf16(&mut self) -> Result<Vec<u16>, Error> {
        let n = self.u32()?;
        let bytes = self.take(
            usize::try_from(n)
                .ok()
                .and_then(|n| n.checked_mul(2))
                .ok_or(Error::Truncated)?,
        )?;
        Ok(bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect())
    }
}
