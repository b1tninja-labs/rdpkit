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
//! 2 with `STREAM_ID_PROXY`). `TS_URB` and `TS_URB_RESULT` bodies are opaque octets here; only
//! their common headers are read. Messages not listed in `docs/notes/usb.md` are not decoded.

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
