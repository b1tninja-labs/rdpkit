//! Capability sets: the generic `TS_CAPS_SET` framing and five typed sets.
//!
//! Layouts: MS-RDPBCGR 2.2.1.13.1.1.1 (`TS_CAPS_SET`: type, length, data), 2.2.1.13.1.1 (the
//! `numberCapabilities` / `pad2Octets` prefix of the list), 2.2.7.1.1 (General), 2.2.7.1.2
//! (Bitmap), 2.2.7.1.3 (Order), 2.2.7.1.6 (Input), 2.2.7.1.10 (Virtual Channel). Every other
//! type is carried as [`CapabilitySet::Unknown`] and round-trips byte for byte. All multi-octet
//! fields are little-endian, as the 4.1.12 dump shows. Padding and fields the specification says
//! to ignore are written as zero and are not kept on decode. The Share Control Header and the
//! rest of the Demand/Confirm Active PDUs are not handled here. See `docs/notes/caps.md`.

use alloc::vec::Vec;

use crate::Error;

/// Octets in the type and length fields that start every capability set.
pub const CAPS_HEADER_LEN: usize = 4;

const CAPSTYPE_GENERAL: u16 = 0x0001;
const CAPSTYPE_BITMAP: u16 = 0x0002;
const CAPSTYPE_ORDER: u16 = 0x0003;
const CAPSTYPE_INPUT: u16 = 0x000D;
const CAPSTYPE_VIRTUALCHANNEL: u16 = 0x0014;

const GENERAL_LEN: usize = 24;
const BITMAP_LEN: usize = 28;
const ORDER_LEN: usize = 88;
const INPUT_LEN: usize = 88;
const VC_LEN: usize = 8;
const VC_LEN_WITH_CHUNK: usize = 12;

/// Bytes in the `orderSupport` array.
pub const ORDER_SUPPORT_LEN: usize = 32;
/// Bytes in the `imeFileName` field.
pub const IME_FILE_NAME_LEN: usize = 64;

/// The General Capability Set (MS-RDPBCGR 2.2.7.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct General {
    /// `osMajorType`.
    pub os_major_type: u16,
    /// `osMinorType`.
    pub os_minor_type: u16,
    /// `protocolVersion`; the specification requires 0x0200.
    pub protocol_version: u16,
    /// `extraFlags`.
    pub extra_flags: u16,
    /// `refreshRectSupport` (server only).
    pub refresh_rect_support: u8,
    /// `suppressOutputSupport` (server only).
    pub suppress_output_support: u8,
}

/// The Bitmap Capability Set (MS-RDPBCGR 2.2.7.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bitmap {
    /// `preferredBitsPerPixel`.
    pub preferred_bits_per_pixel: u16,
    /// `receive1BitPerPixel`.
    pub receive_1_bit_per_pixel: u16,
    /// `receive4BitsPerPixel`.
    pub receive_4_bits_per_pixel: u16,
    /// `receive8BitsPerPixel`.
    pub receive_8_bits_per_pixel: u16,
    /// `desktopWidth`.
    pub desktop_width: u16,
    /// `desktopHeight`.
    pub desktop_height: u16,
    /// `desktopResizeFlag`.
    pub desktop_resize_flag: u16,
    /// `bitmapCompressionFlag`.
    pub bitmap_compression_flag: u16,
    /// `highColorFlags`.
    pub high_color_flags: u8,
    /// `drawingFlags`.
    pub drawing_flags: u8,
    /// `multipleRectangleSupport`.
    pub multiple_rectangle_support: u16,
}

/// The Order Capability Set (MS-RDPBCGR 2.2.7.1.3).
///
/// `terminalDescriptor`, `textFlags` and the padding fields are not kept; they are written as
/// zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Order {
    /// `desktopSaveXGranularity`.
    pub desktop_save_x_granularity: u16,
    /// `desktopSaveYGranularity`.
    pub desktop_save_y_granularity: u16,
    /// `maximumOrderLevel`.
    pub maximum_order_level: u16,
    /// `numberFonts`.
    pub number_fonts: u16,
    /// `orderFlags`.
    pub order_flags: u16,
    /// `orderSupport`, indexed by the negotiation index of each primary order.
    pub order_support: [u8; ORDER_SUPPORT_LEN],
    /// `orderSupportExFlags`.
    pub order_support_ex_flags: u16,
    /// `desktopSaveSize`.
    pub desktop_save_size: u32,
    /// `textANSICodePage`.
    pub text_ansi_code_page: u16,
}

/// The Input Capability Set (MS-RDPBCGR 2.2.7.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Input {
    /// `inputFlags`.
    pub input_flags: u16,
    /// `keyboardLayout`.
    pub keyboard_layout: u32,
    /// `keyboardType`.
    pub keyboard_type: u32,
    /// `keyboardSubType`.
    pub keyboard_sub_type: u32,
    /// `keyboardFunctionKey`.
    pub keyboard_function_key: u32,
    /// `imeFileName`, the raw 64 octets.
    pub ime_file_name: [u8; IME_FILE_NAME_LEN],
}

/// The Virtual Channel Capability Set (MS-RDPBCGR 2.2.7.1.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualChannel {
    /// `flags`.
    pub flags: u32,
    /// `VCChunkSize`, present only when the set is 12 octets long.
    pub vc_chunk_size: Option<u32>,
}

/// One capability set (MS-RDPBCGR 2.2.1.13.1.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilitySet {
    /// `CAPSTYPE_GENERAL`.
    General(General),
    /// `CAPSTYPE_BITMAP`.
    Bitmap(Bitmap),
    /// `CAPSTYPE_ORDER`.
    Order(Order),
    /// `CAPSTYPE_INPUT`.
    Input(Input),
    /// `CAPSTYPE_VIRTUALCHANNEL`.
    VirtualChannel(VirtualChannel),
    /// Any other type: the type code and the `capabilityData` octets, undecoded.
    Unknown {
        /// `capabilitySetType`.
        cap_type: u16,
        /// `capabilityData`, without the four header octets.
        data: Vec<u8>,
    },
}

struct Writer(Vec<u8>);

impl Writer {
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn zeros(&mut self, n: usize) {
        self.0.resize(self.0.len() + n, 0);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Truncated)?;
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn skip(&mut self, n: usize) -> Result<(), Error> {
        self.take(n).map(|_| ())
    }
}

impl CapabilitySet {
    /// The `capabilitySetType` this value encodes as.
    #[must_use]
    pub fn cap_type(&self) -> u16 {
        match self {
            Self::General(_) => CAPSTYPE_GENERAL,
            Self::Bitmap(_) => CAPSTYPE_BITMAP,
            Self::Order(_) => CAPSTYPE_ORDER,
            Self::Input(_) => CAPSTYPE_INPUT,
            Self::VirtualChannel(_) => CAPSTYPE_VIRTUALCHANNEL,
            Self::Unknown { cap_type, .. } => *cap_type,
        }
    }

    /// Append this capability set, header included, to `out`.
    ///
    /// # Errors
    /// [`Error::TooLong`] if an [`CapabilitySet::Unknown`] body makes the set exceed 65535
    /// octets. On error `out` is unchanged.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut w = Writer(Vec::new());
        match self {
            Self::General(g) => {
                w.u16(g.os_major_type);
                w.u16(g.os_minor_type);
                w.u16(g.protocol_version);
                w.zeros(2); // pad2octetsA
                w.zeros(2); // compressionTypes, must be zero
                w.u16(g.extra_flags);
                w.zeros(2); // updateCapabilityFlag
                w.zeros(2); // remoteUnshareFlag
                w.zeros(2); // compressionLevel
                w.0.push(g.refresh_rect_support);
                w.0.push(g.suppress_output_support);
            }
            Self::Bitmap(b) => {
                w.u16(b.preferred_bits_per_pixel);
                w.u16(b.receive_1_bit_per_pixel);
                w.u16(b.receive_4_bits_per_pixel);
                w.u16(b.receive_8_bits_per_pixel);
                w.u16(b.desktop_width);
                w.u16(b.desktop_height);
                w.zeros(2); // pad2octets
                w.u16(b.desktop_resize_flag);
                w.u16(b.bitmap_compression_flag);
                w.0.push(b.high_color_flags);
                w.0.push(b.drawing_flags);
                w.u16(b.multiple_rectangle_support);
                w.zeros(2); // pad2octetsB
            }
            Self::Order(o) => {
                w.zeros(16); // terminalDescriptor
                w.zeros(4); // pad4octetsA
                w.u16(o.desktop_save_x_granularity);
                w.u16(o.desktop_save_y_granularity);
                w.zeros(2); // pad2octetsA
                w.u16(o.maximum_order_level);
                w.u16(o.number_fonts);
                w.u16(o.order_flags);
                w.0.extend_from_slice(&o.order_support);
                w.zeros(2); // textFlags
                w.u16(o.order_support_ex_flags);
                w.zeros(4); // pad4octetsB
                w.u32(o.desktop_save_size);
                w.zeros(2); // pad2octetsC
                w.zeros(2); // pad2octetsD
                w.u16(o.text_ansi_code_page);
                w.zeros(2); // pad2octetsE
            }
            Self::Input(i) => {
                w.u16(i.input_flags);
                w.zeros(2); // pad2octetsA
                w.u32(i.keyboard_layout);
                w.u32(i.keyboard_type);
                w.u32(i.keyboard_sub_type);
                w.u32(i.keyboard_function_key);
                w.0.extend_from_slice(&i.ime_file_name);
            }
            Self::VirtualChannel(v) => {
                w.u32(v.flags);
                if let Some(size) = v.vc_chunk_size {
                    w.u32(size);
                }
            }
            Self::Unknown { data, .. } => w.0.extend_from_slice(data),
        }
        let total = u16::try_from(w.0.len() + CAPS_HEADER_LEN)
            .map_err(|_| Error::TooLong("capability set"))?;
        out.extend_from_slice(&self.cap_type().to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&w.0);
        Ok(())
    }

    /// Decode one capability set from the start of `buf`, returning it and the octets consumed
    /// (the set's `lengthCapability`).
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is shorter than the header or than `lengthCapability`;
    /// [`Error::Invalid`] if `lengthCapability` is below the 4-octet header, or if a typed set
    /// has a length its layout does not allow.
    #[allow(clippy::too_many_lines)] // one flat arm per layout reads better than five helpers
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Error> {
        let mut head = Reader(buf);
        let cap_type = head.u16()?;
        let len = usize::from(head.u16()?);
        if len < CAPS_HEADER_LEN {
            return Err(Error::Invalid("capability set length"));
        }
        let body = buf.get(CAPS_HEADER_LEN..len).ok_or(Error::Truncated)?;
        let mut r = Reader(body);
        let set = match cap_type {
            CAPSTYPE_GENERAL => {
                fixed(len, GENERAL_LEN, "general capability set length")?;
                let os_major_type = r.u16()?;
                let os_minor_type = r.u16()?;
                let protocol_version = r.u16()?;
                r.skip(2)?;
                r.skip(2)?; // compressionTypes
                let extra_flags = r.u16()?;
                r.skip(6)?; // updateCapabilityFlag, remoteUnshareFlag, compressionLevel
                Self::General(General {
                    os_major_type,
                    os_minor_type,
                    protocol_version,
                    extra_flags,
                    refresh_rect_support: r.u8()?,
                    suppress_output_support: r.u8()?,
                })
            }
            CAPSTYPE_BITMAP => {
                fixed(len, BITMAP_LEN, "bitmap capability set length")?;
                let preferred_bits_per_pixel = r.u16()?;
                let receive_1_bit_per_pixel = r.u16()?;
                let receive_4_bits_per_pixel = r.u16()?;
                let receive_8_bits_per_pixel = r.u16()?;
                let desktop_width = r.u16()?;
                let desktop_height = r.u16()?;
                r.skip(2)?;
                Self::Bitmap(Bitmap {
                    preferred_bits_per_pixel,
                    receive_1_bit_per_pixel,
                    receive_4_bits_per_pixel,
                    receive_8_bits_per_pixel,
                    desktop_width,
                    desktop_height,
                    desktop_resize_flag: r.u16()?,
                    bitmap_compression_flag: r.u16()?,
                    high_color_flags: r.u8()?,
                    drawing_flags: r.u8()?,
                    multiple_rectangle_support: r.u16()?,
                })
            }
            CAPSTYPE_ORDER => {
                fixed(len, ORDER_LEN, "order capability set length")?;
                r.skip(16 + 4)?; // terminalDescriptor, pad4octetsA
                let save_x = r.u16()?;
                let save_y = r.u16()?;
                r.skip(2)?;
                let maximum_order_level = r.u16()?;
                let number_fonts = r.u16()?;
                let order_flags = r.u16()?;
                let mut order_support = [0; ORDER_SUPPORT_LEN];
                order_support.copy_from_slice(r.take(ORDER_SUPPORT_LEN)?);
                r.skip(2)?; // textFlags
                let order_support_ex_flags = r.u16()?;
                r.skip(4)?;
                let desktop_save_size = r.u32()?;
                r.skip(4)?; // pad2octetsC, pad2octetsD
                let text_ansi_code_page = r.u16()?;
                Self::Order(Order {
                    desktop_save_x_granularity: save_x,
                    desktop_save_y_granularity: save_y,
                    maximum_order_level,
                    number_fonts,
                    order_flags,
                    order_support,
                    order_support_ex_flags,
                    desktop_save_size,
                    text_ansi_code_page,
                })
            }
            CAPSTYPE_INPUT => {
                fixed(len, INPUT_LEN, "input capability set length")?;
                let input_flags = r.u16()?;
                r.skip(2)?;
                let keyboard_layout = r.u32()?;
                let keyboard_type = r.u32()?;
                let keyboard_sub_type = r.u32()?;
                let keyboard_function_key = r.u32()?;
                let mut ime_file_name = [0; IME_FILE_NAME_LEN];
                ime_file_name.copy_from_slice(r.take(IME_FILE_NAME_LEN)?);
                Self::Input(Input {
                    input_flags,
                    keyboard_layout,
                    keyboard_type,
                    keyboard_sub_type,
                    keyboard_function_key,
                    ime_file_name,
                })
            }
            CAPSTYPE_VIRTUALCHANNEL => {
                if len != VC_LEN && len != VC_LEN_WITH_CHUNK {
                    return Err(Error::Invalid("virtual channel capability set length"));
                }
                let flags = r.u32()?;
                let vc_chunk_size = if len == VC_LEN_WITH_CHUNK {
                    Some(r.u32()?)
                } else {
                    None
                };
                Self::VirtualChannel(VirtualChannel {
                    flags,
                    vc_chunk_size,
                })
            }
            _ => Self::Unknown {
                cap_type,
                data: body.to_vec(),
            },
        };
        Ok((set, len))
    }
}

fn fixed(len: usize, want: usize, what: &'static str) -> Result<(), Error> {
    if len == want {
        Ok(())
    } else {
        Err(Error::Invalid(what))
    }
}

/// Encode `numberCapabilities`, `pad2Octets` and the sets (the span that
/// `lengthCombinedCapabilities` of MS-RDPBCGR 2.2.1.13.1.1 counts).
///
/// # Errors
/// [`Error::TooLong`] if there are more than 65535 sets or a set does not fit its length field.
pub fn encode_list(sets: &[CapabilitySet]) -> Result<Vec<u8>, Error> {
    let count = u16::try_from(sets.len()).map_err(|_| Error::TooLong("capability set count"))?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    for set in sets {
        set.encode(&mut out)?;
    }
    Ok(out)
}

/// Decode `numberCapabilities`, `pad2Octets` and that many sets. `buf` must be exactly the
/// span `lengthCombinedCapabilities` counts.
///
/// # Errors
/// [`Error::Truncated`] if the buffer ends before the count or a set does;
/// [`Error::Invalid`] for a bad set or for octets left over after the last set.
pub fn decode_list(buf: &[u8]) -> Result<Vec<CapabilitySet>, Error> {
    let mut head = Reader(buf);
    let count = head.u16()?;
    head.skip(2)?;
    let mut rest = head.0;
    let mut sets = Vec::new();
    for _ in 0..count {
        let (set, used) = CapabilitySet::decode(rest)?;
        sets.push(set);
        rest = &rest[used..];
    }
    if rest.is_empty() {
        Ok(sets)
    } else {
        Err(Error::Invalid("octets after the last capability set"))
    }
}
