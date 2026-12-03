//! Display control virtual channel PDUs (MS-RDPEDISP), as carried in the dynamic channel named
//! [`CHANNEL_NAME`] (2.1).
//!
//! Layouts: 2.2.1.1 (the 8-byte header), 2.2.2.1 (capabilities, server to client), 2.2.2.2 (monitor
//! layout, client to server) and 2.2.2.2.1 (one monitor). The specification has no example dumps
//! (section 4 reads "None"), so every test vector is derived and marked as such. Each
//! [`DispPdu`] is one complete, already reassembled message; see the `dvc` module for the framing.
//!
//! Refused on encode and decode: a header `Length` that disagrees with the buffer or the PDU
//! type, a `MonitorLayoutSize` other than 40, a monitor count the data cannot hold (checked
//! before anything is allocated), a width or height outside 200..=8192, an odd width, and a
//! monitor flagged primary that is not at (0, 0) or a second monitor flagged primary. Fields the
//! specification says "MUST be ignored" when out of range (physical size, orientation, scale
//! factors) are carried as received; [`Monitor::physical_size`], [`Monitor::orientation`] and
//! [`Monitor::scale_factors`] report whether they are usable.
//!
//! The checks a server applies before reconfiguring (3.1.5.2: overlap, adjacency) and the
//! limits from the capabilities (3.2.5.2: count, area) are separate, explicit calls:
//! [`MonitorLayoutPdu::check_geometry`] and [`CapsPdu::check_layout`].

use alloc::vec::Vec;

use crate::Error;

/// The dynamic channel name (MS-RDPEDISP 2.1), without its terminating NUL.
pub const CHANNEL_NAME: &str = "Microsoft::Windows::RDS::DisplayControl";

/// `DISPLAYCONTROL_PDU_TYPE_CAPS` (2.2.1.1).
pub const PDU_TYPE_CAPS: u32 = 0x0000_0005;
/// `DISPLAYCONTROL_PDU_TYPE_MONITOR_LAYOUT` (2.2.1.1).
pub const PDU_TYPE_MONITOR_LAYOUT: u32 = 0x0000_0002;
/// `DISPLAYCONTROL_MONITOR_PRIMARY` (2.2.2.2.1).
pub const MONITOR_PRIMARY: u32 = 0x0000_0001;

/// Length of `DISPLAYCONTROL_HEADER` (2.2.1.1).
pub const HEADER_LEN: usize = 8;
/// Length of `DISPLAYCONTROL_MONITOR_LAYOUT`, the required `MonitorLayoutSize` (2.2.2.2).
pub const MONITOR_LEN: usize = 40;
/// Length of `DISPLAYCONTROL_CAPS_PDU`.
pub const CAPS_LEN: usize = 20;
/// Smallest width or height, in pixels (2.2.2.2.1).
pub const MIN_DIMENSION: u32 = 200;
/// Largest width or height, in pixels (2.2.2.2.1).
pub const MAX_DIMENSION: u32 = 8192;

const LAYOUT_FIXED_LEN: usize = HEADER_LEN + 8;

/// The orientation values 2.2.2.2.1 lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orientation {
    /// `ORIENTATION_LANDSCAPE` (0).
    Landscape,
    /// `ORIENTATION_PORTRAIT` (90).
    Portrait,
    /// `ORIENTATION_LANDSCAPE_FLIPPED` (180).
    LandscapeFlipped,
    /// `ORIENTATION_PORTRAIT_FLIPPED` (270).
    PortraitFlipped,
}

/// `DISPLAYCONTROL_CAPS_PDU` (2.2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapsPdu {
    /// `MaxNumMonitors`.
    pub max_num_monitors: u32,
    /// `MaxMonitorAreaFactorA`.
    pub max_monitor_area_factor_a: u32,
    /// `MaxMonitorAreaFactorB`.
    pub max_monitor_area_factor_b: u32,
}

impl CapsPdu {
    /// The maximum area in square pixels: `MaxNumMonitors * FactorA * FactorB` (2.2.2.1).
    #[must_use]
    pub fn max_area(&self) -> u128 {
        u128::from(self.max_num_monitors)
            * u128::from(self.max_monitor_area_factor_a)
            * u128::from(self.max_monitor_area_factor_b)
    }

    /// The limits a client must respect when sending a layout (2.2.2.2, 3.2.5.2): at most
    /// `MaxNumMonitors` monitors and a total area no larger than [`Self::max_area`]. The area of
    /// the layout is taken as the sum of the monitors' `Width * Height` (the specification does not
    /// say whether it means that or a bounding box).
    ///
    /// # Errors
    /// [`Error::Invalid`] when either limit is exceeded.
    pub fn check_layout(&self, layout: &MonitorLayoutPdu) -> Result<(), Error> {
        if layout.monitors.len() as u64 > u64::from(self.max_num_monitors) {
            return Err(Error::Invalid("monitor count above MaxNumMonitors"));
        }
        if layout.area() > self.max_area() {
            return Err(Error::Invalid("layout area above the capabilities limit"));
        }
        Ok(())
    }
}

/// `DISPLAYCONTROL_MONITOR_LAYOUT` (2.2.2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Monitor {
    /// `Flags`; only [`MONITOR_PRIMARY`] is defined. Other bits are carried as received.
    pub flags: u32,
    /// `Left`, relative to the primary monitor's upper-left corner.
    pub left: i32,
    /// `Top`, relative to the primary monitor's upper-left corner.
    pub top: i32,
    /// `Width` in pixels: 200..=8192 and even.
    pub width: u32,
    /// `Height` in pixels: 200..=8192.
    pub height: u32,
    /// `PhysicalWidth` in millimetres, as sent.
    pub physical_width: u32,
    /// `PhysicalHeight` in millimetres, as sent.
    pub physical_height: u32,
    /// `Orientation` in degrees, as sent.
    pub orientation: u32,
    /// `DesktopScaleFactor` in percent, as sent.
    pub desktop_scale_factor: u32,
    /// `DeviceScaleFactor` in percent, as sent.
    pub device_scale_factor: u32,
}

impl Monitor {
    /// Whether `Flags` has [`MONITOR_PRIMARY`].
    #[must_use]
    pub fn is_primary(&self) -> bool {
        self.flags & MONITOR_PRIMARY != 0
    }

    /// The physical size in millimetres, or `None` when the specification says to ignore it
    /// (either dimension below 10 or above 10,000).
    #[must_use]
    pub fn physical_size(&self) -> Option<(u32, u32)> {
        let ok = |v: u32| (10..=10_000).contains(&v);
        (ok(self.physical_width) && ok(self.physical_height))
            .then_some((self.physical_width, self.physical_height))
    }

    /// The orientation, or `None` when it is not 0, 90, 180 or 270 (to be ignored).
    #[must_use]
    pub fn orientation(&self) -> Option<Orientation> {
        match self.orientation {
            0 => Some(Orientation::Landscape),
            90 => Some(Orientation::Portrait),
            180 => Some(Orientation::LandscapeFlipped),
            270 => Some(Orientation::PortraitFlipped),
            _ => None,
        }
    }

    /// `(desktop, device)` scale factors in percent, or `None` when the specification says to
    /// ignore them: desktop outside 100..=500 or device not 100, 140 or 180.
    #[must_use]
    pub fn scale_factors(&self) -> Option<(u32, u32)> {
        let desktop_ok = (100..=500).contains(&self.desktop_scale_factor);
        let device_ok = matches!(self.device_scale_factor, 100 | 140 | 180);
        (desktop_ok && device_ok).then_some((self.desktop_scale_factor, self.device_scale_factor))
    }

    fn validate(&self) -> Result<(), Error> {
        if !(MIN_DIMENSION..=MAX_DIMENSION).contains(&self.width) {
            return Err(Error::Invalid("monitor width outside 200..=8192"));
        }
        if self.width % 2 != 0 {
            return Err(Error::Invalid("odd monitor width"));
        }
        if !(MIN_DIMENSION..=MAX_DIMENSION).contains(&self.height) {
            return Err(Error::Invalid("monitor height outside 200..=8192"));
        }
        if self.is_primary() && (self.left != 0 || self.top != 0) {
            return Err(Error::Invalid("primary monitor not at (0, 0)"));
        }
        Ok(())
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.left.to_le_bytes());
        out.extend_from_slice(&self.top.to_le_bytes());
        for v in [
            self.width,
            self.height,
            self.physical_width,
            self.physical_height,
            self.orientation,
            self.desktop_scale_factor,
            self.device_scale_factor,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    fn read(b: &[u8]) -> Self {
        // `b` is exactly MONITOR_LEN bytes.
        let u = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let s = |i: usize| i32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Self {
            flags: u(0),
            left: s(4),
            top: s(8),
            width: u(12),
            height: u(16),
            physical_width: u(20),
            physical_height: u(24),
            orientation: u(28),
            desktop_scale_factor: u(32),
            device_scale_factor: u(36),
        }
    }
}

/// `DISPLAYCONTROL_MONITOR_LAYOUT_PDU` (2.2.2.2). `MonitorLayoutSize` is always 40 and
/// `NumMonitors` is the length of `monitors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorLayoutPdu {
    /// `Monitors`: the whole layout, even when one monitor changed.
    pub monitors: Vec<Monitor>,
}

impl MonitorLayoutPdu {
    /// The sum of the monitors' `Width * Height` in square pixels.
    #[must_use]
    pub fn area(&self) -> u128 {
        self.monitors
            .iter()
            .map(|m| u128::from(m.width) * u128::from(m.height))
            .sum()
    }

    /// The conditions 3.1.5.2 gives for the server to apply a layout, beyond field validity: no
    /// two monitors overlap and each monitor touches at least one other (a shared corner is
    /// enough). A single monitor passes. Not run by decode, because the server only SHOULD act.
    ///
    /// # Errors
    /// [`Error::Invalid`] on overlap or on a monitor with no neighbour.
    pub fn check_geometry(&self) -> Result<(), Error> {
        let rect = |m: &Monitor| {
            let l = i64::from(m.left);
            let t = i64::from(m.top);
            (l, t, l + i64::from(m.width), t + i64::from(m.height))
        };
        let n = self.monitors.len();
        let mut has_neighbour = alloc::vec![false; n];
        for i in 0..n {
            for j in (i + 1)..n {
                let (al, at, ar, ab) = rect(&self.monitors[i]);
                let (bl, bt, br, bb) = rect(&self.monitors[j]);
                if al < br && bl < ar && at < bb && bt < ab {
                    return Err(Error::Invalid("overlapping monitors"));
                }
                if al <= br && bl <= ar && at <= bb && bt <= ab {
                    has_neighbour[i] = true;
                    has_neighbour[j] = true;
                }
            }
        }
        if n > 1 && has_neighbour.iter().any(|h| !h) {
            return Err(Error::Invalid("monitor adjacent to no other monitor"));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), Error> {
        let mut primaries = 0usize;
        for m in &self.monitors {
            m.validate()?;
            primaries += usize::from(m.is_primary());
        }
        // 2.2.2.2.1 speaks of "the" primary monitor; more than one is read as inconsistent.
        if primaries > 1 {
            return Err(Error::Invalid("more than one primary monitor"));
        }
        Ok(())
    }
}

/// A display control PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispPdu {
    /// `DISPLAYCONTROL_CAPS_PDU`, server to client.
    Caps(CapsPdu),
    /// `DISPLAYCONTROL_MONITOR_LAYOUT_PDU`, client to server.
    MonitorLayout(MonitorLayoutPdu),
}

fn put_header(out: &mut Vec<u8>, ty: u32, len: u32) {
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl DispPdu {
    /// Encode one PDU, header included.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a monitor that fails the checks listed in the module documentation;
    /// [`Error::TooLong`] when the layout does not fit the 32-bit length.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Caps(c) => {
                let mut out = Vec::with_capacity(CAPS_LEN);
                put_header(&mut out, PDU_TYPE_CAPS, 20);
                out.extend_from_slice(&c.max_num_monitors.to_le_bytes());
                out.extend_from_slice(&c.max_monitor_area_factor_a.to_le_bytes());
                out.extend_from_slice(&c.max_monitor_area_factor_b.to_le_bytes());
                Ok(out)
            }
            Self::MonitorLayout(l) => {
                l.validate()?;
                let total = l
                    .monitors
                    .len()
                    .checked_mul(MONITOR_LEN)
                    .and_then(|v| v.checked_add(LAYOUT_FIXED_LEN))
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or(Error::TooLong("monitor layout"))?;
                let count =
                    u32::try_from(l.monitors.len()).map_err(|_| Error::TooLong("monitor count"))?;
                let mut out = Vec::with_capacity(total as usize);
                put_header(&mut out, PDU_TYPE_MONITOR_LAYOUT, total);
                out.extend_from_slice(&40u32.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                for m in &l.monitors {
                    m.write(&mut out);
                }
                Ok(out)
            }
        }
    }

    /// Decode one complete PDU: `buf` is exactly the message, header included.
    ///
    /// # Errors
    /// [`Error::Truncated`] when `buf` is shorter than the header or its `Length`;
    /// [`Error::Invalid`] for a `Length` that disagrees with `buf` or the PDU type, a
    /// `MonitorLayoutSize` other than 40, a `NumMonitors` the length cannot hold, or an invalid
    /// monitor; [`Error::Unsupported`] for an unknown `Type`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let ty = le32(buf, 0);
        let len = le32(buf, 4) as usize;
        if len < HEADER_LEN {
            return Err(Error::Invalid("header length below 8"));
        }
        if buf.len() < len {
            return Err(Error::Truncated);
        }
        if buf.len() > len {
            return Err(Error::Invalid("data after the PDU"));
        }
        match ty {
            PDU_TYPE_CAPS => {
                if len != CAPS_LEN {
                    return Err(Error::Invalid("capabilities PDU length"));
                }
                Ok(Self::Caps(CapsPdu {
                    max_num_monitors: le32(buf, 8),
                    max_monitor_area_factor_a: le32(buf, 12),
                    max_monitor_area_factor_b: le32(buf, 16),
                }))
            }
            PDU_TYPE_MONITOR_LAYOUT => {
                if len < LAYOUT_FIXED_LEN {
                    return Err(Error::Truncated);
                }
                if le32(buf, 8) as usize != MONITOR_LEN {
                    return Err(Error::Invalid("MonitorLayoutSize not 40"));
                }
                let count = le32(buf, 12) as usize;
                // Checked against the data before any allocation.
                let body = len - LAYOUT_FIXED_LEN;
                if body / MONITOR_LEN != count || body % MONITOR_LEN != 0 {
                    return Err(Error::Invalid("NumMonitors disagrees with length"));
                }
                let monitors: Vec<Monitor> = buf[LAYOUT_FIXED_LEN..]
                    .chunks_exact(MONITOR_LEN)
                    .map(Monitor::read)
                    .collect();
                let l = MonitorLayoutPdu { monitors };
                l.validate()?;
                Ok(Self::MonitorLayout(l))
            }
            _ => Err(Error::Unsupported("display control PDU type")),
        }
    }
}
