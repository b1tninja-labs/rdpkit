//! Geometry tracking (MS-RDPEGT): the `MAPPED_GEOMETRY_PACKET` of the
//! `Microsoft::Windows::RDS::Geometry::v08.01` dynamic channel, and a sans-I/O client mapping
//! store over [`crate::dvc_manager`].
//!
//! Layout: 2.2.1.1, the only message. The `pGeometryBuffer` is a `RGNDATA` (the GDI region
//! structure, MS-RDPEGT 2.2.1.1 names it and 4.1.1 shows its fields); its layout here is the one
//! of the 4.1.1 example (a 32-octet header of `dwSize`, `iType`, `nCount`, `nRgnSize` and
//! `rcBound`, then `nCount` rectangles of four `INT32`), because the GDI document is not in the
//! specification store. The annotated dumps of section 4 are the test vectors. All integers are
//! little-endian.
//!
//! `cbGeometryData` counts every octet but the trailing `Reserved` one in both 4.1 and 4.2
//! (120 and 72 for messages of 121 and 73 octets), although 2.2.1.1 calls it the length of the
//! message; the decoder accepts both lengths and the encoder writes the octet.
//!
//! # The client
//!
//! The client part of the protocol is the mapping store of 3.1.1 to 3.1.3 and 2.2.1.1: an update
//! creates the mapping or replaces the geometry of a known `MappingId`, a clear deletes it (and is
//! ignored for an unknown one). [`GeometryClient`] keeps those mappings, bounded by
//! [`GeometryLimits`], and nothing else: it renders nothing and sends nothing, since the client
//! has no message in this protocol (3.2.5 says "None"). Several channels may be open at once, as
//! Windows Server 2025 creates them (up to [`GeometryLimits::max_channels`]); a mapping belongs to
//! the channel that last sent it and goes when that channel closes. A message that does not validate is
//! dropped with an [`Event::Rejected`]; the channel is closed after
//! [`GeometryLimits::max_rejections`] of them. The window handles and rectangles are not secret,
//! and the `Debug` output shows them.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_manager::DvcHandler;

/// Name of the dynamic channel (2.1), without its NUL.
pub const CHANNEL_NAME: &[u8] = b"Microsoft::Windows::RDS::Geometry::v08.01";
/// `Version` (2.2.1.1: "In RDP 8, this MUST be set to 0x01").
pub const VERSION: u32 = 1;
/// `GeometryType` of an update (2.2.1.1: "MUST be set to 0x02 in RDP 8"; 4.1 names it
/// `GEOMETRY_TYPE_REGION`).
pub const GEOMETRY_TYPE_REGION: u32 = 2;
/// `UpdateType` `GEOMETRY_UPDATE`.
pub const GEOMETRY_UPDATE: u32 = 1;
/// `UpdateType` `GEOMETRY_CLEAR`.
pub const GEOMETRY_CLEAR: u32 = 2;
/// The octets of a message before `pGeometryBuffer`, `Reserved` excluded (the value 72 of 4.2).
pub const FIXED_LEN: usize = 72;
/// `RGNDATAHEADER` size (`dwSize` in 4.1.1).
pub const RGN_HEADER_LEN: usize = 32;
/// `RDH_RECTANGLES`, the `iType` of 4.1.1.
pub const RDH_RECTANGLES: u32 = 1;
/// Most rectangles a region may hold on decode or encode (chosen; the specification states none).
pub const MAX_RECTS: usize = 4096;

/// A rectangle as four `INT32` (`RECT`): left, top, right, bottom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    /// Left edge.
    pub left: i32,
    /// Top edge.
    pub top: i32,
    /// Right edge.
    pub right: i32,
    /// Bottom edge.
    pub bottom: i32,
}

impl Rect {
    fn read(b: &[u8], o: usize) -> Result<Self, Error> {
        Ok(Self {
            left: rd_i32(b, o)?,
            top: rd_i32(b, o + 4)?,
            right: rd_i32(b, o + 8)?,
            bottom: rd_i32(b, o + 12)?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        for v in [self.left, self.top, self.right, self.bottom] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    /// Whether the two rectangles share at least one point of area (empty ones never do).
    #[must_use]
    pub fn intersects(&self, other: &Self) -> bool {
        self.left < self.right
            && self.top < self.bottom
            && other.left < other.right
            && other.top < other.bottom
            && self.left < other.right
            && other.left < self.right
            && self.top < other.bottom
            && other.top < self.bottom
    }
}

fn rd_u32(b: &[u8], o: usize) -> Result<u32, Error> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(Error::Truncated)
}

fn rd_i32(b: &[u8], o: usize) -> Result<i32, Error> {
    b.get(o..o + 4)
        .map(|s| i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(Error::Truncated)
}

fn rd_u64(b: &[u8], o: usize) -> Result<u64, Error> {
    b.get(o..o + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or(Error::Truncated)
}

/// The `RGNDATA` of `pGeometryBuffer`: the visible parts of the tracked rectangle, relative to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    /// `rcBound`; ignored when window tracking is not in effect (2.2.1.1).
    pub bound: Rect,
    /// The rectangles, `nCount` of them.
    pub rects: Vec<Rect>,
}

impl Region {
    /// Whether 2.2.1.1 says the structure MUST be ignored: `nCount` is zero, or no rectangle
    /// intersects `rcBound`.
    #[must_use]
    pub fn is_ignorable(&self) -> bool {
        !self.rects.iter().any(|r| r.intersects(&self.bound))
    }

    /// Decode an `RGNDATA` buffer.
    ///
    /// # Errors
    /// [`Error::Truncated`] when the buffer ends early; [`Error::Invalid`] for a `dwSize` other
    /// than 32, an `iType` other than `RDH_RECTANGLES`, or octets after the last rectangle;
    /// [`Error::TooLong`] for more than [`MAX_RECTS`] rectangles. `nRgnSize` is not checked (4.1.1
    /// shows 0 for one rectangle).
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() < RGN_HEADER_LEN {
            return Err(Error::Truncated);
        }
        if rd_u32(buf, 0)? != 32 {
            return Err(Error::Invalid("RGNDATAHEADER dwSize"));
        }
        if rd_u32(buf, 4)? != RDH_RECTANGLES {
            return Err(Error::Invalid("RGNDATAHEADER iType"));
        }
        let count = usize::try_from(rd_u32(buf, 8)?).map_err(|_| Error::TooLong("nCount"))?;
        if count > MAX_RECTS {
            return Err(Error::TooLong("nCount"));
        }
        let need = RGN_HEADER_LEN + count * 16;
        if buf.len() < need {
            return Err(Error::Truncated);
        }
        if buf.len() > need {
            return Err(Error::Invalid("octets after the last rectangle"));
        }
        let bound = Rect::read(buf, 16)?;
        let mut rects = Vec::with_capacity(count);
        for i in 0..count {
            rects.push(Rect::read(buf, RGN_HEADER_LEN + i * 16)?);
        }
        Ok(Self { bound, rects })
    }

    /// Encode as an `RGNDATA` buffer (`nRgnSize` is written as 0, as in 4.1.1).
    ///
    /// # Errors
    /// [`Error::TooLong`] for more than [`MAX_RECTS`] rectangles.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.rects.len() > MAX_RECTS {
            return Err(Error::TooLong("rectangles"));
        }
        let count = u32::try_from(self.rects.len()).map_err(|_| Error::TooLong("rectangles"))?;
        let mut out = Vec::with_capacity(RGN_HEADER_LEN + self.rects.len() * 16);
        out.extend_from_slice(&32u32.to_le_bytes());
        out.extend_from_slice(&RDH_RECTANGLES.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        self.bound.write(&mut out);
        for r in &self.rects {
            r.write(&mut out);
        }
        Ok(out)
    }
}

/// A `GEOMETRY_UPDATE`: create or update the geometry of a mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeometryUpdate {
    /// `MappingId`: unique among the server's active mappings.
    pub mapping_id: u64,
    /// `TopLevelId`: the window handle of the top-level window in window tracking mode, else 0.
    pub top_level_id: u64,
    /// `Left`, `Top`, `Right`, `Bottom`: the tracked rectangle, relative to the top-level one.
    pub tracked: Rect,
    /// `TopLevelLeft` to `TopLevelBottom`: the top-level rectangle in virtual desktop coordinates.
    pub top_level: Rect,
    /// The `RGNDATA` of `pGeometryBuffer`.
    pub region: Region,
}

/// One `MAPPED_GEOMETRY_PACKET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// `UpdateType` `GEOMETRY_UPDATE`.
    Update(GeometryUpdate),
    /// `UpdateType` `GEOMETRY_CLEAR`: only `MappingId` is valid.
    Clear {
        /// `MappingId`.
        mapping_id: u64,
    },
}

impl Pdu {
    /// Decode one message (one reassembled dynamic channel message).
    ///
    /// # Errors
    /// [`Error::Truncated`] for a message shorter than its `cbGeometryData` says;
    /// [`Error::Invalid`] for a length that is neither `cbGeometryData` nor that plus the
    /// `Reserved` octet, a `cbGeometryData` below 72, a `Version` other than 1, an unknown
    /// `UpdateType`, and for an update a non-zero `Flags`, a `GeometryType` other than 2, a
    /// `cbGeometryBuffer` that does not fill the rest of the message, or an invalid `RGNDATA`.
    /// A clear checks nothing after `UpdateType` (2.2.1.1).
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let cb = usize::try_from(rd_u32(buf, 0)?).map_err(|_| Error::TooLong("cbGeometryData"))?;
        if cb < FIXED_LEN {
            return Err(Error::Invalid("cbGeometryData"));
        }
        match buf.len().cmp(&cb) {
            core::cmp::Ordering::Less => return Err(Error::Truncated),
            core::cmp::Ordering::Greater if buf.len() > cb + 1 => {
                return Err(Error::Invalid("octets after the message"));
            }
            _ => {}
        }
        if rd_u32(buf, 4)? != VERSION {
            return Err(Error::Invalid("Version"));
        }
        let mapping_id = rd_u64(buf, 8)?;
        match rd_u32(buf, 16)? {
            GEOMETRY_CLEAR => Ok(Self::Clear { mapping_id }),
            GEOMETRY_UPDATE => {
                if rd_u32(buf, 20)? != 0 {
                    return Err(Error::Invalid("Flags"));
                }
                if rd_u32(buf, 64)? != GEOMETRY_TYPE_REGION {
                    return Err(Error::Invalid("GeometryType"));
                }
                let cb_buf = usize::try_from(rd_u32(buf, 68)?)
                    .map_err(|_| Error::TooLong("cbGeometryBuffer"))?;
                if cb_buf != cb - FIXED_LEN {
                    return Err(Error::Invalid("cbGeometryBuffer"));
                }
                let region = Region::decode(&buf[FIXED_LEN..cb])?;
                Ok(Self::Update(GeometryUpdate {
                    mapping_id,
                    top_level_id: rd_u64(buf, 24)?,
                    tracked: Rect::read(buf, 32)?,
                    top_level: Rect::read(buf, 48)?,
                    region,
                }))
            }
            _ => Err(Error::Invalid("UpdateType")),
        }
    }

    /// Encode the message, with the `Reserved` octet. A clear writes zeros after `UpdateType`, as
    /// 4.2 does.
    ///
    /// # Errors
    /// [`Error::TooLong`] for more than [`MAX_RECTS`] rectangles.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let (mapping_id, update_type, buffer) = match self {
            Self::Update(u) => (u.mapping_id, GEOMETRY_UPDATE, u.region.encode()?),
            Self::Clear { mapping_id } => (*mapping_id, GEOMETRY_CLEAR, Vec::new()),
        };
        let cb = u32::try_from(FIXED_LEN + buffer.len()).map_err(|_| Error::TooLong("geometry"))?;
        let mut out = Vec::with_capacity(FIXED_LEN + buffer.len() + 1);
        out.extend_from_slice(&cb.to_le_bytes());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&mapping_id.to_le_bytes());
        out.extend_from_slice(&update_type.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        if let Self::Update(u) = self {
            out.extend_from_slice(&u.top_level_id.to_le_bytes());
            u.tracked.write(&mut out);
            u.top_level.write(&mut out);
            out.extend_from_slice(&GEOMETRY_TYPE_REGION.to_le_bytes());
            let n = u32::try_from(buffer.len()).map_err(|_| Error::TooLong("geometry"))?;
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&buffer);
        } else {
            out.resize(FIXED_LEN, 0);
        }
        out.push(0);
        Ok(out)
    }
}

/// Bounds on the mapping store. The specification states none; all are chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeometryLimits {
    /// Most mappings held at once; an update that would add one more is rejected.
    pub max_mappings: usize,
    /// Most queued events (the oldest are dropped).
    pub max_events: usize,
    /// Messages that may be rejected before the channel is closed.
    pub max_rejections: u32,
    /// Most channels open at once; a create request beyond it is refused. Windows Server 2025 opens several
    /// Geometry channels at the same time (captured 2026-12-05), so one is not enough.
    pub max_channels: usize,
}

impl Default for GeometryLimits {
    fn default() -> Self {
        Self {
            max_mappings: 1024,
            max_events: 256,
            max_rejections: 16,
            max_channels: 16,
        }
    }
}

/// Something the store did. The caller reacts to these (redraw, drop content bound to a mapping).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A mapping was created.
    Created(u64),
    /// A known mapping's geometry was replaced (2.2.1.1).
    Updated(u64),
    /// A mapping was deleted and the screen is to be updated (3.1.3).
    Cleared(u64),
    /// A clear for a mapping that is not known, ignored (3.1.3).
    ClearIgnored(u64),
    /// A channel closed and the mappings it had sent were dropped (the count is the number dropped).
    Dropped(usize),
    /// A message was dropped: it did not validate, or the mapping limit was reached.
    Rejected(&'static str),
}

struct Store {
    limits: GeometryLimits,
    maps: BTreeMap<u64, GeometryUpdate>,
    events: VecDeque<Event>,
    rejections: u32,
    /// The open channels, oldest first.
    channels: Vec<u32>,
    /// The channel that sent the current version of each mapping.
    owner: BTreeMap<u64, u32>,
}

impl Store {
    fn push_event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn reject(&mut self, what: &'static str) {
        self.rejections = self.rejections.saturating_add(1);
        self.push_event(Event::Rejected(what));
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) {
        match Pdu::decode(data) {
            Err(e) => self.reject(match e {
                Error::Truncated => "truncated message",
                Error::TooLong(_) => "message too large",
                _ => "invalid message",
            }),
            Ok(Pdu::Clear { mapping_id }) => {
                if self.maps.remove(&mapping_id).is_some() {
                    self.owner.remove(&mapping_id);
                    self.push_event(Event::Cleared(mapping_id));
                } else {
                    self.push_event(Event::ClearIgnored(mapping_id));
                }
            }
            Ok(Pdu::Update(u)) => {
                let id = u.mapping_id;
                if !self.maps.contains_key(&id) && self.maps.len() >= self.limits.max_mappings {
                    self.reject("mapping limit reached");
                    return;
                }
                let known = self.maps.insert(id, u).is_some();
                self.owner.insert(id, channel_id);
                self.push_event(if known {
                    Event::Updated(id)
                } else {
                    Event::Created(id)
                });
            }
        }
    }
}

struct Handler {
    inner: Rc<RefCell<Store>>,
}

impl DvcHandler for Handler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let Ok(mut s) = self.inner.try_borrow_mut() else {
            return false;
        };
        if s.channels.contains(&channel_id) || s.channels.len() >= s.limits.max_channels {
            return false;
        }
        if s.channels.is_empty() {
            s.rejections = 0;
        }
        s.channels.push(channel_id);
        true
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        if let Ok(mut s) = self.inner.try_borrow_mut() {
            s.message(channel_id, data);
        }
        Vec::new()
    }

    fn closed(&mut self, channel_id: u32) {
        if let Ok(mut s) = self.inner.try_borrow_mut() {
            s.channels.retain(|c| *c != channel_id);
            let mine: Vec<u64> = s
                .owner
                .iter()
                .filter(|(_, c)| **c == channel_id)
                .map(|(m, _)| *m)
                .collect();
            for m in &mine {
                s.maps.remove(m);
                s.owner.remove(m);
            }
            if !mine.is_empty() {
                s.push_event(Event::Dropped(mine.len()));
            }
        }
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|s| s.rejections >= s.limits.max_rejections)
    }
}

/// The client end of the geometry tracking channel: the mappings the server has sent.
pub struct GeometryClient {
    inner: Rc<RefCell<Store>>,
}

impl core::fmt::Debug for GeometryClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GeometryClient")
            .field("mappings", &self.mapping_count())
            .finish_non_exhaustive()
    }
}

impl Default for GeometryClient {
    fn default() -> Self {
        Self::new()
    }
}

impl GeometryClient {
    /// A client with the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(GeometryLimits::default())
    }

    /// A client with explicit limits.
    #[must_use]
    pub fn with_limits(limits: GeometryLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Store {
                limits,
                maps: BTreeMap::new(),
                events: VecDeque::new(),
                rejections: 0,
                channels: Vec::new(),
                owner: BTreeMap::new(),
            })),
        }
    }

    /// The handler to register under [`CHANNEL_NAME`]. The client sends nothing on this channel.
    #[must_use]
    pub fn handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
        })
    }

    /// The geometry of a mapping.
    #[must_use]
    pub fn mapping(&self, mapping_id: u64) -> Option<GeometryUpdate> {
        self.inner.try_borrow().ok()?.maps.get(&mapping_id).cloned()
    }

    /// The ids of every mapping held, ascending.
    #[must_use]
    pub fn mapping_ids(&self) -> Vec<u64> {
        self.inner
            .try_borrow()
            .map(|s| s.maps.keys().copied().collect())
            .unwrap_or_default()
    }

    /// How many mappings are held.
    #[must_use]
    pub fn mapping_count(&self) -> usize {
        self.inner.try_borrow().map_or(0, |s| s.maps.len())
    }

    /// The id of the channel opened first and still open.
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.channels.first().copied()
    }

    /// The ids of every open channel, oldest first.
    #[must_use]
    pub fn channel_ids(&self) -> Vec<u32> {
        self.inner
            .try_borrow()
            .map(|s| s.channels.clone())
            .unwrap_or_default()
    }

    /// Drain the event queue.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut s| s.events.drain(..).collect())
            .unwrap_or_default()
    }
}
