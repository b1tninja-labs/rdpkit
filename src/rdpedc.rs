//! Desktop composition remoting (MS-RDPEDC): the alternate secondary drawing orders of the
//! `TS_ALTSEC_COMPDESK_FIRST` class, and a sans-I/O model of the client's surface manager proxy.
//!
//! MS-RDPEDC defines no channel. Its messages are alternate secondary drawing orders (1.3.2)
//! wrapped in the Orders Update structures of MS-RDPEGDI, so they travel in the update stream
//! that [`crate::orders`] decodes; that module reports them as unsupported and is not changed.
//! A caller that meets [`crate::orders::altsec_type::COMPDESK_FIRST`] there passes the octets of
//! the order, from its header byte, to [`Order::decode`] (the length of an order is available
//! from [`order_len`] even when the operation is unknown).
//!
//! Layouts: 2.2.1.1 (`TS_COMPDESK_TOGGLE`), 2.2.2.1 (`TS_COMPDESK_LSURFACE`), 2.2.2.2
//! (`TS_COMPDESK_SURFOBJ`), 2.2.2.3 (`TS_COMPDESK_REDIRSURF_ASSOC_LSURFACE`), 2.2.2.4
//! (`TS_COMPDESK_LSURFACE_COMPREF_PENDING`), 2.2.3.1 (`TS_COMPDESK_SWITCH_SURFOBJ`) and 2.2.3.2
//! (`TS_COMPDESK_FLUSH_COMPOSEONCE`), each behind the four-octet prefix of a header byte (class
//! `TS_SECONDARY`, order type 0x0C: 0x32, MS-RDPEGDI 2.2.2.2.1.3.1.1), an operation octet and a
//! `size` that counts the octets after it. The dumps of section 4 are the test vectors. All
//! integers are little-endian.
//!
//! # The client model
//!
//! [`CompositionClient`] follows 3.1.1 and 3.2.5: the drawing and desktop modes, the logical
//! surfaces, the redirection surfaces by `cacheId`, their one-to-one associations, the surface
//! that drawing orders currently target, the compositor reference that keeps a logical surface
//! alive (3.2.5.2.4) and the flush of a compose-once surface (3.2.5.3.2). It holds metadata
//! only, no pixels, and bounds every table with [`CompositionLimits`]. Duplicated, out-of-order
//! or unknown-handle orders are ignored and reported as [`Effect::Ignored`], as 1.3.3.1 asks for
//! the mode changes; only a bound or an impossible value is an [`Error`].

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::Error;

/// The header byte of every order here: order type `TS_ALTSEC_COMPDESK_FIRST` (0x0C) shifted
/// past the two class bits, with class `TS_SECONDARY` (0x02): 0x32 (4.1.1).
pub const HEADER: u8 = (0x0C << 2) | 0x02;
/// `COMPDESKTOGGLE`.
pub const OP_TOGGLE: u8 = 0x01;
/// `LSURFACE_CREATE_DESTROY`.
pub const OP_LSURFACE: u8 = 0x02;
/// `SURFOBJ_CREATE_DESTROY`.
pub const OP_SURFOBJ: u8 = 0x03;
/// `REDIRSURF_ASSOC_DEASSOC_LSURFACE`.
pub const OP_ASSOC: u8 = 0x04;
/// `LSURFACE_COMPREF_PENDING`.
pub const OP_COMPREF_PENDING: u8 = 0x05;
/// `SURFOBJSWITCH`.
pub const OP_SWITCH_SURFOBJ: u8 = 0x06;
/// `FLUSHCOMPOSEONCE`.
pub const OP_FLUSH_COMPOSEONCE: u8 = 0x07;

/// `TS_COMPDESK_HLSURF_COMPOSEONCE` (2.2.2.1): a compose-once logical surface.
pub const HLSURF_COMPOSEONCE: u8 = 0x01;
/// `TS_COMPDESK_HLSURF_REDIRECTION` (2.2.2.1): a redirection surface.
pub const HLSURF_REDIRECTION: u8 = 0x04;
/// The highest bit of a `cacheId`: set on a redirection surface destroy (2.2.2.2).
pub const CACHE_ID_DESTROY: u32 = 0x8000_0000;

/// The `eventType` of `TS_COMPDESK_TOGGLE` (2.2.1.1). Any octet is carried; the constants are the
/// listed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventType(pub u8);

impl EventType {
    /// `REDIRMODE_COMPOSITION_OFF`: the server leaves desktop composition mode.
    pub const COMPOSITION_OFF: Self = Self(0x00);
    /// `REDIRMODE_RESERVED_00`: reserved, SHOULD be ignored.
    pub const RESERVED_00: Self = Self(0x01);
    /// `REDIRMODE_RESERVED_01`: reserved, SHOULD be ignored.
    pub const RESERVED_01: Self = Self(0x02);
    /// `REDIRMODE_COMPOSITION_ON`: the server enters desktop composition mode.
    pub const COMPOSITION_ON: Self = Self(0x03);
    /// `REDIRMODE_DWM_DESK_ENTER`: from a non-composed desktop to a composed one.
    pub const DWM_DESK_ENTER: Self = Self(0x04);
    /// `REDIRMODE_DWM_DESK_LEAVE`: from a composed desktop to a non-composed one.
    pub const DWM_DESK_LEAVE: Self = Self(0x05);
}

/// `TS_COMPDESK_LSURFACE` (2.2.2.1): create or destroy a logical surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogicalSurface {
    /// `fCreate`: true creates, false destroys.
    pub create: bool,
    /// `flags`, `HLSURF_*`; ignored when destroying.
    pub flags: u8,
    /// `hLsurface`.
    pub h_lsurface: u64,
    /// `width`: unused, 0 from the server and ignored by the client.
    pub width: u32,
    /// `height`: unused, 0 from the server and ignored by the client.
    pub height: u32,
    /// `hwnd`: the window handle on the server.
    pub hwnd: u64,
    /// `luid`: unused, 0 from the server and ignored by the client.
    pub luid: u64,
}

/// `TS_COMPDESK_SURFOBJ` (2.2.2.2): create or destroy a redirection surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceObject {
    /// The 31-bit identifier of `cacheId`.
    pub cache_id: u32,
    /// The highest bit of `cacheId`: set destroys the surface, clear creates it.
    pub destroy: bool,
    /// `surfaceBpp`.
    pub bpp: u8,
    /// `flags`: 0, ignored when read.
    pub flags: u8,
    /// `hSurf`.
    pub h_surf: u64,
    /// `cx`, in pixels.
    pub cx: u32,
    /// `cy`, in pixels.
    pub cy: u32,
}

/// One desktop composition order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// `TS_COMPDESK_TOGGLE` (2.2.1.1).
    Toggle(EventType),
    /// `TS_COMPDESK_LSURFACE` (2.2.2.1).
    LogicalSurface(LogicalSurface),
    /// `TS_COMPDESK_SURFOBJ` (2.2.2.2).
    Surface(SurfaceObject),
    /// `TS_COMPDESK_REDIRSURF_ASSOC_LSURFACE` (2.2.2.3).
    Associate {
        /// `fAssociate`: true associates, false disassociates.
        associate: bool,
        /// `hLSurface`.
        h_lsurface: u64,
        /// `hSurf`.
        h_surf: u64,
    },
    /// `TS_COMPDESK_LSURFACE_COMPREF_PENDING` (2.2.2.4).
    CompositorReferencePending {
        /// `hLSurface`.
        h_lsurface: u64,
    },
    /// `TS_COMPDESK_SWITCH_SURFOBJ` (2.2.3.1): drawing now targets this redirection surface.
    SwitchSurface {
        /// `cacheId`, 31 bits.
        cache_id: u32,
    },
    /// `TS_COMPDESK_FLUSH_COMPOSEONCE` (2.2.3.2).
    FlushComposeOnce {
        /// `cacheId`, the highest bit ignored.
        cache_id: u32,
        /// `hLSurface`.
        h_lsurface: u64,
    },
}

fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn rd_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

fn flag(b: u8, what: &'static str) -> Result<bool, Error> {
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Invalid(what)),
    }
}

/// The length of the order at the start of `buf`: four octets and its `size` field. Works for an
/// operation this module does not decode, so a caller can step over it.
///
/// # Errors
/// [`Error::Truncated`] when fewer than four octets are present or the order is cut short;
/// [`Error::Invalid`] when the header byte is not [`HEADER`].
pub fn order_len(buf: &[u8]) -> Result<usize, Error> {
    if buf.len() < 4 {
        return Err(Error::Truncated);
    }
    if buf[0] != HEADER {
        return Err(Error::Invalid("desktop composition order header"));
    }
    let total = 4 + usize::from(u16::from_le_bytes([buf[2], buf[3]]));
    if buf.len() < total {
        return Err(Error::Truncated);
    }
    Ok(total)
}

impl Order {
    /// Decode the order at the start of `buf`; returns it and the octets it used.
    ///
    /// # Errors
    /// [`Error::Truncated`] for a short buffer; [`Error::Invalid`] for a header byte other than
    /// [`HEADER`], a `size` that is not the one the layout fixes, an `fCreate` or `fAssociate`
    /// other than 0 or 1, or a `SWITCH_SURFOBJ` `cacheId` with its highest bit set;
    /// [`Error::Unsupported`] for an operation the specification does not define.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Error> {
        let total = order_len(buf)?;
        let size = total - 4;
        let b = &buf[4..total];
        let want = |n: usize| {
            if size == n {
                Ok(())
            } else {
                Err(Error::Invalid("size of a desktop composition order"))
            }
        };
        let order = match buf[1] {
            OP_TOGGLE => {
                want(1)?;
                Self::Toggle(EventType(b[0]))
            }
            OP_LSURFACE => {
                want(0x22)?;
                Self::LogicalSurface(LogicalSurface {
                    create: flag(b[0], "fCreate")?,
                    flags: b[1],
                    h_lsurface: rd_u64(b, 2),
                    width: rd_u32(b, 10),
                    height: rd_u32(b, 14),
                    hwnd: rd_u64(b, 18),
                    luid: rd_u64(b, 26),
                })
            }
            OP_SURFOBJ => {
                want(0x16)?;
                let raw = rd_u32(b, 0);
                Self::Surface(SurfaceObject {
                    cache_id: raw & !CACHE_ID_DESTROY,
                    destroy: raw & CACHE_ID_DESTROY != 0,
                    bpp: b[4],
                    flags: b[5],
                    h_surf: rd_u64(b, 6),
                    cx: rd_u32(b, 14),
                    cy: rd_u32(b, 18),
                })
            }
            OP_ASSOC => {
                want(0x11)?;
                Self::Associate {
                    associate: flag(b[0], "fAssociate")?,
                    h_lsurface: rd_u64(b, 1),
                    h_surf: rd_u64(b, 9),
                }
            }
            OP_COMPREF_PENDING => {
                want(8)?;
                Self::CompositorReferencePending {
                    h_lsurface: rd_u64(b, 0),
                }
            }
            OP_SWITCH_SURFOBJ => {
                want(4)?;
                let cache_id = rd_u32(b, 0);
                if cache_id & CACHE_ID_DESTROY != 0 {
                    return Err(Error::Invalid("cacheId highest bit"));
                }
                Self::SwitchSurface { cache_id }
            }
            OP_FLUSH_COMPOSEONCE => {
                want(0x0C)?;
                Self::FlushComposeOnce {
                    cache_id: rd_u32(b, 0) & !CACHE_ID_DESTROY,
                    h_lsurface: rd_u64(b, 4),
                }
            }
            _ => return Err(Error::Unsupported("desktop composition operation")),
        };
        Ok((order, total))
    }

    /// Encode the order, header byte included.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a `cache_id` that does not fit 31 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let (op, body) = match self {
            Self::Toggle(e) => (OP_TOGGLE, alloc::vec![e.0]),
            Self::LogicalSurface(l) => {
                let mut v = alloc::vec![u8::from(l.create), l.flags];
                v.extend_from_slice(&l.h_lsurface.to_le_bytes());
                v.extend_from_slice(&l.width.to_le_bytes());
                v.extend_from_slice(&l.height.to_le_bytes());
                v.extend_from_slice(&l.hwnd.to_le_bytes());
                v.extend_from_slice(&l.luid.to_le_bytes());
                (OP_LSURFACE, v)
            }
            Self::Surface(s) => {
                if s.cache_id & CACHE_ID_DESTROY != 0 {
                    return Err(Error::Invalid("cacheId is 31 bits"));
                }
                let raw = s.cache_id | if s.destroy { CACHE_ID_DESTROY } else { 0 };
                let mut v = raw.to_le_bytes().to_vec();
                v.push(s.bpp);
                v.push(s.flags);
                v.extend_from_slice(&s.h_surf.to_le_bytes());
                v.extend_from_slice(&s.cx.to_le_bytes());
                v.extend_from_slice(&s.cy.to_le_bytes());
                (OP_SURFOBJ, v)
            }
            Self::Associate {
                associate,
                h_lsurface,
                h_surf,
            } => {
                let mut v = alloc::vec![u8::from(*associate)];
                v.extend_from_slice(&h_lsurface.to_le_bytes());
                v.extend_from_slice(&h_surf.to_le_bytes());
                (OP_ASSOC, v)
            }
            Self::CompositorReferencePending { h_lsurface } => {
                (OP_COMPREF_PENDING, h_lsurface.to_le_bytes().to_vec())
            }
            Self::SwitchSurface { cache_id } => {
                if cache_id & CACHE_ID_DESTROY != 0 {
                    return Err(Error::Invalid("cacheId is 31 bits"));
                }
                (OP_SWITCH_SURFOBJ, cache_id.to_le_bytes().to_vec())
            }
            Self::FlushComposeOnce {
                cache_id,
                h_lsurface,
            } => {
                if cache_id & CACHE_ID_DESTROY != 0 {
                    return Err(Error::Invalid("cacheId is 31 bits"));
                }
                let mut v = cache_id.to_le_bytes().to_vec();
                v.extend_from_slice(&h_lsurface.to_le_bytes());
                (OP_FLUSH_COMPOSEONCE, v)
            }
        };
        let size = u16::try_from(body.len()).map_err(|_| Error::TooLong("order"))?;
        let mut out = alloc::vec![HEADER, op];
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// The drawing mode of the client (3.2.5.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawingMode {
    /// Non-composed: the initial mode.
    NonComposed,
    /// Composed: the compositor draws.
    Composed,
}

/// The desktop mode of a composed client (3.2.5.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopMode {
    /// The desktop being composed is the current one (the mode after `COMPOSITION_ON`; this
    /// initial value is the reading of the `DWM_DESK_LEAVE` text, unverified).
    ComposeDesktop,
    /// The current desktop is a non-composed one.
    NonComposeDesktop,
}

/// Bounds on the tables. The specification states none; all are chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositionLimits {
    /// Most logical surfaces held at once.
    pub max_logical_surfaces: usize,
    /// Most redirection surfaces held at once.
    pub max_surfaces: usize,
    /// Most pixels (`cx` times `cy`) one redirection surface may announce.
    pub max_surface_pixels: u64,
}

impl Default for CompositionLimits {
    fn default() -> Self {
        Self {
            max_logical_surfaces: 4096,
            max_surfaces: 4096,
            max_surface_pixels: 1 << 28,
        }
    }
}

/// What processing an order did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// The drawing mode changed.
    DrawingMode(DrawingMode),
    /// The desktop mode changed.
    DesktopMode(DesktopMode),
    /// A logical surface was created.
    LogicalSurfaceCreated(u64),
    /// A logical surface was destroyed.
    LogicalSurfaceDestroyed(u64),
    /// A logical surface is to be destroyed, but the compositor reference is pending (3.2.5.2.4):
    /// it goes when [`CompositionClient::compositor_opened`] is called.
    LogicalSurfaceDestroyDeferred(u64),
    /// A redirection surface was created (the `cacheId`).
    SurfaceCreated(u32),
    /// A redirection surface was destroyed, with any association and target it had.
    SurfaceDestroyed(u32),
    /// A logical surface and a redirection surface were associated.
    Associated {
        /// `hLSurface`.
        h_lsurface: u64,
        /// `hSurf`.
        h_surf: u64,
    },
    /// An association was removed.
    Disassociated {
        /// `hLSurface`.
        h_lsurface: u64,
        /// `hSurf`.
        h_surf: u64,
    },
    /// The logical surface is retained until the compositor opens a reference.
    CompositorReferencePending(u64),
    /// The compositor opened its reference.
    CompositorReferenceOpened(u64),
    /// Drawing orders now target this redirection surface.
    Target(u32),
    /// A drawing operation on a compose-once surface is complete: the compositor is to be told,
    /// and a composition pass MAY be forced (3.2.5.3.2).
    FlushComposeOnce {
        /// `cacheId`.
        cache_id: u32,
        /// `hLSurface`.
        h_lsurface: u64,
    },
    /// The order was a duplicate, out of order, or named something unknown, and changed nothing.
    Ignored(&'static str),
}

/// A logical surface the client holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogicalSurfaceInfo {
    /// `flags`, `HLSURF_*`, persisted from the create.
    pub flags: u8,
    /// `hwnd`.
    pub hwnd: u64,
    /// Whether a Compositor Reference order is waiting for the compositor.
    pub compositor_reference_pending: bool,
    /// Whether a destroy is waiting for that reference.
    pub destroy_deferred: bool,
}

/// A redirection surface the client holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceInfo {
    /// `hSurf`.
    pub h_surf: u64,
    /// `surfaceBpp`.
    pub bpp: u8,
    /// `cx`.
    pub cx: u32,
    /// `cy`.
    pub cy: u32,
}

/// The client's surface manager proxy: mirrors the server's surfaces and mode.
#[derive(Debug, Clone)]
pub struct CompositionClient {
    limits: CompositionLimits,
    drawing: DrawingMode,
    desktop: DesktopMode,
    logical: BTreeMap<u64, LogicalSurfaceInfo>,
    surfaces: BTreeMap<u32, SurfaceInfo>,
    /// `hLSurface` to `hSurf`.
    assoc: BTreeMap<u64, u64>,
    target: Option<u32>,
}

impl Default for CompositionClient {
    fn default() -> Self {
        Self::new()
    }
}

impl CompositionClient {
    /// A client in the non-composed mode with the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(CompositionLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    #[must_use]
    pub fn with_limits(limits: CompositionLimits) -> Self {
        Self {
            limits,
            drawing: DrawingMode::NonComposed,
            desktop: DesktopMode::ComposeDesktop,
            logical: BTreeMap::new(),
            surfaces: BTreeMap::new(),
            assoc: BTreeMap::new(),
            target: None,
        }
    }

    /// The drawing mode.
    #[must_use]
    pub fn drawing_mode(&self) -> DrawingMode {
        self.drawing
    }

    /// The desktop mode (meaningful while composed).
    #[must_use]
    pub fn desktop_mode(&self) -> DesktopMode {
        self.desktop
    }

    /// A logical surface.
    #[must_use]
    pub fn logical_surface(&self, h_lsurface: u64) -> Option<LogicalSurfaceInfo> {
        self.logical.get(&h_lsurface).copied()
    }

    /// A redirection surface by `cacheId`.
    #[must_use]
    pub fn surface(&self, cache_id: u32) -> Option<SurfaceInfo> {
        self.surfaces.get(&cache_id).copied()
    }

    /// The `hSurf` a logical surface is associated with.
    #[must_use]
    pub fn association(&self, h_lsurface: u64) -> Option<u64> {
        self.assoc.get(&h_lsurface).copied()
    }

    /// The `cacheId` drawing orders currently target.
    #[must_use]
    pub fn target(&self) -> Option<u32> {
        self.target
    }

    /// How many logical surfaces are held.
    #[must_use]
    pub fn logical_surface_count(&self) -> usize {
        self.logical.len()
    }

    /// How many redirection surfaces are held.
    #[must_use]
    pub fn surface_count(&self) -> usize {
        self.surfaces.len()
    }

    /// Decode and process the order at the start of `buf`; returns the effect and the octets
    /// used.
    ///
    /// # Errors
    /// As [`Order::decode`] and [`Self::process`].
    pub fn process_bytes(&mut self, buf: &[u8]) -> Result<(Effect, usize), Error> {
        let (order, used) = Order::decode(buf)?;
        Ok((self.process(&order)?, used))
    }

    /// Process one order.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a table bound or the surface size bound is exceeded;
    /// [`Error::Invalid`] for a `surfaceBpp` outside 1 to 32.
    pub fn process(&mut self, order: &Order) -> Result<Effect, Error> {
        match *order {
            Order::Toggle(e) => Ok(self.toggle(e)),
            Order::LogicalSurface(l) => self.logical_surface_order(&l),
            Order::Surface(s) => self.surface_order(&s),
            Order::Associate {
                associate,
                h_lsurface,
                h_surf,
            } => Ok(self.associate(associate, h_lsurface, h_surf)),
            Order::CompositorReferencePending { h_lsurface } => {
                Ok(match self.logical.get_mut(&h_lsurface) {
                    Some(l) => {
                        l.compositor_reference_pending = true;
                        Effect::CompositorReferencePending(h_lsurface)
                    }
                    None => Effect::Ignored("compositor reference for an unknown logical surface"),
                })
            }
            Order::SwitchSurface { cache_id } => {
                if self.surfaces.contains_key(&cache_id) {
                    self.target = Some(cache_id);
                    Ok(Effect::Target(cache_id))
                } else {
                    // Later drawing must not land on the previous surface.
                    self.target = None;
                    Ok(Effect::Ignored("switch to an unknown redirection surface"))
                }
            }
            Order::FlushComposeOnce {
                cache_id,
                h_lsurface,
            } => Ok(match self.logical.get(&h_lsurface) {
                Some(l) if l.flags & HLSURF_COMPOSEONCE != 0 => Effect::FlushComposeOnce {
                    cache_id,
                    h_lsurface,
                },
                Some(_) => Effect::Ignored("flush for a surface that is not compose-once"),
                None => Effect::Ignored("flush for an unknown logical surface"),
            }),
        }
    }

    fn toggle(&mut self, e: EventType) -> Effect {
        match e {
            EventType::COMPOSITION_ON => {
                if self.drawing == DrawingMode::Composed {
                    return Effect::Ignored("duplicate COMPOSITION_ON");
                }
                self.drawing = DrawingMode::Composed;
                self.desktop = DesktopMode::ComposeDesktop;
                Effect::DrawingMode(DrawingMode::Composed)
            }
            EventType::COMPOSITION_OFF => {
                if self.drawing == DrawingMode::NonComposed {
                    return Effect::Ignored("duplicate COMPOSITION_OFF");
                }
                self.drawing = DrawingMode::NonComposed;
                self.desktop = DesktopMode::ComposeDesktop;
                Effect::DrawingMode(DrawingMode::NonComposed)
            }
            EventType::DWM_DESK_ENTER | EventType::DWM_DESK_LEAVE => {
                let to = if e == EventType::DWM_DESK_ENTER {
                    DesktopMode::ComposeDesktop
                } else {
                    DesktopMode::NonComposeDesktop
                };
                if self.drawing != DrawingMode::Composed {
                    return Effect::Ignored("desktop switch while not composed");
                }
                if self.desktop == to {
                    return Effect::Ignored("duplicate desktop switch");
                }
                self.desktop = to;
                Effect::DesktopMode(to)
            }
            EventType::RESERVED_00 | EventType::RESERVED_01 => {
                Effect::Ignored("reserved eventType")
            }
            _ => Effect::Ignored("unknown eventType"),
        }
    }

    fn logical_surface_order(&mut self, l: &LogicalSurface) -> Result<Effect, Error> {
        if l.create {
            if self.logical.contains_key(&l.h_lsurface) {
                return Ok(Effect::Ignored("duplicate logical surface"));
            }
            if self.logical.len() >= self.limits.max_logical_surfaces {
                return Err(Error::TooLong("logical surfaces"));
            }
            self.logical.insert(
                l.h_lsurface,
                LogicalSurfaceInfo {
                    flags: l.flags,
                    hwnd: l.hwnd,
                    compositor_reference_pending: false,
                    destroy_deferred: false,
                },
            );
            return Ok(Effect::LogicalSurfaceCreated(l.h_lsurface));
        }
        match self.logical.get_mut(&l.h_lsurface) {
            None => Ok(Effect::Ignored("destroy of an unknown logical surface")),
            Some(info) if info.compositor_reference_pending => {
                info.destroy_deferred = true;
                Ok(Effect::LogicalSurfaceDestroyDeferred(l.h_lsurface))
            }
            Some(_) => {
                self.remove_logical(l.h_lsurface);
                Ok(Effect::LogicalSurfaceDestroyed(l.h_lsurface))
            }
        }
    }

    fn remove_logical(&mut self, h_lsurface: u64) {
        self.logical.remove(&h_lsurface);
        self.assoc.remove(&h_lsurface);
    }

    /// The compositor opened its reference to a logical surface (3.2.5.2.4): the surface is no
    /// longer held back, and a destroy that was waiting for it is carried out. `None` when no
    /// reference was pending.
    pub fn compositor_opened(&mut self, h_lsurface: u64) -> Option<Effect> {
        let info = self.logical.get_mut(&h_lsurface)?;
        if !info.compositor_reference_pending {
            return None;
        }
        info.compositor_reference_pending = false;
        if info.destroy_deferred {
            self.remove_logical(h_lsurface);
            Some(Effect::LogicalSurfaceDestroyed(h_lsurface))
        } else {
            Some(Effect::CompositorReferenceOpened(h_lsurface))
        }
    }

    fn surface_order(&mut self, s: &SurfaceObject) -> Result<Effect, Error> {
        if s.destroy {
            let Some(info) = self.surfaces.remove(&s.cache_id) else {
                return Ok(Effect::Ignored("destroy of an unknown redirection surface"));
            };
            self.assoc.retain(|_, h| *h != info.h_surf);
            if self.target == Some(s.cache_id) {
                self.target = None;
            }
            return Ok(Effect::SurfaceDestroyed(s.cache_id));
        }
        if self.surfaces.contains_key(&s.cache_id) {
            return Ok(Effect::Ignored("duplicate redirection surface"));
        }
        if self.surfaces.values().any(|i| i.h_surf == s.h_surf) {
            return Ok(Effect::Ignored("duplicate hSurf"));
        }
        if self.surfaces.len() >= self.limits.max_surfaces {
            return Err(Error::TooLong("redirection surfaces"));
        }
        if s.bpp == 0 || s.bpp > 32 {
            return Err(Error::Invalid("surfaceBpp"));
        }
        if u64::from(s.cx) * u64::from(s.cy) > self.limits.max_surface_pixels {
            return Err(Error::TooLong("redirection surface size"));
        }
        self.surfaces.insert(
            s.cache_id,
            SurfaceInfo {
                h_surf: s.h_surf,
                bpp: s.bpp,
                cx: s.cx,
                cy: s.cy,
            },
        );
        Ok(Effect::SurfaceCreated(s.cache_id))
    }

    fn associate(&mut self, associate: bool, h_lsurface: u64, h_surf: u64) -> Effect {
        if !associate {
            return if self.assoc.get(&h_lsurface) == Some(&h_surf) {
                self.assoc.remove(&h_lsurface);
                Effect::Disassociated { h_lsurface, h_surf }
            } else {
                Effect::Ignored("disassociation that does not exist")
            };
        }
        if !self.logical.contains_key(&h_lsurface)
            || !self.surfaces.values().any(|i| i.h_surf == h_surf)
        {
            return Effect::Ignored("association of an unknown surface");
        }
        // 3.2.5.2.3: the association SHOULD be unique at any time, so a new one replaces any
        // other that names either end.
        self.assoc.retain(|l, h| *l != h_lsurface && *h != h_surf);
        self.assoc.insert(h_lsurface, h_surf);
        Effect::Associated { h_lsurface, h_surf }
    }
}
