//! Geometry tracking, server side (MS-RDPEGT 3): the sender of the `MAPPED_GEOMETRY_PACKET`, as a
//! [`DvcServerHandler`] over [`crate::dvc_server::DvcServerManager`], with a model of the mappings it has told
//! the client about. It is the counterpart of [`crate::rdpegt::GeometryClient`], for lab servers and test
//! peers.
//!
//! The PDU is that of [`crate::rdpegt`]. The protocol has no handshake and the client sends nothing (3.2.5 and
//! 3.3.5 say "None"): the server sends self-contained messages (3.1.6). [`GeometryServer`] offers the three
//! operations of 3.1.1 to 3.1.3:
//!
//! * [`GeometryServer::update_window`] creates or updates the mapping of a window (3.1.1): the tracked
//!   rectangle is the window, the top-level rectangle its top-level parent, `TopLevelId` the window handle;
//! * [`GeometryServer::update_region`] does the same for an arbitrary region (3.1.2): `TopLevelId` is zero, the
//!   tracked rectangle is the width and height of the region and the top-level rectangle gives the position;
//! * [`GeometryServer::clear`] deletes the mapping (3.1.3) and the server then sends no more updates for it.
//!
//! The visible rectangles are relative to the tracked rectangle and `rcBound` is the tracked rectangle's extent
//! from the origin (the 4.1.1 example). They must be non-empty, inside the tracked rectangle and not overlap
//! each other (1.5: the visible regions are assumed not to overlap), and a region the client would ignore
//! (2.2.1.1: no rectangle, or none inside `rcBound`) is refused instead of sent. Every refusal changes nothing.
//! Mapping ids are the caller's (the server MUST keep them unique across active mappings, 2.2.1.1; an id in use
//! is an update); [`GeometryServer::new_mapping_id`] gives an unused one.
//!
//! Create the channel under [`crate::rdpegt::CHANNEL_NAME`] with [`GeometryServer::handler`]; the updates queue
//! messages that [`crate::dvc_server::DvcServerManager::poll`] collects. When the channel closes the client
//! drops every mapping, and so does the model. Cross-mapping overlap and the relation of the tracked rectangle
//! to the visible region on screen (Figures 1 and 2) are not modelled: see `docs/notes/rdpegt-server.md`.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::any::Any;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_server::DvcServerHandler;
use crate::rdpegt::{GeometryUpdate, MAX_RECTS, Pdu, Rect, Region};

/// Bounds for a [`GeometryServer`]; the specification states none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeometryServerLimits {
    /// Most mappings tracked at once; a new id beyond it is refused, a known id is still updated.
    pub max_mappings: usize,
    /// Most visible rectangles in one region (at most [`MAX_RECTS`]).
    pub max_rects: usize,
    /// Most messages queued for the manager.
    pub max_outgoing: usize,
    /// Most events held; the oldest is dropped beyond it.
    pub max_events: usize,
}

impl Default for GeometryServerLimits {
    fn default() -> Self {
        Self {
            max_mappings: 1024,
            max_rects: MAX_RECTS,
            max_outgoing: 256,
            max_events: 256,
        }
    }
}

/// A mapping the server has told the client about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// `TopLevelId`: the window handle in window tracking mode, zero for an arbitrary region.
    pub top_level_id: u64,
    /// The tracked rectangle, relative to the top-level rectangle.
    pub tracked: Rect,
    /// The top-level rectangle in virtual desktop coordinates.
    pub top_level: Rect,
    /// The visible rectangles, relative to the tracked rectangle.
    pub visible: Vec<Rect>,
}

/// Something the driver did or saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// An update created a mapping.
    Created(u64),
    /// An update replaced the geometry of a known mapping.
    Updated(u64),
    /// A clear deleted a mapping.
    Cleared(u64),
    /// The channel closed and every mapping was dropped (the count is the number dropped).
    Dropped(usize),
    /// The client sent a message; the protocol has none from the client (3.2.5), so it was ignored.
    ClientMessageIgnored,
}

struct Core {
    limits: GeometryServerLimits,
    maps: BTreeMap<u64, Mapping>,
    out: VecDeque<Vec<u8>>,
    channel: Option<u32>,
    events: VecDeque<Event>,
}

impl Core {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }
}

fn extent(r: &Rect) -> Option<(i32, i32)> {
    let w = r.right.checked_sub(r.left)?;
    let h = r.bottom.checked_sub(r.top)?;
    (w > 0 && h > 0).then_some((w, h))
}

struct Handler {
    inner: Rc<RefCell<Core>>,
}

impl DvcServerHandler for Handler {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            c.channel = Some(channel_id);
        }
        Vec::new()
    }

    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            c.event(Event::ClientMessageIgnored);
        }
        Vec::new()
    }

    fn close(&mut self, _channel_id: u32) {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            c.channel = None;
            c.out.clear();
            let n = c.maps.len();
            if n > 0 {
                c.maps.clear();
                c.event(Event::Dropped(n));
            }
        }
    }

    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut c| c.out.drain(..).collect())
            .unwrap_or_default()
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

/// The geometry tracking server: the handler for the channel and the tracked-window model.
///
/// Clones share one model.
#[derive(Clone)]
pub struct GeometryServer {
    inner: Rc<RefCell<Core>>,
}

impl core::fmt::Debug for GeometryServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GeometryServer")
            .field("mappings", &self.mapping_count())
            .finish_non_exhaustive()
    }
}

impl Default for GeometryServer {
    fn default() -> Self {
        Self::new()
    }
}

impl GeometryServer {
    /// A server with the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(GeometryServerLimits::default())
    }

    /// A server with explicit limits.
    #[must_use]
    pub fn with_limits(limits: GeometryServerLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Core {
                limits,
                maps: BTreeMap::new(),
                out: VecDeque::new(),
                channel: None,
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler for [`crate::dvc_server::DvcServerManager::create_channel`], under
    /// [`crate::rdpegt::CHANNEL_NAME`]. The server sends nothing when the channel opens.
    #[must_use]
    pub fn handler(&self) -> Box<dyn DvcServerHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
        })
    }

    /// The lowest unused mapping id, from one (2.2.1.1: ids are unique across active mappings).
    #[must_use]
    pub fn new_mapping_id(&self) -> u64 {
        let Ok(c) = self.inner.try_borrow() else {
            return 0;
        };
        let mut id = 1u64;
        while c.maps.contains_key(&id) {
            id += 1;
        }
        id
    }

    /// Create or update the mapping of a window (3.1.1). `tracked` is relative to `top_level`, which is in
    /// virtual desktop coordinates; `visible` is relative to `tracked`.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a channel that is not open, an empty or overflowing tracked or top-level rectangle, a
    /// visible rectangle that is empty, outside the tracked rectangle or overlapping another, a region the client
    /// would ignore (none visible) or a busy driver; [`Error::TooLong`] beyond the rectangle, mapping or queue
    /// bounds.
    pub fn update_window(
        &self,
        mapping_id: u64,
        top_level_id: u64,
        tracked: Rect,
        top_level: Rect,
        visible: Vec<Rect>,
    ) -> Result<(), Error> {
        if top_level_id == 0 {
            return Err(Error::Invalid("window tracking needs a window handle"));
        }
        self.send(mapping_id, top_level_id, tracked, top_level, visible)
    }

    /// Create or update the mapping of an arbitrary region (3.1.2): `TopLevelId` is zero, the tracked
    /// rectangle is `width` by `height` from the origin and `top_level` gives the position.
    ///
    /// # Errors
    /// As [`Self::update_window`] (a zero handle is not an error here), and [`Error::Invalid`] for a width or
    /// height that is not positive.
    pub fn update_region(
        &self,
        mapping_id: u64,
        width: i32,
        height: i32,
        top_level: Rect,
        visible: Vec<Rect>,
    ) -> Result<(), Error> {
        let tracked = Rect {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        };
        self.send(mapping_id, 0, tracked, top_level, visible)
    }

    /// Delete a mapping (3.1.3): the server will send no more updates for it.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an id that is not tracked (a clear for an unknown id would only be ignored by the
    /// client, 3.1.3), a channel that is not open or a busy driver; [`Error::TooLong`] when the queue is full.
    pub fn clear(&self, mapping_id: u64) -> Result<(), Error> {
        let mut c = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        if c.channel.is_none() {
            return Err(Error::Invalid("geometry channel not open"));
        }
        if !c.maps.contains_key(&mapping_id) {
            return Err(Error::Invalid("unknown mapping id"));
        }
        if c.out.len() >= c.limits.max_outgoing {
            return Err(Error::TooLong("outgoing queue"));
        }
        let bytes = Pdu::Clear { mapping_id }.encode()?;
        c.maps.remove(&mapping_id);
        c.out.push_back(bytes);
        c.event(Event::Cleared(mapping_id));
        Ok(())
    }

    /// Check and queue one update.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a channel that is not open, an empty tracked or top-level rectangle, a visible
    /// rectangle that is empty, lies outside the tracked rectangle or overlaps another, a region the client
    /// would ignore (none visible), or a busy driver; [`Error::TooLong`] beyond the rectangle, mapping or queue
    /// bounds.
    fn send(
        &self,
        mapping_id: u64,
        top_level_id: u64,
        tracked: Rect,
        top_level: Rect,
        visible: Vec<Rect>,
    ) -> Result<(), Error> {
        let mut c = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        if c.channel.is_none() {
            return Err(Error::Invalid("geometry channel not open"));
        }
        let (w, h) = extent(&tracked).ok_or(Error::Invalid("tracked rectangle"))?;
        extent(&top_level).ok_or(Error::Invalid("top-level rectangle"))?;
        if visible.len() > c.limits.max_rects.min(MAX_RECTS) {
            return Err(Error::TooLong("visible rectangles"));
        }
        let origin_box = Rect {
            left: 0,
            top: 0,
            right: w,
            bottom: h,
        };
        for (i, r) in visible.iter().enumerate() {
            extent(r).ok_or(Error::Invalid("empty visible rectangle"))?;
            if r.left < 0 || r.top < 0 || r.right > w || r.bottom > h {
                return Err(Error::Invalid("visible rectangle outside the tracked one"));
            }
            if visible[..i].iter().any(|o| o.intersects(r)) {
                return Err(Error::Invalid("overlapping visible rectangles"));
            }
        }
        let region = Region {
            bound: origin_box,
            rects: visible.clone(),
        };
        if region.is_ignorable() {
            return Err(Error::Invalid("a region the client would ignore"));
        }
        let known = c.maps.contains_key(&mapping_id);
        if !known && c.maps.len() >= c.limits.max_mappings {
            return Err(Error::TooLong("mappings"));
        }
        if c.out.len() >= c.limits.max_outgoing {
            return Err(Error::TooLong("outgoing queue"));
        }
        let bytes = Pdu::Update(GeometryUpdate {
            mapping_id,
            top_level_id,
            tracked,
            top_level,
            region,
        })
        .encode()?;
        c.maps.insert(
            mapping_id,
            Mapping {
                top_level_id,
                tracked,
                top_level,
                visible,
            },
        );
        c.out.push_back(bytes);
        c.event(if known {
            Event::Updated(mapping_id)
        } else {
            Event::Created(mapping_id)
        });
        Ok(())
    }

    /// A mapping the server tracks.
    #[must_use]
    pub fn mapping(&self, mapping_id: u64) -> Option<Mapping> {
        self.inner.try_borrow().ok()?.maps.get(&mapping_id).cloned()
    }

    /// The ids of every mapping tracked, ascending.
    #[must_use]
    pub fn mapping_ids(&self) -> Vec<u64> {
        self.inner
            .try_borrow()
            .map(|c| c.maps.keys().copied().collect())
            .unwrap_or_default()
    }

    /// How many mappings are tracked.
    #[must_use]
    pub fn mapping_count(&self) -> usize {
        self.inner.try_borrow().map_or(0, |c| c.maps.len())
    }

    /// The id of the open channel.
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.channel
    }

    /// Drain the event queue.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut c| c.events.drain(..).collect())
            .unwrap_or_default()
    }
}
