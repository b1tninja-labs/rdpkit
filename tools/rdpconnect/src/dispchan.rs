//! The client end of the Display Control channel (MS-RDPEDISP) as the tools drive it: what the channel has seen, and
//! the one-monitor layout a resize sends. `tools/rdpweb` compiles this file into its module too, so it has no I/O.

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::disp::{self, DispPdu, MONITOR_PRIMARY, Monitor, MonitorLayoutPdu};
use rdpkit::dvc_manager::DvcHandler;

/// What the Display Control channel has seen, shared between the handler the channel manager owns and the script.
#[derive(Debug, Default)]
pub struct DispState {
    /// The dynamic channel id while the channel is open.
    pub channel: Option<u32>,
    /// The server's capabilities PDU.
    pub caps: Option<disp::CapsPdu>,
    /// Messages waiting to be sent on the channel.
    pub outgoing: Vec<Vec<u8>>,
    /// Messages received.
    pub received: u32,
    /// Times the channel was opened.
    pub opened: u32,
}

/// The shared handle.
pub type DispShared = Rc<RefCell<DispState>>;

/// The Display Control endpoint of the dynamic channel manager.
pub struct DispHandler(pub DispShared);

impl DvcHandler for DispHandler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let mut s = self.0.borrow_mut();
        s.channel = Some(channel_id);
        // The server sends its capabilities again on a new channel (MS-RDPEDISP 1.3).
        s.caps = None;
        s.opened += 1;
        true
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let mut s = self.0.borrow_mut();
        s.received += 1;
        if let Ok(DispPdu::Caps(c)) = DispPdu::decode(data) {
            s.caps = Some(c);
        }
        Vec::new()
    }

    fn closed(&mut self, _channel_id: u32) {
        self.0.borrow_mut().channel = None;
    }
}

/// The Display Control Monitor Layout PDU for one primary monitor of `w` by `h` at 0,0 with scale factors 100/100,
/// checked against the server's `caps` when they are known.
///
/// # Errors
/// The text a script step logs: the layout refused locally against the server limits, or not encodable (a width or
/// height outside 200..=8192, an odd width).
pub fn monitor_layout_bytes(
    caps: Option<&disp::CapsPdu>,
    w: u32,
    h: u32,
) -> Result<Vec<u8>, String> {
    let layout = MonitorLayoutPdu {
        monitors: vec![Monitor {
            flags: MONITOR_PRIMARY,
            left: 0,
            top: 0,
            width: w,
            height: h,
            physical_width: 0,
            physical_height: 0,
            orientation: 0,
            desktop_scale_factor: 100,
            device_scale_factor: 100,
        }],
    };
    if let Some(c) = caps {
        if let Err(e) = c.check_layout(&layout) {
            return Err(format!("refused locally against the server limits: {e}"));
        }
    }
    DispPdu::MonitorLayout(layout)
        .encode()
        .map_err(|e| format!("not encodable: {e}"))
}
