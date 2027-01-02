//! The Display Control server end (MS-RDPEDISP), a lab aid for testing a client's resize.
//!
//! [`DispServer`] is a `DvcServerHandler` that `rdpkit::dvc_server::DvcServerManager` hosts on `drdynvc` next to the
//! graphics pipeline. When the channel opens it sends the capabilities PDU (2.2.2.1, server to client; the client
//! stores it, 3.2.5.1); each Monitor Layout it receives is decoded by the library (which refuses an odd or out-of-range
//! size and a monitor that is primary but not at the origin), checked against the capabilities it sent
//! ([`CapsPdu::check_layout`]) and the geometry rules ([`rdpkit::disp::MonitorLayoutPdu::check_geometry`]), and, if all of that
//! holds, left for the connection handler to apply (`conn.rs`: a Deactivate All and a Demand Active whose Bitmap
//! capability set carries the new size).
//!
//! The picture rendered here is a pattern, so the handler holds no pixels; it holds counts and one pending size and
//! logs sizes only.

use std::any::Any;

use rdpkit::disp::{CapsPdu, DispPdu};
use rdpkit::dvc_server::DvcServerHandler;

/// `MaxNumMonitors` offered: one.
pub const MAX_MONITORS: u32 = 1;
/// `MaxMonitorAreaFactorA` and `MaxMonitorAreaFactorB` offered: the largest picture [`crate::display::Painter`] draws.
pub const AREA_FACTOR: u32 = 4096;

/// The Display Control endpoint.
#[derive(Debug)]
pub struct DispServer {
    caps: CapsPdu,
    channel: Option<u32>,
    pending: Option<(u32, u32)>,
    accepted: u32,
    rejected: u32,
    lines: Vec<String>,
}

impl Default for DispServer {
    fn default() -> Self {
        Self::new(CapsPdu {
            max_num_monitors: MAX_MONITORS,
            max_monitor_area_factor_a: AREA_FACTOR,
            max_monitor_area_factor_b: AREA_FACTOR,
        })
    }
}

impl DispServer {
    /// An endpoint that offers `caps`.
    #[must_use]
    pub fn new(caps: CapsPdu) -> Self {
        Self {
            caps,
            channel: None,
            pending: None,
            accepted: 0,
            rejected: 0,
            lines: Vec::new(),
        }
    }

    /// Layouts that passed every check.
    #[must_use]
    pub fn accepted(&self) -> u32 {
        self.accepted
    }

    /// Messages refused: a layout that failed a check, or a PDU that did not decode or was not a layout.
    #[must_use]
    pub fn rejected(&self) -> u32 {
        self.rejected
    }

    /// The size of the last accepted layout, once; the caller applies it.
    pub fn take_pending(&mut self) -> Option<(u32, u32)> {
        self.pending.take()
    }

    /// Log lines since the last call (sizes and counts only).
    pub fn drain_lines(&mut self) -> Vec<String> {
        std::mem::take(&mut self.lines)
    }

    /// Whether the channel is open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.channel.is_some()
    }

    fn receive(&mut self, data: &[u8]) {
        let layout = match DispPdu::decode(data) {
            Ok(DispPdu::MonitorLayout(l)) => l,
            Ok(DispPdu::Caps(_)) => {
                self.rejected += 1;
                self.lines
                    .push("display control: a capabilities PDU from the client is refused".into());
                return;
            }
            Err(e) => {
                self.rejected += 1;
                self.lines
                    .push(format!("display control: layout not decodable: {e}"));
                return;
            }
        };
        if let Err(e) = self
            .caps
            .check_layout(&layout)
            .and_then(|()| layout.check_geometry())
        {
            self.rejected += 1;
            self.lines
                .push(format!("display control: layout refused: {e}"));
            return;
        }
        let Some(m) = layout.monitors.iter().find(|m| m.is_primary()) else {
            self.rejected += 1;
            self.lines
                .push("display control: layout refused: no primary monitor".into());
            return;
        };
        self.accepted += 1;
        self.pending = Some((m.width, m.height));
        self.lines.push(format!(
            "display control: layout {}x{} accepted",
            m.width, m.height
        ));
    }
}

impl DvcServerHandler for DispServer {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        self.channel = Some(channel_id);
        self.lines.push(format!(
            "display control: channel open, {} monitor(s), area {}",
            self.caps.max_num_monitors,
            self.caps.max_area()
        ));
        DispPdu::Caps(self.caps).encode().into_iter().collect()
    }

    fn rejected(&mut self, _channel_id: u32, _status: Option<i32>) {
        self.channel = None;
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.receive(data);
        Vec::new()
    }

    fn close(&mut self, _channel_id: u32) {
        self.channel = None;
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use rdpkit::disp::{MONITOR_PRIMARY, Monitor, MonitorLayoutPdu};

    use super::*;

    fn layout(w: u32, h: u32) -> Vec<u8> {
        DispPdu::MonitorLayout(MonitorLayoutPdu {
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
        })
        .encode()
        .unwrap()
    }

    #[test]
    fn opening_sends_the_capabilities_and_a_valid_layout_becomes_pending() {
        let mut d = DispServer::default();
        let sent = d.open(7);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            DispPdu::decode(&sent[0]).unwrap(),
            DispPdu::Caps(CapsPdu {
                max_num_monitors: MAX_MONITORS,
                max_monitor_area_factor_a: AREA_FACTOR,
                max_monitor_area_factor_b: AREA_FACTOR,
            })
        );
        assert!(d.is_open());
        assert!(d.message(7, &layout(1280, 720)).is_empty());
        assert_eq!((d.accepted(), d.rejected()), (1, 0));
        assert_eq!(d.take_pending(), Some((1280, 720)));
        assert_eq!(d.take_pending(), None);
    }

    #[test]
    fn a_layout_over_the_advertised_area_is_refused_and_not_applied() {
        let mut d = DispServer::new(CapsPdu {
            max_num_monitors: 1,
            max_monitor_area_factor_a: 1024,
            max_monitor_area_factor_b: 768,
        });
        let _ = d.open(1);
        let _ = d.message(1, &layout(1280, 800));
        assert_eq!((d.accepted(), d.rejected()), (0, 1));
        assert_eq!(d.take_pending(), None);
        let lines = d.drain_lines().join("\n");
        assert!(lines.contains("refused"), "{lines}");
        // The limit itself is allowed.
        let _ = d.message(1, &layout(1024, 768));
        assert_eq!((d.accepted(), d.rejected()), (1, 1));
        assert_eq!(d.take_pending(), Some((1024, 768)));
    }

    #[test]
    fn two_monitors_and_garbage_are_refused() {
        let mut d = DispServer::default();
        let _ = d.open(1);
        let mut two = MonitorLayoutPdu { monitors: vec![] };
        for left in [0, 800] {
            two.monitors.push(Monitor {
                flags: if left == 0 { MONITOR_PRIMARY } else { 0 },
                left,
                top: 0,
                width: 800,
                height: 600,
                physical_width: 0,
                physical_height: 0,
                orientation: 0,
                desktop_scale_factor: 100,
                device_scale_factor: 100,
            });
        }
        let _ = d.message(1, &DispPdu::MonitorLayout(two).encode().unwrap());
        let _ = d.message(1, &[1, 2, 3]);
        assert_eq!((d.accepted(), d.rejected()), (0, 2));
        assert_eq!(d.take_pending(), None);
    }
}
