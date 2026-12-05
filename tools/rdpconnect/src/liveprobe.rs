//! Live probes for three dynamic channels the Windows Server 2025 lab guest opens on its own (`docs/notes/live-dvc.md`):
//! geometry tracking (`--geometry`), video optimized remoting (`--video`, control and data channel) and echo
//! (`--echo`). Each attaches the library's client driver to the `drdynvc` manager and only counts: the report holds
//! lengths, counts, window handles and rectangles, never a video sample or an echoed octet.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use rdpkit::channel_host::DvcChannel;
use rdpkit::dvc_manager::DvcManager;
use rdpkit::rdpeeco::{self, EchoClient};
use rdpkit::rdpegt::{self, GeometryClient};
use rdpkit::rdpevor::{self, PresentationRequest, VideoClient, VideoSample, VideoSink};

/// Which probes to host. The default hosts none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiveOptions {
    /// Host `Microsoft::Windows::RDS::Geometry::v08.01`.
    pub geometry: bool,
    /// Host both `Microsoft::Windows::RDS::Video::*::v08.01` channels.
    pub video: bool,
    /// Host `ECHO`.
    pub echo: bool,
}

impl LiveOptions {
    /// Whether any probe is asked for.
    #[must_use]
    pub fn any(&self) -> bool {
        self.geometry || self.video || self.echo
    }
}

/// What the probes saw. Counts, ids and lengths only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveReport {
    /// Geometry events by kind (`created`, `updated`, `cleared`, ...).
    pub geometry_events: BTreeMap<String, u32>,
    /// The mappings held at the end: one line each (ids and rectangles; window handles are not secret).
    pub geometry_mappings: Vec<String>,
    /// Whether the geometry channel was ever opened.
    pub geometry_opened: bool,
    /// Video events by kind.
    pub video_events: BTreeMap<String, u32>,
    /// One line per presentation started (ids and sizes; no octet of the extra data).
    pub video_presentations: Vec<String>,
    /// Samples delivered and their octets.
    pub video_samples: (u32, u64),
    /// Echo requests answered and their octets.
    pub echoed: (u64, u64),
    /// Echo request lengths, in arrival order (at most 32).
    pub echo_lengths: Vec<usize>,
}

/// The summary lines for a report: nothing when no probe saw anything.
#[must_use]
pub fn lines(r: &LiveReport) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    if r.geometry_opened || !r.geometry_events.is_empty() {
        let _ = writeln!(s, "geometry: opened {}", r.geometry_opened);
        for (k, n) in &r.geometry_events {
            let _ = writeln!(s, "geometry_event: {k} x{n}");
        }
        for m in &r.geometry_mappings {
            let _ = writeln!(s, "geometry_mapping: {m}");
        }
    }
    if !r.video_events.is_empty() || !r.video_presentations.is_empty() || r.video_samples.0 > 0 {
        let _ = writeln!(
            s,
            "video: presentations {} samples {} octets {}",
            r.video_presentations.len(),
            r.video_samples.0,
            r.video_samples.1
        );
        for (k, n) in &r.video_events {
            let _ = writeln!(s, "video_event: {k} x{n}");
        }
        for p in &r.video_presentations {
            let _ = writeln!(s, "video_presentation: {p}");
        }
    }
    if r.echoed.0 > 0 {
        let _ = writeln!(s, "echo: requests {} octets {}", r.echoed.0, r.echoed.1);
        let _ = writeln!(s, "echo_lengths: {:?}", r.echo_lengths);
    }
    s
}

#[derive(Default)]
struct SinkLog {
    started: Vec<String>,
    samples: u32,
    octets: u64,
}

struct CountingSink(Rc<RefCell<SinkLog>>);

impl VideoSink for CountingSink {
    fn start(&mut self, r: &PresentationRequest) -> bool {
        self.0.borrow_mut().started.push(format!(
            "presentation {} source {}x{} scaled {}x{} mapping {:#x} extra {} subtype_h264 {}",
            r.presentation_id,
            r.source_width,
            r.source_height,
            r.scaled_width,
            r.scaled_height,
            r.geometry_mapping_id,
            r.extra_data.len(),
            r.video_subtype_id == rdpevor::MF_VIDEO_FORMAT_H264
        ));
        true
    }

    fn sample(&mut self, s: &VideoSample) {
        let mut l = self.0.borrow_mut();
        l.samples += 1;
        l.octets += s.data.len() as u64;
    }

    fn stop(&mut self, _presentation_id: u8) {}
}

/// The three drivers and what they have reported so far.
pub struct LiveDvc {
    geometry: Option<GeometryClient>,
    video: Option<VideoClient>,
    sink: Rc<RefCell<SinkLog>>,
    echo: Option<EchoClient>,
    /// The running report.
    pub report: LiveReport,
}

impl LiveDvc {
    /// Builds the drivers `opts` asks for.
    #[must_use]
    pub fn new(opts: &LiveOptions) -> Self {
        let sink = Rc::new(RefCell::new(SinkLog::default()));
        Self {
            geometry: opts.geometry.then(GeometryClient::new),
            video: opts
                .video
                .then(|| VideoClient::new(Box::new(CountingSink(Rc::clone(&sink))))),
            sink,
            echo: opts.echo.then(EchoClient::new),
            report: LiveReport::default(),
        }
    }

    /// Registers each driver's handlers under its channel names.
    ///
    /// # Errors
    /// What the manager refuses with.
    pub fn register(&self, manager: &mut DvcManager) -> Result<(), String> {
        let e = |e: rdpkit::Error| format!("dynamic channel registration: {e}");
        if let Some(g) = &self.geometry {
            manager
                .register(rdpegt::CHANNEL_NAME, g.handler())
                .map_err(e)?;
        }
        if let Some(v) = &self.video {
            manager
                .register(rdpevor::CONTROL_CHANNEL_NAME, v.control_handler())
                .map_err(e)?;
            manager
                .register(rdpevor::DATA_CHANNEL_NAME, v.data_handler())
                .map_err(e)?;
        }
        if let Some(c) = &self.echo {
            manager
                .register(rdpeeco::CHANNEL_NAME, c.handler())
                .map_err(e)?;
        }
        Ok(())
    }

    /// Reads the drivers' events into the report and queues what the video driver wants to send.
    pub fn service(&mut self, dvc: &mut DvcChannel) -> Vec<String> {
        let mut errors = Vec::new();
        if let Some(g) = &self.geometry {
            if g.channel_id().is_some() {
                self.report.geometry_opened = true;
            }
            for ev in g.take_events() {
                self.report.geometry_opened = true;
                let key = match ev {
                    rdpegt::Event::Created(_) => "created".to_string(),
                    rdpegt::Event::Updated(_) => "updated".to_string(),
                    rdpegt::Event::Cleared(_) => "cleared".to_string(),
                    rdpegt::Event::ClearIgnored(_) => "clear_ignored".to_string(),
                    rdpegt::Event::Dropped(n) => format!("dropped {n}"),
                    rdpegt::Event::Rejected(why) => format!("rejected: {why}"),
                };
                *self.report.geometry_events.entry(key).or_insert(0) += 1;
            }
            self.report.geometry_mappings = g
                .mapping_ids()
                .into_iter()
                .filter_map(|id| g.mapping(id))
                .take(64)
                .map(|m| {
                    format!(
                        "mapping {:#x} top_level_id {:#x} tracked {},{},{},{} top_level {},{},{},{} rects {}",
                        m.mapping_id,
                        m.top_level_id,
                        m.tracked.left,
                        m.tracked.top,
                        m.tracked.right,
                        m.tracked.bottom,
                        m.top_level.left,
                        m.top_level.top,
                        m.top_level.right,
                        m.top_level.bottom,
                        m.region.rects.len()
                    )
                })
                .collect();
        }
        if let Some(v) = &self.video {
            for ev in v.take_events() {
                let key = format!("{ev:?}");
                *self.report.video_events.entry(key).or_insert(0) += 1;
            }
            if let Some(id) = v.control_channel_id() {
                for m in v.take_outgoing() {
                    if let Err(e) = dvc.queue_message(id, &m) {
                        errors.push(format!("video: {e}"));
                    }
                }
            }
            let l = self.sink.borrow();
            self.report.video_presentations.clone_from(&l.started);
            self.report.video_samples = (l.samples, l.octets);
        }
        if let Some(c) = &self.echo {
            self.report.echoed = (c.echoed(), c.echoed_octets());
            for ev in c.take_events() {
                if let rdpeeco::Event::Echoed(n) = ev {
                    if self.report.echo_lengths.len() < 32 {
                        self.report.echo_lengths.push(n);
                    }
                }
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channels::{ChannelOptions, Channels};
    use crate::cli::parse;

    #[test]
    fn the_flags_turn_on_exactly_their_probe_and_request_drdynvc() {
        let a = |f: &str| {
            let args = ["--host", "h", "--out", "o", f].map(String::from);
            parse(args).unwrap().channels
        };
        assert_eq!(
            a("--geometry").live,
            LiveOptions {
                geometry: true,
                ..LiveOptions::default()
            }
        );
        assert_eq!(
            a("--video").live,
            LiveOptions {
                video: true,
                ..LiveOptions::default()
            }
        );
        assert_eq!(
            a("--echo").live,
            LiveOptions {
                echo: true,
                ..LiveOptions::default()
            }
        );
        assert!(!ChannelOptions::default().live.any());
        for live in [a("--geometry").live, a("--video").live, a("--echo").live] {
            let c = Channels::new(&ChannelOptions {
                live,
                ..ChannelOptions::default()
            })
            .unwrap()
            .unwrap();
            assert_eq!(c.report.requested, ["drdynvc"]);
        }
    }

    #[test]
    fn the_report_lines_hold_counts_and_no_octets() {
        assert_eq!(lines(&LiveReport::default()), "");
        let r = LiveReport {
            echoed: (3, 24),
            echo_lengths: vec![8, 8, 8],
            geometry_opened: true,
            ..LiveReport::default()
        };
        let s = lines(&r);
        assert!(
            s.contains("echo: requests 3 octets 24") && s.contains("echo_lengths: [8, 8, 8]"),
            "{s}"
        );
        assert!(s.contains("geometry: opened true"), "{s}");
    }
}
