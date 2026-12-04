//! The clipboard channel in the server role: text the client copies is requested and announced back, so a paste in the
//! client shows what was copied. `rdpkit::clip_session::ClipSession` is the state machine; this module is the policy.
//!
//! * The client's Format List is answered (the library does that); when it holds `CF_UNICODETEXT` (13) or `CF_TEXT` (1)
//!   the server asks for that format's data.
//! * The data that arrives is kept (one item, replaced by the next) and announced back as the server's clipboard, in the
//!   same format; when the client then asks for it, it gets what it sent. At most [`MAX_ECHOES`] announcements are made per
//!   connection, so two ends that each echo the other cannot loop for ever.
//! * Nothing else is served: no files, no locks beyond what the library answers by itself.
//!
//! Clipboard contents are the peer's and may be private: they are never logged, only counted ([`ClipStats`]).

use rdpkit::clip::LongFormatName;
use rdpkit::clip_session::{ClipSession, Event, Policy, RemoteFormat, Role};

/// `CF_TEXT`, the Windows standard clipboard format id 1. The value is the Windows API's, not read from MS-RDPECLIP (which
/// says the ids are Clipboard Format IDs of the sender's system): unverified, see `docs/unverified.md`.
pub const CF_TEXT: u32 = 1;
/// `CF_UNICODETEXT`, the Windows standard clipboard format id 13 (unverified in the same way).
pub const CF_UNICODETEXT: u32 = 13;
/// The most echoes per connection.
pub const MAX_ECHOES: u32 = 64;
/// The largest text kept, in octets.
pub const MAX_TEXT: usize = 1 << 20;

/// What happened on the clipboard channel, counts only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClipStats {
    /// Format Lists the client announced.
    pub format_lists: u32,
    /// Text items received.
    pub received: u32,
    /// Format Lists the server announced back.
    pub echoed: u32,
    /// Text items sent when the client asked.
    pub served: u32,
}

/// The clipboard side of one connection.
pub struct Clipboard {
    session: ClipSession,
    text: Option<(u32, Vec<u8>)>,
    stats: ClipStats,
}

impl std::fmt::Debug for Clipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Clipboard({:?}, contents redacted)", self.stats)
    }
}

impl Default for Clipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl Clipboard {
    /// A server-role session with the library's default policy.
    ///
    /// # Panics
    /// Never: the default policy is valid.
    #[must_use]
    pub fn new() -> Self {
        let policy = Policy {
            max_format_data: MAX_TEXT,
            ..Policy::default()
        };
        Self {
            session: ClipSession::new(Role::Server, policy)
                .expect("the default clipboard policy is valid"),
            text: None,
            stats: ClipStats::default(),
        }
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> ClipStats {
        self.stats
    }

    /// Opens the sequence (Capabilities, Monitor Ready): the messages to send on the channel.
    ///
    /// # Errors
    /// The library's error text; calling twice is one.
    pub fn start(&mut self) -> Result<Vec<Vec<u8>>, String> {
        self.session
            .start()
            .map_err(|e| e.to_string())?
            .iter()
            .map(|p| p.encode().map_err(|e| e.to_string()))
            .collect()
    }

    fn pick(formats: &[RemoteFormat]) -> Option<u32> {
        [CF_UNICODETEXT, CF_TEXT]
            .into_iter()
            .find(|want| formats.iter().any(|f| f.id == *want))
    }

    /// One whole channel message from the client: the messages to send back.
    ///
    /// # Errors
    /// The library's error text for a PDU it refuses (the caller may carry on or drop the channel).
    pub fn on_message(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let out = self
            .session
            .receive_bytes(bytes)
            .map_err(|e| e.to_string())?;
        let mut send: Vec<Vec<u8>> = Vec::new();
        for pdu in &out.send {
            send.push(pdu.encode().map_err(|e| e.to_string())?);
        }
        for event in out.events {
            match event {
                Event::RemoteFormats(list) => {
                    self.stats.format_lists += 1;
                    if let Some(id) = Self::pick(&list) {
                        let pdu = self.session.request_data(id).map_err(|e| e.to_string())?;
                        send.push(pdu.encode().map_err(|e| e.to_string())?);
                    }
                }
                Event::Data { format_id, data } => {
                    self.stats.received += 1;
                    let bytes = data.into_vec();
                    if bytes.len() <= MAX_TEXT {
                        self.text = Some((format_id, bytes));
                    }
                    if self.stats.echoed < MAX_ECHOES && self.text.is_some() {
                        let pdu = self
                            .session
                            .local_copy(&[LongFormatName {
                                format_id,
                                name: String::new(),
                            }])
                            .map_err(|e| e.to_string())?;
                        self.stats.echoed += 1;
                        send.push(pdu.encode().map_err(|e| e.to_string())?);
                    }
                }
                Event::DataRequested { format_id } => {
                    let reply = match &self.text {
                        Some((id, data)) if *id == format_id => Some(data.clone()),
                        _ => None,
                    };
                    if reply.is_some() {
                        self.stats.served += 1;
                    }
                    let pdu = self
                        .session
                        .respond_data(format_id, reply)
                        .map_err(|e| e.to_string())?;
                    send.push(pdu.encode().map_err(|e| e.to_string())?);
                }
                _ => {}
            }
        }
        Ok(send)
    }
}
