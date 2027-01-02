//! This computer's own smart card readers (`--host-smartcard`): the place where a program that links this crate puts
//! the backend.
//!
//! This crate links no PC/SC library and `rdpconnect` cannot reach a real reader. A [`CardSource`] holds a way to make
//! an [`rdpkit::scard::SmartCardBackend`] and to collect the calls it finished later; `tools/rdpconnect-pcsc` in the
//! repository makes one from `rdpkit-pcsc`. Nothing is made unless the run also asks for it
//! ([`crate::devices::DeviceOptions::host_smartcard`]): a server that gets such a device can use whatever card is in a
//! reader of this computer.

use std::sync::Arc;

use rdpkit::rdpdr::{self, DeferredResult};
use rdpkit::scard::{Return, ScardClient, ScardDevice, SmartCardBackend};

use crate::devices::SCARD_ID;
use crate::share::ReadOnlyDir;

/// The `RDPDR` session of this tool.
pub type DriveSession = rdpdr::Session<ReadOnlyDir>;

/// One turn for the calls that finished: the session's output (or a refusal) for each.
pub type Poll = Box<dyn FnMut(&mut DriveSession) -> Vec<Result<rdpdr::Output, String>>>;

type Attach = dyn Fn(&mut DriveSession) -> Result<Poll, String> + Send + Sync;

/// A smart card backend the program supplies. Cloning shares it; each connection makes its own backend.
#[derive(Clone)]
pub struct CardSource {
    attach: Arc<Attach>,
}

impl std::fmt::Debug for CardSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardSource")
    }
}

impl PartialEq for CardSource {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.attach, &other.attach)
    }
}

impl Eq for CardSource {}

impl CardSource {
    /// `make` builds the backend of one connection. `finished` takes the answers of the calls it left pending, as the
    /// `CompletionId` of each request and its return structure (`rdpkit_pcsc::finished_requests` is one). It is called
    /// on every turn of the connection loop, so the backend needs no waker.
    pub fn new<B: SmartCardBackend + 'static>(
        make: impl Fn() -> B + Send + Sync + 'static,
        finished: fn(&mut ScardDevice<B>) -> Vec<(u32, Return)>,
    ) -> Self {
        Self {
            attach: Arc::new(move |session| {
                session
                    .attach_device(ScardDevice::new(SCARD_ID, ScardClient::new(make())))
                    .map_err(|e| format!("--host-smartcard: {e}"))?;
                let poll: Poll = Box::new(move |session| {
                    let Some(device) = session.device_mut::<ScardDevice<B>>(SCARD_ID) else {
                        return Vec::new();
                    };
                    finished(device)
                        .into_iter()
                        .map(|(completion_id, answer)| {
                            session
                                .complete_request(
                                    SCARD_ID,
                                    completion_id,
                                    DeferredResult::Scard(answer),
                                )
                                .map_err(|e| format!("smart card completion: {e}"))
                        })
                        .collect()
                });
                Ok(poll)
            }),
        }
    }

    /// Attach the smart card device ([`SCARD_ID`]) to `session` with a new backend, before the server's announce. The
    /// caller gives the session's output of each turn of the returned [`Poll`] to the channel. A run does both by
    /// itself.
    ///
    /// # Errors
    /// A message when the session refuses the device.
    pub fn attach(&self, session: &mut DriveSession) -> Result<Poll, String> {
        (self.attach)(session)
    }
}
