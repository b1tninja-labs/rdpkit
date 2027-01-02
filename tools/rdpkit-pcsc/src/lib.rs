//! [`rdpkit::scard::SmartCardBackend`] over the system PC/SC service (`WinSCard` on Windows, `pcsc-lite` on Linux),
//! through `pcsckit`: an RDP client that uses [`PcscBackend`] offers the server the readers of this computer.
//!
//! The crate is separate from `rdpkit` so that the library links nothing and depends on nothing.
//!
//! ```no_run
//! use rdpkit::scard::{ScardClient, ScardDevice};
//! use rdpkit_pcsc::PcscBackend;
//!
//! // Attach this to an `rdpdr::Session` with `Session::attach_device`.
//! let device = ScardDevice::new(1, ScardClient::new(PcscBackend::new()));
//! ```
//!
//! # Calls that block
//!
//! `GetStatusChange` and `BeginTransaction` can wait without limit. On the deferred path
//! ([`ScardDevice`] uses it) a call that cannot be answered at once waits on a thread of its own and the request stays
//! pending. When such a thread finishes it runs the waker ([`PcscBackend::set_waker`]); the owner of the session then
//! takes the answers with [`finished_requests`] and completes them:
//!
//! ```text
//! let device = session.device_mut::<ScardDevice<PcscBackend>>(1).unwrap();
//! for (completion_id, answer) in finished_requests(device) {
//!     let out = session.complete_request(1, completion_id, DeferredResult::Scard(answer))?;
//!     // send out.send
//! }
//! ```
//!
//! The synchronous [`SmartCardBackend::get_status_change`] and [`SmartCardBackend::begin_transaction`] block the caller.
//!
//! # What is forwarded
//!
//! Establish, release, check and cancel a context; list readers and reader groups; status change; connect, reconnect
//! and disconnect; begin and end a transaction; state and status; transmit; get an attribute; control, for the codes
//! named below. On
//! Windows also `LocateCards`, `LocateCardsByATR`, `ReadCache`, `GetTransmitCount`, `GetReaderIcon`,
//! `GetDeviceTypeId` and `AccessStartedEvent`; `pcsc-lite` has none of these and answers
//! `SCARD_E_UNSUPPORTED_FEATURE` (`AccessStartedEvent` succeeds).
//!
//! # What is not
//!
//! Calls that would change this computer are not forwarded on either system, and answer
//! `SCARD_E_UNSUPPORTED_FEATURE` (the trait's default): introducing and forgetting a reader group or a reader, adding a
//! reader to a group and removing it, and `WriteCache`.
//!
//! What goes to the reader's driver is limited too, since a driver may do anything with it:
//!
//! - `Control` forwards `CM_IOCTL_GET_FEATURE_REQUEST` and, on the same connection afterwards, the codes that answer
//!   lists for PIN entry, its messages, keys, display and properties (PC/SC Part 10 2.3, tags 1 to 7 and 10 to 18).
//!   Passing a command to the reader (tags 8 and 9), the CCID escape (19) and every other code are refused, unless the
//!   owner calls [`PcscBackend::forward_every_control_code`].
//! - `SetAttrib` is refused unless the owner calls [`PcscBackend::forward_set_attribute`].
//!
//! # One reader, several connections
//!
//! The session thread makes the card calls, and it is also the thread that would read the `EndTransaction` of a
//! transaction. So while one connection of this backend holds or waits for a transaction on a reader, calls on its
//! other connections to that reader, and `Connect` to it, answer `SCARD_E_SHARING_VIOLATION` without reaching the
//! service, a `BeginTransaction` among them; a `Disconnect` among them succeeds and is carried out when the reader is
//! free.
//!
//! # Another application's transaction
//!
//! `pcsc-lite` (measured with 2.3.3) makes these calls wait, without limit, until the application that holds a
//! transaction ends it, its connection closes or the card leaves: `Connect` in every share mode, `Reconnect`,
//! `Status`, `Transmit`, `BeginTransaction` and a `Disconnect` that resets, unpowers or ejects. `GetAttrib`,
//! `SetAttrib`, `Control`, `EndTransaction`, a `Disconnect` that leaves the card, and calls on a context or on another
//! reader do not wait. The session thread is the caller, so everything the session does would stop with it.
//!
//! Except on Windows the session thread waits at most [`PcscBackend::set_wait_limit`] (2 seconds unless set) for its
//! turn:
//!
//! - `Connect`, `Reconnect`, `Status`, `State` and `Transmit` then answer `SCARD_E_SHARING_VIOLATION`, and nothing is
//!   done to the card afterwards. The last four take a transaction of their own around the call, so the limit covers
//!   the wait for that and never the command itself, and no other application can get between.
//! - A `Disconnect` that resets, unpowers or ejects succeeds, and is carried out when the reader is free; so is the
//!   reset of a connection that is dropped.
//! - Until the reader is free, further calls of these kinds on it answer at once, and one thread stays in the service.
//!
//! So one transaction of another application delays a session once for each reader, by the limit. A command of another
//! application that takes longer than the limit inside its transaction makes a call fail that would have waited.
//!
//! `pcsc-lite` also makes `Reconnect` to exclusive access wait, transaction or not, while anyone else is connected to
//! the card. With another connection of this backend it answers `SCARD_E_SHARING_VIOLATION` at once; with another
//! application's, after the limit. If the other leaves later, the connection is put back to shared access, but what the
//! `Reconnect` asked to be done to the card has then been done.
//!
//! `pcsc-lite` 2.3.3 also leaves a connection that a `Reconnect` takes from exclusive to shared access holding a
//! transaction. The backend ends it, unless the server itself has a transaction on the connection.
//!
//! On Windows none of this applies: the calls go to `WinSCard` on the session thread, and which of them wait for
//! another application's transaction has not been measured.
//!
//! # What is changed on the way
//!
//! - The protocol, card state and control code numbers of the protocol are Windows'; on Linux they are translated.
//! - The protocol of a `Transmit` answer is the connection's, not what the service wrote beside the response.
//! - Reader names are UTF-8 to the server. A name the service gives in other bytes is shown with replacement
//!   characters and still connects, because the bytes are remembered from the listing.
//! - An ATR longer than the 32 octets of `Status_Return` is cut there.
//! - A card handle must be used with the context it was connected under.
//! - While a `BeginTransaction` waits on a connection, other calls on that connection answer
//!   `SCARD_E_SHARING_VIOLATION`. A `Disconnect` then succeeds, the pending call is answered `SCARD_E_INVALID_HANDLE`,
//!   and the connection closes in the service when its wait ends.
//!
//! [`ScardDevice`]: rdpkit::scard::ScardDevice

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use pcsckit::{
    AtrMask as SystemAtrMask, Card, Context, Disposition, Error, Pci, ProtocolMask, ReaderState,
    Scope, ShareMode,
};
use rdpkit::scard::{
    AtrMask, Blocking, CardState, CardStatus, IoRequest, PendingToken, ReaderStateCall,
    ReaderStateReturn, Return, ScardCode, ScardContext, ScardDevice, ScardHandle, SmartCardBackend,
    TransmitResponse, scope, value,
};

/// The most card connections held at once (this crate's bound).
pub const MAX_CARDS: usize = 64;
/// The most threads waiting in the service at once, those of cancelled calls included (this crate's bound).
pub const MAX_WAITING: usize = 128;
/// How long one wait in the service lasts before the thread looks whether the call was cancelled.
const SLICE: Duration = Duration::from_millis(250);
/// How long `BeginTransaction` may take before the request is left pending.
const GRACE: Duration = Duration::from_millis(100);
/// How long the session thread waits for its turn on a reader, unless [`PcscBackend::set_wait_limit`] says otherwise.
const WAIT_LIMIT: Duration = Duration::from_secs(2);
/// Whether the calls that `pcsc-lite` makes wait for another application are kept off the session thread. Not on
/// Windows, where which calls wait has not been measured.
const BOUNDED: bool = !cfg!(windows);
/// The longest response `Transmit` returns (the `range` of `cbRecvLength`).
const MAX_RESPONSE: usize = 66_560;
/// The longest answer read from `Control`.
const MAX_CONTROL: usize = 65_536;
/// The longest ATR of `Status_Return`.
const MAX_STATUS_ATR: usize = 32;
/// How long `AccessStartedEvent` waits for the service.
const SERVICE_WAIT: Duration = Duration::from_millis(100);
/// `dwTimeout` for no limit (`INFINITE`).
const NO_LIMIT: u32 = u32::MAX;

type Waker = Arc<dyn Fn() + Send + Sync>;

/// The protocol's `ReturnCode` for an error of the service.
fn code(error: Error) -> ScardCode {
    if error == Error::UNSUPPORTED_FEATURE {
        ScardCode::E_UNSUPPORTED_FEATURE
    } else {
        // The other values are the same in `winerror.h` and `pcsclite.h`.
        ScardCode(error.0)
    }
}

fn share_mode(value_: u32) -> Result<ShareMode, ScardCode> {
    match value_ {
        value::SCARD_SHARE_EXCLUSIVE => Ok(ShareMode::Exclusive),
        value::SCARD_SHARE_SHARED => Ok(ShareMode::Shared),
        value::SCARD_SHARE_DIRECT => Ok(ShareMode::Direct),
        _ => Err(ScardCode::E_INVALID_VALUE),
    }
}

/// The service's protocol set for the protocol's: `SCARD_PROTOCOL_RAW` is 4 to `pcsc-lite`.
fn protocols(mask: u32) -> Result<ProtocolMask, ScardCode> {
    let t0_or_t1 = ProtocolMask::T0.with(ProtocolMask::T1);
    match mask {
        value::SCARD_PROTOCOL_UNDEFINED => Ok(ProtocolMask::UNDEFINED),
        value::SCARD_PROTOCOL_T0 => Ok(ProtocolMask::T0),
        value::SCARD_PROTOCOL_T1 => Ok(ProtocolMask::T1),
        value::SCARD_PROTOCOL_TX | value::SCARD_PROTOCOL_DEFAULT => Ok(t0_or_t1),
        value::SCARD_PROTOCOL_RAW => Ok(ProtocolMask::RAW),
        _ => Err(ScardCode::E_INVALID_VALUE),
    }
}

fn protocol_value(protocol: ProtocolMask) -> u32 {
    if protocol == ProtocolMask::RAW {
        value::SCARD_PROTOCOL_RAW
    } else {
        protocol.0
    }
}

/// `pcsc-lite`'s card state, a set of bits from `SCARD_UNKNOWN` (1) to `SCARD_SPECIFIC` (0x40), as the number
/// `WinSCard` gives. A connected card with a protocol reports "negotiable" where "specific" is meant.
fn state_from_bits(bits: u32, protocol: u32) -> u32 {
    let highest = bits
        .checked_ilog2()
        .unwrap_or(0)
        .min(value::SCARD_SPECIFICMODE);
    if highest == value::SCARD_NEGOTIABLE && protocol != value::SCARD_PROTOCOL_UNDEFINED {
        value::SCARD_SPECIFICMODE
    } else {
        highest
    }
}

fn state_value(state: u32, protocol: u32) -> u32 {
    if cfg!(windows) {
        state
    } else {
        state_from_bits(state, protocol)
    }
}

/// The local control code for one of the server's, which are `WinSCard`'s `0x31 << 16 | function << 2`. Anything else
/// (a code a `pcsc-lite` driver gave the server) passes.
fn local_control_code(code: u32) -> u32 {
    if code >> 16 == 0x31 {
        pcsckit::control_code((code & 0xFFFF) >> 2)
    } else {
        code
    }
}

/// `CM_IOCTL_GET_FEATURE_REQUEST`'s function number (PC/SC Part 10 2.2).
const GET_FEATURE_REQUEST: u32 = 3400;

/// The control codes of a feature list (PC/SC Part 10 2.2: tag, length 4, code in big-endian) that a server may use.
/// Left out: tags 8 and 9 (a command for the reader itself) and 19 (the CCID escape).
fn permitted_features(mut list: &[u8]) -> Vec<u32> {
    let mut codes = Vec::new();
    while let [tag, length, rest @ ..] = list {
        let Some((value, rest)) = rest.split_at_checked(usize::from(*length)) else {
            break;
        };
        if let (1..=7 | 10..=18, Ok(value)) = (*tag, value.try_into()) {
            codes.push(u32::from_be_bytes(value));
        }
        list = rest;
    }
    codes
}

/// Whether the server's `Control` code goes to the driver: the feature list request, a code that list named, or
/// anything when the owner asked for that.
fn may_control(code: u32, every: bool, listed: &[u32]) -> bool {
    every
        || local_control_code(code) == pcsckit::control_code(GET_FEATURE_REQUEST)
        || listed.contains(&code)
}

fn scope_of(requested: u32) -> Result<Scope, ScardCode> {
    match requested {
        scope::SCARD_SCOPE_USER => Ok(Scope::User),
        scope::SCARD_SCOPE_TERMINAL => Ok(Scope::Terminal),
        scope::SCARD_SCOPE_SYSTEM => Ok(Scope::System),
        _ => Err(ScardCode::E_INVALID_VALUE),
    }
}

fn c_string(text: &str) -> Result<CString, ScardCode> {
    CString::new(text).map_err(|_| ScardCode::E_INVALID_VALUE)
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn disposition(value_: u32) -> Result<Disposition, ScardCode> {
    match value_ {
        value::SCARD_LEAVE_CARD => Ok(Disposition::LeaveCard),
        value::SCARD_RESET_CARD => Ok(Disposition::ResetCard),
        value::SCARD_UNPOWER_CARD => Ok(Disposition::UnpowerCard),
        value::SCARD_EJECT_CARD => Ok(Disposition::EjectCard),
        _ => Err(ScardCode::E_INVALID_VALUE),
    }
}

fn states<'a>(names: &'a [CString], asked: &[ReaderStateCall]) -> Vec<ReaderState<'a>> {
    names
        .iter()
        .zip(asked)
        .map(|(name, asked)| ReaderState::new(name, asked.current_state))
        .collect()
}

fn answers(asked: &[ReaderStateCall], found: &[ReaderState<'_>]) -> Vec<ReaderStateReturn> {
    asked
        .iter()
        .zip(found)
        .map(|(asked, found)| ReaderStateReturn {
            current_state: asked.current_state,
            event_state: found.event_state(),
            atr: found.atr().to_vec().into(),
        })
        .collect()
}

/// An RDP context: its context in the service.
struct Held {
    context: Context,
    scope: Scope,
}

/// What the waiting threads and the session thread both see.
#[derive(Default)]
struct Shared {
    /// The reader each transaction, held or waited for, is on. One connection at a time may have one.
    claims: Mutex<BTreeMap<CString, Claim>>,
    /// The readers a given-up call still waits on because of another application's transaction, and how many do.
    stuck: Mutex<BTreeMap<CString, usize>>,
    /// The threads that have not ended yet.
    live: AtomicUsize,
}

struct Claim {
    owner: u64,
    /// Transactions nest.
    depth: u32,
}

impl Shared {
    fn held_by(&self, reader: &CString, link: u64) -> bool {
        locked(&self.claims)
            .get(reader)
            .is_some_and(|claim| claim.owner == link)
    }

    fn is_stuck(&self, reader: &CString) -> bool {
        locked(&self.stuck).contains_key(reader)
    }

    fn held_by_other(&self, reader: &CString, link: u64) -> bool {
        locked(&self.claims)
            .get(reader)
            .is_some_and(|claim| claim.owner != link)
    }

    /// Takes the reader for one more transaction of `link`, unless another connection has it.
    fn claim(&self, reader: &CString, link: u64) -> Result<(), ScardCode> {
        let mut claims = locked(&self.claims);
        let claim = claims.entry(reader.clone()).or_insert(Claim {
            owner: link,
            depth: 0,
        });
        if claim.owner != link {
            return Err(ScardCode::E_SHARING_VIOLATION);
        }
        claim.depth += 1;
        Ok(())
    }

    fn unclaim(&self, reader: &CString, link: u64) {
        let mut claims = locked(&self.claims);
        if let Some(claim) = claims.get_mut(reader).filter(|claim| claim.owner == link) {
            claim.depth = claim.depth.saturating_sub(1);
            if claim.depth == 0 {
                claims.remove(reader);
            }
        }
    }
}

/// Counts a waiting thread for as long as it lives.
struct Live(Arc<Shared>);

impl Live {
    fn new(shared: &Arc<Shared>) -> Self {
        shared.live.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(shared))
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// How far a call on a thread of its own has come.
#[derive(Default, PartialEq)]
enum Phase {
    /// It may be given up: nothing asked for has been done.
    #[default]
    Waiting,
    /// The caller waits for its end.
    Committed,
    Abandoned,
}

#[derive(Default)]
struct Turn(Mutex<Phase>);

impl Turn {
    /// Whether the caller still wants the call. From a `true` on it waits without limit.
    fn proceed(&self) -> bool {
        let mut phase = locked(&self.0);
        if *phase != Phase::Abandoned {
            *phase = Phase::Committed;
        }
        *phase == Phase::Committed
    }
}

/// Runs `work` on a thread and waits `limit` for it to call [`Turn::proceed`] or end; after that the answer is
/// `SCARD_E_SHARING_VIOLATION`, and `work`, which the service cannot be made to leave, finds that `proceed` is `false`
/// and answers `None`. With `transaction` the reader counts as stuck for as long as such a thread lives.
fn bounded<T: Send + 'static>(
    shared: &Arc<Shared>,
    reader: &CString,
    limit: Duration,
    transaction: bool,
    work: impl FnOnce(&Turn) -> Option<T> + Send + 'static,
) -> Result<T, ScardCode> {
    let turn = Arc::new(Turn::default());
    let (send, result) = mpsc::channel();
    let live = Live::new(shared);
    let (theirs, counted, name) = (Arc::clone(&turn), Arc::clone(shared), reader.clone());
    thread::Builder::new()
        .name("rdpkit-pcsc-call".into())
        .spawn(move || {
            let outcome = work(&theirs);
            if transaction && *locked(&theirs.0) == Phase::Abandoned {
                let mut stuck = locked(&counted.stuck);
                if let Some(count) = stuck.get_mut(&name) {
                    *count -= 1;
                    if *count == 0 {
                        stuck.remove(&name);
                    }
                }
            }
            drop(live);
            if let Some(outcome) = outcome {
                let _ = send.send(outcome);
            }
        })
        .map_err(|_| ScardCode::E_NO_MEMORY)?;
    match result.recv_timeout(limit) {
        Ok(outcome) => return Ok(outcome),
        Err(RecvTimeoutError::Disconnected) => return Err(ScardCode::F_INTERNAL_ERROR),
        Err(RecvTimeoutError::Timeout) => {}
    }
    {
        let mut phase = locked(&turn.0);
        if *phase == Phase::Waiting {
            *phase = Phase::Abandoned;
            if transaction {
                *locked(&shared.stuck).entry(reader.clone()).or_default() += 1;
            }
            return Err(ScardCode::E_SHARING_VIOLATION);
        }
    }
    result.recv().map_err(|_| ScardCode::F_INTERNAL_ERROR)
}

/// Disconnects. Anything but leaving the card waits in `pcsc-lite` for another application's transaction; it is then
/// carried out later, and the answer is success.
fn close_card(
    shared: &Arc<Shared>,
    reader: &CString,
    limit: Duration,
    card: Card,
    how: Disposition,
) -> Result<(), ScardCode> {
    if !BOUNDED || how == Disposition::LeaveCard {
        return card.disconnect(how).map_err(code);
    }
    let limit = if shared.is_stuck(reader) {
        Duration::ZERO
    } else {
        limit
    };
    let closed = bounded(shared, reader, limit, true, move |turn| {
        let outcome = card.disconnect(how).map_err(code);
        turn.proceed().then_some(outcome)
    });
    match closed {
        Err(ScardCode::E_SHARING_VIOLATION) => Ok(()),
        other => other?,
    }
}

/// `pcsc-lite` 2.3.3 leaves a connection that goes from exclusive to other access holding a transaction nobody asked
/// for, which keeps every other connection waiting. Only for a connection the server has no transaction on; where
/// there is none to end, the service says so and nothing changes.
fn release_left_lock(card: &mut Card) {
    let _ = card.end_transaction(Disposition::LeaveCard);
}

/// One card connection, shared with a thread that waits in `BeginTransaction` on it.
struct Link {
    id: u64,
    reader: CString,
    shared: Arc<Shared>,
    /// The wait limit of the backend when the connection was made.
    limit: Duration,
    card: Mutex<Option<Card>>,
    /// The disposition a `Disconnect` asked for while the thread still held the connection.
    parting: Mutex<Option<Disposition>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        let card = locked(&self.card).take();
        if let Some(card) = card {
            // Without a `Disconnect` the card is reset.
            let how = locked(&self.parting).unwrap_or(Disposition::ResetCard);
            let _ = close_card(&self.shared, &self.reader, self.limit, card, how);
        }
        // Closing the connection ended its transactions.
        let mut claims = locked(&self.shared.claims);
        if claims
            .get(&self.reader)
            .is_some_and(|claim| claim.owner == self.id)
        {
            claims.remove(&self.reader);
        }
    }
}

/// Runs `call` on the connection, unless a `BeginTransaction` is waiting on it.
fn on_card<T>(
    link: &Link,
    call: impl FnOnce(&mut Card) -> Result<T, Error>,
) -> Result<T, ScardCode> {
    let mut card = match link.card.try_lock() {
        Ok(card) => card,
        Err(TryLockError::Poisoned(card)) => card.into_inner(),
        Err(TryLockError::WouldBlock) => return Err(ScardCode::E_SHARING_VIOLATION),
    };
    call(card.as_mut().ok_or(ScardCode::E_INVALID_HANDLE)?).map_err(code)
}

/// A card connection and the RDP context it was made under.
struct Connected {
    context: u64,
    link: Arc<Link>,
    /// The control codes this connection's feature list named.
    features: Vec<u32>,
}

enum Waiting {
    Change {
        context: Context,
        cancelled: Arc<AtomicBool>,
        result: Receiver<Result<Vec<ReaderStateReturn>, ScardCode>>,
    },
    Transaction {
        link: Arc<Link>,
        /// Held by the thread while it decides between answering and giving the transaction back.
        abandoned: Arc<Mutex<bool>>,
        result: Receiver<Result<(), ScardCode>>,
    },
}

struct Job {
    token: Option<PendingToken>,
    context: u64,
    waiting: Waiting,
}

impl Job {
    /// Stops the wait, and gives back a transaction it has already taken.
    fn retire(self) {
        match self.waiting {
            Waiting::Change {
                context, cancelled, ..
            } => {
                cancelled.store(true, Ordering::SeqCst);
                let _ = context.cancel();
            }
            Waiting::Transaction {
                link,
                abandoned,
                result,
            } => {
                *locked(&abandoned) = true;
                if let Ok(Ok(())) = result.try_recv() {
                    give_back(&link);
                }
            }
        }
    }
}

/// Ends a transaction nobody is waiting for.
fn give_back(link: &Link) {
    if let Some(card) = locked(&link.card).as_mut() {
        let _ = card.end_transaction(Disposition::LeaveCard);
    }
    link.shared.unclaim(&link.reader, link.id);
}

/// The smart card calls of an RDP server, served by this computer's PC/SC service.
#[derive(Default)]
pub struct PcscBackend {
    contexts: BTreeMap<u64, Held>,
    cards: BTreeMap<u64, Connected>,
    /// The service's own bytes for each reader name shown to the server.
    names: BTreeMap<String, CString>,
    jobs: Vec<Job>,
    /// Answers decided on the session thread, not yet taken: context, token, answer.
    ready: Vec<(u64, PendingToken, Return)>,
    /// Disconnected connections that wait for their reader to be free.
    parted: Vec<Arc<Link>>,
    shared: Arc<Shared>,
    every_control_code: bool,
    set_attribute: bool,
    wait_limit: Option<Duration>,
    last: u64,
    waker: Option<Waker>,
}

impl fmt::Debug for PcscBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcscBackend")
            .field("contexts", &self.contexts.len())
            .field("cards", &self.cards.len())
            .field("waiting", &self.jobs.len())
            .finish_non_exhaustive()
    }
}

fn number(token: &[u8]) -> Option<u64> {
    token.try_into().ok().map(u64::from_le_bytes)
}

impl PcscBackend {
    /// A backend with nothing open. The service is reached when the server first asks.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Run `waker` each time a waiting call finishes, on the thread that waited.
    pub fn set_waker(&mut self, waker: impl Fn() + Send + Sync + 'static) {
        self.waker = Some(Arc::new(waker));
    }

    /// Forwards every `Control` code to the reader's driver, not only the PIN entry features (see the crate
    /// documentation). A server can then send the driver anything.
    pub fn forward_every_control_code(&mut self) {
        self.every_control_code = true;
    }

    /// Forwards `SetAttrib`, which lets the server write the reader's and its driver's attributes.
    pub fn forward_set_attribute(&mut self) {
        self.set_attribute = true;
    }

    /// How long the session thread may wait for another application before a call is given up (2 seconds unless set;
    /// see the crate documentation). Connections already made keep the limit they had. No effect on Windows.
    pub fn set_wait_limit(&mut self, limit: Duration) {
        self.wait_limit = Some(limit);
    }

    fn limit(&self) -> Duration {
        self.wait_limit.unwrap_or(WAIT_LIMIT)
    }

    /// The threads still in the service, those of calls already cancelled or given up among them.
    #[must_use]
    pub fn live_threads(&self) -> usize {
        self.shared.live.load(Ordering::SeqCst)
    }

    /// The calls still waiting on the service.
    #[must_use]
    pub fn waiting_calls(&self) -> usize {
        self.jobs.len()
    }

    /// The card connections held.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.cards.len()
    }

    /// The answers of the pending calls that have finished, for [`rdpkit::scard::ScardClient::complete`]. With a
    /// [`ScardDevice`] use [`finished_requests`].
    pub fn take_finished(&mut self) -> Vec<(PendingToken, Return)> {
        self.flush_parted();
        let mut finished: Vec<_> = std::mem::take(&mut self.ready)
            .into_iter()
            .map(|(_, token, answer)| (token, answer))
            .collect();
        self.jobs.retain(|job| {
            let Some(token) = job.token else {
                return true;
            };
            let answer = match &job.waiting {
                Waiting::Change { result, .. } => match result.try_recv() {
                    Err(TryRecvError::Empty) => return true,
                    Ok(Ok(readers)) => Return::StatusChange {
                        code: ScardCode::S_SUCCESS,
                        readers,
                    },
                    Ok(Err(code)) => Return::StatusChange {
                        code,
                        readers: Vec::new(),
                    },
                    Err(TryRecvError::Disconnected) => Return::StatusChange {
                        code: ScardCode::F_INTERNAL_ERROR,
                        readers: Vec::new(),
                    },
                },
                Waiting::Transaction { result, .. } => match result.try_recv() {
                    Err(TryRecvError::Empty) => return true,
                    Ok(outcome) => Return::Long {
                        code: outcome.err().unwrap_or(ScardCode::S_SUCCESS),
                    },
                    Err(TryRecvError::Disconnected) => Return::Long {
                        code: ScardCode::F_INTERNAL_ERROR,
                    },
                },
            };
            finished.push((token, answer));
            false
        });
        finished
    }

    fn next(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    fn held(&self, context: &ScardContext) -> Result<(u64, &Held), ScardCode> {
        number(context.as_bytes())
            .and_then(|id| self.contexts.get(&id).map(|held| (id, held)))
            .ok_or(ScardCode::E_INVALID_HANDLE)
    }

    fn connected(&self, handle: &ScardHandle) -> Result<(u64, &Connected), ScardCode> {
        let (context, _) = self.held(handle.context())?;
        number(handle.as_bytes())
            .and_then(|id| self.cards.get(&id).map(|card| (id, card)))
            .filter(|(_, card)| card.context == context)
            .ok_or(ScardCode::E_INVALID_HANDLE)
    }

    fn with_card<T>(
        &self,
        handle: &ScardHandle,
        call: impl FnOnce(&mut Card) -> Result<T, Error>,
    ) -> Result<T, ScardCode> {
        let link = &self.connected(handle)?.1.link;
        // Such a call could wait in the service for a transaction only this thread can end.
        if self.shared.held_by_other(&link.reader, link.id) {
            return Err(ScardCode::E_SHARING_VIOLATION);
        }
        on_card(link, call)
    }

    /// [`with_card`](Self::with_card) for a call that waits in `pcsc-lite` while another application has a
    /// transaction. It runs inside a transaction of its own, and only the wait for that is limited.
    fn in_turn<T: Send + 'static>(
        &self,
        handle: &ScardHandle,
        call: impl FnOnce(&mut Card) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, ScardCode> {
        let link = &self.connected(handle)?.1.link;
        // Under this connection's own transaction nothing is in the way.
        if !BOUNDED || self.shared.held_by(&link.reader, link.id) {
            return self.with_card(handle, call);
        }
        if self.shared.held_by_other(&link.reader, link.id)
            || self.shared.is_stuck(&link.reader)
            || matches!(link.card.try_lock(), Err(TryLockError::WouldBlock))
        {
            return Err(ScardCode::E_SHARING_VIOLATION);
        }
        if self.live_threads() >= MAX_WAITING {
            return Err(ScardCode::E_NO_MEMORY);
        }
        let held = Arc::clone(link);
        bounded(&self.shared, &link.reader, link.limit, true, move |turn| {
            let mut card = locked(&held.card);
            let Some(card) = card.as_mut() else {
                return turn.proceed().then_some(Err(ScardCode::E_INVALID_HANDLE));
            };
            // Where no transaction can be had (a reset or removed card) the call says so itself.
            let guarded = card.begin_transaction().is_ok();
            let outcome = turn.proceed().then(|| call(card).map_err(code));
            if guarded {
                let _ = card.end_transaction(Disposition::LeaveCard);
            }
            outcome
        })?
    }

    /// `Reconnect` to exclusive access, which `pcsc-lite` makes wait while anyone else is connected to the card.
    fn reconnect_exclusive(
        &self,
        handle: &ScardHandle,
        preferred: ProtocolMask,
        initialization: Disposition,
    ) -> Result<ProtocolMask, ScardCode> {
        let (id, connected) = self.connected(handle)?;
        let link = &connected.link;
        let ours = self
            .cards
            .iter()
            .any(|(&other, card)| other != id && card.link.reader == link.reader);
        if ours
            || self.shared.held_by_other(&link.reader, link.id)
            || self.shared.is_stuck(&link.reader)
            || matches!(link.card.try_lock(), Err(TryLockError::WouldBlock))
        {
            return Err(ScardCode::E_SHARING_VIOLATION);
        }
        if self.live_threads() >= MAX_WAITING {
            return Err(ScardCode::E_NO_MEMORY);
        }
        let held = Arc::clone(link);
        bounded(&self.shared, &link.reader, link.limit, false, move |turn| {
            let mut card = locked(&held.card);
            let Some(card) = card.as_mut() else {
                return turn.proceed().then_some(Err(ScardCode::E_INVALID_HANDLE));
            };
            let outcome = card
                .reconnect(ShareMode::Exclusive, preferred, initialization)
                .map_err(code);
            if turn.proceed() {
                return Some(outcome);
            }
            // The server was told this failed: it keeps the shared connection it had.
            if outcome.is_ok() {
                let any = ProtocolMask::T0.with(ProtocolMask::T1);
                let _ = card.reconnect(ShareMode::Shared, any, Disposition::LeaveCard);
                release_left_lock(card);
            }
            None
        })?
    }

    /// Closes a connection now, or once no other connection has its reader.
    fn close(&mut self, link: Arc<Link>) {
        if self.shared.held_by_other(&link.reader, link.id) {
            self.parted.push(link);
        }
    }

    fn flush_parted(&mut self) {
        let shared = &self.shared;
        self.parted
            .retain(|link| shared.held_by_other(&link.reader, link.id));
    }

    /// Closes the connections `which` picks, those that have a reader first.
    fn close_where(&mut self, which: impl Fn(&Connected) -> bool) {
        let claims = locked(&self.shared.claims);
        let mut going: Vec<_> = self
            .cards
            .iter()
            .filter(|(_, card)| which(card))
            .map(|(&id, card)| {
                let holds = claims
                    .get(&card.link.reader)
                    .is_some_and(|claim| claim.owner == id);
                (!holds, id)
            })
            .collect();
        drop(claims);
        going.sort_unstable();
        for (_, id) in going {
            if let Some(connected) = self.cards.remove(&id) {
                self.close(connected.link);
            }
        }
        self.flush_parted();
    }

    /// The reader name in the service's bytes.
    fn name(&self, reader: &str) -> Result<CString, ScardCode> {
        match self.names.get(reader) {
            Some(name) => Ok(name.clone()),
            None => CString::new(reader).map_err(|_| ScardCode::E_UNKNOWN_READER),
        }
    }

    fn names(&self, readers: &[ReaderStateCall]) -> Result<Vec<CString>, ScardCode> {
        readers
            .iter()
            .map(|reader| self.name(&reader.reader))
            .collect()
    }

    /// Ends the waits of one context; their requests were answered by the client.
    fn retire_context(&mut self, context: u64) {
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.jobs)
            .into_iter()
            .partition(|job| job.context == context);
        self.jobs = kept;
        gone.into_iter().for_each(Job::retire);
        self.ready.retain(|(owner, ..)| *owner != context);
    }

    fn wait_for_change(
        &mut self,
        context: u64,
        timeout: u32,
        asked: &[ReaderStateCall],
    ) -> Result<(), ScardCode> {
        if self.jobs.len() >= MAX_WAITING || self.live_threads() >= MAX_WAITING {
            return Err(ScardCode::E_NO_MEMORY);
        }
        // A context of its own: `pcsc-lite` lets one call at a time use a context.
        let service = Context::establish(Scope::User).map_err(code)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let names = self.names(asked)?;
        let asked = asked.to_vec();
        let (send, result) = mpsc::channel();
        let waker = self.waker.clone();
        let (waiting, stop) = (service.clone(), Arc::clone(&cancelled));
        let live = Live::new(&self.shared);
        thread::Builder::new()
            .name("rdpkit-pcsc-status".into())
            .spawn(move || {
                let _live = live;
                let mut states = states(&names, &asked);
                let deadline = (timeout != NO_LIMIT)
                    .then(|| Instant::now() + Duration::from_millis(timeout.into()));
                let outcome = loop {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let left = deadline.map_or(SLICE, |end| {
                        end.saturating_duration_since(Instant::now()).min(SLICE)
                    });
                    match waiting.get_status_change(Some(left), &mut states) {
                        Ok(()) => break Ok(answers(&asked, &states)),
                        Err(Error::TIMEOUT) if deadline.is_none_or(|end| Instant::now() < end) => {}
                        Err(error) => break Err(code(error)),
                    }
                };
                // The receiver is gone when the call was cancelled meanwhile.
                let _ = send.send(outcome);
                if let Some(waker) = waker {
                    waker();
                }
            })
            .map_err(|_| ScardCode::E_NO_MEMORY)?;
        self.jobs.push(Job {
            token: None,
            context,
            waiting: Waiting::Change {
                context: service,
                cancelled,
                result,
            },
        });
        Ok(())
    }

    fn start_transaction(&mut self, handle: &ScardHandle) -> Result<Blocking<()>, ScardCode> {
        let (_, connected) = self.connected(handle)?;
        let (context, link) = (connected.context, Arc::clone(&connected.link));
        if self.jobs.len() >= MAX_WAITING || self.live_threads() >= MAX_WAITING {
            return Err(ScardCode::E_NO_MEMORY);
        }
        // A second `BeginTransaction` while one waits would only queue behind it, on a thread nothing can stop.
        if link.card.try_lock().is_err() {
            return Err(ScardCode::E_SHARING_VIOLATION);
        }
        self.shared.claim(&link.reader, link.id)?;
        let abandoned = Arc::new(Mutex::new(false));
        let (send, result) = mpsc::channel();
        let waker = self.waker.clone();
        let (held, gone) = (Arc::clone(&link), Arc::clone(&abandoned));
        let live = Live::new(&self.shared);
        let spawned = thread::Builder::new()
            .name("rdpkit-pcsc-begin".into())
            .spawn(move || {
                // The connection is let go before the answer is sent, so the next call finds it free.
                let outcome = match locked(&held.card).as_mut() {
                    Some(card) => card.begin_transaction().map_err(code),
                    None => Err(ScardCode::E_INVALID_HANDLE),
                };
                if outcome.is_err() {
                    held.shared.unclaim(&held.reader, held.id);
                }
                let abandoned = locked(&gone);
                if *abandoned {
                    if outcome.is_ok() {
                        give_back(&held);
                    }
                    drop(held);
                    drop(live);
                    return;
                }
                drop(held);
                drop(live);
                let _ = send.send(outcome);
                drop(abandoned);
                if let Some(waker) = waker {
                    waker();
                }
            });
        if spawned.is_err() {
            link.shared.unclaim(&link.reader, link.id);
            return Err(ScardCode::E_NO_MEMORY);
        }
        if let Ok(outcome) = result.recv_timeout(GRACE) {
            return Ok(Blocking::Ready(outcome));
        }
        self.jobs.push(Job {
            token: None,
            context,
            waiting: Waiting::Transaction {
                link,
                abandoned,
                result,
            },
        });
        Ok(Blocking::Pending)
    }
}

impl Drop for PcscBackend {
    fn drop(&mut self) {
        std::mem::take(&mut self.jobs)
            .into_iter()
            .for_each(Job::retire);
        self.close_where(|_| true);
    }
}

/// The finished calls a smart card device holds, as the `CompletionId` of each request and its answer, for
/// `rdpdr::Session::complete_request` or [`ScardDevice::complete`].
pub fn finished_requests(device: &mut ScardDevice<PcscBackend>) -> Vec<(u32, Return)> {
    let finished = device.client_mut().backend_mut().take_finished();
    finished
        .into_iter()
        .filter_map(|(token, answer)| device.completion_of(token).map(|id| (id, answer)))
        .collect()
}

impl SmartCardBackend for PcscBackend {
    fn establish_context(&mut self, requested: u32) -> Result<ScardContext, ScardCode> {
        let requested = scope_of(requested)?;
        let context = Context::establish(requested).map_err(code)?;
        let id = self.next();
        let token =
            ScardContext::new(&id.to_le_bytes()).map_err(|_| ScardCode::F_INTERNAL_ERROR)?;
        let held = Held {
            context,
            scope: requested,
        };
        self.contexts.insert(id, held);
        Ok(token)
    }

    fn access_started_event(&mut self) -> Result<(), ScardCode> {
        match pcsckit::wait_for_service(Some(SERVICE_WAIT)) {
            // `pcsc-lite` has no such event; the first call that needs the service says if it is not there.
            Err(Error::UNSUPPORTED_FEATURE) => Ok(()),
            other => other.map_err(code),
        }
    }

    fn release_context(&mut self, context: &ScardContext) -> Result<(), ScardCode> {
        let (id, _) = self.held(context)?;
        self.retire_context(id);
        // The service closes a context's connections with it; dropping each does the same, with a reset.
        self.close_where(|card| card.context == id);
        self.contexts.remove(&id);
        Ok(())
    }

    fn is_valid_context(&mut self, context: &ScardContext) -> Result<(), ScardCode> {
        self.held(context)?.1.context.is_valid().map_err(code)
    }

    fn cancel(&mut self, context: &ScardContext) -> Result<(), ScardCode> {
        let (id, held) = self.held(context)?;
        let outcome = held.context.cancel().map_err(code);
        // On a failure the client leaves the calls pending, so they stay.
        if outcome.is_ok() {
            self.retire_context(id);
        }
        outcome
    }

    fn list_reader_groups(&mut self, context: &ScardContext) -> Result<Vec<String>, ScardCode> {
        let groups = self
            .held(context)?
            .1
            .context
            .list_reader_groups()
            .map_err(code)?;
        if groups.is_empty() {
            return Err(ScardCode::E_NO_READERS_AVAILABLE);
        }
        Ok(groups
            .iter()
            .map(|name| name.to_string_lossy().into_owned())
            .collect())
    }

    fn list_readers(
        &mut self,
        context: &ScardContext,
        groups: &[String],
    ) -> Result<Vec<String>, ScardCode> {
        let groups = groups
            .iter()
            .map(|group| c_string(group))
            .collect::<Result<Vec<_>, _>>()?;
        let groups: Vec<_> = groups.iter().map(CString::as_c_str).collect();
        let found = self
            .held(context)?
            .1
            .context
            .list_readers_in(&groups)
            .map_err(code)?;
        // `WinSCard` and `pcsc-lite` answer an empty system this way; `pcsckit` turns it into an empty list.
        if found.is_empty() {
            return Err(ScardCode::E_NO_READERS_AVAILABLE);
        }
        Ok(found
            .into_iter()
            .map(|name| {
                let shown = name.to_string_lossy().into_owned();
                self.names.insert(shown.clone(), name);
                shown
            })
            .collect())
    }

    fn locate_cards(
        &mut self,
        context: &ScardContext,
        cards: &[String],
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        let cards = cards
            .iter()
            .map(|card| c_string(card))
            .collect::<Result<Vec<_>, _>>()?;
        let cards: Vec<_> = cards.iter().map(CString::as_c_str).collect();
        let names = self.names(readers)?;
        let mut found = states(&names, readers);
        self.held(context)?
            .1
            .context
            .locate_cards(&cards, &mut found)
            .map_err(code)?;
        Ok(answers(readers, &found))
    }

    fn locate_cards_by_atr(
        &mut self,
        context: &ScardContext,
        atr_masks: &[AtrMask],
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        let masks = atr_masks
            .iter()
            .map(|mask| {
                SystemAtrMask::new(mask.atr.as_slice(), mask.mask.as_slice())
                    .ok_or(ScardCode::E_INVALID_VALUE)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let names = self.names(readers)?;
        let mut found = states(&names, readers);
        self.held(context)?
            .1
            .context
            .locate_cards_by_atr(&masks, &mut found)
            .map_err(code)?;
        Ok(answers(readers, &found))
    }

    fn read_cache(
        &mut self,
        context: &ScardContext,
        lookup_name: &str,
        card_identifier: &[u8],
        freshness_counter: u32,
    ) -> Result<Vec<u8>, ScardCode> {
        let card = card_identifier
            .try_into()
            .map_err(|_| ScardCode::E_INVALID_VALUE)?;
        self.held(context)?
            .1
            .context
            .read_cache(card, freshness_counter, &c_string(lookup_name)?)
            .map_err(code)
    }

    fn get_reader_icon(
        &mut self,
        context: &ScardContext,
        reader: &str,
    ) -> Result<Vec<u8>, ScardCode> {
        let reader = self.name(reader)?;
        self.held(context)?
            .1
            .context
            .reader_icon(&reader)
            .map_err(code)
    }

    fn get_device_type_id(
        &mut self,
        context: &ScardContext,
        reader: &str,
    ) -> Result<u32, ScardCode> {
        let reader = self.name(reader)?;
        self.held(context)?
            .1
            .context
            .device_type_id(&reader)
            .map_err(code)
    }

    fn get_transmit_count(&mut self, handle: &ScardHandle) -> Result<u32, ScardCode> {
        self.with_card(handle, |card| card.transmit_count())
    }

    fn get_status_change(
        &mut self,
        context: &ScardContext,
        timeout: u32,
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        let names = self.names(readers)?;
        let mut found = states(&names, readers);
        let limit = (timeout != NO_LIMIT).then(|| Duration::from_millis(timeout.into()));
        self.held(context)?
            .1
            .context
            .get_status_change(limit, &mut found)
            .map_err(code)?;
        Ok(answers(readers, &found))
    }

    fn get_status_change_deferred(
        &mut self,
        context: &ScardContext,
        timeout: u32,
        readers: &[ReaderStateCall],
    ) -> Blocking<Vec<ReaderStateReturn>> {
        match self.get_status_change(context, 0, readers) {
            Err(ScardCode::E_TIMEOUT) if timeout != 0 => {
                match self
                    .held(context)
                    .map(|(id, _)| id)
                    .and_then(|id| self.wait_for_change(id, timeout, readers))
                {
                    Ok(()) => Blocking::Pending,
                    Err(code) => Blocking::Ready(Err(code)),
                }
            }
            now => Blocking::Ready(now),
        }
    }

    fn call_pending(&mut self, token: PendingToken) {
        if let Some(job) = self.jobs.last_mut() {
            job.token.get_or_insert(token);
        }
    }

    fn call_abandoned(&mut self, token: PendingToken) {
        self.ready.retain(|(_, ready, _)| *ready != token);
        if let Some(at) = self.jobs.iter().position(|job| job.token == Some(token)) {
            self.jobs.remove(at).retire();
        }
    }

    fn connect(
        &mut self,
        context: &ScardContext,
        reader: &str,
        share: u32,
        preferred: u32,
    ) -> Result<(ScardHandle, u32), ScardCode> {
        let (owner, held) = self.held(context)?;
        let scope = held.scope;
        if self.cards.len() + self.parted.len() >= MAX_CARDS {
            return Err(ScardCode::E_NO_MEMORY);
        }
        let (share, preferred) = (share_mode(share)?, protocols(preferred)?);
        let reader = self.name(reader)?;
        // `pcsc-lite` would wait for a transaction that only this thread can end.
        if locked(&self.shared.claims).contains_key(&reader) {
            return Err(ScardCode::E_SHARING_VIOLATION);
        }
        // A context per connection: `pcsc-lite` runs the calls on one context one at a time.
        let open = move |reader: &CString| {
            Context::establish(scope)
                .and_then(|service| service.connect(reader, share, preferred))
                .map_err(code)
        };
        let card = if BOUNDED {
            if self.shared.is_stuck(&reader) {
                return Err(ScardCode::E_SHARING_VIOLATION);
            }
            if self.live_threads() >= MAX_WAITING {
                return Err(ScardCode::E_NO_MEMORY);
            }
            let name = reader.clone();
            bounded(&self.shared, &reader, self.limit(), true, move |turn| {
                let card = open(&name);
                if turn.proceed() {
                    return Some(card);
                }
                if let Ok(card) = card {
                    let _ = card.disconnect(Disposition::LeaveCard);
                }
                None
            })??
        } else {
            open(&reader)?
        };
        let active = protocol_value(card.active_protocol());
        let id = self.next();
        let handle = ScardHandle::new(context.clone(), &id.to_le_bytes())
            .map_err(|_| ScardCode::F_INTERNAL_ERROR)?;
        let link = Arc::new(Link {
            id,
            reader,
            shared: Arc::clone(&self.shared),
            limit: self.limit(),
            card: Mutex::new(Some(card)),
            parting: Mutex::new(None),
        });
        self.cards.insert(
            id,
            Connected {
                context: owner,
                link,
                features: Vec::new(),
            },
        );
        Ok((handle, active))
    }

    fn reconnect(
        &mut self,
        handle: &ScardHandle,
        share: u32,
        preferred: u32,
        initialization: u32,
    ) -> Result<u32, ScardCode> {
        let (share, preferred) = (share_mode(share)?, protocols(preferred)?);
        let initialization = disposition(initialization)?;
        if BOUNDED && share == ShareMode::Exclusive {
            self.reconnect_exclusive(handle, preferred, initialization)
        } else {
            let link = &self.connected(handle)?.1.link;
            let ours = self.shared.held_by(&link.reader, link.id);
            let outcome = self.in_turn(handle, move |card| {
                card.reconnect(share, preferred, initialization)
            });
            if BOUNDED && !ours && outcome.is_ok() {
                self.with_card(handle, |card| {
                    release_left_lock(card);
                    Ok(())
                })?;
            }
            outcome
        }
        .map(protocol_value)
    }

    fn disconnect(&mut self, handle: &ScardHandle, how: u32) -> Result<(), ScardCode> {
        let how = disposition(how)?;
        let (id, _) = self.connected(handle)?;
        let Some(connected) = self.cards.remove(&id) else {
            return Err(ScardCode::E_INVALID_HANDLE);
        };
        // A `BeginTransaction` still pending on it is answered now; its thread gives the transaction back.
        let (ended, kept): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.jobs)
                .into_iter()
                .partition(|job| match &job.waiting {
                    Waiting::Transaction { link, .. } => link.id == id,
                    Waiting::Change { .. } => false,
                });
        self.jobs = kept;
        for job in ended {
            if let Some(token) = job.token {
                let answer = Return::Long {
                    code: ScardCode::E_INVALID_HANDLE,
                };
                self.ready.push((job.context, token, answer));
                if let Some(waker) = &self.waker {
                    waker();
                }
            }
            job.retire();
        }
        let link = connected.link;
        *locked(&link.parting) = Some(how);
        if self.shared.held_by_other(&link.reader, link.id) {
            self.parted.push(link);
            return Ok(());
        }
        // A thread still in `BeginTransaction` holds the connection: it disconnects when it lets go.
        let Some(link) = Arc::into_inner(link) else {
            return Ok(());
        };
        let card = locked(&link.card).take();
        let outcome = card.map_or(Ok(()), |card| {
            close_card(&link.shared, &link.reader, link.limit, card, how)
        });
        drop(link);
        self.flush_parted();
        outcome
    }

    fn begin_transaction(&mut self, handle: &ScardHandle) -> Result<(), ScardCode> {
        let link = Arc::clone(&self.connected(handle)?.1.link);
        self.shared.claim(&link.reader, link.id)?;
        let outcome = self.with_card(handle, Card::begin_transaction);
        if outcome.is_err() {
            self.shared.unclaim(&link.reader, link.id);
        }
        outcome
    }

    fn begin_transaction_deferred(&mut self, handle: &ScardHandle) -> Blocking<()> {
        self.start_transaction(handle)
            .unwrap_or_else(|code| Blocking::Ready(Err(code)))
    }

    fn end_transaction(&mut self, handle: &ScardHandle, how: u32) -> Result<(), ScardCode> {
        let how = disposition(how)?;
        let outcome = self.with_card(handle, |card| card.end_transaction(how));
        if matches!(
            outcome,
            Ok(()) | Err(ScardCode::W_RESET_CARD | ScardCode::W_REMOVED_CARD)
        ) {
            let link = &self.connected(handle)?.1.link;
            self.shared.unclaim(&link.reader, link.id);
            self.flush_parted();
        }
        outcome
    }

    fn state(&mut self, handle: &ScardHandle) -> Result<CardState, ScardCode> {
        // `SCardState` is `WinSCard`'s alone; `SCardStatus` says the same on both systems.
        let status = self.in_turn(handle, |card| card.status())?;
        let protocol = protocol_value(status.protocol);
        Ok(CardState {
            state: state_value(status.state, protocol),
            protocol,
            atr: status.atr.into(),
        })
    }

    fn status(&mut self, handle: &ScardHandle) -> Result<CardStatus, ScardCode> {
        let mut status = self.in_turn(handle, |card| card.status())?;
        status.atr.truncate(MAX_STATUS_ATR);
        let protocol = protocol_value(status.protocol);
        Ok(CardStatus {
            reader_names: status
                .reader_names
                .iter()
                .map(|name| name.to_string_lossy().into_owned())
                .collect(),
            state: state_value(status.state, protocol),
            protocol,
            atr: status.atr.into(),
        })
    }

    fn transmit(
        &mut self,
        handle: &ScardHandle,
        send_pci: &IoRequest,
        send: &[u8],
        recv_pci: Option<&IoRequest>,
    ) -> Result<TransmitResponse, ScardCode> {
        let named = match send_pci.protocol {
            value::SCARD_PROTOCOL_UNDEFINED => None,
            protocol => Some(protocols(protocol)?),
        };
        let extra = send_pci.extra.as_slice().to_vec();
        let mut receive = recv_pci.map(|pci| Pci {
            protocol: ProtocolMask::UNDEFINED,
            extra: pci.extra.as_slice().to_vec(),
        });
        let send = send.to_vec();
        let (data, received, active) = self.in_turn(handle, move |card| {
            let active = card.active_protocol();
            let pci = Pci {
                protocol: named.unwrap_or(active),
                extra,
            };
            let mut data = vec![0; MAX_RESPONSE];
            card.transmit_with(&pci, &send, receive.as_mut(), &mut data)
                .map(|length| {
                    data.truncate(length);
                    (data, receive, active)
                })
        })?;
        Ok(TransmitResponse {
            recv_pci: received.map(|pci| IoRequest {
                protocol: protocol_value(active),
                extra: pci.extra.into(),
            }),
            data: data.into(),
        })
    }

    fn control(
        &mut self,
        handle: &ScardHandle,
        control_code: u32,
        input: &[u8],
    ) -> Result<Vec<u8>, ScardCode> {
        let (id, connected) = self.connected(handle)?;
        let local = local_control_code(control_code);
        let lists = local == pcsckit::control_code(GET_FEATURE_REQUEST);
        if !may_control(control_code, self.every_control_code, &connected.features) {
            return Err(ScardCode::E_UNSUPPORTED_FEATURE);
        }
        let mut output = vec![0; MAX_CONTROL];
        let length = self.with_card(handle, |card| card.control(local, input, &mut output))?;
        output.truncate(length);
        if let Some(connected) = self.cards.get_mut(&id).filter(|_| lists) {
            connected.features = permitted_features(&output);
        }
        Ok(output)
    }

    fn get_attrib(&mut self, handle: &ScardHandle, attr_id: u32) -> Result<Vec<u8>, ScardCode> {
        self.with_card(handle, |card| card.attribute(attr_id))
    }

    fn set_attrib(
        &mut self,
        handle: &ScardHandle,
        attr_id: u32,
        attr: &[u8],
    ) -> Result<(), ScardCode> {
        self.connected(handle)?;
        if !self.set_attribute {
            return Err(ScardCode::E_UNSUPPORTED_FEATURE);
        }
        self.with_card(handle, |card| card.set_attribute(attr_id, attr))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        code, disposition, local_control_code, may_control, permitted_features, protocol_value,
        protocols, share_mode, state_from_bits,
    };
    use pcsckit::{Disposition, Error, ProtocolMask, ShareMode};
    use rdpkit::scard::ScardCode;

    /// The numbers of MS-RDPESC 2.2.4 to 2.2.6 and 2.2.2.15, written here as the server sends them.
    #[test]
    fn the_protocols_numbers_map_to_the_services_meanings() {
        assert_eq!(share_mode(1), Ok(ShareMode::Exclusive));
        assert_eq!(share_mode(2), Ok(ShareMode::Shared));
        assert_eq!(share_mode(3), Ok(ShareMode::Direct));
        assert_eq!(share_mode(0), Err(ScardCode::E_INVALID_VALUE));
        assert_eq!(protocols(0), Ok(ProtocolMask(0)));
        assert_eq!(protocols(1), Ok(ProtocolMask(1)));
        assert_eq!(protocols(2), Ok(ProtocolMask(2)));
        assert_eq!(protocols(3), Ok(ProtocolMask(3)));
        assert_eq!(protocols(0x8000_0000), Ok(ProtocolMask(3)));
        assert_eq!(protocols(4), Err(ScardCode::E_INVALID_VALUE));
        let raw = if cfg!(windows) { 0x1_0000 } else { 4 };
        assert_eq!(protocols(0x1_0000), Ok(ProtocolMask(raw)));
        assert_eq!(protocol_value(ProtocolMask(raw)), 0x1_0000);
        assert_eq!(protocol_value(ProtocolMask(2)), 2);
        assert_eq!(disposition(0), Ok(Disposition::LeaveCard));
        assert_eq!(disposition(3), Ok(Disposition::EjectCard));
        assert_eq!(disposition(4), Err(ScardCode::E_INVALID_VALUE));
    }

    #[test]
    fn pcsc_lites_state_bits_become_winscards_numbers() {
        assert_eq!(state_from_bits(0x01, 0), 0);
        assert_eq!(state_from_bits(0x02, 0), 1);
        assert_eq!(state_from_bits(0x04, 0), 2);
        assert_eq!(state_from_bits(0x34, 0), 5);
        assert_eq!(state_from_bits(0x34, 2), 6);
        assert_eq!(state_from_bits(0x44, 2), 6);
        assert_eq!(state_from_bits(0, 0), 0);
    }

    /// `CM_IOCTL_GET_FEATURE_REQUEST` as a Windows server sends it.
    #[test]
    fn a_servers_control_code_becomes_the_local_one() {
        let sent = (0x31 << 16) | (3400 << 2);
        let local = if cfg!(windows) {
            sent
        } else {
            0x4200_0000 + 3400
        };
        assert_eq!(local_control_code(sent), local);
        assert_eq!(local_control_code(0x4233_0006), 0x4233_0006);
    }

    #[test]
    fn a_feature_list_names_only_the_pin_entry_codes() {
        let entry = |tag: u8, code: u8| [tag, 4, 0x42, 0, 0, code];
        let list: Vec<u8> = [1, 6, 7, 8, 9, 10, 18, 19, 20]
            .iter()
            .flat_map(|&tag| entry(tag, tag))
            .collect();
        let named: Vec<u32> = [1, 6, 7, 10, 18].iter().map(|n| 0x4200_0000 + n).collect();
        assert_eq!(permitted_features(&list), named);
        // A truncated entry ends the list.
        assert_eq!(permitted_features(&[6, 4, 0x42]), []);
    }

    #[test]
    fn the_driver_gets_the_feature_request_and_what_it_listed() {
        let request = (0x31 << 16) | (3400 << 2);
        let other = (0x31 << 16) | (2048 << 2);
        assert!(may_control(request, false, &[]));
        assert!(!may_control(other, false, &[]));
        assert!(may_control(other, false, &[other]));
        assert!(may_control(other, true, &[]));
    }

    /// An unsupported feature has one value towards the server, whatever this system calls it.
    #[test]
    fn errors_are_passed_on_in_windows_numbering() {
        assert_eq!(code(Error::UNSUPPORTED_FEATURE), ScardCode(0x8010_0022));
        assert_eq!(code(Error::TIMEOUT), ScardCode::E_TIMEOUT);
        assert_eq!(code(Error::REMOVED_CARD), ScardCode::W_REMOVED_CARD);
    }
}
