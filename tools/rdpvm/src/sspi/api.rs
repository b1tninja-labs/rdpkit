//! The safe types over `secur32.rs`. Documented at the module root.

use core::fmt;
use core::ops::{Deref, DerefMut};

use super::secur32::{self, Context, Credential, Failure, Leg};

/// Context requirement flags of the client (`ISC_REQ_*`) for [`ClientContext::new`]. The flags a client context
/// reports ([`SecurityContext::attributes`], `ISC_RET_*`) use the same bits for these.
pub mod requirements {
    /// `ISC_REQ_DELEGATE`.
    pub const DELEGATE: u32 = 0x0000_0001;
    /// `ISC_REQ_MUTUAL_AUTH`.
    pub const MUTUAL_AUTH: u32 = 0x0000_0002;
    /// `ISC_REQ_REPLAY_DETECT`.
    pub const REPLAY_DETECT: u32 = 0x0000_0004;
    /// `ISC_REQ_SEQUENCE_DETECT`.
    pub const SEQUENCE_DETECT: u32 = 0x0000_0008;
    /// `ISC_REQ_CONFIDENTIALITY`.
    pub const CONFIDENTIALITY: u32 = 0x0000_0010;
    /// `ISC_REQ_INTEGRITY`.
    pub const INTEGRITY: u32 = 0x0001_0000;
    /// What a `CredSSP` client needs: mutual authentication, sealed and signed messages, replay and sequence checks.
    /// No delegation: `CredSSP` hands credentials over in its own message, not through the context.
    pub const CREDSSP: u32 =
        MUTUAL_AUTH | REPLAY_DETECT | SEQUENCE_DETECT | CONFIDENTIALITY | INTEGRITY;
}

/// Context requirement flags of the server (`ASC_REQ_*`) for [`ServerContext::new`]; the reported `ASC_RET_*` flags
/// use the same bits for these. `INTEGRITY` differs from the client's value.
pub mod accept_requirements {
    /// `ASC_REQ_MUTUAL_AUTH`.
    pub const MUTUAL_AUTH: u32 = 0x0000_0002;
    /// `ASC_REQ_REPLAY_DETECT`.
    pub const REPLAY_DETECT: u32 = 0x0000_0004;
    /// `ASC_REQ_SEQUENCE_DETECT`.
    pub const SEQUENCE_DETECT: u32 = 0x0000_0008;
    /// `ASC_REQ_CONFIDENTIALITY`.
    pub const CONFIDENTIALITY: u32 = 0x0000_0010;
    /// `ASC_REQ_INTEGRITY`.
    pub const INTEGRITY: u32 = 0x0002_0000;
    /// The counterpart of [`super::requirements::CREDSSP`].
    pub const CREDSSP: u32 =
        MUTUAL_AUTH | REPLAY_DETECT | SEQUENCE_DETECT | CONFIDENTIALITY | INTEGRITY;
}

/// `ASC_RET_NULL_SESSION`: the server's context was established with nobody behind it (an anonymous `NTLM` client).
const ASC_RET_NULL_SESSION: u32 = 0x0010_0000;

/// `SECQOP_WRAP_NO_ENCRYPT`: the message was signed and not encrypted.
pub const SECQOP_WRAP_NO_ENCRYPT: u32 = 0x8000_0001;

/// A `SECURITY_STATUS` value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Status(pub i32);

// The values are written as `winerror.h` writes them; the type is a signed `LONG`.
#[allow(clippy::cast_possible_wrap)]
impl Status {
    /// `SEC_E_INVALID_HANDLE`.
    pub const INVALID_HANDLE: Self = Self(0x8009_0301_u32 as i32);
    /// `SEC_E_UNSUPPORTED_FUNCTION`.
    pub const UNSUPPORTED_FUNCTION: Self = Self(0x8009_0302_u32 as i32);
    /// `SEC_E_TARGET_UNKNOWN`.
    pub const TARGET_UNKNOWN: Self = Self(0x8009_0303_u32 as i32);
    /// `SEC_E_INTERNAL_ERROR`.
    pub const INTERNAL_ERROR: Self = Self(0x8009_0304_u32 as i32);
    /// `SEC_E_INVALID_TOKEN`.
    pub const INVALID_TOKEN: Self = Self(0x8009_0308_u32 as i32);
    /// `SEC_E_QOP_NOT_SUPPORTED`.
    pub const QOP_NOT_SUPPORTED: Self = Self(0x8009_030A_u32 as i32);
    /// `SEC_E_LOGON_DENIED`.
    pub const LOGON_DENIED: Self = Self(0x8009_030C_u32 as i32);
    /// `SEC_E_NO_CREDENTIALS`.
    pub const NO_CREDENTIALS: Self = Self(0x8009_030E_u32 as i32);
    /// `SEC_E_MESSAGE_ALTERED`.
    pub const MESSAGE_ALTERED: Self = Self(0x8009_030F_u32 as i32);
    /// `SEC_E_OUT_OF_SEQUENCE`.
    pub const OUT_OF_SEQUENCE: Self = Self(0x8009_0310_u32 as i32);
    /// `SEC_E_NO_AUTHENTICATING_AUTHORITY`.
    pub const NO_AUTHENTICATING_AUTHORITY: Self = Self(0x8009_0311_u32 as i32);
    /// `SEC_E_WRONG_PRINCIPAL`.
    pub const WRONG_PRINCIPAL: Self = Self(0x8009_0322_u32 as i32);

    /// The symbolic name, for the values above.
    #[must_use]
    pub fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::INVALID_HANDLE => "SEC_E_INVALID_HANDLE",
            Self::UNSUPPORTED_FUNCTION => "SEC_E_UNSUPPORTED_FUNCTION",
            Self::TARGET_UNKNOWN => "SEC_E_TARGET_UNKNOWN",
            Self::INTERNAL_ERROR => "SEC_E_INTERNAL_ERROR",
            Self::INVALID_TOKEN => "SEC_E_INVALID_TOKEN",
            Self::QOP_NOT_SUPPORTED => "SEC_E_QOP_NOT_SUPPORTED",
            Self::LOGON_DENIED => "SEC_E_LOGON_DENIED",
            Self::NO_CREDENTIALS => "SEC_E_NO_CREDENTIALS",
            Self::MESSAGE_ALTERED => "SEC_E_MESSAGE_ALTERED",
            Self::OUT_OF_SEQUENCE => "SEC_E_OUT_OF_SEQUENCE",
            Self::NO_AUTHENTICATING_AUTHORITY => "SEC_E_NO_AUTHENTICATING_AUTHORITY",
            Self::WRONG_PRINCIPAL => "SEC_E_WRONG_PRINCIPAL",
            _ => return None,
        })
    }
}

impl fmt::Debug for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010X}", self.0)?;
        match self.name() {
            Some(name) => write!(f, " {name}"),
            None => Ok(()),
        }
    }
}

/// An SSPI failure. It names the function and the status and holds nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A secur32 function returned a failure status.
    Sspi {
        /// The function.
        function: &'static str,
        /// What it returned.
        status: Status,
    },
    /// The target name holds a NUL character or is empty.
    TargetName,
    /// The call does not fit the state of the context: a token on the first step or none later, a step after the last
    /// one, or any call on a context that was never started or has failed.
    State,
    /// A length does not fit a `SecBuffer`, or a package returned a buffer outside the one it was given.
    Buffer,
    /// The peer authenticated as nobody. SSPI reports such a session as a success.
    Anonymous,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sspi { function, status } => write!(f, "{function} returned {status:?}"),
            Self::TargetName => f.write_str("the target name is empty or holds a NUL character"),
            Self::State => f.write_str("the call does not fit the state of the security context"),
            Self::Buffer => f.write_str("a security buffer has an impossible length or place"),
            Self::Anonymous => f.write_str("the peer authenticated as nobody"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Failure> for Error {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Call(function, status) => Self::Sspi {
                function,
                status: Status(status),
            },
            Failure::Buffer => Self::Buffer,
            Failure::NoContext => Self::State,
        }
    }
}

/// An outbound `Negotiate` credential handle for the user the calling thread runs as. Freed on drop.
pub struct Credentials(Credential);

impl Credentials {
    /// `AcquireCredentialsHandleW` for outbound use with no principal and no authentication data.
    ///
    /// # Errors
    ///
    /// The status of the call.
    pub fn current_user() -> Result<Self, Error> {
        Ok(Self(Credential::outbound()?))
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials")
    }
}

/// An inbound `Negotiate` credential handle for the user the calling thread runs as. Freed on drop.
pub struct ServerCredentials(Credential);

impl ServerCredentials {
    /// `AcquireCredentialsHandleW` for inbound use with no principal and no authentication data.
    ///
    /// # Errors
    ///
    /// The status of the call.
    pub fn current_user() -> Result<Self, Error> {
        Ok(Self(Credential::inbound()?))
    }
}

impl fmt::Debug for ServerCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerCredentials")
    }
}

/// What one step of either end produced. `Debug` shows the token's length only.
pub struct Step {
    /// The token for the peer; send it when it is not empty, also when `complete` is true.
    pub token: Vec<u8>,
    /// `SEC_E_OK`: the context is established and no further step follows. Otherwise the next step takes the reply.
    pub complete: bool,
}

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Step")
            .field("token_len", &self.token.len())
            .field("complete", &self.complete)
            .finish()
    }
}

/// `SecPkgContext_Sizes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sizes {
    /// The largest authentication token.
    pub max_token: u32,
    /// The largest signature of [`SecurityContext::make_signature`]; zero without integrity.
    pub max_signature: u32,
    /// The preferred message granularity, and the size of the padding buffer of a sealed message.
    pub block_size: u32,
    /// The size of the token buffer of a sealed message; zero without the service.
    pub security_trailer: u32,
}

/// `SecPkgContext_NegotiationInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationInfo {
    /// The name of the package `Negotiate` chose, for instance `Kerberos` or `NTLM`.
    pub package: String,
    /// `SECPKG_NEGOTIATION_*`: 0 is complete.
    pub state: u32,
}

/// A plaintext that [`SecurityContext::decrypt_message`] returned. `Debug` shows the length only.
pub struct Opened {
    /// The plaintext.
    pub data: Vec<u8>,
    /// The quality of protection; [`SECQOP_WRAP_NO_ENCRYPT`] means signed only, which a caller that requires
    /// confidentiality must refuse.
    pub qop: u32,
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("data_len", &self.data.len())
            .field("qop", &self.qop)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Fresh,
    Continuing,
    Complete,
    Failed,
}

/// What a client and a server context share. Reached by dereferencing [`ClientContext`] or [`ServerContext`].
///
/// Nothing here checks that the established context is good enough: the caller compares [`Self::attributes`] with
/// what it needs and [`Self::negotiation_info`] with the packages it accepts.
pub struct SecurityContext {
    context: Context,
    state: State,
}

impl SecurityContext {
    const fn new() -> Self {
        Self {
            context: Context::new(),
            state: State::Fresh,
        }
    }

    /// Records the outcome of a leg.
    fn advance(&mut self, leg: Result<Leg, Failure>) -> Result<Step, Error> {
        match leg {
            Ok(leg) => {
                let complete = leg.status == secur32::SEC_E_OK;
                self.state = if complete {
                    State::Complete
                } else {
                    State::Continuing
                };
                Ok(Step {
                    token: leg.token,
                    complete,
                })
            }
            Err(failure) => {
                self.state = State::Failed;
                Err(failure.into())
            }
        }
    }

    /// Whether the last step returned `SEC_E_OK`.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.state == State::Complete
    }

    /// The `ISC_RET_*` (client) or `ASC_RET_*` (server) flags of the last successful step; judge them only once
    /// [`Self::is_complete`].
    #[must_use]
    pub fn attributes(&self) -> u32 {
        self.context.attributes()
    }

    /// `QueryContextAttributesW(SECPKG_ATTR_SIZES)`.
    ///
    /// # Errors
    ///
    /// [`Error::State`] without a context, or the status of the call.
    pub fn sizes(&mut self) -> Result<Sizes, Error> {
        let raw = self.context.sizes()?;
        Ok(Sizes {
            max_token: raw.max_token,
            max_signature: raw.max_signature,
            block_size: raw.block_size,
            security_trailer: raw.security_trailer,
        })
    }

    /// `QueryContextAttributesW(SECPKG_ATTR_NEGOTIATION_INFO)`.
    ///
    /// # Errors
    ///
    /// [`Error::State`] without a context, or the status of the call.
    pub fn negotiation_info(&mut self) -> Result<NegotiationInfo, Error> {
        let (package, state) = self.context.negotiation_info()?;
        Ok(NegotiationInfo { package, state })
    }

    /// `EncryptMessage`. The result is the token, data and padding buffers joined, the form `GSS_Unwrap` reads.
    /// `sequence` is the caller's message number, or zero for a caller that keeps none.
    ///
    /// # Errors
    ///
    /// [`Error::State`] without a context, or the status of the call.
    pub fn encrypt_message(&mut self, sequence: u32, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.context.encrypt(sequence, plaintext)?)
    }

    /// `DecryptMessage` of a joined message from the peer (`GSS_Wrap` form). `sequence` is the number the caller
    /// expects, or zero.
    ///
    /// # Errors
    ///
    /// [`Error::State`] without a context, or the status of the call.
    pub fn decrypt_message(&mut self, sequence: u32, wrapped: &[u8]) -> Result<Opened, Error> {
        let (data, qop) = self.context.decrypt(sequence, wrapped)?;
        Ok(Opened { data, qop })
    }

    /// `MakeSignature`: the signature of `message`, which travels apart from it.
    ///
    /// # Errors
    ///
    /// [`Error::State`] without a context, or the status of the call.
    pub fn make_signature(&mut self, sequence: u32, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.context.make_signature(sequence, message)?)
    }

    /// `VerifySignature`: the quality of protection of a good signature.
    ///
    /// # Errors
    ///
    /// [`Error::State`] without a context, or the status of the call, among them [`Status::MESSAGE_ALTERED`] and
    /// [`Status::OUT_OF_SEQUENCE`].
    pub fn verify_signature(
        &mut self,
        sequence: u32,
        message: &[u8],
        signature: &[u8],
    ) -> Result<u32, Error> {
        Ok(self
            .context
            .verify_signature(sequence, message, signature)?)
    }
}

impl fmt::Debug for SecurityContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityContext")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The client end of one security context. It owns its credential handle; the context is deleted before the
/// credential is freed.
pub struct ClientContext {
    // Field order is drop order: the context goes first.
    context: SecurityContext,
    credentials: Credentials,
    target: Vec<u16>,
    requirements: u32,
}

impl ClientContext {
    /// A context toward `target_name`, a service principal name, asking for `requirements`
    /// (see [`requirements`]). Nothing is sent or called until [`Self::step`].
    ///
    /// # Errors
    ///
    /// [`Error::TargetName`].
    pub fn new(
        credentials: Credentials,
        target_name: &str,
        requirements: u32,
    ) -> Result<Self, Error> {
        if target_name.is_empty() || target_name.contains('\0') {
            return Err(Error::TargetName);
        }
        let target = secur32::wide(target_name);
        Ok(Self {
            context: SecurityContext::new(),
            credentials,
            target,
            requirements,
        })
    }

    /// One `InitializeSecurityContextW`: `None` on the first step, the peer's token afterwards. A failed call ends the
    /// context.
    ///
    /// # Errors
    ///
    /// [`Error::State`] for a token that is missing or out of place, which leaves the context as it was, and the status
    /// of the call.
    pub fn step(&mut self, input: Option<&[u8]>) -> Result<Step, Error> {
        let fits = match self.context.state {
            State::Fresh => input.is_none(),
            State::Continuing => input.is_some(),
            State::Complete | State::Failed => false,
        };
        if !fits {
            return Err(Error::State);
        }
        let leg = self.context.context.initialize(
            &mut self.credentials.0,
            &self.target,
            self.requirements,
            input,
        );
        self.context.advance(leg)
    }
}

impl fmt::Debug for ClientContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientContext")
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

impl Deref for ClientContext {
    type Target = SecurityContext;

    fn deref(&self) -> &SecurityContext {
        &self.context
    }
}

impl DerefMut for ClientContext {
    fn deref_mut(&mut self) -> &mut SecurityContext {
        &mut self.context
    }
}

/// The server end of one security context. It owns its credential handle.
///
/// It does not report **who** authenticated, so completion means only that the peer holds some account this machine
/// accepts: do not authorise anything on it alone.
#[derive(Debug)]
pub struct ServerContext {
    // Field order is drop order: the context goes first.
    context: SecurityContext,
    credentials: ServerCredentials,
    requirements: u32,
}

impl ServerContext {
    /// A context that asks for `requirements` (see [`accept_requirements`]).
    #[must_use]
    pub fn new(credentials: ServerCredentials, requirements: u32) -> Self {
        Self {
            context: SecurityContext::new(),
            credentials,
            requirements,
        }
    }

    /// One `AcceptSecurityContext` with the client's token. A failed call ends the context.
    ///
    /// # Errors
    ///
    /// [`Error::State`] after the last step or a failed one, and the status of the call.
    pub fn step(&mut self, input: &[u8]) -> Result<Step, Error> {
        if matches!(self.context.state, State::Complete | State::Failed) {
            return Err(Error::State);
        }
        let leg = self
            .context
            .context
            .accept(&mut self.credentials.0, self.requirements, input);
        let step = self.context.advance(leg)?;
        if step.complete && self.context.attributes() & ASC_RET_NULL_SESSION != 0 {
            self.context.state = State::Failed;
            return Err(Error::Anonymous);
        }
        Ok(step)
    }
}

impl Deref for ServerContext {
    type Target = SecurityContext;

    fn deref(&self) -> &SecurityContext {
        &self.context
    }
}

impl DerefMut for ServerContext {
    fn deref_mut(&mut self) -> &mut SecurityContext {
        &mut self.context
    }
}
