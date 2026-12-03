//! The `CredSSP` server side (MS-CSSP 3.1.5), sans I/O: NTLM, SPNEGO with mechanism fallback, and
//! Kerberos AP-REQ acceptance.
//!
//! [`CredSspServer`] is the counterpart of [`crate::credssp::CredSsp`]. Each client `TSRequest` goes
//! into [`CredSspServer::receive`], which yields the next server `TSRequest`; the last one (the
//! `authInfo`) yields `None` and leaves the delegated [`TsCredentials`] in
//! [`CredSspServer::credentials`]. The caller owns the TLS channel and supplies the
//! `SubjectPublicKey` of the certificate it presented ([`CredSspServerConfig::public_key`]), the clock
//! and every random value; nothing here reads a socket, a clock or an RNG.
//!
//! What the caller provides, as traits so that no credential store is built in:
//!
//! * [`CredentialLookup`] answers, per account, with the `NTOWFv2` key (MS-NLMP 3.3.2), never the
//!   password, and the server validates the `NTLMv2_RESPONSE` and the MIC against it.
//! * [`KerberosAcceptor`] opens the ticket with the service key ([`AcceptedTicket`]) and keeps the
//!   replay cache. [`ServiceKeyAcceptor`] does both with [`crate::kerberos::EncTicketPart`]; the PAC
//!   and any authorization are the caller's (`docs/notes/credssp-server.md`).
//!
//! SPNEGO is detected from the first token: a framed `NegTokenInit` selects SPNEGO (RFC 4178), a
//! bare `NTLMSSP` NEGOTIATE selects bare NTLM. The acceptor takes the first mechanism of the
//! initiator's list that it supports; when that is not the initiator's first choice it answers with
//! `supportedMech` and no token (RFC 4178 section 3.2) and waits for the initiator to send the
//! mechanism's first token again, and the `mechListMIC` is then required (RFC 4178 section 5).
//!
//! Failures: every error ends the exchange. When the client offered version 3 or higher,
//! [`CredSspServer::error_response`] gives the `TSRequest` with `errorCode` that MS-CSSP 3.1.5
//! step 2 says the server SHOULD send. No error carries a credential: payloads are `&'static str`.
//!
//! Policy beyond the MUSTs of the specifications is opt-in and lives in [`NtlmServerPolicy`]
//! (channel bindings, `MaxLifetime` freshness, target name) and [`KerberosServerPolicy`] (channel
//! bindings, the integrity error code, the skew-recovery `e-data`), set with
//! [`CredSspServer::with_ntlm_policy`] and [`CredSspServer::with_kerberos_policy`].
//!
//! Self-consistency only: tested against [`crate::credssp::CredSsp`], which shares the primitives
//! and the readings of the specifications. Nothing was checked against a Windows client.

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::credssp::{
    AV_FLAG_MIC_PROVIDED, AV_FLAG_UNVERIFIED_TARGET_NAME, AuthenticateMessage, AvPair,
    ChallengeMessage, NegotiateMessage, NtlmSession, Role, STRENGTH_FLAGS, SecretKey,
    TsCredentials, TsRequest, Version, Wiped, av, channel_bindings_hash, client_binding_hash,
    compute_mic, crypto, encode_av_pairs, flag, parse_av_pairs, public_key_plus_one,
    server_binding_hash,
};
use crate::kerberos::{
    ApRep, ApReq, Authenticator, CKSUM_GSS, EncApRepPart, EncTicketPart, EncryptedData,
    EncryptionKey, GssContext, KERB_AP_OPTIONS_CBT, KRB_AP_ERR_BAD_INTEGRITY, KRB_AP_ERR_BADKEYVER,
    KRB_AP_ERR_BADMATCH, KRB_AP_ERR_INAPP_CKSUM, KRB_AP_ERR_MODIFIED, KRB_AP_ERR_MSG_TYPE,
    KRB_AP_ERR_NOKEY, KRB_AP_ERR_NOT_US, KRB_AP_ERR_REPEAT, KRB_AP_ERR_SKEW,
    KRB_AP_ERR_TKT_EXPIRED, KRB_AP_ERR_TKT_NYV, KRB_AP_PATH_NOT_ACCEPTED, KRB_ERR_GENERIC,
    KerbErrorData, KerberosTime, KrbError, OID_MS_KERBEROS_V5, PrincipalName, TOK_AP_REP,
    TOK_AP_REQ, TOK_ERROR, Ticket, TicketTime, WrapStyle, ap_options_from_authorization_data,
    flag as krb_flag, gss_flag, gss_frame, gss_unframe, names_eq, principals_eq, usage,
};
use crate::spnego::{
    NegState, NegTokenResp, NegotiationToken, OID_KERBEROS_V5, OID_NTLM,
    decode_initial_context_token, decode_negotiation_token, mech_list_der,
};

/// `STATUS_LOGON_FAILURE` (MS-ERREF 2.3.1), the `errorCode` sent for every failure.
pub const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;

/// Which mechanism authenticated the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    /// NTLM (MS-NLMP), bare or under SPNEGO.
    Ntlm,
    /// Kerberos (MS-KILE), under SPNEGO.
    Kerberos,
}

/// Who the client proved to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// The mechanism that authenticated it.
    pub mechanism: Mechanism,
    /// The NTLM `DomainName` as sent, or the Kerberos realm.
    pub realm_or_domain: String,
    /// The NTLM `UserName` as sent, or the Kerberos principal's components joined with `/`.
    pub name: String,
}

// ---------------------------------------------------------------------------------------------
// What the caller provides
// ---------------------------------------------------------------------------------------------

/// The account database of the NTLM leg. Return the `NTOWFv2` of the account (MS-NLMP 3.3.2), which
/// [`crate::credssp::ntowf_v2`] computes from a [`crate::credssp::Credentials`]. `user` and `domain`
/// are exactly what the client sent in its AUTHENTICATE, which is also what `NTOWFv2` is keyed on.
///
/// An unknown account and a wrong password produce the same error, so the lookup result does not
/// distinguish them to the peer.
pub trait CredentialLookup {
    /// The key for `user` in `domain`, or `None` for an unknown account.
    fn ntowf_v2(&self, user: &str, domain: &str) -> Option<SecretKey>;
}

/// What [`KerberosAcceptor::open_ticket`] returns after decrypting a ticket with the service key.
pub struct AcceptedTicket {
    /// The ticket's session key (`key` of `EncTicketPart`).
    pub session_key: EncryptionKey,
    /// The client realm of the ticket (`crealm`).
    pub crealm: String,
    /// The client name of the ticket (`cname`).
    pub cname: PrincipalName,
}

impl fmt::Debug for AcceptedTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptedTicket")
            .field("session_key", &self.session_key)
            .field("crealm", &self.crealm)
            .field("cname", &self.cname)
            .finish()
    }
}

/// The service side of the Kerberos AP exchange (RFC 4120 3.2.3 to 3.2.4), minus the parts this
/// crate has no decoder for.
pub trait KerberosAcceptor {
    /// Decrypt `ticket` with the service key and return its session key and client name. The
    /// implementor checks everything inside `EncTicketPart`: validity period, flags, transited
    /// realms, and what it will do with the PAC. An error refuses the client.
    ///
    /// # Errors
    ///
    /// Any [`Error`]; the exchange fails.
    fn open_ticket(&mut self, ticket: &Ticket) -> Result<AcceptedTicket, Error>;

    /// Whether an authenticator with this client and time was seen before, recording it if not
    /// (RFC 4120 3.2.3: the replay cache). Called only after the authenticator decrypted under the
    /// session key and matched the ticket.
    fn replayed(
        &mut self,
        crealm: &str,
        cname: &PrincipalName,
        ctime: KerberosTime,
        cusec: u32,
    ) -> bool;

    /// The `KRB-ERROR` code ([`crate::kerberos::KRB_AP_ERR_TKT_EXPIRED`] and the other codes of
    /// RFC 4120 7.5.9) of the last [`KerberosAcceptor::open_ticket`] refusal, if the implementor
    /// can name one. The server sends it to the client; without one it sends
    /// `KRB_AP_ERR_BAD_INTEGRITY`, the code RFC 4120 3.2.3 gives for a ticket that does not open.
    fn failure_code(&self) -> Option<i32> {
        None
    }

    /// The realm and name of the service this acceptor is, used in a `KRB-ERROR` when the ticket
    /// could not be read far enough to copy them from it. Without one such an error is not sent.
    fn service_name(&self) -> Option<(String, PrincipalName)> {
        None
    }
}

/// A [`KerberosAcceptor`] that opens tickets itself: the service keys, the ticket checks of
/// RFC 4120 3.2.3 and 5.3, and a bounded replay cache. It has no clock; [`Self::set_now`] gives
/// it the same instant as [`KerberosServerConfig::now`].
///
/// What it checks, in order: the ticket is for this service ([`Self::with_service`], when set),
/// a key of the ticket's `etype` and key version is held, the ticket decrypts under it
/// ([`EncTicketPart::open`]), a non-empty `transited` has the `transited-policy-checked` flag
/// (RFC 4120 5.3: an application server that cannot check the field itself must reject, and this
/// crate does not expand `DOMAIN-X500-COMPRESS`), and the start and end times and the `invalid`
/// flag ([`EncTicketPart::check_validity`], skew from [`Self::new`]).
///
/// What it does not check: the client's address against `caddr` (the crate has no peer
/// address; RFC 4120 5.3 itself calls addresses unreliable behind NAT), the PAC, and any
/// authorization. [`Self::take_ticket`] hands the whole `EncTicketPart` to the caller for those.
///
/// # Replay cache
///
/// RFC 4120 3.2.3 requires a replay cache and says a server that loses it must reject every
/// request until the skew interval has passed. A new acceptor therefore refuses every
/// authenticator until `now` is `skew_secs` past its construction time;
/// [`Self::without_startup_hold`] switches that off, which is only right when the cache is
/// restored from storage or the application has its own replay protection. The cache is bounded:
/// when it is full of unexpired entries a new authenticator is refused, never admitted unrecorded.
/// One acceptor serves one service principal; its entries do not carry the server name.
pub struct ServiceKeyAcceptor {
    keys: Vec<(Option<i32>, EncryptionKey)>,
    service: Option<(String, PrincipalName)>,
    now: KerberosTime,
    skew_secs: u64,
    hold_until: i64,
    seen: BTreeSet<(String, i64, u32)>,
    capacity: usize,
    newest: i64,
    failure: Option<i32>,
    opened: Option<EncTicketPart>,
}

/// The default bound of the replay cache of a [`ServiceKeyAcceptor`].
pub const DEFAULT_REPLAY_CAPACITY: usize = 4096;

impl fmt::Debug for ServiceKeyAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceKeyAcceptor")
            .field("keys", &self.keys.len())
            .field("service", &self.service)
            .field("now", &self.now)
            .field("skew_secs", &self.skew_secs)
            .field("replay_entries", &self.seen.len())
            .finish_non_exhaustive()
    }
}

impl ServiceKeyAcceptor {
    /// An acceptor with no keys, at `now`, allowing `skew_secs` of clock difference.
    #[must_use]
    pub fn new(now: KerberosTime, skew_secs: u64) -> Self {
        Self {
            keys: Vec::new(),
            service: None,
            now,
            skew_secs,
            hold_until: now
                .unix()
                .saturating_add(i64::try_from(skew_secs).unwrap_or(i64::MAX)),
            seen: BTreeSet::new(),
            capacity: DEFAULT_REPLAY_CAPACITY,
            newest: i64::MIN,
            failure: None,
            opened: None,
        }
    }

    /// Add a service key, with its key version number when the KDC numbers them. A ticket whose
    /// `enc-part` carries a `kvno` is tried only against keys with that number, or none.
    #[must_use]
    pub fn with_key(mut self, kvno: Option<i32>, key: EncryptionKey) -> Self {
        self.keys.push((kvno, key));
        self
    }

    /// The service principal this acceptor is: a ticket for another realm or name is refused
    /// with `KRB_AP_ERR_NOT_US`, and the name is what a `KRB-ERROR` is sent in when the ticket
    /// could not be read.
    #[must_use]
    pub fn with_service(mut self, realm: &str, name: PrincipalName) -> Self {
        self.service = Some((String::from(realm), name));
        self
    }

    /// Bound the replay cache to `entries` (at least 1).
    #[must_use]
    pub fn with_replay_capacity(mut self, entries: usize) -> Self {
        self.capacity = entries.max(1);
        self
    }

    /// Do not refuse requests during the first `skew_secs` (see the type documentation).
    #[must_use]
    pub fn without_startup_hold(mut self) -> Self {
        self.hold_until = i64::MIN;
        self
    }

    /// The current time, for the ticket checks and the startup hold. Call it with the value of
    /// [`KerberosServerConfig::now`] before each exchange.
    pub fn set_now(&mut self, now: KerberosTime) {
        self.now = now;
    }

    /// The decoded `EncTicketPart` of the last ticket that [`KerberosAcceptor::open_ticket`]
    /// accepted, once: its flags, `authtime`, `caddr` and `authorization-data` (the PAC) are the
    /// caller's to judge. It holds the session key; the value wipes it when dropped.
    pub fn take_ticket(&mut self) -> Option<EncTicketPart> {
        self.opened.take()
    }

    fn open_checked(&mut self, ticket: &Ticket) -> Result<AcceptedTicket, (i32, Error)> {
        if let Some((realm, name)) = &self.service {
            if !names_eq(realm, &ticket.realm) || !principals_eq(name, &ticket.sname) {
                return Err((
                    KRB_AP_ERR_NOT_US,
                    Error::Invalid("ticket is not for this service"),
                ));
            }
        }
        let etype = ticket.enc_part.etype;
        if !self.keys.iter().any(|(_, k)| k.keytype == etype) {
            return Err((KRB_AP_ERR_NOKEY, Error::Invalid("no service key for etype")));
        }
        let wanted = ticket.enc_part.kvno;
        let mut candidates = self
            .keys
            .iter()
            .filter(|(v, k)| {
                k.keytype == etype && (wanted.is_none() || v.is_none() || *v == wanted)
            })
            .peekable();
        if candidates.peek().is_none() {
            return Err((
                KRB_AP_ERR_BADKEYVER,
                Error::Invalid("no service key of that version"),
            ));
        }
        let part = candidates
            .find_map(|(_, k)| EncTicketPart::open(ticket, k).ok())
            .ok_or((
                KRB_AP_ERR_BAD_INTEGRITY,
                Error::Invalid("ticket does not open"),
            ))?;
        if part.key.enc_type().is_err() {
            return Err((
                KRB_ERR_GENERIC,
                Error::Unsupported("ticket session key type"),
            ));
        }
        if !part.transited.contents.is_empty()
            && part.flags & krb_flag::TRANSITED_POLICY_CHECKED == 0
        {
            return Err((
                KRB_AP_PATH_NOT_ACCEPTED,
                Error::Invalid("transited realms not checked"),
            ));
        }
        match part.check_validity(self.now, self.skew_secs) {
            TicketTime::Valid => {}
            TicketTime::NotYetValid => {
                return Err((KRB_AP_ERR_TKT_NYV, Error::Invalid("ticket not yet valid")));
            }
            TicketTime::Expired => {
                return Err((KRB_AP_ERR_TKT_EXPIRED, Error::Invalid("ticket expired")));
            }
        }
        let accepted = AcceptedTicket {
            session_key: part.key.clone(),
            crealm: part.crealm.clone(),
            cname: part.cname.clone(),
        };
        self.opened = Some(part);
        Ok(accepted)
    }
}

impl KerberosAcceptor for ServiceKeyAcceptor {
    fn open_ticket(&mut self, ticket: &Ticket) -> Result<AcceptedTicket, Error> {
        self.failure = None;
        self.opened = None;
        self.open_checked(ticket).map_err(|(code, e)| {
            self.failure = Some(code);
            e
        })
    }

    fn replayed(
        &mut self,
        crealm: &str,
        cname: &PrincipalName,
        ctime: KerberosTime,
        cusec: u32,
    ) -> bool {
        if self.now.unix() < self.hold_until {
            return true;
        }
        let t = ctime.unix();
        self.newest = self.newest.max(t);
        // An entry older than twice the skew behind the newest authenticator is outside the
        // window of any authenticator that can still pass the skew check: the caller only asks
        // after that check, so `newest` is within the skew of the true time.
        let skew = i64::try_from(self.skew_secs).unwrap_or(i64::MAX);
        let floor = self.newest.saturating_sub(skew.saturating_mul(2));
        self.seen.retain(|(_, ts, _)| *ts >= floor);
        let id = (
            format!("{crealm}/{}", cname.name_string.join("/")).to_lowercase(),
            t,
            cusec,
        );
        if self.seen.contains(&id) || self.seen.len() >= self.capacity {
            return true;
        }
        self.seen.insert(id);
        false
    }

    fn failure_code(&self) -> Option<i32> {
        self.failure
    }

    fn service_name(&self) -> Option<(String, PrincipalName)> {
        self.service.clone()
    }
}

/// The NTLM leg of a [`CredSspServer`].
pub struct NtlmServerConfig {
    /// The account database.
    pub lookup: Box<dyn CredentialLookup>,
    /// `ServerChallenge`: 8 random octets, fresh for every connection.
    pub server_challenge: [u8; 8],
    /// The current time as a FILETIME, sent as `MsvAvTimestamp`. With a timestamp the client must
    /// answer with a MIC (MS-NLMP 3.1.5.1.2), and the server rejects an AUTHENTICATE without one:
    /// that closes the downgrade where the client strips the timestamp.
    pub timestamp: Option<u64>,
    /// The `NetBIOS` computer name, `MsvAvNbComputerName` and `TargetName`.
    pub nb_computer_name: String,
    /// The `NetBIOS` domain name, `MsvAvNbDomainName`.
    pub nb_domain_name: String,
    /// `NTLM` `VERSION` sent when the client asks for it.
    pub version: Option<Version>,
    /// Refuse a client that did not negotiate 128-bit keys.
    pub require_128bit: bool,
}

impl fmt::Debug for NtlmServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtlmServerConfig")
            .field("lookup", &"<account database>")
            .field("timestamp", &self.timestamp)
            .field("nb_computer_name", &self.nb_computer_name)
            .field("nb_domain_name", &self.nb_domain_name)
            .field("require_128bit", &self.require_128bit)
            .finish_non_exhaustive()
    }
}

/// The Kerberos leg of a [`CredSspServer`].
pub struct KerberosServerConfig {
    /// Ticket opening and the replay cache.
    pub acceptor: Box<dyn KerberosAcceptor>,
    /// The current time, for the clock-skew check.
    pub now: KerberosTime,
    /// The permitted difference between `now` and the authenticator's `ctime`, in seconds. No
    /// default: the policy is the caller's (RFC 4120 3.2.3 leaves the tolerance to the server).
    pub max_skew_secs: i64,
    /// The acceptor's subkey, if it asserts one (RFC 4121 2: tokens then use it).
    pub subkey: Option<EncryptionKey>,
    /// The acceptor's first sequence number (`seq-number` of the AP-REP).
    pub seq_number: u32,
    /// Confounder of the AP-REP encryption (the first 16 or 8 octets are used, by cipher).
    ///
    /// # Reuse hazard
    ///
    /// Both confounders are drawn afresh from a secure generator for every connection and are
    /// never equal to each other, as for [`crate::credssp::KerberosConfig::confounders`].
    pub ap_rep_confounder: [u8; 16],
    /// Confounder of the sealed `pubKeyAuth` token.
    pub wrap_confounder: [u8; 16],
    /// How the sealed tokens this side sends are rotated ([`WrapStyle`]).
    pub wrap_style: WrapStyle,
}

impl fmt::Debug for KerberosServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KerberosServerConfig")
            .field("now", &self.now)
            .field("max_skew_secs", &self.max_skew_secs)
            .field("subkey", &self.subkey)
            .field("wrap_style", &self.wrap_style)
            .finish_non_exhaustive()
    }
}

/// The freshness check of MS-NLMP 3.2.5.1.2 ("more than `MaxLifetime` difference from the server
/// time", a SHOULD): the server's clock and the permitted difference, both in the units of a
/// FILETIME (100 ns ticks since 1601).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtlmFreshness {
    /// The server's current time as a FILETIME. The crate reads no clock.
    pub now: u64,
    /// `MaxLifetime` (MS-NLMP 3.1.1.1). The specification gives no value here (its footnotes,
    /// not read, may); the policy is the caller's.
    pub max_lifetime: u64,
}

/// Policy of the NTLM leg beyond what MS-NLMP 3.2.5.1.2 makes a MUST. The default
/// ([`NtlmServerPolicy::default`]) is the permissive one: nothing here is checked, which is what
/// the server did before the policy existed. [`NtlmServerPolicy::strict`] switches on every check
/// that has the inputs it needs.
///
/// Every check runs only after the `NTProofStr` and the MIC have verified, so the data it reads
/// (the `AV_PAIR`s of the `NTLMv2_CLIENT_CHALLENGE`) is authenticated by the account's key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NtlmServerPolicy {
    /// `ServerChannelBindingsUnhashed` (MS-NLMP 3.2.1.2): the octets of the application's
    /// `gss_channel_bindings_struct` ([`crate::credssp::gss_channel_bindings`]). When set, the
    /// AUTHENTICATE MUST carry a nonzero `MsvAvChannelBindings` equal to its MD5 (3.2.5.1.2:
    /// `GSS_S_BAD_BINDINGS` otherwise). MS-CSSP says nothing about channel bindings for the TLS
    /// certificate, so what to put here is the caller's decision.
    pub channel_bindings: Option<Vec<u8>>,
    /// `ApplicationRequiresCBT` (MS-NLMP 3.2.1.2): without `channel_bindings` to compare, a
    /// nonzero `MsvAvChannelBindings` must still be present.
    pub require_channel_bindings: bool,
    /// The `MaxLifetime` check; `None` skips it (the specification says SHOULD).
    pub freshness: Option<NtlmFreshness>,
    /// The `MsvAvTargetName` the client must have sent (the service principal name of this
    /// server). MS-NLMP 3.2.5.1.2 only has the server record the name as
    /// `ClientSuppliedTargetName`; comparing it is this crate's policy, not a MUST. Compared
    /// without regard to case.
    pub expected_target_name: Option<String>,
    /// With `expected_target_name`: also refuse an AUTHENTICATE with no `MsvAvTargetName`, or one
    /// flagged by `MsvAvFlags` bit 0x4 (the client says the name came from an untrusted source,
    /// and 3.2.5.1.2 then has the server discard it). Without this a name that is absent or
    /// flagged is accepted and only a supplied, unflagged one must match.
    pub require_target_name: bool,
}

impl NtlmServerPolicy {
    /// Every check on: the given channel bindings required, the freshness window, the target name.
    #[must_use]
    pub fn strict(
        channel_bindings: Vec<u8>,
        freshness: NtlmFreshness,
        target_name: impl Into<String>,
    ) -> Self {
        Self {
            channel_bindings: Some(channel_bindings),
            require_channel_bindings: true,
            freshness: Some(freshness),
            expected_target_name: Some(target_name.into()),
            require_target_name: true,
        }
    }
}

/// Policy of the Kerberos leg beyond RFC 4120 3.2.3. [`KerberosServerPolicy::default`] sends the
/// skew-recovery data (MS-KILE says SHOULD) and checks nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KerberosServerPolicy {
    /// The octets of the application's `gss_channel_bindings_struct`
    /// ([`crate::credssp::gss_channel_bindings`]); the authenticator's `Bnd` (RFC 4121 4.1.1.2)
    /// must then equal their MD5, else the exchange fails with no `KRB-ERROR` (the failure is a
    /// GSS status, `GSS_S_BAD_BINDINGS`, which has no Kerberos error code). RFC 4121 4.1.1.2 lets
    /// an acceptor without bindings ignore the initiator's.
    pub channel_bindings: Option<Vec<u8>>,
    /// `ApplicationRequiresCBT` (MS-KILE 3.4.1, 3.4.5): refuse an AP-REQ whose `Bnd` is all zero
    /// and whose authorization data does not carry `KERB_AP_OPTIONS_CBT`. MS-KILE says the server
    /// "if so configured, SHOULD" do this; the condition is read literally (both parts), so an
    /// AP-REQ with a zero `Bnd` but the option bit passes.
    pub require_channel_bindings: bool,
    /// Send `KRB_AP_ERR_MODIFIED` (RFC 4120 7.5.9, 41) where MS-KILE 3.4.5 names it, for a ticket
    /// or an authenticator whose decryption failed, instead of `KRB_AP_ERR_BAD_INTEGRITY` (31),
    /// which RFC 4120 3.2.3 names. Default `false`. Which one a Windows client expects is not
    /// established (no capture).
    pub ms_kile_modified_code: bool,
    /// Put a `KERB-ERROR-DATA` of type skew recovery in the `e-data` of `KRB_AP_ERR_SKEW`
    /// (MS-KILE 3.4.5; the data tells a KILE client to retry with the `stime` of the error, 3.2.5.8).
    /// Default `true`. Turn it off where the peer's clock must not be corrected by an
    /// unauthenticated reply.
    pub skew_recovery_data: bool,
}

impl Default for KerberosServerPolicy {
    fn default() -> Self {
        Self {
            channel_bindings: None,
            require_channel_bindings: false,
            ms_kile_modified_code: false,
            skew_recovery_data: true,
        }
    }
}

/// What a [`CredSspServer`] needs from its caller.
#[derive(Debug)]
pub struct CredSspServerConfig {
    /// Highest `CredSSP` version to speak, 2 to 6.
    pub version: u32,
    /// The `SubjectPublicKey` of the certificate used in the TLS handshake (see
    /// [`crate::credssp::subject_public_key`]).
    pub public_key: Vec<u8>,
    /// NTLM, if offered.
    pub ntlm: Option<NtlmServerConfig>,
    /// Kerberos, if offered. Only inside SPNEGO.
    pub kerberos: Option<KerberosServerConfig>,
}

// ---------------------------------------------------------------------------------------------
// The state machine
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for the first `TSRequest`.
    Start,
    /// SPNEGO fallback: the mechanism is named, its first token is awaited.
    AwaitMechToken(Mechanism),
    /// NTLM CHALLENGE sent, AUTHENTICATE awaited.
    AwaitNtlmAuth,
    /// Kerberos AP-REP sent, the initiator's MIC and `pubKeyAuth` awaited.
    AwaitKerberosFinal,
    /// `pubKeyAuth` answered, `authInfo` awaited.
    AwaitAuthInfo,
    Done,
    Failed,
}

enum Ctx {
    Ntlm(Box<NtlmSession>),
    /// The context and the confounder length of its key type (16 for AES, 8 for RC4-HMAC).
    Kerberos(GssContext, usize),
}

impl Ctx {
    fn seal(&mut self, plain: &[u8], confounder: &[u8; 16]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Ntlm(s) => s.seal_message(plain),
            Self::Kerberos(g, n) => g.wrap(plain, true, &confounder[..*n]),
        }
    }

    fn unseal(&mut self, token: &[u8]) -> Result<Wiped, Error> {
        match self {
            Self::Ntlm(s) => s.unseal_message(token),
            Self::Kerberos(g, _) => g.unwrap_sealed(token),
        }
        .map(Wiped::from)
    }
}

/// `CredSSP` server over NTLM, SPNEGO and Kerberos, sans I/O. See the module documentation.
#[allow(clippy::struct_excessive_bools)] // independent protocol facts, each set by a different step
pub struct CredSspServer {
    state: State,
    config_version: u32,
    negotiated: u32,
    client_version: Option<u32>,
    public_key: Vec<u8>,
    ntlm: Option<NtlmServerConfig>,
    krb: Option<KerberosServerConfig>,
    ntlm_policy: NtlmServerPolicy,
    krb_policy: KerberosServerPolicy,
    /// `ClientSuppliedTargetName` (MS-NLMP 3.1.1.2), recorded after a verified AUTHENTICATE.
    client_target_name: Option<String>,
    spnego: bool,
    /// DER of the initiator's `MechTypeList`, the `mechListMIC` input.
    mech_list: Vec<u8>,
    /// The `mechListMIC` is required (the chosen mechanism is not the initiator's first).
    mic_required: bool,
    /// The OID the acceptor names in `supportedMech`.
    chosen_oid: Vec<u8>,
    /// `supportedMech` has not been sent yet.
    first_reply_pending: bool,
    ntlm_negotiate: Vec<u8>,
    ntlm_challenge: Vec<u8>,
    ntlm_challenge_flags: u32,
    ctx: Option<Ctx>,
    mic_exchanged: bool,
    identity: Option<PeerIdentity>,
    credentials: Option<TsCredentials>,
    /// The SPNEGO `reject` token with a `KRB-ERROR`, made when a Kerberos failure has a code.
    error_token: Option<Vec<u8>>,
}

/// A Kerberos acceptance failure: the error, and the `KRB-ERROR` code when one is defined for it.
struct KrbFailure {
    code: Option<i32>,
    error: Error,
}

impl KrbFailure {
    fn coded(code: i32, error: Error) -> Self {
        Self {
            code: Some(code),
            error,
        }
    }
}

impl From<Error> for KrbFailure {
    fn from(error: Error) -> Self {
        Self { code: None, error }
    }
}

impl fmt::Debug for CredSspServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredSspServer")
            .field("state", &self.state)
            .field("negotiated", &self.negotiated)
            .field("spnego", &self.spnego)
            .field("identity", &self.identity)
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn from_utf16le(b: &[u8]) -> Result<String, Error> {
    if b.len() % 2 != 0 {
        return Err(Error::Invalid("NTLM name encoding"));
    }
    let units = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| Error::Invalid("NTLM name encoding"))
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

const NTLM_LOGON_FAILURE: Error = Error::Invalid("NTLM logon failure");

/// The channel-binding, freshness and target-name rules of MS-NLMP 3.2.5.1.2 (and the policy
/// knobs of [`NtlmServerPolicy`]) over the `NTLMv2_CLIENT_CHALLENGE` `temp` (28 octets of header,
/// then the `AV_PAIR`s, already parsed into `pairs`). Returns `ClientSuppliedTargetName`.
fn ntlm_policy_checks(
    policy: &NtlmServerPolicy,
    temp: &[u8],
    pairs: &[AvPair],
) -> Result<Option<String>, Error> {
    let find = |id: u16| {
        pairs
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.value.as_slice())
    };
    // MsvAvChannelBindings: all zero means "no channel bindings" (MS-NLMP 2.2.2.1).
    let cb = find(av::CHANNEL_BINDINGS).filter(|v| v.iter().any(|b| *b != 0));
    match (&policy.channel_bindings, cb) {
        (Some(unhashed), Some(v)) => {
            if !ct_eq(&crypto::md5(unhashed), v) {
                return Err(Error::Invalid("NTLM channel bindings"));
            }
        }
        // 3.2.5.1.2: no nonzero pair although the server has bindings is `GSS_S_BAD_BINDINGS`.
        // (The page's indentation hangs this `Else` under the MD5 comparison; the only reading
        // that does not refuse a correct hash is this one.)
        (Some(_), None) => return Err(Error::Invalid("NTLM channel bindings")),
        (None, None) if policy.require_channel_bindings => {
            return Err(Error::Invalid("NTLM channel bindings"));
        }
        (None, _) => {}
    }
    if let Some(f) = policy.freshness {
        let ts = temp
            .get(8..16)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
            .ok_or(Error::Truncated)?;
        if ts.abs_diff(f.now) > f.max_lifetime {
            return Err(Error::Invalid("NTLM timestamp outside MaxLifetime"));
        }
    }
    let flagged = find(av::FLAGS)
        .and_then(|v| <[u8; 4]>::try_from(v).ok())
        .is_some_and(|b| u32::from_le_bytes(b) & AV_FLAG_UNVERIFIED_TARGET_NAME != 0);
    let supplied = match find(av::TARGET_NAME) {
        Some(v) if !flagged && !v.is_empty() => Some(from_utf16le(v)?),
        _ => None,
    };
    if let Some(expected) = &policy.expected_target_name {
        match &supplied {
            Some(n) if n.to_lowercase() != expected.to_lowercase() => {
                return Err(Error::Invalid("NTLM target name"));
            }
            None if policy.require_target_name => {
                return Err(Error::Invalid("NTLM target name"));
            }
            _ => {}
        }
    }
    Ok(supplied)
}

impl CredSspServer {
    /// A server in its initial state.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a version outside 2 to 6, an empty public key or no mechanism at
    /// all.
    pub fn new(config: CredSspServerConfig) -> Result<Self, Error> {
        if !(2..=6).contains(&config.version) {
            return Err(Error::Invalid("CredSSP version"));
        }
        if config.public_key.is_empty() {
            return Err(Error::Invalid("server public key"));
        }
        if config.ntlm.is_none() && config.kerberos.is_none() {
            return Err(Error::Invalid("no authentication mechanism configured"));
        }
        Ok(Self {
            state: State::Start,
            config_version: config.version,
            negotiated: config.version,
            client_version: None,
            public_key: config.public_key,
            ntlm: config.ntlm,
            krb: config.kerberos,
            ntlm_policy: NtlmServerPolicy::default(),
            krb_policy: KerberosServerPolicy::default(),
            client_target_name: None,
            spnego: false,
            mech_list: Vec::new(),
            mic_required: false,
            chosen_oid: Vec::new(),
            first_reply_pending: false,
            ntlm_negotiate: Vec::new(),
            ntlm_challenge: Vec::new(),
            ntlm_challenge_flags: 0,
            ctx: None,
            mic_exchanged: false,
            identity: None,
            credentials: None,
            error_token: None,
        })
    }

    /// Set the NTLM policy ([`NtlmServerPolicy`]; the default checks nothing extra).
    #[must_use]
    pub fn with_ntlm_policy(mut self, policy: NtlmServerPolicy) -> Self {
        self.ntlm_policy = policy;
        self
    }

    /// Set the Kerberos policy ([`KerberosServerPolicy`]).
    #[must_use]
    pub fn with_kerberos_policy(mut self, policy: KerberosServerPolicy) -> Self {
        self.krb_policy = policy;
        self
    }

    /// `ClientSuppliedTargetName` (MS-NLMP 3.1.1.2) of a verified NTLM AUTHENTICATE: the
    /// `MsvAvTargetName` the client sent, or `None` when it sent none or flagged it untrusted
    /// (`MsvAvFlags` bit 0x4, where 3.2.5.1.2 has the server set it to NULL).
    #[must_use]
    pub fn client_supplied_target_name(&self) -> Option<&str> {
        self.client_target_name.as_deref()
    }

    /// Whether `authInfo` has been received and decrypted.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.state == State::Done
    }

    /// The version in force: the lower of the client's and ours, known after the first
    /// `TSRequest`.
    #[must_use]
    pub fn negotiated_version(&self) -> u32 {
        self.negotiated
    }

    /// Who authenticated, once the mechanism exchange verified (before `authInfo` arrives).
    #[must_use]
    pub fn identity(&self) -> Option<&PeerIdentity> {
        self.identity.as_ref()
    }

    /// The delegated credentials, once [`CredSspServer::is_complete`]. `Debug` of the value
    /// redacts the secret.
    #[must_use]
    pub fn credentials(&self) -> Option<&TsCredentials> {
        self.credentials.as_ref()
    }

    /// The `TSRequest` to send after [`CredSspServer::receive`] failed: with `errorCode` if the
    /// client's version was 3 or higher (MS-CSSP 3.1.5 step 2: the server SHOULD), and, when the
    /// failure was a Kerberos one that RFC 4120 7.5.9 has a code for, with a SPNEGO `reject`
    /// token carrying the `KRB-ERROR` in `negoTokens` (RFC 4178 4.2.2 and 3.2 c I: the token is
    /// optional; RFC 4121 4.1: `TOK_ID` 0x0300). That token is sent to a version 2 client too,
    /// which has no `errorCode`. The `KRB-ERROR` states the code, not the reason in words; whether
    /// a Windows client accepts such a token beside `errorCode` is not checked.
    #[must_use]
    pub fn error_response(&self) -> Option<Vec<u8>> {
        let version = self.client_version?;
        if self.state != State::Failed || (version < 3 && self.error_token.is_none()) {
            return None;
        }
        let mut t = TsRequest::new(self.negotiated);
        t.nego_tokens = self.error_token.clone().map(|tok| alloc::vec![tok]);
        if version >= 3 {
            t.error_code = Some(STATUS_LOGON_FAILURE);
        }
        t.encode().ok()
    }

    /// Feed one client `TSRequest` (DER); the result is the server's `TSRequest` to send, or
    /// `None` after the last client message (`authInfo`). Any error ends the exchange.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a malformed or unexpected message, an authentication failure (wrong
    /// account, wrong password, bad MIC, replayed authenticator, clock skew, ticket refused by the
    /// acceptor) or a public-key binding that does not match; [`Error::Unsupported`] for an NTLM
    /// client that cannot do what the server requires. Errors never carry a credential.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let r = self.receive_inner(bytes);
        if r.is_err() {
            self.state = State::Failed;
            self.ctx = None;
        }
        r
    }

    fn receive_inner(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let req = TsRequest::decode(bytes)?;
        if req.error_code.is_some() {
            return Err(Error::Invalid("client errorCode"));
        }
        match self.state {
            State::Start => {
                self.client_version = Some(req.version);
                self.negotiated = self.config_version.min(req.version);
                self.on_first(&req).map(Some)
            }
            State::AwaitMechToken(m) => self.on_mech_token(m, &req).map(Some),
            State::AwaitNtlmAuth => self.on_ntlm_auth(&req).map(Some),
            State::AwaitKerberosFinal => self.on_kerberos_final(&req).map(Some),
            State::AwaitAuthInfo => {
                self.on_auth_info(&req)?;
                Ok(None)
            }
            State::Done | State::Failed => Err(Error::Invalid("CredSSP state")),
        }
    }

    fn reply(
        &self,
        token: Option<Vec<u8>>,
        pub_key_auth: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let mut t = TsRequest::new(self.negotiated);
        t.nego_tokens = token.map(|t| alloc::vec![t]);
        t.pub_key_auth = pub_key_auth;
        t.encode()
    }

    fn supported(&self, oid: &[u8]) -> Option<Mechanism> {
        if oid == OID_NTLM && self.ntlm.is_some() {
            Some(Mechanism::Ntlm)
        } else if (oid == OID_KERBEROS_V5 || oid == OID_MS_KERBEROS_V5) && self.krb.is_some() {
            Some(Mechanism::Kerberos)
        } else {
            None
        }
    }

    fn single_token(req: &TsRequest) -> Result<&[u8], Error> {
        let tokens = req
            .nego_tokens
            .as_ref()
            .ok_or(Error::Invalid("negoTokens missing"))?;
        let [t] = tokens.as_slice() else {
            return Err(Error::Invalid("negoTokens count"));
        };
        Ok(t)
    }

    // ----- first message -------------------------------------------------------------------

    fn on_first(&mut self, req: &TsRequest) -> Result<Vec<u8>, Error> {
        let token = Self::single_token(req)?;
        if req.pub_key_auth.is_some() || req.auth_info.is_some() {
            return Err(Error::Invalid("unexpected field in first TSRequest"));
        }
        if token.first() != Some(&0x60) {
            // Bare NTLM.
            if self.ntlm.is_none() {
                return Err(Error::Invalid("NTLM not offered"));
            }
            return self.ntlm_negotiate(token);
        }
        self.spnego = true;
        let init = decode_initial_context_token(token)?;
        self.mech_list = mech_list_der(&init.mech_types)?;
        let (idx, mech, oid) = init
            .mech_types
            .iter()
            .enumerate()
            .find_map(|(i, m)| self.supported(m).map(|k| (i, k, m.clone())))
            .ok_or(Error::Invalid("no common SPNEGO mechanism"))?;
        self.chosen_oid = oid;
        self.first_reply_pending = true;
        self.mic_required = idx != 0;
        if let (0, Some(t)) = (idx, &init.mech_token) {
            return self.start_mech(mech, t);
        }
        // Not the initiator's first choice (RFC 4178 section 3.2), or no optimistic token: name
        // the mechanism, no token, and wait for its first token.
        let resp = NegTokenResp {
            neg_state: Some(NegState::AcceptIncomplete),
            supported_mech: Some(self.chosen_oid.clone()),
            ..NegTokenResp::default()
        };
        self.first_reply_pending = false;
        self.state = State::AwaitMechToken(mech);
        self.reply(Some(resp.encode()?), None)
    }

    fn on_mech_token(&mut self, mech: Mechanism, req: &TsRequest) -> Result<Vec<u8>, Error> {
        let token = Self::single_token(req)?;
        let NegotiationToken::Resp(resp) = decode_negotiation_token(token)? else {
            return Err(Error::Invalid("SPNEGO token is not NegTokenResp"));
        };
        let t = resp
            .response_token
            .ok_or(Error::Invalid("SPNEGO responseToken missing"))?;
        self.start_mech(mech, &t)
    }

    fn start_mech(&mut self, mech: Mechanism, token: &[u8]) -> Result<Vec<u8>, Error> {
        match mech {
            Mechanism::Ntlm => self.ntlm_negotiate(token),
            Mechanism::Kerberos => self.kerberos_accept(token),
        }
    }

    fn spnego_resp(
        &mut self,
        state: NegState,
        response_token: Option<Vec<u8>>,
        mic: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let supported_mech = self.first_reply_pending.then(|| self.chosen_oid.clone());
        self.first_reply_pending = false;
        NegTokenResp {
            neg_state: Some(state),
            supported_mech,
            response_token,
            mech_list_mic: mic,
        }
        .encode()
    }

    // ----- NTLM ----------------------------------------------------------------------------

    fn ntlm_negotiate(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let cfg = self
            .ntlm
            .as_ref()
            .ok_or(Error::Invalid("NTLM not offered"))?;
        let neg = NegotiateMessage::decode(msg)?;
        let need = flag::NEGOTIATE_UNICODE
            | flag::NEGOTIATE_EXTENDED_SESSIONSECURITY
            | flag::NEGOTIATE_SEAL;
        if neg.flags & need != need {
            return Err(Error::Unsupported(
                "NTLM client without Unicode, ESS and sealing",
            ));
        }
        if cfg.require_128bit && neg.flags & flag::NEGOTIATE_128 == 0 {
            return Err(Error::Unsupported("NTLM 128-bit encryption not offered"));
        }
        let offered = flag::NEGOTIATE_UNICODE
            | flag::NEGOTIATE_NTLM
            | flag::NEGOTIATE_ALWAYS_SIGN
            | flag::NEGOTIATE_SIGN
            | flag::NEGOTIATE_SEAL
            | flag::NEGOTIATE_KEY_EXCH
            | flag::NEGOTIATE_EXTENDED_SESSIONSECURITY
            | flag::NEGOTIATE_128
            | flag::NEGOTIATE_56
            | flag::NEGOTIATE_VERSION
            | flag::REQUEST_TARGET;
        let mut flags = (neg.flags & offered) | flag::NEGOTIATE_TARGET_INFO;
        let mut target_name = Vec::new();
        if flags & flag::REQUEST_TARGET != 0 {
            flags |= flag::TARGET_TYPE_SERVER;
            target_name = utf16le(&cfg.nb_computer_name);
        }
        let mut pairs = alloc::vec![
            AvPair {
                id: av::NB_COMPUTER_NAME,
                value: utf16le(&cfg.nb_computer_name),
            },
            AvPair {
                id: av::NB_DOMAIN_NAME,
                value: utf16le(&cfg.nb_domain_name),
            },
        ];
        if let Some(t) = cfg.timestamp {
            pairs.push(AvPair {
                id: av::TIMESTAMP,
                value: t.to_le_bytes().to_vec(),
            });
        }
        let challenge = ChallengeMessage {
            flags,
            server_challenge: cfg.server_challenge,
            target_name,
            target_info: encode_av_pairs(&pairs)?,
            version: cfg.version,
        }
        .encode()?;
        self.ntlm_negotiate = msg.to_vec();
        self.ntlm_challenge.clone_from(&challenge);
        self.ntlm_challenge_flags = flags;
        self.state = State::AwaitNtlmAuth;
        if self.spnego {
            let t = self.spnego_resp(NegState::AcceptIncomplete, Some(challenge), None)?;
            self.reply(Some(t), None)
        } else {
            self.reply(Some(challenge), None)
        }
    }

    fn on_ntlm_auth(&mut self, req: &TsRequest) -> Result<Vec<u8>, Error> {
        let token = Self::single_token(req)?;
        let (auth_bytes, client_mic) = if self.spnego {
            let NegotiationToken::Resp(resp) = decode_negotiation_token(token)? else {
                return Err(Error::Invalid("SPNEGO token is not NegTokenResp"));
            };
            (
                resp.response_token
                    .ok_or(Error::Invalid("SPNEGO responseToken missing"))?,
                resp.mech_list_mic,
            )
        } else {
            (token.to_vec(), None)
        };
        let mut session = self.verify_ntlm_authenticate(&auth_bytes)?;
        // The mechListMIC is the session's first signature; the RC4 state is restored so that it
        // and the first sealed message start from the same key state (MS-SPNG 3.2.5.1).
        let mut closing = None;
        if self.spnego {
            match client_mic {
                Some(m) => {
                    let sig: [u8; 16] = m
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Invalid("mechListMIC length"))?;
                    session.verify_restoring_handle(&sig, &self.mech_list)?;
                    self.mic_exchanged = true;
                }
                None if self.mic_required => return Err(Error::Invalid("mechListMIC missing")),
                None => {}
            }
            let mic = self
                .mic_exchanged
                .then(|| session.sign_restoring_handle(&self.mech_list).to_vec());
            closing = Some(
                NegTokenResp {
                    neg_state: Some(NegState::AcceptCompleted),
                    mech_list_mic: mic,
                    ..NegTokenResp::default()
                }
                .encode()?,
            );
        }
        self.ctx = Some(Ctx::Ntlm(Box::new(session)));
        self.pub_key_exchange(req, closing)
    }

    fn verify_ntlm_authenticate(&mut self, msg: &[u8]) -> Result<NtlmSession, Error> {
        let cfg = self
            .ntlm
            .as_ref()
            .ok_or(Error::Invalid("NTLM not offered"))?;
        let auth = AuthenticateMessage::decode(msg)?;
        let need = flag::NEGOTIATE_UNICODE
            | flag::NEGOTIATE_EXTENDED_SESSIONSECURITY
            | flag::NEGOTIATE_SEAL;
        if auth.flags & need != need
            || auth.flags & STRENGTH_FLAGS & !self.ntlm_challenge_flags != 0
            || (cfg.require_128bit && auth.flags & flag::NEGOTIATE_128 == 0)
        {
            return Err(Error::Invalid("NTLM flags"));
        }
        let user = from_utf16le(&auth.user)?;
        let domain = from_utf16le(&auth.domain)?;
        // MS-NLMP: the anonymous case is not served.
        if user.is_empty() || auth.nt_response.len() < 16 + 28 + 4 {
            return Err(NTLM_LOGON_FAILURE);
        }
        let (proof, temp) = auth.nt_response.split_at(16);
        if temp[0] != 1 || temp[1] != 1 {
            return Err(Error::Invalid("NTLMv2_CLIENT_CHALLENGE version"));
        }
        let client_pairs = parse_av_pairs(&temp[28..])?;
        let key = cfg.lookup.ntowf_v2(&user, &domain);
        // Run the computation for an unknown account too, so timing does not tell it apart.
        let zero = SecretKey::new([0; 16]);
        let key_ref = key.as_ref().unwrap_or(&zero);
        let mut input = Wiped::with_capacity(8 + temp.len());
        input.extend_from_slice(&cfg.server_challenge);
        input.extend_from_slice(temp);
        let expected = crypto::hmac_md5(key_ref.expose(), &input);
        if key.is_none() || !ct_eq(&expected, proof) {
            return Err(NTLM_LOGON_FAILURE);
        }
        let base = SecretKey::new(crypto::hmac_md5(key_ref.expose(), &expected));
        let key_exch = auth.flags & flag::NEGOTIATE_KEY_EXCH != 0
            && auth.flags & (flag::NEGOTIATE_SIGN | flag::NEGOTIATE_SEAL) != 0;
        let exported = if key_exch {
            let enc: [u8; 16] = auth
                .encrypted_session_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid("EncryptedRandomSessionKey length"))?;
            let mut k: [u8; 16] = crypto::rc4(base.expose(), &enc)
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid("EncryptedRandomSessionKey length"))?;
            let out = SecretKey::new(k);
            k.fill(0);
            out
        } else {
            if !auth.encrypted_session_key.is_empty() {
                return Err(Error::Invalid(
                    "EncryptedRandomSessionKey without key exchange",
                ));
            }
            base
        };
        // MIC (MS-NLMP 3.2.5.1.2): required when we sent a timestamp, verified when present.
        let mic_flag = client_pairs
            .iter()
            .find(|p| p.id == av::FLAGS)
            .and_then(|p| <[u8; 4]>::try_from(p.value.as_slice()).ok())
            .is_some_and(|b| u32::from_le_bytes(b) & AV_FLAG_MIC_PROVIDED != 0);
        match auth.mic {
            Some(mic) if mic_flag => {
                let mut zeroed = msg.to_vec();
                zeroed.get_mut(72..88).ok_or(Error::Truncated)?.fill(0);
                let want = compute_mic(
                    &exported,
                    &self.ntlm_negotiate,
                    &self.ntlm_challenge,
                    &zeroed,
                );
                if !ct_eq(&want, &mic) {
                    return Err(Error::Invalid("NTLM MIC"));
                }
            }
            _ if cfg.timestamp.is_some() => return Err(Error::Invalid("NTLM MIC missing")),
            _ => {}
        }
        let target = ntlm_policy_checks(&self.ntlm_policy, temp, &client_pairs)?;
        self.client_target_name = target;
        let session = NtlmSession::new(&exported, auth.flags, Role::Server)?;
        self.identity = Some(PeerIdentity {
            mechanism: Mechanism::Ntlm,
            realm_or_domain: domain,
            name: user,
        });
        Ok(session)
    }

    // ----- Kerberos ------------------------------------------------------------------------

    /// Accept the AP-REQ. A failure that RFC 4120 or RFC 4121 gives an error code for is turned
    /// into the `KRB-ERROR` token that [`CredSspServer::error_response`] sends.
    fn kerberos_accept(&mut self, token: &[u8]) -> Result<Vec<u8>, Error> {
        let mut names = None;
        match self.kerberos_accept_checked(token, &mut names) {
            Ok(v) => Ok(v),
            Err(f) => {
                if let Some(code) = f.code {
                    self.error_token = self.krb_error_token(code, names).ok().flatten();
                }
                Err(f.error)
            }
        }
    }

    /// The SPNEGO reject token carrying a `KRB-ERROR` of `code` (RFC 4178 4.2.2 `reject`, RFC 4121
    /// 4.1 `TOK_ID` 0x0300). `names` is the realm and server name of the ticket as sent; with none
    /// the acceptor's own name is used, and with neither no token is made (the `KRB-ERROR` needs
    /// both). No `e-text`: nothing about why goes beyond the code.
    fn krb_error_token(
        &self,
        code: i32,
        names: Option<(String, PrincipalName)>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(cfg) = self.krb.as_ref() else {
            return Ok(None);
        };
        let Some((realm, sname)) = names.or_else(|| cfg.acceptor.service_name()) else {
            return Ok(None);
        };
        let err = KrbError {
            ctime: None,
            cusec: None,
            stime: cfg.now,
            susec: 0,
            error_code: code,
            crealm: None,
            cname: None,
            realm,
            sname,
            e_text: None,
            // MS-KILE 3.4.5 and 2.2.2: skew gets a KERB-ERROR-DATA of type skew recovery.
            e_data: if code == KRB_AP_ERR_SKEW && self.krb_policy.skew_recovery_data {
                Some(KerbErrorData::skew_recovery().encode()?)
            } else {
                None
            },
        };
        let framed = gss_frame(&self.chosen_oid, TOK_ERROR, &err.encode()?)?;
        let supported_mech = self.first_reply_pending.then(|| self.chosen_oid.clone());
        Ok(Some(
            NegTokenResp {
                neg_state: Some(NegState::Reject),
                supported_mech,
                response_token: Some(framed),
                mech_list_mic: None,
            }
            .encode()?,
        ))
    }

    #[allow(clippy::too_many_lines)] // one linear run of the RFC 4120 3.2.3 checks
    fn kerberos_accept_checked(
        &mut self,
        token: &[u8],
        names: &mut Option<(String, PrincipalName)>,
    ) -> Result<Vec<u8>, KrbFailure> {
        let cfg = self
            .krb
            .as_mut()
            .ok_or(Error::Invalid("Kerberos not offered"))?;
        let policy = &self.krb_policy;
        // RFC 4120 3.2.3 says BAD_INTEGRITY for a modified ticket or authenticator; MS-KILE 3.4.5
        // says MODIFIED. The policy picks.
        let integrity = if policy.ms_kile_modified_code {
            KRB_AP_ERR_MODIFIED
        } else {
            KRB_AP_ERR_BAD_INTEGRITY
        };
        let g = gss_unframe(token)?;
        if g.mech != OID_KERBEROS_V5 && g.mech != OID_MS_KERBEROS_V5 {
            return Err(Error::Invalid("AP-REQ mechanism").into());
        }
        if g.tok_id != TOK_AP_REQ {
            // RFC 4121 4.1: an unknown TOK_ID in the first token is answered with a KRB-ERROR
            // of KRB_AP_ERR_MSG_TYPE.
            return Err(KrbFailure::coded(
                KRB_AP_ERR_MSG_TYPE,
                Error::Invalid("AP-REQ token id"),
            ));
        }
        let ap = ApReq::decode(&g.message)?;
        *names = Some((ap.ticket.realm.clone(), ap.ticket.sname.clone()));
        // CredSSP needs the AP-REP: mutual authentication is the only mode served.
        if ap.ap_options & krb_flag::MUTUAL_REQUIRED == 0 {
            return Err(KrbFailure::coded(
                KRB_ERR_GENERIC,
                Error::Invalid("AP-REQ without mutual-required"),
            ));
        }
        let opened = match cfg.acceptor.open_ticket(&ap.ticket) {
            Ok(o) => o,
            Err(e) => {
                // The acceptor says which code its refusal is; without one the ticket did not
                // check out, which RFC 4120 3.2.3 calls an integrity failure.
                let code = match cfg.acceptor.failure_code() {
                    Some(KRB_AP_ERR_BAD_INTEGRITY) | None => integrity,
                    Some(other) => other,
                };
                return Err(KrbFailure::coded(code, e));
            }
        };
        let session = &opened.session_key;
        if ap.authenticator.etype != session.keytype {
            return Err(KrbFailure::coded(
                integrity,
                Error::Invalid("AP-REQ encryption type"),
            ));
        }
        let plain = session
            .decrypt(usage::AP_REQ_AUTH, &ap.authenticator.cipher)
            .map_err(|e| KrbFailure::coded(integrity, e))?;
        let auth = Authenticator::decode(&plain)?;
        if !names_eq(&auth.crealm, &opened.crealm) || !principals_eq(&auth.cname, &opened.cname) {
            return Err(KrbFailure::coded(
                KRB_AP_ERR_BADMATCH,
                Error::Invalid("authenticator does not match the ticket"),
            ));
        }
        if cfg.now.unix().abs_diff(auth.ctime.unix()) > cfg.max_skew_secs.unsigned_abs() {
            return Err(KrbFailure::coded(
                KRB_AP_ERR_SKEW,
                Error::Invalid("Kerberos clock skew"),
            ));
        }
        // RFC 4121 4.1.1: checksum type 0x8003, `Lgth` 16, and the flags of the services in use.
        let ck = auth.cksum.as_ref().ok_or(KrbFailure::coded(
            KRB_AP_ERR_INAPP_CKSUM,
            Error::Invalid("authenticator checksum missing"),
        ))?;
        let c = &ck.checksum;
        if ck.cksumtype != CKSUM_GSS || c.len() < 24 || c[..4] != 16u32.to_le_bytes() {
            return Err(KrbFailure::coded(
                KRB_AP_ERR_INAPP_CKSUM,
                Error::Invalid("authenticator GSS checksum"),
            ));
        }
        let gflags = u32::from_le_bytes([c[20], c[21], c[22], c[23]]);
        let needed = gss_flag::INTEG | gss_flag::CONF | gss_flag::MUTUAL;
        if gflags & needed != needed || gflags & gss_flag::DELEG != 0 {
            return Err(KrbFailure::coded(
                KRB_ERR_GENERIC,
                Error::Invalid("authenticator GSS flags"),
            ));
        }
        // Channel bindings (RFC 4121 4.1.1.2 `Bnd`; MS-KILE 3.4.5 for `ApplicationRequiresCBT`).
        // `GSS_S_BAD_BINDINGS` has no Kerberos error code, so no `KRB-ERROR` is made.
        let bnd = &c[4..20];
        if let Some(unhashed) = &policy.channel_bindings {
            if !ct_eq(&channel_bindings_hash(unhashed), bnd) {
                return Err(Error::Invalid("Kerberos channel bindings").into());
            }
        } else if policy.require_channel_bindings && bnd.iter().all(|b| *b == 0) {
            let cbt = auth
                .authorization_data
                .as_deref()
                .map(ap_options_from_authorization_data)
                .transpose()?
                .flatten()
                .is_some_and(|o| o & KERB_AP_OPTIONS_CBT != 0);
            if !cbt {
                return Err(Error::Invalid("Kerberos channel bindings").into());
            }
        }
        let client_seq = auth.seq_number.ok_or(KrbFailure::coded(
            KRB_ERR_GENERIC,
            Error::Invalid("authenticator sequence number missing"),
        ))?;
        if cfg
            .acceptor
            .replayed(&auth.crealm, &auth.cname, auth.ctime, auth.cusec)
        {
            return Err(KrbFailure::coded(
                KRB_AP_ERR_REPEAT,
                Error::Invalid("replayed authenticator"),
            ));
        }
        // The AP-REP (RFC 4120 5.5.2), encrypted under the session key with usage 12.
        let part = EncApRepPart {
            ctime: auth.ctime,
            cusec: auth.cusec,
            subkey: cfg.subkey.clone(),
            seq_number: Some(cfg.seq_number),
        }
        .encode()?;
        let n = session.enc_type()?.confounder_len();
        let cipher = session.encrypt(usage::AP_REP_ENC_PART, &cfg.ap_rep_confounder[..n], &part)?;
        let rep = ApRep {
            enc_part: EncryptedData {
                etype: session.keytype,
                kvno: None,
                cipher,
            },
        }
        .encode()?;
        let framed = gss_frame(&self.chosen_oid, TOK_AP_REP, &rep)?;
        let acceptor_subkey = cfg.subkey.is_some();
        let key = cfg
            .subkey
            .clone()
            .or_else(|| auth.subkey.clone())
            .unwrap_or_else(|| session.clone());
        let mut ctx = GssContext::new(
            key,
            false,
            acceptor_subkey,
            u64::from(cfg.seq_number),
            u64::from(client_seq),
        )?
        .with_wrap_style(cfg.wrap_style);
        // RFC 4178 section 5 case b: the acceptor sent the last mechanism token, and the MIC
        // exchange is therefore ours to start.
        let mic = ctx.get_mic(&self.mech_list)?;
        self.identity = Some(PeerIdentity {
            mechanism: Mechanism::Kerberos,
            realm_or_domain: auth.crealm,
            name: auth.cname.name_string.join("/"),
        });
        self.ctx = Some(Ctx::Kerberos(ctx, n));
        self.state = State::AwaitKerberosFinal;
        let t = self.spnego_resp(NegState::AcceptIncomplete, Some(framed), Some(mic))?;
        Ok(self.reply(Some(t), None)?)
    }

    fn on_kerberos_final(&mut self, req: &TsRequest) -> Result<Vec<u8>, Error> {
        let token = Self::single_token(req)?;
        let NegotiationToken::Resp(resp) = decode_negotiation_token(token)? else {
            return Err(Error::Invalid("SPNEGO token is not NegTokenResp"));
        };
        if !matches!(resp.neg_state, None | Some(NegState::AcceptCompleted))
            || resp.response_token.is_some()
        {
            return Err(Error::Invalid("SPNEGO closing token"));
        }
        let mic = resp
            .mech_list_mic
            .ok_or(Error::Invalid("mechListMIC missing"))?;
        let Some(Ctx::Kerberos(g, _)) = self.ctx.as_mut() else {
            return Err(Error::Invalid("CredSSP state"));
        };
        g.verify_mic(&mic, &self.mech_list)?;
        self.mic_exchanged = true;
        self.pub_key_exchange(req, None)
    }

    // ----- pubKeyAuth and authInfo ---------------------------------------------------------

    fn pub_key_exchange(
        &mut self,
        req: &TsRequest,
        closing: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let sealed = req
            .pub_key_auth
            .as_deref()
            .ok_or(Error::Invalid("pubKeyAuth missing"))?;
        let nonce = if self.negotiated >= 5 {
            Some(
                req.client_nonce
                    .ok_or(Error::Invalid("clientNonce missing"))?,
            )
        } else {
            None
        };
        let confounder = self.krb.as_ref().map_or([0; 16], |k| k.wrap_confounder);
        let ctx = self.ctx.as_mut().ok_or(Error::Invalid("CredSSP state"))?;
        let got = ctx.unseal(sealed)?;
        let expected = match &nonce {
            Some(n) => client_binding_hash(n, &self.public_key).to_vec(),
            None => self.public_key.clone(),
        };
        if !ct_eq(&got, &expected) {
            return Err(Error::Invalid("client public key binding"));
        }
        let answer = Wiped::from(match &nonce {
            Some(n) => server_binding_hash(n, &self.public_key).to_vec(),
            None => public_key_plus_one(&self.public_key),
        });
        let out = ctx.seal(&answer, &confounder)?;
        self.state = State::AwaitAuthInfo;
        self.reply(closing, Some(out))
    }

    fn on_auth_info(&mut self, req: &TsRequest) -> Result<(), Error> {
        let sealed = req
            .auth_info
            .as_deref()
            .ok_or(Error::Invalid("authInfo missing"))?;
        let ctx = self.ctx.as_mut().ok_or(Error::Invalid("CredSSP state"))?;
        let plain = ctx.unseal(sealed)?;
        self.credentials = Some(TsCredentials::decode(&plain)?);
        self.ctx = None;
        self.state = State::Done;
        Ok(())
    }
}
