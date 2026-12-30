//! The crate's NTLM and Kerberos as connection-oriented RPC security providers ([`crate::rpce::Auth`]):
//! the tokens of the bind and the per-PDU protection at packet integrity and packet privacy.
//!
//! **What was read.** MS-RPCE 2.2.1.1.7, 2.2.2.1, 2.2.2.10 to 2.2.2.12, 3.3.1.5.2.1, 3.3.1.5.2.2
//! and 4.2; MS-NLMP 3.1.1.2, 3.4.2, 3.4.3, 3.4.6 to 3.4.9 and 4.2.4.4; MS-KILE 3.2.1, 3.2.5.2,
//! 3.4.5.1, 3.4.5.4, 3.4.5.4.1, 3.4.5.6, 3.4.5.7 and 4.3; RFC 4121 4.2.4; RFC 4757 7.1; RFC 4120
//! 3.2.4. No Windows peer has been asked: what is here agrees with that reading and with itself,
//! and `docs/notes/rpce.md` lists what is open.
//!
//! **The segments** (MS-RPCE 2.2.2.1, 3.3.1.5.2.2): the PDU header is everything before the stub
//! data, the PDU body is the stub data with its padding, then the eight octets of the
//! `sec_trailer`. At integrity all three are signed; at privacy the body is also encrypted.
//!
//! **Levels.** `AUTHN_LEVEL_CONNECT` (authentication at bind only), `AUTHN_LEVEL_PKT_INTEGRITY`
//! and `AUTHN_LEVEL_PKT_PRIVACY`. Call and packet level are refused. SPNEGO (`auth_type` 9),
//! Schannel and Netlogon are not here.
//!
//! **Header signing.** The server agrees it with a flag nothing protects. Without it Kerberos
//! signs the stub data only, and the client appends the verification trailer of MS-RPCE 2.2.2.13
//! to it, which helps only against a server that checks it.
//! [`crate::rpce::ClientConfig::require_header_signing`] makes the bind fail instead.
//!
//! **Secrets** come from the caller and stay in the types of [`crate::credssp`] and
//! [`crate::kerberos`], which redact them in `Debug`; every error is a fixed string.

#![allow(clippy::doc_markdown)] // PDU and field names such as `sec_trailer` are protocol identifiers

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::credssp::{
    AuthInputs, AuthenticateMessage, ChallengeMessage, NtlmClient, NtlmSession, Role, Wiped, flag,
};
use crate::kerberos::{
    ApRep, ApReqOptions, ApReqParams, EncApRepPart, EncType, EncryptedData, EncryptionKey,
    GssContext, KerberosTime, MIC_TOKEN_LEN, Reply, WRAP_EX_TOKEN_LEN, build_ap_req_with, gss_flag,
    process_ap_rep, usage,
};
use crate::rpce::{
    AUTHN_GSS_KERBEROS, AUTHN_LEVEL_CONNECT, AUTHN_LEVEL_PKT_INTEGRITY, AUTHN_LEVEL_PKT_PRIVACY,
    AUTHN_WINNT, Auth, AuthStep,
};

/// Octets of an `NTLMSSP_MESSAGE_SIGNATURE` (MS-NLMP 2.2.2.9), the token of a protected PDU.
const NTLM_SIGNATURE_LEN: usize = 16;

fn check_level(level: u8) -> Result<u8, Error> {
    match level {
        AUTHN_LEVEL_CONNECT | AUTHN_LEVEL_PKT_INTEGRITY | AUTHN_LEVEL_PKT_PRIVACY => Ok(level),
        _ => Err(Error::Unsupported("RPC authentication level")),
    }
}

fn joined(parts: &[&[u8]]) -> Wiped {
    let mut all = Wiped::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        all.extend_from_slice(p);
    }
    all
}

/// NTLM (`auth_type` `AUTHN_WINNT`), three legs: NEGOTIATE in the bind, CHALLENGE in the bind_ack,
/// AUTHENTICATE in an rpc_auth_3 (MS-RPCE 2.2.1.1.7).
///
/// Session security is MS-NLMP 3.4 with extended session security, which this provider requires.
/// The NTLMv2 signature covers the header and the `sec_trailer` whether or not the server agreed
/// to header signing (MS-NLMP 3.4.6.1).
///
/// The strength of the keys is the policy of the [`NtlmClient`]: its default accepts a server
/// that negotiates less than 128 bits, [`crate::credssp::NtlmPolicy::strict`] does not.
pub struct NtlmAuth {
    client: NtlmClient,
    inputs: AuthInputs,
    level: u8,
    context_id: u32,
    started: bool,
    complete: bool,
    session: Option<NtlmSession>,
}

impl NtlmAuth {
    /// A provider for one connection. `inputs` holds fresh random octets and the time;
    /// `context_id` is the `auth_context_id`, unique on the connection.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a level other than connect, packet integrity or packet privacy.
    pub fn new(
        client: NtlmClient,
        inputs: AuthInputs,
        level: u8,
        context_id: u32,
    ) -> Result<Self, Error> {
        Ok(Self {
            client,
            inputs,
            level: check_level(level)?,
            context_id,
            started: false,
            complete: false,
            session: None,
        })
    }

    fn session(&mut self) -> Result<&mut NtlmSession, Error> {
        self.session
            .as_mut()
            .ok_or(Error::Invalid("no NTLM security context"))
    }
}

impl fmt::Debug for NtlmAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtlmAuth")
            .field("level", &self.level)
            .field("context_id", &self.context_id)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl Auth for NtlmAuth {
    fn auth_type(&self) -> u8 {
        AUTHN_WINNT
    }

    fn level(&self) -> u8 {
        self.level
    }

    fn context_id(&self) -> u32 {
        self.context_id
    }

    fn initiate(&mut self) -> Result<Vec<u8>, Error> {
        if self.started {
            return Err(Error::Invalid("NTLM context already started"));
        }
        self.started = true;
        self.client.negotiate()
    }

    fn step(&mut self, server_token: &[u8]) -> Result<AuthStep, Error> {
        if !self.started || self.complete {
            return Err(Error::Invalid("NTLM leg out of order"));
        }
        let out = self.client.authenticate(server_token, &self.inputs)?;
        let flags = AuthenticateMessage::decode(&out.message)?.flags;
        // MS-RPCE 3.3.1.5.2.2: a capability the level asks for and the context lacks is an error.
        let needed = match self.level {
            AUTHN_LEVEL_PKT_INTEGRITY => {
                flag::NEGOTIATE_SIGN | flag::NEGOTIATE_EXTENDED_SESSIONSECURITY
            }
            AUTHN_LEVEL_PKT_PRIVACY => {
                flag::NEGOTIATE_SIGN
                    | flag::NEGOTIATE_SEAL
                    | flag::NEGOTIATE_EXTENDED_SESSIONSECURITY
            }
            _ => 0,
        };
        // Both sides' flags: a caller's `AuthInputs::flags` cannot vouch for the server.
        if flags & ChallengeMessage::decode(server_token)?.flags & needed != needed {
            return Err(Error::Invalid("NTLM security flags below the RPC level"));
        }
        if needed != 0 {
            self.session = Some(NtlmSession::new(
                &out.exported_session_key,
                flags,
                Role::Client,
            )?);
        }
        self.complete = true;
        Ok(AuthStep::Auth3(out.message))
    }

    fn token_len(&self) -> usize {
        if self.level == AUTHN_LEVEL_CONNECT {
            0
        } else {
            NTLM_SIGNATURE_LEN
        }
    }

    fn protect(
        &mut self,
        header: &[u8],
        body: &mut [u8],
        trailer: &[u8],
        token: &mut [u8],
    ) -> Result<(), Error> {
        if token.len() != NTLM_SIGNATURE_LEN {
            return Err(Error::Invalid("NTLM signature length"));
        }
        let privacy = self.level == AUTHN_LEVEL_PKT_PRIVACY;
        let session = self.session()?;
        let signature = if privacy {
            session.seal_in_place(header, body, trailer)?
        } else {
            session.sign_parts(&[header, body, trailer])
        };
        token.copy_from_slice(&signature);
        Ok(())
    }

    fn unprotect(
        &mut self,
        header: &[u8],
        body: &mut [u8],
        trailer: &[u8],
        token: &[u8],
    ) -> Result<(), Error> {
        let privacy = self.level == AUTHN_LEVEL_PKT_PRIVACY;
        let session = self.session()?;
        if privacy {
            session.unseal_in_place(token, header, body, trailer)
        } else {
            session.verify_parts(token, &[header, body, trailer])
        }
    }
}

enum Phase {
    Idle(Vec<u8>),
    AwaitApRep,
    AwaitAlterResponse(GssContext),
    Established(GssContext),
}

/// The caller's random source: fill the slice with octets from a cryptographically secure
/// generator. Every confounder of a [`KerberosAuth`] comes from it, one call each.
pub type RandomSource = Box<dyn FnMut(&mut [u8])>;

/// Kerberos (`auth_type` `AUTHN_GSS_KERBEROS`) in DCE style (MS-KILE 3.4.5.1, RFC 4757 7.1): the
/// bind carries a bare AP-REQ with `GSS_C_DCE_STYLE`, the bind_ack the AP-REP, an alter_context
/// the client's own AP-REP, and an alter_context_resp ends the exchange. Per-message tokens are
/// RFC 4121 tokens with separate header, body and trailer buffers (MS-KILE 3.4.5.4.1).
///
/// The caller does the KDC exchanges and passes the service ticket. Only AES context keys can
/// protect PDUs; an RC4-HMAC context is refused.
///
/// **Unverified.** The AP-REP of the third leg echoes `ctime` and `cusec` of the authenticator and
/// carries its sequence number (RFC 4120 3.2.4 read for the initiator as MS-KILE 3.4.5.1 says);
/// which number a Windows acceptor expects there was not observed.
pub struct KerberosAuth {
    phase: Phase,
    session_key: EncryptionKey,
    subkey: Option<EncryptionKey>,
    ctime: KerberosTime,
    cusec: u32,
    seq_number: u32,
    level: u8,
    context_id: u32,
    header_signing: bool,
    random: RandomSource,
}

impl KerberosAuth {
    /// A provider for one connection: build the AP-REQ from `params`, whose `mutual_required` is
    /// forced and whose `gss_flags` gain `GSS_C_DCE_STYLE` and the capabilities the level asks for
    /// (MS-RPCE 3.3.1.5.2.2). Channel bindings and the ticket octets travel as in
    /// [`build_ap_req_with`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a level other than connect, packet integrity or packet privacy,
    /// else as [`build_ap_req_with`].
    pub fn new(
        params: &ApReqParams<'_>,
        options: &ApReqOptions<'_>,
        level: u8,
        context_id: u32,
        mut random: RandomSource,
    ) -> Result<Self, Error> {
        let level = check_level(level)?;
        let mut params = params.clone();
        params.mutual_required = true;
        params.gss_flags |= gss_flag::MUTUAL | gss_flag::DCE_STYLE;
        if level >= AUTHN_LEVEL_PKT_INTEGRITY {
            params.gss_flags |= gss_flag::REPLAY | gss_flag::SEQUENCE | gss_flag::INTEG;
        }
        if level == AUTHN_LEVEL_PKT_PRIVACY {
            params.gss_flags |= gss_flag::CONF;
        }
        let mut confounder = [0u8; 16];
        let confounder = &mut confounder[..params.session_key.enc_type()?.confounder_len()];
        random(confounder);
        let ap_req = build_ap_req_with(&params, confounder, options)?;
        Ok(Self {
            phase: Phase::Idle(ap_req),
            session_key: params.session_key.clone(),
            subkey: params.subkey.cloned(),
            ctime: params.ctime,
            cusec: params.cusec,
            seq_number: params.seq_number,
            level,
            context_id,
            header_signing: false,
            random,
        })
    }

    /// The first AP-REP: check it, make the security context, answer with our own AP-REP.
    fn on_ap_rep(&mut self, token: &[u8]) -> Result<(GssContext, Vec<u8>), Error> {
        let info = match process_ap_rep(token, &self.session_key, self.ctime, self.cusec)? {
            Reply::Granted(info) => info,
            Reply::Error(_) => return Err(Error::Invalid("KRB-ERROR from the RPC server")),
        };
        let peer_seq = info
            .seq_number
            .ok_or(Error::Invalid("AP-REP without a sequence number"))?;
        let acceptor_subkey = info.subkey.is_some();
        let key = info
            .subkey
            .or_else(|| self.subkey.clone())
            .unwrap_or_else(|| self.session_key.clone());
        if self.level != AUTHN_LEVEL_CONNECT
            && !matches!(key.enc_type()?, EncType::Aes128 | EncType::Aes256)
        {
            return Err(Error::Unsupported("RPC protection with an RC4-HMAC key"));
        }
        let context = GssContext::new(
            key,
            true,
            acceptor_subkey,
            u64::from(self.seq_number),
            u64::from(peer_seq),
        )?;
        let part = EncApRepPart {
            ctime: self.ctime,
            cusec: self.cusec,
            subkey: None,
            seq_number: Some(self.seq_number),
        };
        let part = Wiped::from(part.encode()?);
        let mut confounder = [0u8; 16];
        let confounder = &mut confounder[..self.session_key.enc_type()?.confounder_len()];
        (self.random)(confounder);
        let reply = ApRep {
            enc_part: EncryptedData {
                etype: self.session_key.keytype,
                kvno: None,
                cipher: self
                    .session_key
                    .encrypt(usage::AP_REP_ENC_PART, confounder, &part)?,
            },
        };
        Ok((context, reply.encode()?))
    }
}

impl fmt::Debug for KerberosAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KerberosAuth")
            .field("level", &self.level)
            .field("context_id", &self.context_id)
            .field("established", &matches!(self.phase, Phase::Established(_)))
            .finish_non_exhaustive()
    }
}

impl Auth for KerberosAuth {
    fn auth_type(&self) -> u8 {
        AUTHN_GSS_KERBEROS
    }

    fn level(&self) -> u8 {
        self.level
    }

    fn context_id(&self) -> u32 {
        self.context_id
    }

    fn initiate(&mut self) -> Result<Vec<u8>, Error> {
        match core::mem::replace(&mut self.phase, Phase::AwaitApRep) {
            Phase::Idle(ap_req) => Ok(ap_req),
            other => {
                self.phase = other;
                Err(Error::Invalid("Kerberos context already started"))
            }
        }
    }

    fn step(&mut self, server_token: &[u8]) -> Result<AuthStep, Error> {
        // A failed leg leaves the provider in AwaitApRep with nothing to protect with.
        match core::mem::replace(&mut self.phase, Phase::AwaitApRep) {
            Phase::AwaitApRep => {
                let (context, reply) = self.on_ap_rep(server_token)?;
                self.phase = Phase::AwaitAlterResponse(context);
                Ok(AuthStep::AlterContext(reply))
            }
            // The last leg carries nothing the client needs (MS-RPCE 3.3.1.5.2.1).
            Phase::AwaitAlterResponse(context) => {
                self.phase = Phase::Established(context);
                Ok(AuthStep::Done)
            }
            other => {
                self.phase = other;
                Err(Error::Invalid("Kerberos leg out of order"))
            }
        }
    }

    fn header_signing(&mut self, supported: bool) {
        self.header_signing = supported;
    }

    fn token_len(&self) -> usize {
        match self.level {
            AUTHN_LEVEL_PKT_PRIVACY => WRAP_EX_TOKEN_LEN,
            AUTHN_LEVEL_PKT_INTEGRITY => MIC_TOKEN_LEN,
            _ => 0,
        }
    }

    fn protect(
        &mut self,
        header: &[u8],
        body: &mut [u8],
        trailer: &[u8],
        token: &mut [u8],
    ) -> Result<(), Error> {
        let Phase::Established(context) = &mut self.phase else {
            return Err(Error::Invalid("no Kerberos security context"));
        };
        let (header, trailer): (&[u8], &[u8]) = if self.header_signing {
            (header, trailer)
        } else {
            (&[], &[])
        };
        if self.level == AUTHN_LEVEL_PKT_PRIVACY {
            let mut confounder = [0u8; 16];
            (self.random)(&mut confounder);
            context.wrap_in_place(header, body, trailer, &confounder, token)
        } else {
            let mic = context.get_mic(&joined(&[header, body, trailer]))?;
            if mic.len() != token.len() {
                return Err(Error::Invalid("MIC token length"));
            }
            token.copy_from_slice(&mic);
            Ok(())
        }
    }

    fn unprotect(
        &mut self,
        header: &[u8],
        body: &mut [u8],
        trailer: &[u8],
        token: &[u8],
    ) -> Result<(), Error> {
        let Phase::Established(context) = &mut self.phase else {
            return Err(Error::Invalid("no Kerberos security context"));
        };
        let (header, trailer): (&[u8], &[u8]) = if self.header_signing {
            (header, trailer)
        } else {
            (&[], &[])
        };
        if self.level == AUTHN_LEVEL_PKT_PRIVACY {
            context.unwrap_in_place(header, body, trailer, token)
        } else {
            context.verify_mic(token, &joined(&[header, body, trailer]))
        }
    }
}
