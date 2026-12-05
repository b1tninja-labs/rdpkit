//! Credentials and the `CredSSP` step (network level authentication) over the TLS channel.
//!
//! [`rdpkit::credssp::CredSsp`] is the state machine; this module moves its `TSRequest`s over the decrypted TLS
//! stream. One `TSRequest` is one DER SEQUENCE, so each is read by its ASN.1 length and written with a single
//! `send` (one TLS record: [MS-CSSP] and the tlskit integration note say a Windows server wants each in one
//! unfragmented record).
//!
//! Credentials: [`Credentials`] is where the tool keeps them. It is filled from the environment or a prompt at
//! run time ([`Credentials::from_env`], [`Credentials::from_prompt`]), never from the command line; its `Debug`
//! shows `<redacted>`, it has no `Display`, and its strings are overwritten on drop (best effort: without `unsafe`
//! the optimiser could in principle drop the stores, so `black_box` is used).

use std::fmt;
use std::io::{self, BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use rdpkit::credssp::{
    AuthInputs, CredSsp, CredSspConfig, Credentials as NtlmCredentials, NtlmPolicy,
};

use crate::rng::SharedRng;
use crate::tlschan::{Step, TlsChannel};

/// The longest `TSRequest` read: a server sends a few kilobytes at most.
const MAX_TS_REQUEST: usize = 1 << 20;

/// The account to authenticate as.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    user: String,
    domain: String,
    password: String,
}

impl Credentials {
    /// Builds credentials from values the caller already holds.
    #[must_use]
    pub fn new(domain: &str, user: &str, password: &str) -> Self {
        Self {
            user: user.into(),
            domain: domain.into(),
            password: password.into(),
        }
    }

    /// Reads `RDP_USER`, `RDP_DOMAIN` (optional) and the password from the environment variable named
    /// `password_var` (default `RDP_PASSWORD`).
    ///
    /// # Errors
    /// The name of the variable that is not set.
    pub fn from_env(password_var: &str) -> Result<Self, String> {
        let user = std::env::var("RDP_USER").map_err(|_| "RDP_USER is not set".to_string())?;
        let password =
            std::env::var(password_var).map_err(|_| format!("{password_var} is not set"))?;
        let domain = std::env::var("RDP_DOMAIN").unwrap_or_default();
        Ok(Self {
            user,
            domain,
            password,
        })
    }

    /// Asks for the account on `input` (prompts go to `prompt_out`, normally standard error).
    ///
    /// std cannot switch terminal echo off without `unsafe` or a platform crate, so a typed password is visible on
    /// an interactive terminal; pipe it instead (`... | rdpconnect --credentials prompt`) or use the environment.
    ///
    /// # Errors
    /// The I/O error, or end of input before the three lines.
    pub fn from_prompt(input: &mut dyn BufRead, prompt_out: &mut dyn Write) -> io::Result<Self> {
        let mut ask = |label: &str| -> io::Result<String> {
            write!(prompt_out, "{label}: ")?;
            prompt_out.flush()?;
            let mut line = String::new();
            if input.read_line(&mut line)? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no input"));
            }
            Ok(line.trim_end_matches(['\r', '\n']).to_string())
        };
        let user = ask("user")?;
        let domain = ask("domain (empty for none)")?;
        let password = ask("password (not hidden on a terminal)")?;
        Ok(Self {
            user,
            domain,
            password,
        })
    }

    /// The account name.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The domain, possibly empty.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The password. Only the `CredSSP` and Client Info builders call this.
    #[must_use]
    pub fn expose_password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(<redacted>)")
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        for s in [&mut self.user, &mut self.domain, &mut self.password] {
            let mut bytes = std::mem::take(s).into_bytes();
            bytes.fill(0);
            std::hint::black_box(&bytes);
        }
    }
}

/// What the `CredSSP` step needs besides the channel.
pub struct NlaParams<'a> {
    /// The account.
    pub credentials: &'a Credentials,
    /// The highest `CredSSP` version to offer (2 to 6).
    pub version: u32,
    /// Carry the NTLM tokens in SPNEGO (what Windows expects of a `CredSSP` client).
    pub spnego: bool,
    /// Refuse a server that clears sealing, 128-bit keys, key exchange or extended session security.
    pub strict_ntlm: bool,
    /// The `SubjectPublicKey` of the certificate accepted in the TLS handshake.
    pub server_public_key: Vec<u8>,
    /// The `NetBIOS` workstation name sent in the NTLM messages.
    pub workstation: &'a str,
    /// Use Kerberos (SPNEGO with the Kerberos mechanism) instead of NTLM: the KDC, realm and service name.
    pub kerberos: Option<&'a crate::kdc::KerberosTarget>,
}

/// The current time as a Windows FILETIME (100 ns ticks since 1601-01-01), the NTLM fallback timestamp.
#[must_use]
pub fn filetime_now() -> u64 {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs() + EPOCH_DIFF_SECS) * 10_000_000 + u64::from(d.subsec_nanos() / 100)
}

/// The total length of the DER element that starts `buf` (tag, length octets and contents), `Ok(None)` when more
/// octets are needed.
///
/// # Errors
/// A description when `buf` does not start a SEQUENCE with a definite length of at most `MAX_TS_REQUEST`.
pub fn der_sequence_len(buf: &[u8]) -> Result<Option<usize>, String> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    if tag != 0x30 {
        return Err("a TSRequest must start with a SEQUENCE".into());
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    let (header, len) = if first < 0x80 {
        (2usize, usize::from(first))
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 {
            return Err("unsupported DER length form".into());
        }
        if buf.len() < 2 + n {
            return Ok(None);
        }
        let len = buf[2..2 + n]
            .iter()
            .fold(0usize, |a, &b| (a << 8) | usize::from(b));
        (2 + n, len)
    };
    if len > MAX_TS_REQUEST {
        return Err("a TSRequest is implausibly long".into());
    }
    let total = header + len;
    Ok((buf.len() >= total).then_some(total))
}

fn read_ts_request<S: io::Read + io::Write>(
    chan: &mut TlsChannel<S>,
    expired: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, String> {
    loop {
        if let Some(n) = der_sequence_len(chan.plain())? {
            return Ok(chan.consume(n));
        }
        if expired() {
            return Err("timed out in CredSSP".into());
        }
        if chan.step()? == Step::Ended && der_sequence_len(chan.plain())?.is_none() {
            return Err("the server ended the connection during CredSSP".into());
        }
    }
}

/// Runs the whole `CredSSP` exchange as the client. Returns the negotiated `CredSSP` version.
///
/// The messages are never logged or traced in full; with the wire trace on, [`crate::wiretrace`] records their
/// skeleton (lengths, small integers, no content). A failure is described without any octet of them; a server
/// `errorCode` is reported (it is a status, not a secret).
///
/// # Errors
/// A description of the first failure.
pub fn run_credssp<S: io::Read + io::Write>(
    chan: &mut TlsChannel<S>,
    params: &NlaParams<'_>,
    rng: &SharedRng,
    expired: &mut dyn FnMut() -> bool,
) -> Result<u32, String> {
    let io_err = |e: io::Error| format!("randomness: {}", e.kind());
    let config = CredSspConfig {
        version: params.version,
        credentials: NtlmCredentials::new(
            params.credentials.domain(),
            params.credentials.user(),
            params.credentials.expose_password(),
        ),
        workstation: params.workstation.to_string(),
        ntlm_version: None,
        server_public_key: params.server_public_key.clone(),
        client_nonce: rng.array::<32>().map_err(io_err)?,
        auth_inputs: AuthInputs {
            client_challenge: rng.array::<8>().map_err(io_err)?,
            random_session_key: rng.array::<16>().map_err(io_err)?,
            current_time: filetime_now(),
            flags: None,
            with_mic: false,
        },
    };
    let mut cs = CredSsp::new(config)
        .map_err(|e| format!("CredSSP setup: {e}"))?
        .with_spnego(params.spnego);
    if let Some(target) = params.kerberos {
        let kc = crate::kdc::build_kerberos_config(
            target,
            params.credentials.user(),
            params.credentials.expose_password(),
            rng,
        )?;
        cs = cs.with_kerberos(kc);
        if let Some(style) = target.wrap_style {
            cs = cs.with_kerberos_wrap_style(style);
        }
    }
    if params.strict_ntlm {
        cs = cs.with_ntlm_policy(NtlmPolicy::strict());
    }
    let first = cs.start().map_err(|e| format!("CredSSP start: {e}"))?;
    chan.wire_ts_request(true, &first);
    chan.send(&first)?;
    while !cs.is_complete() {
        let request = read_ts_request(chan, expired)?;
        chan.wire_ts_request(false, &request);
        match cs.receive(&request) {
            Ok(reply) => {
                chan.wire_ts_request(true, &reply);
                chan.send(&reply)?;
            }
            Err(e) => {
                return Err(match cs.server_error() {
                    Some(code) => format!("CredSSP failed: the server sent errorCode {code:#010x}"),
                    None => format!("CredSSP failed: {e}"),
                });
            }
        }
    }
    Ok(cs.negotiated_version())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_lengths_are_read_in_every_form() {
        assert_eq!(der_sequence_len(&[]), Ok(None));
        assert_eq!(der_sequence_len(&[0x30]), Ok(None));
        assert_eq!(der_sequence_len(&[0x30, 0x03, 1, 2]), Ok(None));
        assert_eq!(der_sequence_len(&[0x30, 0x03, 1, 2, 3, 9]), Ok(Some(5)));
        assert_eq!(der_sequence_len(&[0x30, 0x81]), Ok(None));
        let mut long = vec![0x30, 0x82, 0x01, 0x00];
        assert_eq!(der_sequence_len(&long), Ok(None));
        long.extend(vec![0; 256]);
        assert_eq!(der_sequence_len(&long), Ok(Some(260)));
    }

    #[test]
    fn der_lengths_refuse_what_a_tsrequest_cannot_be() {
        assert!(der_sequence_len(&[0x31, 0x00]).is_err());
        assert!(der_sequence_len(&[0x30, 0x80]).is_err());
        assert!(der_sequence_len(&[0x30, 0x84, 1, 0, 0, 0]).is_err());
        assert!(der_sequence_len(&[0x30, 0x83, 0x20, 0, 0]).is_err());
    }

    #[test]
    fn credentials_never_show_in_debug() {
        let c = Credentials::new("DOM", "alice", "pw-not-real");
        let shown = format!("{c:?}");
        for secret in ["DOM", "alice", "pw-not-real"] {
            assert!(!shown.contains(secret));
        }
    }

    #[test]
    fn the_prompt_reads_three_lines() {
        let mut input: &[u8] = b"alice\r\nDOM\npw\n";
        let mut shown = Vec::new();
        let c = Credentials::from_prompt(&mut input, &mut shown).unwrap();
        assert_eq!(
            (c.user(), c.domain(), c.expose_password()),
            ("alice", "DOM", "pw")
        );
        // The prompt text names the fields and holds none of the answers.
        let text = String::from_utf8(shown).unwrap();
        assert!(text.contains("password"));
        assert!(!text.contains("alice"));
        let mut short: &[u8] = b"alice\n";
        assert!(Credentials::from_prompt(&mut short, &mut Vec::new()).is_err());
    }

    #[test]
    fn filetime_is_after_2020() {
        // 2020-01-01 as a FILETIME.
        assert!(filetime_now() > 132_223_104_000_000_000);
    }
}
