//! [`rdpkit::credssp::SecurityContext`] over [`crate::sspi::ClientContext`]: `Negotiate` as the current Windows user.
//!
//! Nothing here holds a password and no error or `Debug` text holds a token. What is refused: an established context
//! without every flag of [`requirements::CREDSSP`] (mutual authentication and confidentiality among them), and a
//! sealed message from the server that was only signed (`SECQOP_WRAP_NO_ENCRYPT`).
//!
//! `Negotiate` reports `SEC_I_CONTINUE_NEEDED` until its own last step and cannot seal before it
//! (`docs/notes/rdpvm-sspi.md`), so [`ContextStep::Ready`] is never produced.

use rdpkit::Error;
use rdpkit::credssp::{ContextStep, SecurityContext};

use crate::sspi::{ClientContext, Credentials, SECQOP_WRAP_NO_ENCRYPT, requirements};

/// The service class of a Hyper-V console's service principal name (`docs/notes/rdpvm-sspi.md`).
pub const SERVICE_CLASS: &str = "Microsoft Virtual Console Service";

/// The service principal name of the console service on the Hyper-V host `host`.
#[must_use]
pub fn console_spn(host: &str) -> String {
    format!("{SERVICE_CLASS}/{host}")
}

/// What the established context must have, by name.
fn missing_attribute(attributes: u32) -> Option<&'static str> {
    [
        (
            requirements::MUTUAL_AUTH,
            "SSPI context without mutual authentication",
        ),
        (
            requirements::CONFIDENTIALITY,
            "SSPI context without confidentiality",
        ),
        (requirements::INTEGRITY, "SSPI context without integrity"),
        (
            requirements::REPLAY_DETECT,
            "SSPI context without replay detection",
        ),
        (
            requirements::SEQUENCE_DETECT,
            "SSPI context without sequence detection",
        ),
    ]
    .into_iter()
    .find(|(flag, _)| attributes & flag == 0)
    .map(|(_, what)| what)
}

/// Refuses a message the peer did not encrypt.
fn require_encrypted(qop: u32) -> Result<(), Error> {
    if qop == SECQOP_WRAP_NO_ENCRYPT {
        return Err(Error::Invalid("SSPI message was signed and not encrypted"));
    }
    Ok(())
}

/// A client security context for `CredSSP`, made of SSPI `Negotiate` with the current user's default credentials.
#[derive(Debug)]
pub struct SspiContext {
    context: ClientContext,
    failure: Option<crate::sspi::Error>,
    package: Option<String>,
}

impl SspiContext {
    /// A context toward the service principal name `spn`.
    ///
    /// # Errors
    ///
    /// The SSPI failure to acquire the credentials handle, or a bad name.
    pub fn new(spn: &str) -> Result<Self, crate::sspi::Error> {
        Ok(Self {
            context: ClientContext::new(Credentials::current_user()?, spn, requirements::CREDSSP)?,
            failure: None,
            package: None,
        })
    }

    /// The SSPI failure behind the last error this context returned: a function name and a status.
    #[must_use]
    pub fn failure(&self) -> Option<&crate::sspi::Error> {
        self.failure.as_ref()
    }

    /// The package `Negotiate` chose (`Kerberos`, `NTLM`), known once the context is established.
    #[must_use]
    pub fn package(&self) -> Option<&str> {
        self.package.as_deref()
    }

    fn record(&mut self, error: crate::sspi::Error, what: &'static str) -> Error {
        self.failure = Some(error);
        Error::Invalid(what)
    }
}

impl SecurityContext for SspiContext {
    fn step(&mut self, input: Option<&[u8]>) -> Result<ContextStep, Error> {
        let step = self
            .context
            .step(input)
            .map_err(|e| self.record(e, "SSPI InitializeSecurityContext failed"))?;
        if !step.complete {
            return Ok(ContextStep::Continue(step.token));
        }
        if let Some(what) = missing_attribute(self.context.attributes()) {
            return Err(Error::Invalid(what));
        }
        let info = self
            .context
            .negotiation_info()
            .map_err(|e| self.record(e, "SSPI negotiation information unavailable"))?;
        self.package = Some(info.package);
        Ok(ContextStep::Complete(
            Some(step.token).filter(|t| !t.is_empty()),
        ))
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        // Sequence number 0: `CredSSP` carries none of its own.
        self.context
            .encrypt_message(0, plaintext)
            .map_err(|e| self.record(e, "SSPI EncryptMessage failed"))
    }

    fn unseal(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let opened = self
            .context
            .decrypt_message(0, sealed)
            .map_err(|e| self.record(e, "SSPI DecryptMessage failed"))?;
        require_encrypted(opened.qop)?;
        Ok(opened.data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_required_attribute_is_checked() {
        assert_eq!(missing_attribute(requirements::CREDSSP), None);
        // Flags the caller did not ask for do not stand in for the ones it did.
        for flag in [
            requirements::MUTUAL_AUTH,
            requirements::CONFIDENTIALITY,
            requirements::INTEGRITY,
            requirements::REPLAY_DETECT,
            requirements::SEQUENCE_DETECT,
        ] {
            assert!(
                missing_attribute(!flag).is_some(),
                "{flag:#x} is not required"
            );
        }
    }

    #[test]
    fn a_signed_only_message_is_refused() {
        assert!(require_encrypted(SECQOP_WRAP_NO_ENCRYPT).is_err());
        assert!(require_encrypted(0).is_ok());
    }

    #[test]
    fn the_console_service_principal_name_names_the_host() {
        assert_eq!(
            console_spn("hv1.example"),
            "Microsoft Virtual Console Service/hv1.example"
        );
    }
}
