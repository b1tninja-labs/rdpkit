//! The account the server authenticates, and the `CredSSP` server built for each connection.
//!
//! The account comes from environment variables read when the server starts (`RDPSERVE_USER`, `RDPSERVE_DOMAIN`,
//! `RDPSERVE_PASSWORD`, or the variables `--user-env`, `--domain-env` and `--password-env` name): the password is never a
//! command-line argument, is held in `rdpkit`'s `Credentials` (redacted `Debug`, wiped on drop, best effort) and never
//! reaches a log or an error string. NTLM (`rdpkit::credssp_server`) is the one mechanism: it needs the `NTOWFv2` key,
//! which depends on the user and the domain *as the client sent them*, so the lookup derives it per attempt from the
//! stored password; an unknown user and a wrong password end in the same error text inside the library.
//!
//! The user name is compared without regard to case (NTOWFv2 upper-cases it). The domain is compared the same way only
//! when one is configured; with none configured any domain the client sends is accepted, which is a lab convenience and
//! is said so in the README.

use std::time::{SystemTime, UNIX_EPOCH};

use rdpkit::credssp::{Credentials, SecretKey, ntowf_v2};
use rdpkit::credssp_server::{
    CredSspServer, CredSspServerConfig, CredentialLookup, NtlmServerConfig,
};

/// The default environment variable names.
pub const DEFAULT_USER_VAR: &str = "RDPSERVE_USER";
/// The default environment variable of the domain (optional).
pub const DEFAULT_DOMAIN_VAR: &str = "RDPSERVE_DOMAIN";
/// The default environment variable of the password.
pub const DEFAULT_PASSWORD_VAR: &str = "RDPSERVE_PASSWORD";

/// The `CredSSP` version spoken: the highest (MS-CSSP 2 to 6).
pub const CREDSSP_VERSION: u32 = 6;

/// The one account the server accepts.
#[derive(Clone)]
pub struct Account {
    user: String,
    domain: Option<String>,
    secret: Credentials,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Account(<redacted>)")
    }
}

impl Account {
    /// Builds an account from values the caller holds. An empty `domain` means "any".
    #[must_use]
    pub fn new(user: &str, domain: &str, password: &str) -> Self {
        Self {
            user: user.to_string(),
            domain: (!domain.is_empty()).then(|| domain.to_string()),
            secret: Credentials::new("", user, password),
        }
    }

    /// Reads the account from the environment. `user_literal` is a user name given on the command line (not a secret);
    /// when absent the variable `user_var` supplies it.
    ///
    /// # Errors
    /// The name of the variable that is not set or is empty (never a value).
    pub fn from_env(
        user_literal: Option<&str>,
        user_var: &str,
        domain_var: &str,
        password_var: &str,
    ) -> Result<Self, String> {
        let user = match user_literal {
            Some(u) if !u.is_empty() => u.to_string(),
            _ => std::env::var(user_var)
                .ok()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{user_var} is not set"))?,
        };
        let password = std::env::var(password_var)
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{password_var} is not set"))?;
        let domain = std::env::var(domain_var).unwrap_or_default();
        Ok(Self::new(&user, &domain, &password))
    }

    /// The domain name sent in the NTLM CHALLENGE (`NetBIOS` domain): the configured one, else `WORKGROUP`.
    #[must_use]
    pub fn netbios_domain(&self) -> String {
        self.domain.clone().unwrap_or_else(|| "WORKGROUP".into())
    }

    /// Whether the account would match what a client sent (no key is derived).
    #[must_use]
    pub fn matches(&self, user: &str, domain: &str) -> bool {
        self.user.eq_ignore_ascii_case(user)
            && self
                .domain
                .as_ref()
                .is_none_or(|d| d.eq_ignore_ascii_case(domain))
    }
}

struct Lookup(Account);

impl CredentialLookup for Lookup {
    fn ntowf_v2(&self, user: &str, domain: &str) -> Option<SecretKey> {
        if !self.0.matches(user, domain) {
            return None;
        }
        Some(ntowf_v2(&Credentials::new(
            domain,
            user,
            self.0.secret.expose_password(),
        )))
    }
}

/// Windows `FILETIME` now: 100 ns ticks since 1601-01-01.
#[must_use]
pub fn filetime_now() -> u64 {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    unix.saturating_add(11_644_473_600)
        .saturating_mul(10_000_000)
}

/// A `CredSSP` server for one connection: NTLM only, `account` the only identity, `public_key` the leaf's
/// `SubjectPublicKey` (`Identity::credssp_public_key`), `challenge` eight fresh random octets.
///
/// # Errors
/// The library's error text (no input in it) when it refuses the configuration.
pub fn credssp_server(
    account: &Account,
    public_key: Vec<u8>,
    challenge: [u8; 8],
    computer_name: &str,
) -> Result<CredSspServer, String> {
    CredSspServer::new(CredSspServerConfig {
        version: CREDSSP_VERSION,
        public_key,
        ntlm: Some(NtlmServerConfig {
            lookup: Box::new(Lookup(account.clone())),
            server_challenge: challenge,
            timestamp: Some(filetime_now()),
            nb_computer_name: computer_name.to_string(),
            nb_domain_name: account.netbios_domain(),
            version: None,
            require_128bit: true,
        }),
        kerberos: None,
    })
    .map_err(|e| format!("CredSSP configuration: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_and_domain_matching() {
        let a = Account::new("Alice", "LAB", "pw-not-real");
        assert!(a.matches("alice", "lab"));
        assert!(a.matches("ALICE", "LAB"));
        assert!(!a.matches("bob", "LAB"));
        assert!(!a.matches("alice", "OTHER"));
        assert!(!a.matches("alice", ""));
        let any = Account::new("alice", "", "pw-not-real");
        assert!(any.matches("alice", "WHATEVER"));
        assert!(any.matches("alice", ""));
    }

    #[test]
    fn debug_is_redacted() {
        let a = Account::new("alice", "LAB", "pw-not-real-9f3");
        let text = format!("{a:?}");
        assert!(!text.contains("pw-not-real") && !text.contains("alice") && !text.contains("LAB"));
    }

    #[test]
    fn the_lookup_refuses_an_unknown_account_and_derives_a_key_for_the_known_one() {
        let l = Lookup(Account::new("alice", "LAB", "pw-not-real"));
        assert!(l.ntowf_v2("mallory", "LAB").is_none());
        assert!(l.ntowf_v2("alice", "ELSEWHERE").is_none());
        let k = l.ntowf_v2("ALICE", "LAB").expect("known account");
        let direct = ntowf_v2(&Credentials::new("LAB", "ALICE", "pw-not-real"));
        assert_eq!(k.expose(), direct.expose());
    }

    #[test]
    fn a_missing_variable_is_named_and_no_value_is_quoted() {
        let e = Account::from_env(None, "RDPSERVE_TEST_NO_SUCH_USER_VAR", "X", "Y").unwrap_err();
        assert_eq!(e, "RDPSERVE_TEST_NO_SUCH_USER_VAR is not set");
        let e =
            Account::from_env(Some("alice"), "U", "D", "RDPSERVE_TEST_NO_SUCH_PW_VAR").unwrap_err();
        assert_eq!(e, "RDPSERVE_TEST_NO_SUCH_PW_VAR is not set");
    }

    #[test]
    fn filetime_is_after_2020() {
        // 2020-01-01 as a FILETIME.
        assert!(filetime_now() > 132_223_104_000_000_000);
    }
}
