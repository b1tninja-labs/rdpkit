//! A minimal licensing client for lab runs against a Remote Desktop Session Host (MS-RDPELE 3.1).
//!
//! A server with the Session Host role answers the Client Info PDU with a License Request and waits; a server without
//! the role does not (`docs/notes/live-rail.md`). The session leaves the licensing exchange to its caller
//! (`Event::License`), so this module answers the two messages that need an answer: the License Request with a New
//! License Request (a fresh premaster secret under the server's key) and the Platform Challenge with the Platform
//! Challenge Response. It asks for a licence and keeps none: inside the grace period the server answers
//! `STATUS_VALID_CLIENT`, and the run goes on; outside it the server aborts.
//!
//! The keys of the exchange are the library's ([`rdpkit::licensing_server::LicensingKeys`], which is symmetric). Nothing
//! here is a secret of the user: the randoms are drawn per run and the names are fixed lab names.

use rdpkit::info::{
    BB_CLIENT_MACHINE_NAME_BLOB, BB_CLIENT_USER_NAME_BLOB, BB_DATA_BLOB, BB_RANDOM_BLOB,
    ClientHardwareId, ClientNewLicenseRequest, ClientPlatformChallengeResponse,
    KEY_EXCHANGE_ALG_RSA, LicenseBlob, LicenseMessage, LicensePdu, PREAMBLE_VERSION_3_0,
    PlatformChallengeResponseData,
};
use rdpkit::licensing_server::LicensingKeys;
use rdpkit::security::ProprietaryCertificate;
use rdpkit::x509::ServerCertificateChain;

use crate::rng::SharedRng;

/// `PlatformId` of the New License Request: `CLIENT_OS_ID_WINNT_POST_52` and `CLIENT_IMAGE_ID_MICROSOFT`
/// (unverified: the constants are from memory of MS-RDPELE 2.2.2.2 and are not checked by the servers seen).
const PLATFORM_ID: u32 = 0x0401_0000;

/// The licensing exchange of one connection.
#[derive(Default)]
pub struct LicenseClient {
    keys: Option<LicensingKeys>,
    /// One line per message either way, content-free.
    pub log: Vec<String>,
}

impl std::fmt::Debug for LicenseClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LicenseClient(keys redacted)")
    }
}

fn blob(blob_type: u16, data: Vec<u8>) -> LicenseBlob {
    LicenseBlob { blob_type, data }
}

impl LicenseClient {
    /// Answers one licensing PDU of the server: the PDUs to send back (none for a message that needs no answer).
    pub fn on_pdu(&mut self, pdu: &LicensePdu, rng: &SharedRng) -> Vec<LicensePdu> {
        let msg = match pdu.message() {
            Ok(m) => m,
            Err(e) => {
                self.log.push(format!(
                    "rx msg_type={:#04x} undecodable: {e}",
                    pdu.msg_type
                ));
                return Vec::new();
            }
        };
        match msg {
            LicenseMessage::LicenseRequest(req) => {
                self.log.push(format!(
                    "rx LICENSE_REQUEST certificate_octets={} key_exchange_list={:?} scopes={}",
                    req.server_certificate.data.len(),
                    req.key_exchange_list.data,
                    req.scopes.len()
                ));
                match self.new_license_request(
                    &req.server_certificate.data,
                    &req.server_random,
                    rng,
                ) {
                    Ok(p) => {
                        self.log.push("tx NEW_LICENSE_REQUEST".into());
                        vec![p]
                    }
                    Err(e) => {
                        self.log.push(format!("cannot answer: {e}"));
                        Vec::new()
                    }
                }
            }
            LicenseMessage::PlatformChallenge(c) => {
                self.log.push(format!(
                    "rx PLATFORM_CHALLENGE connect_flags={:#x} blob_type={:#x} octets={}",
                    c.connect_flags,
                    c.encrypted_challenge.blob_type,
                    c.encrypted_challenge.data.len()
                ));
                match self.challenge_response(&c.encrypted_challenge.data, rng) {
                    Ok(p) => {
                        self.log.push("tx PLATFORM_CHALLENGE_RESPONSE".into());
                        vec![p]
                    }
                    Err(e) => {
                        self.log.push(format!("cannot answer: {e}"));
                        Vec::new()
                    }
                }
            }
            LicenseMessage::Error(e) => {
                self.log.push(format!(
                    "rx ERROR_ALERT error_code={:#x} state_transition={:#x} info_octets={}",
                    e.error_code,
                    e.state_transition,
                    e.error_info.data.len()
                ));
                Vec::new()
            }
            other => {
                self.log
                    .push(format!("rx licensing message {:#04x}", other.msg_type()));
                Vec::new()
            }
        }
    }

    fn new_license_request(
        &mut self,
        certificate: &[u8],
        server_random: &[u8; 32],
        rng: &SharedRng,
    ) -> Result<LicensePdu, String> {
        let key = ProprietaryCertificate::parse(certificate)
            .map(|c| c.public_key)
            .or_else(|_| {
                ServerCertificateChain::parse(certificate).and_then(|c| c.server_public_key())
            })
            .map_err(|e| format!("server certificate: {e}"))?;
        let mut premaster = rng.array::<48>().map_err(|e| e.to_string())?;
        // The premaster secret is read as a little-endian integer, which must be below the modulus.
        if let Some(top) = premaster.last_mut() {
            *top &= 0x7f;
        }
        let client_random = rng.array::<32>().map_err(|e| e.to_string())?;
        let mut encrypted = key
            .public_op(&premaster)
            .map_err(|e| format!("premaster secret: {e}"))?;
        encrypted.resize(key.bit_len() / 8 + 8, 0);
        self.keys = Some(LicensingKeys::derive(
            &premaster,
            &client_random,
            server_random,
        ));
        LicensePdu::from_message(
            &LicenseMessage::NewLicenseRequest(ClientNewLicenseRequest {
                preferred_key_exchange_alg: KEY_EXCHANGE_ALG_RSA,
                platform_id: PLATFORM_ID,
                client_random,
                encrypted_premaster_secret: blob(BB_RANDOM_BLOB, encrypted),
                client_user_name: blob(BB_CLIENT_USER_NAME_BLOB, b"rdpconnect\0".to_vec()),
                client_machine_name: blob(BB_CLIENT_MACHINE_NAME_BLOB, b"RDPCONNECT\0".to_vec()),
            }),
            PREAMBLE_VERSION_3_0,
        )
        .map_err(|e| e.to_string())
    }

    fn challenge_response(
        &mut self,
        encrypted_challenge: &[u8],
        rng: &SharedRng,
    ) -> Result<LicensePdu, String> {
        let keys = self.keys.as_ref().ok_or("no licensing keys yet")?;
        let challenge = keys.decrypt(encrypted_challenge);
        let response = PlatformChallengeResponseData {
            version: 0x0100,
            client_type: 0x0100,
            license_detail_level: 3,
            challenge,
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let data = rng.array::<16>().map_err(|e| e.to_string())?;
        let word = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        let hwid = ClientHardwareId {
            platform_id: PLATFORM_ID,
            data: [word(0), word(4), word(8), word(12)],
        }
        .encode();
        let mut covered = response.clone();
        covered.extend_from_slice(&hwid);
        let mac = keys.mac(&covered);
        LicensePdu::from_message(
            &LicenseMessage::PlatformChallengeResponse(ClientPlatformChallengeResponse {
                encrypted_response: blob(BB_DATA_BLOB, keys.encrypt(&response)),
                encrypted_hwid: blob(BB_DATA_BLOB, keys.encrypt(&hwid)),
                mac_data: mac,
            }),
            PREAMBLE_VERSION_3_0,
        )
        .map_err(|e| e.to_string())
    }
}
