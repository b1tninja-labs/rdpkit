//! The tool's half of Kerberos: a KDC transport over TCP/88 and the AS and TGS exchanges that turn a password into the
//! `KerberosConfig` that [`rdpkit::credssp::CredSsp::with_kerberos`] consumes.
//!
//! The library's Kerberos is sans-I/O: it builds and checks messages. This file owns the sockets and the clock. A KDC
//! message on TCP is a four-octet big-endian length and then the DER message (RFC 4120 7.2.2, read through
//! `primarysource`: the high bit of the length is reserved and must be clear here).
//!
//! The service name and the connect address are separate on purpose: the host that runs this tool need not resolve the
//! name of the machine whose `TERMSRV/<fqdn>` ticket is wanted.
//!
//! What this prints (to standard error, one line per step) is structure only: message kind, encryption type, lengths,
//! flag words, error codes. Never a key, a ticket, a password or a ciphertext octet.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rdpkit::credssp::{KerberosConfig, KerberosOid};
use rdpkit::kerberos::{
    ApReqOptions, ApReqParams, AsClient, AsParams, ClientSecret, ETYPE_AES128_CTS_HMAC_SHA1_96,
    ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_RC4_HMAC, EncType, EncryptionKey,
    KDC_ERR_PREAUTH_REQUIRED, KRB_AP_ERR_SKEW, KerberosTime, PrincipalName, Rc4Usage9, Reply,
    TgsParams, TicketGrant, WrapStyle, build_ap_req_with, build_tgs_req, flag, gss_flag, name_type,
    process_tgs_rep_probing_usage9,
};

use crate::rng::SharedRng;

/// The largest KDC reply read (the library's own message bound).
const MAX_REPLY: usize = rdpkit::kerberos::MAX_MESSAGE;

/// Where the Kerberos exchange goes and for what.
#[derive(Debug, Clone)]
pub struct KerberosTarget {
    /// The KDC, `host` or `host:port` (88 when no port is given).
    pub kdc: String,
    /// The realm, as the KDC writes it (upper case for Active Directory).
    pub realm: String,
    /// The service principal, `TERMSRV/dc1.lab.test`.
    pub spn: String,
    /// How the sealed tokens this side sends are rotated; `None` keeps the library's default.
    pub wrap_style: Option<WrapStyle>,
    /// The name type of the service principal in the TGS-REQ (1, 2 or 3).
    pub sname_type: i32,
    /// The encryption types to ask for, most preferred first.
    pub etypes: Vec<i32>,
    /// Let a `KRB-ERROR` hint choose RC4-HMAC for the pre-authentication timestamp (off by default).
    pub allow_rc4_preauth: bool,
    /// Put an authenticator subkey in the TGS-REQ (what Windows does).
    pub tgs_subkey: bool,
    /// Offer the Microsoft OID first (the library's default) or the standard one.
    pub oid: KerberosOid,
    /// Seconds added to this host's clock for every timestamp sent (`--krb-clock-offset-s`, an experiment switch).
    pub clock_offset_s: i64,
    /// Print each step as one structural line on standard error.
    pub verbose: bool,
}

impl KerberosTarget {
    /// A target with the library's usual preference: AES-256, AES-128, RC4-HMAC.
    #[must_use]
    pub fn new(kdc: &str, realm: &str, spn: &str) -> Self {
        Self {
            kdc: kdc.into(),
            realm: realm.into(),
            spn: spn.into(),
            wrap_style: None,
            sname_type: name_type::SRV_INST,
            etypes: vec![
                ETYPE_AES256_CTS_HMAC_SHA1_96,
                ETYPE_AES128_CTS_HMAC_SHA1_96,
                ETYPE_RC4_HMAC,
            ],
            allow_rc4_preauth: false,
            tgs_subkey: true,
            oid: KerberosOid::default(),
            clock_offset_s: 0,
            verbose: true,
        }
    }
}

/// Parses `18,17,23` or the names `aes256`, `aes128`, `rc4` into an encryption type list.
///
/// # Errors
/// A description of the first entry that is not one of those.
pub fn parse_etypes(s: &str) -> Result<Vec<i32>, String> {
    let mut v = Vec::new();
    for part in s.split(',') {
        v.push(match part.trim().to_ascii_lowercase().as_str() {
            "18" | "aes256" => ETYPE_AES256_CTS_HMAC_SHA1_96,
            "17" | "aes128" => ETYPE_AES128_CTS_HMAC_SHA1_96,
            "23" | "rc4" => ETYPE_RC4_HMAC,
            other => return Err(format!("unknown encryption type {other:?}")),
        });
    }
    if v.is_empty() {
        return Err("no encryption type".into());
    }
    Ok(v)
}

/// Parses a wrap style name: `sspi`, `mskile`, `literal` or `rfc4121`.
///
/// # Errors
/// A description when the name is none of those.
pub fn parse_wrap_style(s: &str) -> Result<WrapStyle, String> {
    match s {
        "sspi" => Ok(WrapStyle::WindowsSspi),
        "mskile" => Ok(WrapStyle::MsKile),
        "literal" => Ok(WrapStyle::MsKileLiteral),
        "rfc4121" => Ok(WrapStyle::Rfc4121Plain),
        _ => Err("--krb-wrap-style takes sspi, mskile, literal or rfc4121".into()),
    }
}

fn now(offset: i64) -> Result<(KerberosTime, u32), String> {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970".to_string())?;
    let t = KerberosTime::from_unix(i64::try_from(d.as_secs()).map_err(|_| "clock")? + offset)
        .map_err(|e| format!("clock: {e}"))?;
    Ok((t, d.subsec_micros()))
}

fn io_err(e: &io::Error) -> String {
    format!("{:?}", e.kind())
}

/// One request and its reply over TCP, with the four-octet length prefix.
///
/// # Errors
/// A description (an `io::ErrorKind`, never message contents).
pub fn kdc_exchange(addr: SocketAddr, request: &[u8]) -> Result<Vec<u8>, String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| format!("KDC connect: {}", io_err(&e)))?;
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    s.set_write_timeout(Some(Duration::from_secs(15))).ok();
    let len = u32::try_from(request.len()).map_err(|_| "request too long")?;
    let mut msg = len.to_be_bytes().to_vec();
    msg.extend_from_slice(request);
    s.write_all(&msg)
        .map_err(|e| format!("KDC send: {}", io_err(&e)))?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr)
        .map_err(|e| format!("KDC read: {}", io_err(&e)))?;
    let n = u32::from_be_bytes(hdr) as usize;
    if n == 0 || n > MAX_REPLY {
        return Err("KDC reply length out of range".into());
    }
    let mut body = vec![0u8; n];
    s.read_exact(&mut body)
        .map_err(|e| format!("KDC read: {}", io_err(&e)))?;
    Ok(body)
}

fn resolve(kdc: &str) -> Result<SocketAddr, String> {
    let with_port = if kdc
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        kdc.to_string()
    } else {
        format!("{kdc}:88")
    };
    with_port
        .to_socket_addrs()
        .map_err(|e| format!("KDC address: {}", io_err(&e)))?
        .next()
        .ok_or_else(|| "KDC address did not resolve".to_string())
}

fn random_key(etype: i32, rng: &SharedRng) -> Result<EncryptionKey, String> {
    let t = EncType::from_code(etype).ok_or("unsupported key type")?;
    let mut v = vec![0u8; t.key_len()];
    for chunk in v.chunks_mut(16) {
        let r: [u8; 16] = rng
            .array()
            .map_err(|e| format!("randomness: {}", io_err(&e)))?;
        let n = chunk.len();
        chunk.copy_from_slice(&r[..n]);
    }
    Ok(EncryptionKey::new(etype, v))
}

fn confounder(etype: i32, rng: &SharedRng) -> Result<Vec<u8>, String> {
    let n = EncType::from_code(etype)
        .ok_or("unsupported key type")?
        .confounder_len();
    let r: [u8; 16] = rng
        .array()
        .map_err(|e| format!("randomness: {}", io_err(&e)))?;
    Ok(r[..n].to_vec())
}

fn nonce(rng: &SharedRng) -> Result<u32, String> {
    // A KDC nonce is a 31-bit value in practice (RFC 4120 5.4.1: UInt32, but some KDCs reject the top bit).
    rng.array::<4>()
        .map(|b| u32::from_be_bytes(b) & 0x7fff_ffff)
        .map_err(|e| format!("randomness: {}", io_err(&e)))
}

fn note(t: &KerberosTarget, line: &str) {
    if t.verbose {
        eprintln!("kerberos: {line}");
    }
}

fn split_spn(spn: &str, nt: i32) -> Result<PrincipalName, String> {
    let parts: Vec<&str> = spn.split('/').collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty()) {
        return Err("--spn must look like service/host".into());
    }
    Ok(PrincipalName::new(nt, &parts))
}

/// Why a KDC step stopped: a message, or the KDC's clock (unix seconds) from a `KRB_AP_ERR_SKEW`.
enum Fail {
    Skew(i64),
    Msg(String),
}

impl From<String> for Fail {
    fn from(m: String) -> Self {
        Self::Msg(m)
    }
}

/// The AS exchange: a TGT for `user@realm`.
fn get_tgt(
    t: &KerberosTarget,
    addr: SocketAddr,
    account: &str,
    password: &str,
    rng: &SharedRng,
    offset: i64,
) -> Result<TicketGrant, Fail> {
    let (tnow, usec) = now(offset)?;
    let till = KerberosTime::from_unix(tnow.unix() + 10 * 3600).map_err(|e| e.to_string())?;
    let mut params = AsParams::for_tgt(account, &t.realm, till, nonce(rng)?);
    params.etypes.clone_from(&t.etypes);
    let mut as_client = AsClient::new(params, ClientSecret::password(password))
        .map_err(|e| format!("AS setup: {e}"))?
        .with_pac_request(true)
        .with_policy(rdpkit::kerberos::AsPolicy {
            allow_rc4: t.allow_rc4_preauth,
            ..Default::default()
        });
    let first = as_client.build_as_req().map_err(|e| e.to_string())?;
    note(
        t,
        &format!(
            "AS-REQ 1 sent, {} octets, etypes {:?}",
            first.len(),
            t.etypes
        ),
    );
    let reply = kdc_exchange(addr, &first)?;
    let preauth_req = if reply.first() == Some(&0x7e) {
        let e = as_client
            .process_error(&reply)
            .map_err(|e| format!("KRB-ERROR: {e}"))?;
        let hints = e
            .etype_info()
            .map(|v| v.iter().map(|h| h.etype).collect::<Vec<_>>());
        note(
            t,
            &format!(
                "KRB-ERROR code {} (stime skew vs host clock {} s), etype hints {hints:?}",
                e.error_code,
                e.stime.unix() - tnow.unix()
            ),
        );
        if e.error_code == KRB_AP_ERR_SKEW {
            return Err(Fail::Skew(e.stime.unix()));
        }
        if e.error_code != KDC_ERR_PREAUTH_REQUIRED {
            return Err(format!("the KDC refused the AS-REQ: KRB-ERROR {}", e.error_code).into());
        }
        let (tnow2, usec2) = now(offset)?;
        // The library takes the first hinted type that was asked for and that the policy allows (an RC4 hint only
        // with `allow_rc4`), else the first asked-for type; the confounder length follows that choice.
        let etype = e
            .etype_info()
            .unwrap_or_default()
            .iter()
            .map(|h| h.etype)
            .find(|h| {
                t.etypes.contains(h)
                    && (*h == ETYPE_AES128_CTS_HMAC_SHA1_96
                        || *h == ETYPE_AES256_CTS_HMAC_SHA1_96
                        || (t.allow_rc4_preauth && *h == ETYPE_RC4_HMAC))
            })
            .unwrap_or(t.etypes[0]);
        let req = as_client
            .build_as_req_preauth(tnow2, usec2, &confounder(etype, rng)?)
            .map_err(|e| format!("AS preauth: {e}"))?;
        note(
            t,
            &format!(
                "AS-REQ 2 (PA-ENC-TIMESTAMP, PA-PAC-REQUEST) sent, {} octets",
                req.len()
            ),
        );
        kdc_exchange(addr, &req)?
    } else {
        let _ = usec;
        reply
    };
    match as_client
        .process_as_rep(&preauth_req)
        .map_err(|e| format!("AS-REP: {e}"))?
    {
        Reply::Granted(g) => {
            note(
                t,
                &format!(
                    "AS-REP ok: TGT session etype {}, ticket flags {:#010x}, lifetime {} s",
                    g.session_key.keytype,
                    g.flags,
                    g.endtime.unix() - g.authtime.unix()
                ),
            );
            Ok(g)
        }
        Reply::Error(e) if e.error_code == KRB_AP_ERR_SKEW => Err(Fail::Skew(e.stime.unix())),
        Reply::Error(e) => Err(format!(
            "the KDC refused the pre-authenticated AS-REQ: KRB-ERROR {}",
            e.error_code
        )
        .into()),
    }
}

/// The TGS exchange: a service ticket for `spn`.
fn get_service_ticket(
    t: &KerberosTarget,
    addr: SocketAddr,
    tgt: &TicketGrant,
    rng: &SharedRng,
    offset: i64,
) -> Result<TicketGrant, Fail> {
    let sname = split_spn(&t.spn, t.sname_type)?;
    let (tnow, usec) = now(offset)?;
    let till = KerberosTime::from_unix(tnow.unix() + 10 * 3600).map_err(|e| e.to_string())?;
    let subkey = if t.tgs_subkey {
        Some(random_key(tgt.session_key.keytype, rng)?.with_rc4_usage9(Rc4Usage9::Erratum2562))
    } else {
        None
    };
    let p = TgsParams {
        sname,
        realm: t.realm.clone(),
        kdc_options: flag::FORWARDABLE | flag::RENEWABLE_OK | flag::CANONICALIZE,
        till,
        nonce: nonce(rng)?,
        etypes: t.etypes.clone(),
        now: tnow,
        usec,
        subkey,
    };
    let req = build_tgs_req(tgt, &p, &confounder(tgt.session_key.keytype, rng)?)
        .map_err(|e| format!("TGS-REQ: {e}"))?;
    note(
        t,
        &format!("TGS-REQ sent for {}, {} octets", t.spn, req.len()),
    );
    let reply = kdc_exchange(addr, &req)?;
    let (r, usage9) =
        process_tgs_rep_probing_usage9(&reply, tgt, &p).map_err(|e| format!("TGS-REP: {e}"))?;
    match r {
        Reply::Granted(g) => {
            note(
                t,
                &format!(
                    "TGS-REP ok: service session etype {}, ticket etype {}, flags {:#010x}, usage9 {usage9:?}",
                    g.session_key.keytype, g.ticket.enc_part.etype, g.flags
                ),
            );
            Ok(g)
        }
        Reply::Error(e) if e.error_code == KRB_AP_ERR_SKEW => Err(Fail::Skew(e.stime.unix())),
        Reply::Error(e) => Err(format!(
            "the KDC refused the TGS-REQ for {}: KRB-ERROR {}",
            t.spn, e.error_code
        )
        .into()),
    }
}

/// Runs the AS and TGS exchanges and builds the AP-REQ and the [`KerberosConfig`] that goes with it.
///
/// # Errors
/// A description of the first failure. The text names a step and an error code, never a key or a password.
pub fn build_kerberos_config(
    t: &KerberosTarget,
    account: &str,
    password: &str,
    rng: &SharedRng,
) -> Result<KerberosConfig, String> {
    let addr = resolve(&t.kdc)?;
    // A KDC that finds the clocks too far apart answers KRB_AP_ERR_SKEW with its own time. One retry is made with the
    // offset it implies (the whole exchange again, new nonces and a new authenticator); a second skew is an error.
    // `--krb-clock-offset-s` starts the offset elsewhere to exercise this.
    let mut offset = t.clock_offset_s;
    let mut retried = false;
    let svc = loop {
        let r = get_tgt(t, addr, account, password, rng, offset)
            .and_then(|tgt| get_service_ticket(t, addr, &tgt, rng, offset));
        match r {
            Ok(svc) => break svc,
            Err(Fail::Skew(kdc_time)) if !retried => {
                let local = now(0)?.0.unix();
                note(
                    t,
                    &format!(
                        "KRB_AP_ERR_SKEW: the KDC clock is {} s from this host's; retrying once with that offset",
                        kdc_time - local
                    ),
                );
                offset = kdc_time - local;
                retried = true;
            }
            Err(Fail::Skew(_)) => {
                return Err("the KDC still reports clock skew after one correction".into());
            }
            Err(Fail::Msg(m)) => return Err(m),
        }
    };
    let (tnow, cusec) = now(offset)?;
    let key_type = svc.session_key.keytype;
    // The initiator subkey (RFC 4121 2): fresh, and of the session key's type.
    let subkey = random_key(key_type, rng)?;
    let seq = u32::from_be_bytes(
        rng.array::<4>()
            .map_err(|e| format!("randomness: {}", io_err(&e)))?,
    ) & 0x7fff_ffff;
    let flags =
        gss_flag::MUTUAL | gss_flag::REPLAY | gss_flag::SEQUENCE | gss_flag::CONF | gss_flag::INTEG;
    let ap_req = build_ap_req_with(
        &ApReqParams {
            ticket: &svc.ticket,
            session_key: &svc.session_key,
            crealm: &svc.crealm,
            cname: &svc.cname,
            ctime: tnow,
            cusec,
            subkey: Some(&subkey),
            seq_number: seq,
            gss_flags: flags,
            channel_bindings: [0; 16],
            mutual_required: true,
        },
        &confounder(key_type, rng)?,
        &ApReqOptions {
            ticket_der: Some(&svc.ticket_der),
            ..Default::default()
        },
    )
    .map_err(|e| format!("AP-REQ: {e}"))?;
    note(
        t,
        &format!(
            "AP-REQ built: {} octets, gss flags {flags:#06x}, subkey etype {key_type}, seq set",
            ap_req.len()
        ),
    );
    let mut conf = [[0u8; 16]; 2];
    for c in &mut conf {
        *c = rng
            .array()
            .map_err(|e| format!("randomness: {}", io_err(&e)))?;
    }
    Ok(KerberosConfig {
        ap_req,
        session_key: svc.session_key.clone(),
        subkey: Some(subkey),
        ctime: tnow,
        cusec,
        seq_number: seq,
        oid: t.oid,
        confounders: conf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn etype_lists_parse() {
        assert_eq!(parse_etypes("aes256, 17,rc4").unwrap(), vec![18, 17, 23]);
        assert!(parse_etypes("des").is_err());
    }

    #[test]
    fn spn_is_split_on_slashes() {
        assert!(split_spn("TERMSRV/host.example", 2).is_ok());
        assert!(split_spn("TERMSRV", 2).is_err());
        assert!(split_spn("TERMSRV/", 2).is_err());
    }

    #[test]
    fn a_port_is_kept_and_88_is_the_default() {
        assert_eq!(resolve("127.0.0.1").unwrap().port(), 88);
        assert_eq!(resolve("127.0.0.1:8888").unwrap().port(), 8888);
    }

    #[test]
    fn the_transport_prefixes_a_big_endian_length_both_ways() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).unwrap();
            assert_eq!(u32::from_be_bytes(hdr), 3);
            let mut b = [0u8; 3];
            s.read_exact(&mut b).unwrap();
            assert_eq!(b, *b"abc");
            s.write_all(&[0, 0, 0, 2, 7, 8]).unwrap();
        });
        assert_eq!(kdc_exchange(addr, b"abc").unwrap(), vec![7, 8]);
        h.join().unwrap();
    }

    #[test]
    fn an_oversized_or_empty_reply_length_is_refused() {
        for hdr in [[0u8, 0, 0, 0], [0x7f, 0xff, 0xff, 0xff]] {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let h = std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut b = [0u8; 5];
                s.read_exact(&mut b).unwrap();
                s.write_all(&hdr).unwrap();
            });
            assert!(kdc_exchange(addr, b"x").is_err());
            h.join().unwrap();
        }
    }
}
