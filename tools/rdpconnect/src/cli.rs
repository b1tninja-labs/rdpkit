//! The command line. There is deliberately no option that takes a credential: the account comes from the
//! environment or a prompt (`--credentials env|prompt`), so it never lands in a process listing or a shell history.

use std::path::PathBuf;
use std::time::Duration;

use rdpkit::preconnect::PreconnectionPdu;

use crate::channels::ChannelOptions;
use crate::driver::{METHODS_ALL, PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX, PROTOCOL_SSL};
use crate::gfx::{Codecs, GfxOptions};
use crate::output::ScreenFormat;
use crate::trust::{Fingerprint, TrustPolicy};

/// The usage text.
pub const USAGE: &str = "\
usage: rdpconnect --host HOST[:PORT] --out DIR [options]
       rdpconnect --host HOST[:PORT] --view [PORT] [--out DIR] [options]

interactive viewer (the desktop in a browser on this machine; the run lasts until a side leaves):
  --view [PORT]             serve it on 127.0.0.1 (any free port when none is given) and print its URL, which carries a
                            per-run token; --out is optional then (nothing is written without it)
  --view-only               show the desktop; take no keyboard, mouse or clipboard from the page
  --resize                  let the page resize the remote desktop to its window: offers the Display Control channel on
                            drdynvc, which changes what the server sees (off by default; not with --view-only)
  --view-clipboard          host the clipboard: the page shows the text the server copies and can send text

trust (one is needed to get past the certificate; with neither, the run prints the fingerprint and stops):
  --trust-fingerprint HEX   accept a leaf certificate with this SHA-256 fingerprint (repeatable)
  --insecure-trust-any      accept any certificate (lab hosts only; the signature is still verified)

Hyper-V VM console (the management service of the host, default port 2179; untested against Hyper-V):
  --vmconnect VM-GUID       send the MS-RDPEPS pre-connection PDU for that VM, then TLS and CredSSP at once and the
                            connection sequence inside them (MS-RDPBCGR 5.4.2.2, the Direct Approach); NLA only
  --enhanced                after --vmconnect: ask for the enhanced session (EnhancedMode=1)

credentials (never on the command line):
  --credentials env         RDP_USER, RDP_DOMAIN (optional) and the password variable (default)
  --credentials prompt      read user, domain and password as three lines from standard input
  --password-env NAME       the environment variable holding the password (default RDP_PASSWORD)

options:
  --protocols LIST          comma list of ssl, hybrid, hybrid-ex (default ssl,hybrid)
  --security rdp|tls|nla    rdp: Standard RDP Security (no TLS; with --insecure-trust-any an X.509 certificate chain is
                            used unvalidated); tls: ssl only; nla: hybrid only (default: --protocols)
  --encryption LIST         with --security rdp, the methods offered: comma list of 40, 56, 128, fips, or one of
                            low (40,56), compat (40,56,128), high (128), all (default all)
  --allow-weak-keys         with --security rdp, accept a server that selects 40-bit or 56-bit keys
  --allow-no-encryption     with --security rdp, accept a server that selects encryption level none (lab hosts only)
  --churn N                 once active, send N fast-path mouse-move PDUs (client-to-server traffic)
  --refresh N               then send N Refresh Rect PDUs for the whole desktop (server-to-client traffic); the
                            4,096-packet key update of Standard RDP Security needs both
  --server-name NAME        TLS server_name (SNI) to send (none for an IP literal)
  --credssp-version N       CredSSP version to offer, 2 to 6 (default 6)
  --kerberos                authenticate with Kerberos: needs --kdc HOST[:PORT] (TCP/88), --realm REALM and --spn
                            SERVICE/HOST (for example TERMSRV/dc1.lab.test; the connect address is --host)
  --krb-etypes LIST         encryption types, most preferred first: aes256,aes128,rc4 (default all three)
  --krb-allow-rc4-preauth   let the KDC's hint choose RC4-HMAC for the pre-authentication timestamp
  --krb-sname-type N        name type of the service principal: 1 principal, 2 srv-inst (default), 3 srv-hst
  --krb-wrap-style S        how sealed Kerberos tokens are rotated: sspi, mskile, literal or rfc4121 (default: the library's)
  --krb-clock-offset-s N    add N seconds to every timestamp sent to the KDC (to exercise the skew correction)
  --krb-no-tgs-subkey       leave the authenticator subkey out of the TGS-REQ
  --krb-standard-oid        frame the AP-REQ with the standard Kerberos OID (default: the Microsoft one)
  --no-spnego               send NTLM bare in negoTokens instead of inside SPNEGO
  --lenient-ntlm            do not require sealing, 128-bit keys, key exchange and extended session security
  --allow-no-ems            accept a TLS 1.2 server without the extended main secret
  --screen FORMAT           none, png, ppm or both (default none)
  --width N --height N      desktop size (default 1024x768)
  --connect-timeout-s N     time to reach the active state (default 30)
  --hold-s N                time to keep reading once active (default 5)
  --wire-trace              also write wire-trace.txt: TLS record framing and CredSSP structure, contents elided
  --tls-max 1.2             offer TLS 1.2 at most (default: 1.3)
  --tls-compat              TLS 1.3 middlebox compatibility mode (legacy session id, dummy ChangeCipherSpec)
  --no-tls-tickets          do not ask for session tickets (no psk_key_exchange_modes; Windows Server 2025 refuses that)
  --large-pointer 96|384    advertise large pointer shapes (Large Pointer capability set) so the server may send them
  --script FILE             run scripted input, resize and disconnect steps once active (see src/script.rs); writes events.txt
  --allow-inside-repo       permit an output directory (and a --clipboard-out file) inside a git repository

channels (each is off unless its flag is given; none of them is logged beyond counts and lengths):
  --clipboard-out FILE      host the clipboard; write the text the server copies to FILE (never overwrites a file)
  --clipboard-in FILE       host the clipboard; announce the UTF-8 text of FILE as the clipboard and serve it
  --share-dir DIR           redirect DIR as one read-only drive (paths that leave it are refused)
  --audio                   host audio output: accept, count, confirm and drop the samples
  --egfx                    open the graphics pipeline and paint its output on the screen
  --avc420-record DIR       (implies --egfx) offer AVC420 and write each payload the server sends (metablock and H.264
                            stream) into DIR, undecoded, so those regions are not painted. THE FILES HOLD SCREEN
                            CONTENT. DIR must be outside a git repository; nothing in it is overwritten
  --geometry                host the geometry tracking channel and count what the server maps (probe)
  --video                   host the video optimized remoting channels, answer a presentation request, count samples (probe)
  --echo                    host the ECHO channel: return every request (probe)
  --early-flags HEX         OR extra bits into the Client Core Data earlyCapabilityFlags (diagnostics)
  --dvc-trace               list each server drdynvc message (command, channel name, lengths; no content)
  --audio-input             host the AUDIO_INPUT dynamic channel with a made-up microphone; writes audio-input.txt
  --audio-input-refuse HEX, --audio-input-version N, --audio-input-packets N
                            after --audio-input: answer Open with this error HRESULT, advertise version 1 or 2, packets
                            of silence to send once open (default 3)
  --compdesk                advertise the Desktop Composition capability set and write compdesk.txt (the orders' octets)
  --rail PROGRAM            RemoteApp: start PROGRAM (MS-RDPERP); writes rail.txt (PDU octets and driver events)
  --rail-args S, --rail-dir S, --rail-level HEX, --rail-status HEX, --rail-flags HEX, --rail-hidef, --rail-probe,
                            --rail-sysparams, --rail-exec-delay-ms N, --rail-build N, --rail-shell S,
                            --rail-window-level N
                            after --rail: Execute arguments and working directory, RailSupportLevel, Client Information
                            flags, Execute flags, Enhanced RemoteApp, probe PDUs once a window exists
  --channel-trace           also write channel-trace.txt: the header words of the static channel messages, no payload
  --egfx-caps N             offer only graphics pipeline capability version 10, 81 (8.1) or 8 (diagnostics)

devices beyond drives (each is off unless given; see src/devices.rs; fake backends, no hardware is touched, except by
--host-smartcard):
  --printer NAME            redirect one printer queue called NAME (print data is counted and dropped)
  --printer-driver NAME     the driver name it is announced with (default: Microsoft Print To PDF)
  --printer-xps             announce the printer with the XPS format flag
  --smartcard               redirect a smart card device with one fake reader (no card)
  --smartcard-atr HEX       put one card with this ATR in that reader
  --host-smartcard          redirect THIS COMPUTER'S smart card readers: the server can use the cards in them and
                            send them PINs and APDUs. rdpconnect-pcsc only; not with --smartcard
  --serial                  redirect a serial port COM1 (every control is answered with success)
  --parallel                redirect a parallel port LPT1
  --pnp                     redirect one made-up Plug and Play device over PNPDR
  --device-trace            also write device-trace.txt: device control requests and replies with their first octets

classic output path measurement (each is off unless given; see src/gfx.rs):
  --update-stats            write update-stats.txt: update kinds, codec ids, bpp, compression, order kinds (counts only)
  --codecs LIST             Bitmap Codecs set: none, rfx, rfx-image, nsc or both (implies surface commands)
  --surface-commands        advertise Surface Commands without a codec
  --orders                  advertise every drawing order (the screen does not render them; they are decoded and counted)
  --render-orders           another spelling of --orders (the library paints the orders)
  --bpp N                   colour depth 16, 24 or 32 (default: 24, with 16 and 15 supported)
  --connection-type N       connectionType hint 1 (modem) to 7 (auto-detect); 6 is LAN
  --compression N           bulk compression type of the Client Info, 0 (RDP 4.0) to 3 (RDP 6.1)
  --rdp6-order lsb|msb      bit packing for RDP 6.0 compression (the specification does not settle it)
  --no-fast-path-output     clear FASTPATH_OUTPUT_SUPPORTED

automatic reconnection (see src/reconnect.rs; writes first/ and second/ under --out):
  --reconnect               connect, wait for the auto-reconnect cookie, send the Disconnect Provider Ultimatum without a
                            logoff, connect again and present the cookie in the Client Info (MS-RDPBCGR 5.5)
  --reconnect-blank-info    in the second connection send an empty domain, user name and password in the Client Info
  --reconnect-cluster       in the second connection also ask for the session id in a CS_CLUSTER block
  --reconnect-wrong-cookie  in the second connection flip one bit of the cookie's random, so the verifier is wrong
  --reconnect-no-cookie     in the second connection send no cookie (a plain reconnection, for comparison)
  --reconnect-autologon     set INFO_AUTOLOGON in both Client Infos (needed to log on from the Client Info without NLA)
  --reconnect-wait-s N      seconds between the two connections (default 2)

multitransport (RDP-UDP side channels; see src/multitransport.rs, writes multitransport.txt):
  --multitransport r|l|both advertise the reliable (UDPFECR), lossy (UDPFECL) or both transports and accept the server's
                            Initiate Multitransport Request: RDP-UDP, then TLS or DTLS, then the tunnel create request
  --mt-version 1|2|3        highest RDP-UDP version to offer (default 3; 3 adds the SYN extension with the cookie hash)
  --mt-preferred            also set TRANSPORTTYPE_UDP_PREFERRED (static channels tunnelled over dynamic channels)
  --mt-softsync             also set SOFTSYNC_TCP_TO_UDP
  --mt-udp-only             stop after the RDP-UDP handshake (no TLS or DTLS)
  --mt-tls12                offer TLS 1.2 at most on the reliable tunnel
  --mt-drop-rx N,M          discard the Nth and Mth datagram received from the server (loss on purpose)";

/// Where the account comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialSource {
    /// Environment variables.
    Env,
    /// Standard input.
    Prompt,
}

/// The interactive viewer's switches (`--view`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ViewOptions {
    /// The loopback port; 0 for any free one.
    pub port: u16,
    /// Take nothing from the page but the Disconnect button.
    pub view_only: bool,
    /// Let the page resize the remote desktop (`--resize`): the Display Control endpoint is offered on `drdynvc`.
    pub resize: bool,
}

/// A parsed command line.
#[allow(clippy::struct_excessive_bools)] // independent command line switches
#[derive(Debug, Clone)]
pub struct Cli {
    /// `HOST` or `HOST:PORT`.
    pub host: String,
    /// The output directory; empty with `--view` and no `--out`, which writes nothing.
    pub out: PathBuf,
    /// The certificate policy.
    pub trust: TrustPolicy,
    /// Where the account comes from.
    pub credentials: CredentialSource,
    /// The name of the password variable.
    pub password_env: String,
    /// The `requestedProtocols`.
    pub protocols: u32,
    /// The TLS server name.
    pub server_name: Option<String>,
    /// The `CredSSP` version.
    pub credssp_version: u32,
    /// The Kerberos target (`--kerberos --kdc --realm --spn`), if Kerberos is wanted.
    pub kerberos: Option<crate::kdc::KerberosTarget>,
    /// SPNEGO on or off.
    pub spnego: bool,
    /// Strict NTLM on or off.
    pub strict_ntlm: bool,
    /// Tolerate a missing extended main secret.
    pub allow_no_ems: bool,
    /// The picture to write.
    pub screen: ScreenFormat,
    /// Desktop width.
    pub width: u16,
    /// Desktop height.
    pub height: u16,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Hold time.
    pub hold: Duration,
    /// The interactive viewer, when asked for.
    pub view: Option<ViewOptions>,
    /// Permit an output directory inside a repository.
    pub allow_inside_repo: bool,
    /// Write the redacted wire trace.
    pub wire_trace: bool,
    /// Offer TLS 1.2 at most.
    pub tls12_only: bool,
    /// TLS 1.3 middlebox compatibility mode.
    pub tls_compat: bool,
    /// Ask for session tickets (the default).
    pub request_tickets: bool,
    /// The channels to host; the default hosts none.
    pub channels: ChannelOptions,
    /// Standard RDP Security (`--security rdp`).
    pub standard_security: bool,
    /// The `encryptionMethods` offered under Standard RDP Security.
    pub encryption_methods: u32,
    /// Accept a 40-bit or 56-bit server (`--allow-weak-keys`).
    pub allow_weak_keys: bool,
    /// `--allow-no-encryption`.
    pub allow_no_encryption: bool,
    /// Fast-path input PDUs to send once active (`--churn`).
    pub churn: u32,
    /// Refresh Rect PDUs to send once active (`--refresh`).
    pub refreshes: u32,
    /// The script file (`--script`).
    pub script: Option<PathBuf>,
    /// `--large-pointer`.
    pub large_pointer: Option<rdpkit::session::LargePointerSize>,
    /// The classic output path measurement switches.
    pub gfx: GfxOptions,
    /// `--reconnect` and its switches.
    pub reconnect: Option<crate::reconnect::ReconnectPlan>,
    /// `--multitransport` and its switches.
    pub multitransport: Option<MtSwitches>,
    /// `--vmconnect` (and `--enhanced`): the pre-connection PDU of the Hyper-V VM console. Its `Debug` does not show
    /// the GUID.
    pub vmconnect: Option<PreconnectionPdu>,
}

impl Cli {
    /// `host:port` to connect to: port 3389 unless `--host` names one, 2179 with `--vmconnect`.
    #[must_use]
    pub fn target(&self) -> String {
        if self.host.contains(':') {
            self.host.clone()
        } else {
            let port = if self.vmconnect.is_some() { 2179 } else { 3389 };
            format!("{}:{port}", self.host)
        }
    }
}

/// The `--multitransport` switches; the correlation identifier is drawn when the run starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtSwitches {
    /// The `flags` of the Client Multitransport Channel Data.
    pub flags: u32,
    /// The highest RDP-UDP version offered.
    pub version: u16,
    /// Stop after the RDP-UDP handshake.
    pub udp_only: bool,
    /// TLS 1.2 at most on the reliable tunnel.
    pub tls12_only: bool,
    /// Received datagrams to discard.
    pub drop_rx: Vec<u32>,
}

fn parse_encryption(list: &str) -> Result<u32, String> {
    let mut bits = 0;
    for item in list.split(',') {
        bits |= match item.trim() {
            "40" => 0x01,
            "128" | "high" => 0x02,
            "56" => 0x08,
            "fips" => 0x10,
            "low" => 0x09,
            "compat" => 0x0b,
            "all" => METHODS_ALL,
            _ => {
                return Err(
                    "--encryption takes 40, 56, 128, fips, low, compat, high or all".into(),
                );
            }
        };
    }
    Ok(bits)
}

fn parse_protocols(list: &str) -> Result<u32, String> {
    let mut bits = 0;
    for item in list.split(',') {
        bits |= match item.trim() {
            "ssl" | "tls" => PROTOCOL_SSL,
            "hybrid" => PROTOCOL_HYBRID,
            "hybrid-ex" => PROTOCOL_HYBRID_EX,
            _ => return Err("--protocols takes ssl, hybrid and hybrid-ex".into()),
        };
    }
    if bits == 0 {
        return Err("--protocols needs at least one protocol".into());
    }
    Ok(bits)
}

/// Parses `args` (without the program name).
///
/// # Errors
/// A message naming the problem, followed by the usage text for a missing or unknown option.
#[allow(clippy::too_many_lines)] // one arm per option
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Cli, String> {
    let mut args = args.into_iter().peekable();
    let (mut view_only, mut view_clipboard, mut resize) = (false, false, false);
    let (mut vm_guid, mut enhanced, mut protocols_set): (Option<String>, bool, bool) =
        (None, false, false);
    let mut host = None;
    let mut out = None;
    let mut pins: Vec<Fingerprint> = Vec::new();
    let mut insecure = false;
    let mut kerberos_on = false;
    let (mut kdc, mut realm, mut spn): (Option<String>, Option<String>, Option<String>) =
        (None, None, None);
    let (mut mt_version, mut mt_extra, mut mt_udp_only, mut mt_tls12) = (None, 0u32, false, false);
    let mut mt_drop: Vec<u32> = Vec::new();
    let mut krb_etypes: Option<Vec<i32>> = None;
    let mut krb_sname_type: Option<i32> = None;
    let mut krb_offset: i64 = 0;
    let mut krb_wrap: Option<rdpkit::kerberos::WrapStyle> = None;
    let (mut krb_rc4_preauth, mut krb_no_subkey, mut krb_standard_oid) = (false, false, false);
    let mut cli = Cli {
        view: None,
        host: String::new(),
        out: PathBuf::new(),
        trust: TrustPolicy::Refuse,
        credentials: CredentialSource::Env,
        password_env: "RDP_PASSWORD".into(),
        protocols: PROTOCOL_SSL | PROTOCOL_HYBRID,
        server_name: None,
        credssp_version: 6,
        kerberos: None,
        spnego: true,
        strict_ntlm: true,
        allow_no_ems: false,
        screen: ScreenFormat::None,
        width: 1024,
        height: 768,
        connect_timeout: Duration::from_secs(30),
        hold: Duration::from_secs(5),
        allow_inside_repo: false,
        wire_trace: false,
        tls12_only: false,
        tls_compat: false,
        request_tickets: true,
        channels: ChannelOptions::default(),
        standard_security: false,
        encryption_methods: METHODS_ALL,
        allow_weak_keys: false,
        allow_no_encryption: false,
        churn: 0,
        refreshes: 0,
        script: None,
        large_pointer: None,
        gfx: GfxOptions::default(),
        reconnect: None,
        multitransport: None,
        vmconnect: None,
    };
    while let Some(a) = args.next() {
        match a.as_str() {
            "--view" => {
                // The port is optional: the next argument is one only when it is not another option.
                let port = match args.next_if(|v| !v.starts_with("--")) {
                    Some(v) => v.parse().map_err(|_| "--view takes a port number")?,
                    None => 0,
                };
                cli.view = Some(ViewOptions {
                    port,
                    view_only: false,
                    resize: false,
                });
                continue;
            }
            "--view-only" => {
                view_only = true;
                continue;
            }
            "--resize" => {
                resize = true;
                continue;
            }
            "--view-clipboard" => {
                view_clipboard = true;
                continue;
            }
            _ => {}
        }
        let mut value = |name: &str| {
            args.next()
                .ok_or_else(|| format!("{name} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--host" => host = Some(value("--host")?),
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--trust-fingerprint" => pins.push(Fingerprint::parse(&value("--trust-fingerprint")?)?),
            "--insecure-trust-any" => insecure = true,
            "--credentials" => {
                cli.credentials = match value("--credentials")?.as_str() {
                    "env" => CredentialSource::Env,
                    "prompt" => CredentialSource::Prompt,
                    _ => return Err("--credentials takes env or prompt".into()),
                };
            }
            "--password-env" => cli.password_env = value("--password-env")?,
            "--protocols" => {
                cli.protocols = parse_protocols(&value("--protocols")?)?;
                protocols_set = true;
            }
            "--security" => {
                protocols_set = true;
                match value("--security")?.as_str() {
                    "rdp" => {
                        cli.standard_security = true;
                        cli.protocols = 0;
                    }
                    "tls" => cli.protocols = PROTOCOL_SSL,
                    "nla" => cli.protocols = PROTOCOL_HYBRID,
                    _ => return Err("--security takes rdp, tls or nla".into()),
                }
            }
            "--vmconnect" => vm_guid = Some(value("--vmconnect")?),
            "--enhanced" => enhanced = true,
            "--churn" => cli.churn = value("--churn")?.parse().map_err(|_| "bad --churn")?,
            "--refresh" => {
                cli.refreshes = value("--refresh")?.parse().map_err(|_| "bad --refresh")?;
            }
            "--allow-weak-keys" => cli.allow_weak_keys = true,
            "--allow-no-encryption" => cli.allow_no_encryption = true,
            "--encryption" => cli.encryption_methods = parse_encryption(&value("--encryption")?)?,
            "--server-name" => cli.server_name = Some(value("--server-name")?),
            "--credssp-version" => {
                cli.credssp_version = value("--credssp-version")?
                    .parse()
                    .ok()
                    .filter(|v| (2..=6).contains(v))
                    .ok_or("--credssp-version takes 2 to 6")?;
            }
            "--no-spnego" => cli.spnego = false,
            "--kerberos" => kerberos_on = true,
            "--kdc" => kdc = Some(value("--kdc")?),
            "--realm" => realm = Some(value("--realm")?),
            "--spn" => spn = Some(value("--spn")?),
            "--krb-etypes" => krb_etypes = Some(crate::kdc::parse_etypes(&value("--krb-etypes")?)?),
            "--krb-allow-rc4-preauth" => krb_rc4_preauth = true,
            "--krb-no-tgs-subkey" => krb_no_subkey = true,
            "--krb-standard-oid" => krb_standard_oid = true,
            "--krb-clock-offset-s" => {
                krb_offset = value("--krb-clock-offset-s")?
                    .parse()
                    .map_err(|_| "bad --krb-clock-offset-s")?;
            }
            "--krb-wrap-style" => {
                krb_wrap = Some(crate::kdc::parse_wrap_style(&value("--krb-wrap-style")?)?);
            }
            "--krb-sname-type" => {
                krb_sname_type = Some(
                    value("--krb-sname-type")?
                        .parse()
                        .ok()
                        .filter(|v| (1..=3).contains(v))
                        .ok_or("--krb-sname-type takes 1, 2 or 3")?,
                );
            }
            "--lenient-ntlm" => cli.strict_ntlm = false,
            "--allow-no-ems" => cli.allow_no_ems = true,
            "--screen" => cli.screen = ScreenFormat::parse(&value("--screen")?)?,
            "--width" => cli.width = value("--width")?.parse().map_err(|_| "bad --width")?,
            "--height" => cli.height = value("--height")?.parse().map_err(|_| "bad --height")?,
            "--connect-timeout-s" => {
                cli.connect_timeout = Duration::from_secs(
                    value("--connect-timeout-s")?
                        .parse()
                        .map_err(|_| "bad --connect-timeout-s")?,
                );
            }
            "--hold-s" => {
                cli.hold =
                    Duration::from_secs(value("--hold-s")?.parse().map_err(|_| "bad --hold-s")?);
            }
            "--large-pointer" => {
                cli.large_pointer = Some(match value("--large-pointer")?.as_str() {
                    "96" => rdpkit::session::LargePointerSize::Up96,
                    "384" => rdpkit::session::LargePointerSize::Up384,
                    _ => return Err("--large-pointer takes 96 or 384".into()),
                });
            }
            "--script" => cli.script = Some(PathBuf::from(value("--script")?)),
            "--multitransport" => {
                let f = match value("--multitransport")?.as_str() {
                    "r" => crate::multitransport::FLAG_UDPFECR,
                    "l" => crate::multitransport::FLAG_UDPFECL,
                    "both" => {
                        crate::multitransport::FLAG_UDPFECR | crate::multitransport::FLAG_UDPFECL
                    }
                    _ => return Err("--multitransport takes r, l or both".into()),
                };
                let m = cli.multitransport.get_or_insert(MtSwitches {
                    flags: 0,
                    version: rdpkit::udp::PROTOCOL_VERSION_3,
                    udp_only: false,
                    tls12_only: false,
                    drop_rx: Vec::new(),
                });
                m.flags |= f;
            }
            "--mt-version" => {
                mt_version = Some(match value("--mt-version")?.as_str() {
                    "1" => 1,
                    "2" => 2,
                    "3" => rdpkit::udp::PROTOCOL_VERSION_3,
                    _ => return Err("--mt-version takes 1, 2 or 3".into()),
                });
            }
            "--mt-preferred" => mt_extra |= crate::multitransport::FLAG_UDP_PREFERRED,
            "--mt-softsync" => mt_extra |= crate::multitransport::FLAG_SOFTSYNC,
            "--mt-udp-only" => mt_udp_only = true,
            "--mt-tls12" => mt_tls12 = true,
            "--mt-drop-rx" => {
                for n in value("--mt-drop-rx")?.split(',') {
                    mt_drop.push(n.trim().parse().map_err(|_| "bad --mt-drop-rx")?);
                }
            }
            "--reconnect" => {
                cli.reconnect.get_or_insert_with(Default::default);
            }
            "--reconnect-blank-info" => {
                cli.reconnect
                    .get_or_insert_with(Default::default)
                    .blank_info = true;
            }
            "--reconnect-autologon" => {
                cli.reconnect.get_or_insert_with(Default::default).autologon = true;
            }
            "--reconnect-cluster" => {
                cli.reconnect.get_or_insert_with(Default::default).cluster = true;
            }
            "--reconnect-wrong-cookie" => {
                cli.reconnect
                    .get_or_insert_with(Default::default)
                    .wrong_cookie = true;
            }
            "--reconnect-no-cookie" => {
                cli.reconnect.get_or_insert_with(Default::default).no_cookie = true;
            }
            "--reconnect-wait-s" => {
                cli.reconnect.get_or_insert_with(Default::default).wait = Duration::from_secs(
                    value("--reconnect-wait-s")?
                        .parse()
                        .map_err(|_| "bad --reconnect-wait-s")?,
                );
            }
            "--allow-inside-repo" => cli.allow_inside_repo = true,
            "--wire-trace" => cli.wire_trace = true,
            "--tls-max" => match value("--tls-max")?.as_str() {
                "1.2" => cli.tls12_only = true,
                "1.3" => cli.tls12_only = false,
                _ => return Err("--tls-max takes 1.2 or 1.3".into()),
            },
            "--tls-compat" => cli.tls_compat = true,
            "--no-tls-tickets" => cli.request_tickets = false,
            "--clipboard-out" => {
                cli.channels.clipboard_out = Some(PathBuf::from(value("--clipboard-out")?));
            }
            "--clipboard-in" => {
                cli.channels.clipboard_in = Some(PathBuf::from(value("--clipboard-in")?));
            }
            "--share-dir" => cli.channels.share_dir = Some(PathBuf::from(value("--share-dir")?)),
            "--audio" => cli.channels.audio = true,
            "--egfx" => cli.channels.egfx = true,
            "--avc420-record" => {
                cli.channels.egfx = true;
                cli.channels.avc420_record = Some(PathBuf::from(value("--avc420-record")?));
            }
            "--dvc-trace" => cli.channels.dvc_trace = true,
            "--geometry" => cli.channels.live.geometry = true,
            "--video" => cli.channels.live.video = true,
            "--echo" => cli.channels.live.echo = true,
            "--egfx-caps" => {
                cli.channels.egfx_caps = Some(
                    value("--egfx-caps")?
                        .parse()
                        .ok()
                        .filter(|v| [10, 81, 8].contains(v))
                        .ok_or("--egfx-caps takes 10, 81 or 8")?,
                );
            }
            "--early-flags" => {
                let v = value("--early-flags")?;
                cli.channels.early_flags = u16::from_str_radix(v.trim_start_matches("0x"), 16)
                    .map_err(|_| "bad --early-flags (hex)")?;
            }
            "--channel-trace" => cli.channels.trace = true,
            "--compdesk" => cli.channels.compdesk = true,
            "--audio-input" => {
                cli.channels.audio_input = Some(crate::channels::AudioInputOptions {
                    refuse: None,
                    version: 2,
                    packets: 3,
                });
            }
            "--audio-input-refuse" | "--audio-input-version" | "--audio-input-packets" => {
                let name = a.clone();
                let v = value(&name)?;
                let o = cli
                    .channels
                    .audio_input
                    .as_mut()
                    .ok_or("--audio-input-* options follow --audio-input")?;
                match name.as_str() {
                    "--audio-input-refuse" => {
                        o.refuse = Some(
                            u32::from_str_radix(v.trim_start_matches("0x"), 16)
                                .map_err(|_| "bad --audio-input-refuse (hex)")?,
                        );
                    }
                    "--audio-input-version" => {
                        o.version = v.parse().map_err(|_| "bad --audio-input-version")?;
                    }
                    _ => o.packets = v.parse().map_err(|_| "bad --audio-input-packets")?,
                }
            }
            "--rail" => {
                cli.channels.rail = Some(crate::channels::RailOptions::new(value("--rail")?));
            }
            "--rail-exec-delay-ms"
            | "--rail-build"
            | "--rail-window-level"
            | "--rail-shell"
            | "--rail-args"
            | "--rail-dir"
            | "--rail-level"
            | "--rail-status"
            | "--rail-flags" => {
                let name = a.clone();
                let v = value(&name)?;
                let r = cli
                    .channels
                    .rail
                    .as_mut()
                    .ok_or("--rail-* options follow --rail")?;
                let hex = |v: &str| {
                    u32::from_str_radix(v.trim_start_matches("0x"), 16).map_err(|_| "bad hex value")
                };
                match name.as_str() {
                    "--rail-exec-delay-ms" => {
                        r.exec_delay_ms = v.parse().map_err(|_| "bad --rail-exec-delay-ms")?;
                    }
                    "--rail-build" => r.build = v.parse().map_err(|_| "bad --rail-build")?,
                    "--rail-window-level" => {
                        r.window_level = v.parse().map_err(|_| "bad --rail-window-level")?;
                    }
                    "--rail-shell" => r.shell = v,
                    "--rail-args" => r.args = v,
                    "--rail-dir" => r.dir = v,
                    "--rail-level" => r.level = hex(&v)?,
                    "--rail-status" => r.status = hex(&v)?,
                    _ => r.exec_flags = u16::try_from(hex(&v)?).map_err(|_| "bad --rail-flags")?,
                }
            }
            "--rail-hidef" | "--rail-probe" | "--rail-sysparams" => {
                let r = cli
                    .channels
                    .rail
                    .as_mut()
                    .ok_or("--rail-* options follow --rail")?;
                if a == "--rail-hidef" {
                    r.hidef = true;
                } else if a == "--rail-sysparams" {
                    r.sysparams = true;
                } else {
                    r.probe = true;
                }
            }
            "--printer" => cli.channels.devices.printer = Some(value("--printer")?),
            "--printer-driver" => {
                cli.channels.devices.printer_driver = Some(value("--printer-driver")?);
            }
            "--printer-xps" => cli.channels.devices.printer_xps = true,
            "--smartcard" => cli.channels.devices.smartcard = true,
            "--host-smartcard" => cli.channels.devices.host_smartcard = true,
            "--smartcard-atr" => {
                let v = value("--smartcard-atr")?;
                let bytes: Option<Vec<u8>> = (v.len() % 2 == 0 && v.len() <= 72 && !v.is_empty())
                    .then(|| {
                        (0..v.len())
                            .step_by(2)
                            .map(|i| u8::from_str_radix(v.get(i..i + 2)?, 16).ok())
                            .collect()
                    })
                    .flatten();
                cli.channels.devices.smartcard_atr =
                    Some(bytes.ok_or("bad --smartcard-atr (2 to 36 octets of hex)")?);
                cli.channels.devices.smartcard = true;
            }
            "--serial" => cli.channels.devices.serial = true,
            "--parallel" => cli.channels.devices.parallel = true,
            "--pnp" => cli.channels.devices.pnp = true,
            "--device-trace" => cli.channels.devices.trace = true,
            "--update-stats" => cli.gfx.stats = true,
            "--surface-commands" => cli.gfx.surface_commands = true,
            "--orders" => cli.gfx.orders = true,
            "--render-orders" => cli.gfx.render_orders = true,
            "--no-fast-path-output" => cli.gfx.no_fast_path_output = true,
            "--codecs" => {
                cli.gfx.codecs = match value("--codecs")?.as_str() {
                    "none" => Codecs::None,
                    "rfx" => Codecs::Rfx,
                    "rfx-image" => Codecs::RfxImage,
                    "nsc" => Codecs::Nsc,
                    "both" => Codecs::Both,
                    _ => return Err("--codecs takes none, rfx, rfx-image, nsc or both".into()),
                };
            }
            "--bpp" => {
                cli.gfx.bpp = Some(
                    value("--bpp")?
                        .parse()
                        .ok()
                        .filter(|v| [16, 24, 32].contains(v))
                        .ok_or("--bpp takes 16, 24 or 32")?,
                );
            }
            "--connection-type" => {
                cli.gfx.connection_type = Some(
                    value("--connection-type")?
                        .parse()
                        .ok()
                        .filter(|v| (1..=7).contains(v))
                        .ok_or("--connection-type takes 1 to 7")?,
                );
            }
            "--compression" => {
                cli.gfx.compression = Some(
                    value("--compression")?
                        .parse()
                        .ok()
                        .filter(|v| *v <= 3)
                        .ok_or("--compression takes 0 to 3")?,
                );
            }
            "--rdp6-order" => {
                cli.gfx.rdp6_order = Some(match value("--rdp6-order")?.as_str() {
                    "lsb" => rdpkit::bulk::Rdp6BitOrder::LsbFirst,
                    "msb" => rdpkit::bulk::Rdp6BitOrder::MsbFirst,
                    _ => return Err("--rdp6-order takes lsb or msb".into()),
                });
            }
            _ => return Err(format!("unknown argument\n{USAGE}")),
        }
    }
    cli.host = host.ok_or_else(|| format!("--host is required\n{USAGE}"))?;
    if let Some(guid) = vm_guid {
        // 5.4.2.2: CredSSP is hard-coded, so it must be asked for and there is no Early User Authorization Result.
        if !protocols_set {
            cli.protocols = PROTOCOL_HYBRID;
        }
        if cli.protocols & PROTOCOL_HYBRID == 0 || cli.protocols & PROTOCOL_HYBRID_EX != 0 {
            return Err("--vmconnect uses CredSSP: ask for hybrid and not hybrid-ex".into());
        }
        if cli.multitransport.is_some() {
            return Err("--vmconnect excludes --multitransport".into());
        }
        cli.vmconnect = Some(
            PreconnectionPdu::hyperv(&guid, enhanced)
                .map_err(|_| "--vmconnect takes the VM's GUID")?,
        );
    } else if enhanced {
        return Err("--enhanced needs --vmconnect".into());
    }
    if let Some(v) = &mut cli.view {
        v.view_only = view_only;
        if resize && view_only {
            return Err("--resize and --view-only exclude each other".into());
        }
        v.resize = resize;
        cli.channels.disp |= resize;
        cli.channels.view_clipboard = view_clipboard;
        if cli.reconnect.is_some() || cli.script.is_some() {
            return Err("--view excludes --reconnect and --script".into());
        }
        if out.is_none() && (cli.screen != ScreenFormat::None || cli.gfx.stats) {
            return Err("--screen and --update-stats need --out".into());
        }
        cli.out = out.unwrap_or_default();
    } else {
        if view_only || view_clipboard || resize {
            return Err("--view-only, --view-clipboard and --resize need --view".into());
        }
        cli.out = out.ok_or_else(|| format!("--out is required\n{USAGE}"))?;
    }
    if cli.allow_no_encryption && !cli.standard_security {
        return Err("--allow-no-encryption needs --security rdp".into());
    }
    if cli.channels.devices.host_smartcard && cli.channels.devices.smartcard {
        return Err("--host-smartcard excludes --smartcard and --smartcard-atr".into());
    }
    if cli.gfx.no_fast_path_output && (cli.gfx.codecs != Codecs::None || cli.gfx.surface_commands) {
        return Err("--no-fast-path-output excludes surface commands and codecs".into());
    }
    if insecure && !pins.is_empty() {
        return Err("--insecure-trust-any and --trust-fingerprint exclude each other".into());
    }
    if kerberos_on {
        let (Some(kdc), Some(realm), Some(spn)) = (kdc, realm, spn) else {
            return Err("--kerberos needs --kdc, --realm and --spn".into());
        };
        let mut t = crate::kdc::KerberosTarget::new(&kdc, &realm, &spn);
        if let Some(e) = krb_etypes {
            t.etypes = e;
        }
        if let Some(n) = krb_sname_type {
            t.sname_type = n;
        }
        t.wrap_style = krb_wrap;
        t.clock_offset_s = krb_offset;
        t.allow_rc4_preauth = krb_rc4_preauth;
        t.tgs_subkey = !krb_no_subkey;
        if krb_standard_oid {
            t.oid = rdpkit::credssp::KerberosOid::Standard;
        }
        cli.kerberos = Some(t);
    }
    if let Some(m) = cli.multitransport.as_mut() {
        // A Windows Server 2025 answers a Connect Initial without any static channel with a message channel of 0,
        // which cannot be joined, and then never delivers the Initiate Multitransport Request
        // (`docs/notes/live-udp.md`). The ECHO probe costs one channel and nothing else.
        if !cli.channels.any() {
            cli.channels.live.echo = true;
        }
        m.flags |= mt_extra;
        m.udp_only = mt_udp_only;
        m.tls12_only = mt_tls12;
        m.drop_rx = std::mem::take(&mut mt_drop);
        if let Some(v) = mt_version {
            m.version = v;
        }
    } else if mt_version.is_some()
        || mt_extra != 0
        || mt_udp_only
        || mt_tls12
        || !mt_drop.is_empty()
    {
        return Err("the --mt-* switches need --multitransport".into());
    }
    cli.trust = if insecure {
        TrustPolicy::InsecureAny
    } else if pins.is_empty() {
        TrustPolicy::Refuse
    } else {
        TrustPolicy::Pin(pins)
    };
    Ok(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Cli, String> {
        parse(args.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn resize_needs_an_interactive_viewer_and_offers_display_control() {
        let base = ["--host", "h", "--insecure-trust-any"];
        let with = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            p(&a)
        };
        let off = with(&["--view"]).unwrap();
        assert!(
            !off.channels.disp && !off.view.unwrap().resize,
            "off by default"
        );
        let on = with(&["--view", "--resize"]).unwrap();
        assert!(on.channels.disp && on.view.unwrap().resize);
        assert!(with(&["--view", "--view-only", "--resize"]).is_err());
        assert!(with(&["--out", "o", "--resize"]).is_err(), "needs --view");
    }

    const FP: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn the_multitransport_switches_build_the_flag_word_and_need_the_main_switch() {
        let base = ["--host", "h", "--out", "o"];
        let with = |extra: &[&str]| {
            let mut a = base.to_vec();
            a.extend_from_slice(extra);
            p(&a)
        };
        assert_eq!(with(&[]).unwrap().multitransport, None);
        let m = with(&[
            "--multitransport",
            "both",
            "--mt-preferred",
            "--mt-version",
            "2",
        ])
        .unwrap()
        .multitransport
        .unwrap();
        assert_eq!(m.flags, 0x01 | 0x04 | 0x100);
        assert_eq!(m.version, 2);
        let m = with(&["--multitransport", "l", "--mt-softsync", "--mt-udp-only"])
            .unwrap()
            .multitransport
            .unwrap();
        assert_eq!(m.flags, 0x04 | 0x200);
        assert_eq!(m.version, rdpkit::udp::PROTOCOL_VERSION_3);
        assert!(m.udp_only && !m.tls12_only && m.drop_rx.is_empty());
        let m = with(&["--multitransport", "r", "--mt-drop-rx", "3, 5"])
            .unwrap()
            .multitransport
            .unwrap();
        assert_eq!(m.drop_rx, vec![3, 5]);
        assert!(with(&["--multitransport", "r", "--mt-drop-rx", "x"]).is_err());
        assert!(with(&["--mt-udp-only"]).is_err());
        assert!(with(&["--multitransport", "x"]).is_err());
        assert!(with(&["--multitransport", "r", "--mt-version", "4"]).is_err());
    }

    #[test]
    fn vmconnect_means_nla_behind_the_preconnection_pdu() {
        use rdpkit::preconnect::PreconnectionPdu;
        const GUID: &str = "8e6b5b27-4f2a-4a52-b6c1-0123456789ab";
        let with = |extra: &[&str]| {
            let mut a = vec!["--host", "h", "--out", "o"];
            a.extend_from_slice(extra);
            p(&a)
        };
        let c = with(&["--vmconnect", GUID]).unwrap();
        assert_eq!(
            c.vmconnect,
            Some(PreconnectionPdu::hyperv(GUID, false).unwrap())
        );
        assert_eq!(c.protocols, PROTOCOL_HYBRID);
        assert!(!format!("{c:?}").contains("8e6b5b27"));
        // The switches are read in any order.
        let c = with(&[
            "--enhanced",
            "--vmconnect",
            GUID,
            "--protocols",
            "ssl,hybrid",
        ])
        .unwrap();
        assert_eq!(
            c.vmconnect,
            Some(PreconnectionPdu::hyperv(GUID, true).unwrap())
        );
        assert_eq!(c.protocols, PROTOCOL_SSL | PROTOCOL_HYBRID);
        assert!(with(&["--enhanced"]).is_err());
        assert!(with(&["--vmconnect", "not-a-guid"]).is_err());
        for bad in [
            &["--protocols", "ssl"][..],
            &["--protocols", "hybrid,hybrid-ex"],
            &["--security", "tls"],
            &["--security", "rdp"],
            &["--multitransport", "r"],
        ] {
            let mut a = vec!["--vmconnect", GUID];
            a.extend_from_slice(bad);
            assert!(with(&a).is_err(), "{bad:?}");
        }
        assert_eq!(with(&[]).unwrap().vmconnect, None);
        // The default port is the Hyper-V management service's.
        assert_eq!(with(&["--vmconnect", GUID]).unwrap().target(), "h:2179");
        assert_eq!(with(&[]).unwrap().target(), "h:3389");
        assert_eq!(
            p(&["--host", "h:1", "--out", "o", "--vmconnect", GUID])
                .unwrap()
                .target(),
            "h:1"
        );
    }

    #[test]
    fn the_default_trusts_nothing() {
        let c = p(&["--host", "h", "--out", "o"]).unwrap();
        assert_eq!(c.trust, TrustPolicy::Refuse);
        assert_eq!(c.protocols, PROTOCOL_SSL | PROTOCOL_HYBRID);
        assert!(c.strict_ntlm && c.spnego);
    }

    #[test]
    fn a_pin_and_the_insecure_flag_exclude_each_other() {
        assert!(
            p(&[
                "--host",
                "h",
                "--out",
                "o",
                "--trust-fingerprint",
                FP,
                "--insecure-trust-any"
            ])
            .is_err()
        );
        let c = p(&["--host", "h", "--out", "o", "--trust-fingerprint", FP]).unwrap();
        assert!(matches!(c.trust, TrustPolicy::Pin(ref v) if v.len() == 1));
        let c = p(&["--host", "h", "--out", "o", "--insecure-trust-any"]).unwrap();
        assert_eq!(c.trust, TrustPolicy::InsecureAny);
    }

    #[test]
    fn a_bad_fingerprint_is_refused_at_parse_time() {
        assert!(p(&["--host", "h", "--out", "o", "--trust-fingerprint", "abcd"]).is_err());
    }

    #[test]
    fn no_option_takes_a_credential() {
        for flag in ["--password", "--user", "--domain", "--pass"] {
            assert!(
                p(&["--host", "h", "--out", "o", flag, "x"]).is_err(),
                "{flag}"
            );
        }
    }

    #[test]
    fn protocols_and_versions_are_checked() {
        let c = p(&["--host", "h", "--out", "o", "--protocols", "ssl,hybrid-ex"]).unwrap();
        assert_eq!(c.protocols, PROTOCOL_SSL | PROTOCOL_HYBRID_EX);
        assert!(p(&["--host", "h", "--out", "o", "--protocols", "rdp"]).is_err());
        assert!(p(&["--host", "h", "--out", "o", "--credssp-version", "7"]).is_err());
        assert!(p(&["--host", "h", "--out", "o", "--credssp-version", "1"]).is_err());
    }

    #[test]
    fn security_rdp_asks_for_standard_security_and_encryption_picks_the_offer() {
        let c = p(&["--host", "h", "--out", "o"]).unwrap();
        assert!(!c.standard_security && c.encryption_methods == 0x1b && !c.allow_weak_keys);
        let c = p(&["--host", "h", "--out", "o", "--security", "rdp"]).unwrap();
        assert!(c.standard_security);
        assert_eq!(c.protocols, 0);
        let c = p(&["--host", "h", "--out", "o", "--security", "nla"]).unwrap();
        assert!(!c.standard_security);
        assert_eq!(c.protocols, PROTOCOL_HYBRID);
        let enc = |v: &str| {
            p(&["--host", "h", "--out", "o", "--encryption", v])
                .unwrap()
                .encryption_methods
        };
        assert_eq!(enc("low"), 0x09);
        assert_eq!(enc("compat"), 0x0b);
        assert_eq!(enc("high"), 0x02);
        assert_eq!(enc("fips"), 0x10);
        assert_eq!(enc("40,fips"), 0x11);
        assert!(p(&["--host", "h", "--out", "o", "--encryption", "des"]).is_err());
        assert!(p(&["--host", "h", "--out", "o", "--security", "plain"]).is_err());
        assert!(!c.allow_no_encryption);
        let base = ["--host", "h", "--out", "o", "--allow-no-encryption"];
        assert!(p(&base).is_err(), "needs --security rdp");
        let c = p(&[&base[..], &["--security", "rdp"]].concat()).unwrap();
        assert!(c.allow_no_encryption);
    }

    #[test]
    fn no_channel_is_hosted_by_default() {
        let c = p(&["--host", "h", "--out", "o"]).unwrap();
        assert_eq!(c.channels, ChannelOptions::default());
        assert!(!c.channels.any());
    }

    #[test]
    fn each_channel_flag_turns_on_its_channel_only() {
        let on = |flag: &[&str]| {
            let mut a = vec!["--host", "h", "--out", "o"];
            a.extend_from_slice(flag);
            p(&a).unwrap().channels
        };
        let c = on(&["--audio"]);
        assert!(c.audio && !c.egfx && c.clipboard_out.is_none() && c.share_dir.is_none());
        let c = on(&["--egfx"]);
        assert!(c.egfx && !c.audio && c.avc420_record.is_none());
        let c = on(&["--avc420-record", "d"]);
        assert!(c.egfx);
        assert_eq!(c.avc420_record.as_deref(), Some(std::path::Path::new("d")));
        let c = on(&["--clipboard-out", "f"]);
        assert_eq!(c.clipboard_out.as_deref(), Some(std::path::Path::new("f")));
        assert!(c.clipboard_in.is_none() && !c.audio);
        let c = on(&["--clipboard-in", "g"]);
        assert_eq!(c.clipboard_in.as_deref(), Some(std::path::Path::new("g")));
        assert!(c.clipboard_out.is_none());
        let c = on(&["--share-dir", "d"]);
        assert_eq!(c.share_dir.as_deref(), Some(std::path::Path::new("d")));
        assert!(!c.egfx);
        assert!(p(&["--host", "h", "--out", "o", "--share-dir"]).is_err());
    }

    #[test]
    fn the_device_flags_are_opt_in_and_checked() {
        let on = |flag: &[&str]| {
            let mut a = vec!["--host", "h", "--out", "o"];
            a.extend_from_slice(flag);
            p(&a)
        };
        assert!(!on(&[]).unwrap().channels.devices.any());
        let d = on(&["--printer", "q", "--printer-driver", "D", "--printer-xps"])
            .unwrap()
            .channels
            .devices;
        assert_eq!(d.printer.as_deref(), Some("q"));
        assert_eq!(d.printer_driver.as_deref(), Some("D"));
        assert!(d.printer_xps && !d.smartcard && d.any_rdpdr());
        let d = on(&["--host-smartcard"]).unwrap().channels.devices;
        assert!(d.host_smartcard && d.any_rdpdr() && !d.smartcard && d.card_source.is_none());
        assert!(on(&["--host-smartcard", "--smartcard"]).is_err());
        assert!(on(&["--smartcard-atr", "3b00", "--host-smartcard"]).is_err());
        let d = on(&["--smartcard-atr", "3b00"]).unwrap().channels.devices;
        assert!(d.smartcard);
        assert_eq!(d.smartcard_atr, Some(vec![0x3b, 0x00]));
        assert!(on(&["--smartcard-atr", "3b0"]).is_err());
        assert!(on(&["--smartcard-atr", "zz"]).is_err());
        let d = on(&["--serial", "--parallel", "--pnp", "--device-trace"])
            .unwrap()
            .channels
            .devices;
        assert!(d.serial && d.parallel && d.pnp && d.trace && d.printer.is_none());
        assert!(on(&["--printer"]).is_err());
    }

    #[test]
    fn the_dvc_diagnostics_are_opt_in_and_checked() {
        let on = |flag: &[&str]| {
            let mut a = vec!["--host", "h", "--out", "o"];
            a.extend_from_slice(flag);
            p(&a)
        };
        let c = on(&[]).unwrap().channels;
        assert!(!c.dvc_trace && c.early_flags == 0);
        let c = on(&["--dvc-trace", "--early-flags", "0x1c0"])
            .unwrap()
            .channels;
        assert!(c.dvc_trace && c.early_flags == 0x1c0);
        assert_eq!(
            on(&["--early-flags", "80"]).unwrap().channels.early_flags,
            0x80
        );
        assert!(on(&["--early-flags", "zz"]).is_err());
        assert!(on(&["--early-flags", "0x10000"]).is_err());
    }

    #[test]
    fn the_measurement_switches_are_off_by_default_and_checked() {
        let c = p(&["--host", "h", "--out", "o"]).unwrap();
        assert_eq!(c.gfx, GfxOptions::default());
        let c = p(&[
            "--host",
            "h",
            "--out",
            "o",
            "--codecs",
            "rfx",
            "--bpp",
            "32",
            "--compression",
            "3",
            "--update-stats",
            "--rdp6-order",
            "msb",
        ])
        .unwrap();
        assert_eq!(c.gfx.codecs, Codecs::Rfx);
        assert_eq!(c.gfx.bpp, Some(32));
        assert_eq!(c.gfx.compression, Some(3));
        assert!(c.gfx.stats);
        for bad in [
            ["--bpp", "8"],
            ["--compression", "4"],
            ["--codecs", "avc"],
            ["--rdp6-order", "x"],
        ] {
            assert!(
                p(&["--host", "h", "--out", "o", bad[0], bad[1]]).is_err(),
                "{bad:?}"
            );
        }
        assert!(
            p(&[
                "--host",
                "h",
                "--out",
                "o",
                "--no-fast-path-output",
                "--codecs",
                "both"
            ])
            .is_err()
        );
    }

    #[test]
    fn the_other_measurement_switches_are_checked() {
        let g = |extra: &[&str]| {
            let mut a = vec!["--host", "h", "--out", "o"];
            a.extend_from_slice(extra);
            p(&a)
        };
        assert_eq!(
            g(&["--egfx-caps", "81"]).unwrap().channels.egfx_caps,
            Some(81)
        );
        assert_eq!(g(&[]).unwrap().channels.egfx_caps, None);
        assert!(g(&["--egfx-caps", "9"]).is_err());
        assert_eq!(
            g(&["--connection-type", "6"]).unwrap().gfx.connection_type,
            Some(6)
        );
        assert!(g(&["--connection-type", "0"]).is_err());
        assert!(g(&["--connection-type", "8"]).is_err());
        assert!(g(&["--render-orders"]).unwrap().gfx.render_orders);
        assert!(
            g(&["--large-pointer", "384"])
                .unwrap()
                .large_pointer
                .is_some()
        );
        assert_eq!(
            g(&["--codecs", "rfx-image"]).unwrap().gfx.codecs,
            Codecs::RfxImage
        );
    }

    #[test]
    fn host_and_out_are_required() {
        assert!(p(&["--out", "o"]).is_err());
        assert!(p(&["--host", "h"]).is_err());
    }
}
