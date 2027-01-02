//! A sans-I/O, `no_std` Remote Desktop Protocol codec and client and server session drivers,
//! built from the Microsoft Open Specifications: X.224, MCS, MS-RDPBCGR PDUs and the extensions
//! around them.
//!
//! `rdpkit` is a *sans-I/O* library for the Remote Desktop Protocol. It encodes and decodes PDUs,
//! runs both ends of the connection sequence and the channel protocols as state machines, and
//! owns no socket, timer, thread, clock or random number generator: the caller moves the octets
//! and supplies time and random bytes. Transport (including the Hyper-V socket route, which no
//! official document describes), TLS and the network side of the `CredSSP` exchange stay outside
//! the core. The crate is `no_std` with `alloc`, has no dependencies and forbids `unsafe`
//! through the lint table. Every layout is read from the specification and recorded in
//! `docs/sources.md` of the repository; no specification text is held here.
//!
//! The client paths were run against one Windows Server 2025 build and the server side against
//! the Windows client engine once; the repository's `README.md` and `docs/live-testing.md` say
//! what ran and what did not. A passing test elsewhere in the crate means agreement with the
//! specification as read, not acceptance by a server.
//!
//! # Layers
//!
//! Each layer takes and returns whole octet strings and depends only on the layers above it in
//! this list; none of them performs I/O.
//!
//! * **Transport framing:** [`x224`] (TPKT, X.224 Connection Request and Confirm, Data TPDU
//!   header), [`mcs`] (Connect-Initial, Connect-Response and the domain PDUs) and [`gcc`]
//!   (Conference Create and the client and server data blocks).
//!   [`preconnect`] is the MS-RDPEPS pre-connection PDU that precedes the Connection Request.
//! * **Connection PDUs:** [`share`] (share headers, Demand and Confirm Active, finalization),
//!   [`info`] (security headers, Client Info, licensing envelope), [`caps`] (capability sets)
//!   and [`redirect`] (redirection, auto-detect, multitransport, heartbeat).
//! * **Standard RDP Security:** [`security`] (the proprietary server certificate, RSA key
//!   exchange, RC4, the MACs, and Triple DES with the FIPS packet path) and [`x509`] (X.509
//!   server certificate chains; the `Session` uses it through `session::X509Trust`).
//! * **Session driver:** [`session`], a client state machine that reassembles TPKT frames from
//!   any split of the stream and drives the basic connection sequence to `Active`; [`server_session`] is the
//!   same sequence from the server side, for test peers and lab tools.
//! * **Updates and graphics:** [`fastpath`], [`update`], [`orders`] and [`display`] frame and
//!   decode what the server draws; the codecs are [`nscodec`], [`planar`], [`rfx`], [`progressive`], [`clearcodec`],
//!   [`bulk`] (MPPC, NCRUSH, RDP 6.1 and RDP 8.0 bulk compression) and [`egfx`] (the graphics pipeline PDUs). [`input`] carries
//!   what the client sends, and [`touch`] the touch and pen extension of it.
//! * **Channels:** [`channel`] (static virtual channels), [`dvc`] (dynamic virtual channels),
//!   [`dvc_manager`] (the client manager over them, with soft-sync, compressed data and priority
//!   classes), [`dvc_server`] (the server manager: capabilities, creating channels, data, close,
//!   soft-sync) and [`tunnel`] (the MS-RDPEMT tunnel PDUs and the auto-detect answers inside them,
//!   no transport). On them run the graphics pipeline ([`egfx_client`] and [`egfx_server`]), the
//!   clipboard ([`clip`] with [`clip_session`], its state machine), display control ([`disp`]),
//!   [`webauthn`] and [`usb`] redirection, audio output ([`rdpsnd`]) and input ([`rdpeai`]), device
//!   redirection ([`rdpdr`] with [`rdpdr_server`], and its extensions [`scard`] for smart cards,
//!   [`rdpepc`] for printers, [`rdpesp`] for serial and parallel ports), Plug and Play ([`rdpepnp`]),
//!   XPS printing ([`rdpexps`]), Remote Programs ([`rail`] with [`rail_server`]), video capture
//!   ([`camera`]), geometry tracking ([`rdpegt`]), desktop composition orders ([`rdpedc`]) and video
//!   redirection ([`rdpev`] and [`rdpevor`]). Each has a client driver that calls a caller-supplied
//!   backend and owns no I/O, and a server counterpart for test peers and lab tools
//!   ([`camera_server`], [`rdpeai_server`], [`rdpegt_server`], [`rdpev_server`], [`rdpevor_server`],
//!   [`scard_server`], [`rdpepc_server`], [`rdpesp_server`], [`rdpepnp_server`], [`rdpexps_server`]).
//!   [`channel_host`] attaches the client drivers to the static channels a [`session::Session`]
//!   requests and routes the traffic both ways; [`server_channel_host`] does the same for the server
//!   drivers on a [`server_session::ServerSession`].
//! * **Datagram transport:** [`udp`] (MS-RDPEUDP: datagram layouts, FEC, the handshake and the version 1 and 2 data
//!   transfer) and [`udp2`] (MS-RDPEUDP2, the version 3 data transfer, with [`udp2cc`], an opt-in congestion window), sans-I/O state machines whose octets are the
//!   (D)TLS stream of a [`tunnel`]; the secure channel itself is not in the crate.
//! * **Authentication:** [`credssp`] (the `TSRequest` and the NTLM messages), [`credssp_server`]
//!   (the server side: NTLM, SPNEGO with mechanism fallback and Kerberos AP-REQ acceptance),
//!   [`spnego`] (the optional wrapper) and [`kerberos`] (a sans-I/O Kerberos 5 client, usable as
//!   the `CredSSP` mechanism through [`credssp`]), [`rdstls`] (RDSTLS redirection credentials) and [`rdsaad`] (RDS Azure AD
//!   authentication). [`licensing_server`] is the MS-RDPELE licensing server state machine, with the licensing key schedule and MAC. [`tsgu`] carries the Remote Desktop Gateway packets of MS-TSGU's HTTP transport, [`tsgu_rpc`] its RPC
//!   transport (the `TsProxy*` calls over [`rpce`], connection-oriented RPC, with [`rpce_auth`] as its NTLM and Kerberos security providers and [`ndr`] for the encoding) and [`rdgudp`] its UDP
//!   transport's packets and client over a DTLS association the caller runs.
//! * **Support:** [`provenance`] marks captured screen data as untrusted, and [`screen`] assembles
//!   `Session` events into a canvas, a pointer store and a dirty rectangle, and [`trace`] records a redacted
//!   structural capture of a session.
//!
//! The module list grows as `ROADMAP.md` rows are built; each module's own documentation names
//! the sections it was checked against and `docs/notes/` says what was read and what was not.
//! Vectors in the tests are the specifications' own dumps or are derived from the layouts; the
//! only octets taken from a real server are two RDP 6.0 packets in `tests/live_pixels.rs`.
//!
//! The repository's `examples/` directory holds five offline programs that run a connection
//! between a [`session::Session`] and a [`server_session::ServerSession`], paint an update into a
//! [`screen::Screen`], and exchange clipboard and dynamic channel messages
//! (`cargo run --example session_loopback` in a checkout).
//!
//! # Module map
//!
//! | Layer | Modules |
//! |---|---|
//! | Transport framing | [`preconnect`], [`x224`], [`mcs`], [`gcc`] |
//! | Connection PDUs | [`share`], [`info`], [`caps`], [`redirect`] |
//! | Standard RDP Security | [`security`], [`x509`] |
//! | Session drivers | [`session`], [`server_session`] |
//! | Updates | [`fastpath`], [`update`], [`orders`], [`display`], [`input`], [`touch`], [`update_server`] |
//! | Codecs | [`nscodec`], [`planar`], [`rfx`], [`progressive`], [`clearcodec`], [`bulk`], [`avc420`], [`egfx`] |
//! | Channels, clients and hosts | [`channel`], [`channel_host`], [`dvc`], [`dvc_manager`], [`tunnel`], [`egfx_client`], [`clip`], [`clip_session`], [`disp`], [`webauthn`], [`usb`], [`rdpsnd`], [`rdpdr`], [`rail`], [`camera`], [`rdpeai`], [`rdpeeco`], [`rdpegt`], [`rdpedc`], [`rdpev`], [`rdpevor`], [`scard`], [`rdpepc`], [`rdpesp`], [`rdpepnp`], [`rdpexps`] |
//! | Channels, servers | [`server_channel_host`], [`dvc_server`], [`egfx_server`], [`rdpdr_server`], [`rail_server`], [`camera_server`], [`rdpeai_server`], [`rdpegt_server`], [`rdpev_server`], [`rdpevor_server`], [`scard_server`], [`rdpepc_server`], [`rdpesp_server`], [`rdpepnp_server`], [`rdpexps_server`] |
//! | Datagram transport | [`udp`], [`udp2`], [`udp2cc`] |
//! | Authentication | [`credssp`], [`credssp_server`], [`spnego`], [`kerberos`], [`rdstls`], [`rdsaad`], [`licensing_server`] |
//! | Gateway | [`tsgu`], [`tsgu_rpc`], [`rpce`], [`rpce_auth`], [`ndr`], [`rdgudp`] |
//! | Support | [`provenance`], [`screen`], [`trace`] |
//!
//! # Errors
//!
//! Every fallible function returns [`Error`]: [`Error::Truncated`] (the buffer ended before the
//! structure did), [`Error::Invalid`] (a field holds a value the specification does not permit),
//! [`Error::Unsupported`] (valid, but not decoded by this crate) and [`Error::TooLong`] (a value
//! does not fit its field). The payloads are `&'static str` names, never data from the input.
//! Malformed input is an error and never a panic.
//!
//! # Credentials
//!
//! Credentials arrive per connection from the caller. Types that hold a password, key or
//! security cookie redact it in `Debug` and `Display`, and no error carries input data, so a
//! credential reaches neither a log line nor an error message.
//!
//! # Examples
//!
//! Encode an X.224 Connection Request and decode it again:
//!
//! ```
//! use rdpkit::x224::{ConnectionRequest, NegReq};
//!
//! let request = ConnectionRequest {
//!     src_ref: 0,
//!     routing: b"Cookie: mstshash=user\r\n".to_vec(),
//!     neg_req: Some(NegReq { flags: 0, requested_protocols: 0x0000_0003 }),
//!     correlation_id: None,
//! };
//! let bytes = request.encode()?;
//! assert_eq!(ConnectionRequest::decode(&bytes)?, request);
//! # Ok::<(), rdpkit::Error>(())
//! ```
//!
//! Split a byte stream into TPKT packets the way [`session::Session::feed`] does, and see a
//! cut packet reported as incomplete rather than as an error:
//!
//! ```
//! use rdpkit::x224::{decode_tpkt_header, encode_tpkt_header};
//! use rdpkit::Error;
//!
//! let mut stream = Vec::new();
//! for body in [&b"abc"[..], &b"defgh"[..]] {
//!     stream.extend_from_slice(&encode_tpkt_header(body.len())?);
//!     stream.extend_from_slice(body);
//! }
//! // Cut the second packet short.
//! let cut = &stream[..stream.len() - 1];
//!
//! let mut rest = cut;
//! let mut frames = 0;
//! while let Ok(total) = decode_tpkt_header(rest) {
//!     if rest.len() < total {
//!         break; // wait for more octets
//!     }
//!     frames += 1;
//!     rest = &rest[total..];
//! }
//! assert_eq!(frames, 1);
//! assert_eq!(decode_tpkt_header(&rest[..2]), Err(Error::Truncated));
//! # Ok::<(), Error>(())
//! ```
//!
//! Round-trip a clipboard Format List PDU (the clipboard virtual channel, one whole message):
//!
//! ```
//! use rdpkit::clip::{ClipPdu, FormatList, LongFormatName};
//!
//! let pdu = ClipPdu::FormatList(FormatList::Long(vec![LongFormatName {
//!     format_id: 13,
//!     name: String::new(),
//! }]));
//! let bytes = pdu.encode()?;
//! assert_eq!(ClipPdu::decode(&bytes, true)?, pdu);
//! # Ok::<(), rdpkit::Error>(())
//! ```
//!
//! Encode a display-control capabilities PDU and read it back:
//!
//! ```
//! use rdpkit::disp::{CapsPdu, DispPdu};
//!
//! let pdu = DispPdu::Caps(CapsPdu {
//!     max_num_monitors: 4,
//!     max_monitor_area_factor_a: 2048,
//!     max_monitor_area_factor_b: 2048,
//! });
//! let bytes = pdu.encode()?;
//! assert_eq!(DispPdu::decode(&bytes)?, pdu);
//! # Ok::<(), rdpkit::Error>(())
//! ```
//!
//! Write and read one of the touch extension's variable-length integers, which reports how
//! many octets it took:
//!
//! ```
//! use rdpkit::touch::{read_two_byte_unsigned, write_two_byte_unsigned};
//!
//! let mut out = Vec::new();
//! write_two_byte_unsigned(&mut out, 0x1234)?;
//! assert_eq!(read_two_byte_unsigned(&out)?, (0x1234, out.len()));
//! # Ok::<(), rdpkit::Error>(())
//! ```
#![no_std]

extern crate alloc;

pub mod avc420;
pub mod bulk;
pub mod camera;
pub mod camera_server;
pub mod caps;
pub mod channel;
pub mod channel_host;
pub mod clearcodec;
pub mod clip;
pub mod clip_session;
pub mod credssp;
pub mod credssp_server;
pub mod disp;
pub mod display;
pub mod dvc;
pub mod dvc_manager;
pub mod dvc_server;
pub mod egfx;
pub mod egfx_client;
pub mod egfx_server;
pub mod fastpath;
pub mod gcc;
pub mod info;
pub mod input;
pub mod kerberos;
pub mod licensing_server;
pub mod mcs;
pub mod ndr;
pub mod nscodec;
pub mod orders;
pub mod planar;
pub mod preconnect;
pub mod progressive;
pub mod provenance;
pub mod rail;
pub mod rail_server;
pub mod rdgudp;
pub mod rdpdr;
pub mod rdpdr_server;
pub mod rdpeai;
pub mod rdpeai_server;
pub mod rdpedc;
pub mod rdpeeco;
pub mod rdpegt;
pub mod rdpegt_server;
pub mod rdpepc;
pub mod rdpepc_server;
pub mod rdpepnp;
pub mod rdpepnp_server;
pub mod rdpesp;
pub mod rdpesp_server;
pub mod rdpev;
pub mod rdpev_server;
pub mod rdpevor;
pub mod rdpevor_server;
pub mod rdpexps;
pub mod rdpexps_server;
pub mod rdpsnd;
pub mod rdsaad;
pub mod rdstls;
pub mod redirect;
pub mod rfx;
pub mod rpce;
pub mod rpce_auth;
pub mod scard;
pub mod scard_server;
pub mod screen;
pub mod security;
pub mod server_channel_host;
pub mod server_session;
pub mod session;
pub mod share;
pub mod spnego;
pub mod touch;
pub mod trace;
pub mod tsgu;
pub mod tsgu_rpc;
pub mod tunnel;
pub mod udp;
pub mod udp2;
pub mod udp2cc;
pub mod update;
pub mod update_server;
pub mod usb;
pub mod webauthn;
pub mod x224;
pub mod x509;

mod error;

pub use error::Error;
