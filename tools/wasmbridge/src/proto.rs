//! The bridge protocol: one message per WebSocket binary message.
//!
//! Every message is a type octet, a channel identifier (`u32`; 0 means the connection) and a body. Integers are
//! little-endian. `str8` and `str16` are a length of one or two octets and that many octets of UTF-8; "rest" is
//! everything that is left.
//!
//! | Type | Name | From | Body |
//! | --- | --- | --- | --- |
//! | 1 | `Hello` | client | `u16` protocol version |
//! | 2 | `Welcome` | host | `u16` version, `u8` count, per capability `str8` name, `u16` version, `u8` count, `str16` grants |
//! | 3 | `Open` | client | `str8` capability, `u16` version, rest: parameters |
//! | 4 | `Opened` | host | `u32` octets of `Data` the client may send |
//! | 5 | `Data` | both | rest |
//! | 6 | `Credit` | both | `u32` further octets of `Data` the other side may send |
//! | 7 | `Request` | client | `u32` request id, `u16` method, rest |
//! | 8 | `Response` | host | `u32` request id, rest |
//! | 9 | `Error` | host | `u32` request id (0: the channel or connection), `u16` code, `str8` text |
//! | 10 | `Cancel` | client | `u32` request id |
//! | 11 | `Close` | both | empty |
//!
//! Decoding is strict: an unknown type, a short body, a trailing octet or a channel where none belongs is an error.

use alloc::string::String;
use alloc::vec::Vec;

/// The protocol version this crate speaks.
pub const VERSION: u16 = 1;
/// The most octets in one `Data`, `Request` or `Response` payload.
pub const MAX_DATA: usize = 32 * 1024;
/// The most octets in one encoded message.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// The octets of `Data` a side may have in flight on one channel.
pub const WINDOW: u32 = 256 * 1024;
/// The most channels open at once.
pub const MAX_CHANNELS: usize = 16;

/// Why something was refused. The text beside it on the wire is fixed English with no host detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// The peer broke the protocol; the connection ends.
    Protocol,
    /// A version this side does not speak.
    Version,
    /// No capability of that name was granted.
    UnknownCapability,
    /// The capability does not grant what was asked.
    NotGranted,
    /// The parameters or payload do not parse.
    BadRequest,
    /// A bound was reached.
    Limit,
    /// The operation failed on the host.
    Io,
    /// There is no such thing.
    NotFound,
    /// The capability does not do that.
    Unsupported,
    /// A code this side does not know.
    Other(u16),
}

impl Code {
    /// The wire value.
    #[must_use]
    pub fn to_u16(self) -> u16 {
        match self {
            Self::Protocol => 1,
            Self::Version => 2,
            Self::UnknownCapability => 3,
            Self::NotGranted => 4,
            Self::BadRequest => 5,
            Self::Limit => 6,
            Self::Io => 7,
            Self::NotFound => 8,
            Self::Unsupported => 9,
            Self::Other(v) => v,
        }
    }

    /// From the wire value.
    #[must_use]
    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::Protocol,
            2 => Self::Version,
            3 => Self::UnknownCapability,
            4 => Self::NotGranted,
            5 => Self::BadRequest,
            6 => Self::Limit,
            7 => Self::Io,
            8 => Self::NotFound,
            9 => Self::Unsupported,
            v => Self::Other(v),
        }
    }
}

/// One capability as `Welcome` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// Its name, such as `tcp.connect`.
    pub name: String,
    /// Its version.
    pub version: u16,
    /// What the host's command line granted, in the capability's own words.
    pub grants: Vec<String>,
}

/// One message. Its `Debug` shows payload lengths, never payload octets.
#[derive(Clone, PartialEq, Eq)]
pub enum Message {
    /// The client's first message.
    Hello {
        /// Protocol version.
        version: u16,
    },
    /// The host's answer.
    Welcome {
        /// Protocol version.
        version: u16,
        /// What is offered.
        offers: Vec<Offer>,
    },
    /// Open a channel.
    Open {
        /// New, larger than every earlier one.
        channel: u32,
        /// Capability name.
        capability: String,
        /// Capability version.
        version: u16,
        /// Capability parameters.
        params: Vec<u8>,
    },
    /// The channel is ready.
    Opened {
        /// The channel.
        channel: u32,
        /// Octets the client may send.
        credit: u32,
    },
    /// Stream octets.
    Data {
        /// The channel.
        channel: u32,
        /// The octets.
        data: Vec<u8>,
    },
    /// Further send allowance.
    Credit {
        /// The channel.
        channel: u32,
        /// Octets.
        credit: u32,
    },
    /// A request.
    Request {
        /// The channel.
        channel: u32,
        /// Not zero.
        id: u32,
        /// The capability's method number.
        method: u16,
        /// Its payload.
        payload: Vec<u8>,
    },
    /// The answer to a request.
    Response {
        /// The channel.
        channel: u32,
        /// The request.
        id: u32,
        /// Its payload.
        payload: Vec<u8>,
    },
    /// A refusal or failure.
    Error {
        /// The channel, or 0.
        channel: u32,
        /// The request, or 0 for the channel or connection.
        id: u32,
        /// Why.
        code: Code,
        /// Fixed text.
        text: String,
    },
    /// Give up a request.
    Cancel {
        /// The channel.
        channel: u32,
        /// The request.
        id: u32,
    },
    /// End a channel.
    Close {
        /// The channel.
        channel: u32,
    },
}

impl core::fmt::Debug for Message {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Hello { version } => write!(f, "Hello({version})"),
            Self::Welcome { version, offers } => write!(f, "Welcome({version}, {offers:?})"),
            Self::Open {
                channel,
                capability,
                version,
                params,
            } => write!(
                f,
                "Open({channel}, {capability:?} {version}, {} octets)",
                params.len()
            ),
            Self::Opened { channel, credit } => write!(f, "Opened({channel}, {credit})"),
            Self::Data { channel, data } => write!(f, "Data({channel}, {} octets)", data.len()),
            Self::Credit { channel, credit } => write!(f, "Credit({channel}, {credit})"),
            Self::Request {
                channel,
                id,
                method,
                payload,
            } => write!(
                f,
                "Request({channel}, {id}, {method}, {} octets)",
                payload.len()
            ),
            Self::Response {
                channel,
                id,
                payload,
            } => write!(f, "Response({channel}, {id}, {} octets)", payload.len()),
            Self::Error {
                channel, id, code, ..
            } => write!(f, "Error({channel}, {id}, {code:?})"),
            Self::Cancel { channel, id } => write!(f, "Cancel({channel}, {id})"),
            Self::Close { channel } => write!(f, "Close({channel})"),
        }
    }
}

/// A message that does not decode (or cannot be encoded).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// A cursor over octets from the other side.
#[derive(Debug)]
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// A reader over `bytes`.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        if n > self.0.len() {
            return Err(Malformed);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let mut a = [0; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    /// One octet.
    ///
    /// # Errors
    /// [`Malformed`] when too short; the same for the other readers.
    pub fn u8(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }

    /// A `u16`.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn u16(&mut self) -> Result<u16, Malformed> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    /// A `u32`.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// A `u64`.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// `n` octets.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        self.take(n)
    }

    /// `n` octets of UTF-8.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn text(&mut self, n: usize) -> Result<&'a str, Malformed> {
        core::str::from_utf8(self.take(n)?).map_err(|_| Malformed)
    }

    /// A `str8`.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn str8(&mut self) -> Result<&'a str, Malformed> {
        let n = self.u8()?;
        self.text(n.into())
    }

    /// A `str16`.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn str16(&mut self) -> Result<&'a str, Malformed> {
        let n = self.u16()?;
        self.text(n.into())
    }

    /// Everything left.
    #[must_use]
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }

    /// Succeeds when nothing is left.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn end(&self) -> Result<(), Malformed> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Malformed)
        }
    }
}

fn put_str8(out: &mut Vec<u8>, s: &str) -> Result<(), Malformed> {
    out.push(u8::try_from(s.len()).map_err(|_| Malformed)?);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_bounded(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Malformed> {
    if data.len() > MAX_DATA {
        return Err(Malformed);
    }
    out.extend_from_slice(data);
    Ok(())
}

fn payload(r: &mut Reader<'_>) -> Result<Vec<u8>, Malformed> {
    let rest = r.rest();
    if rest.len() > MAX_DATA {
        return Err(Malformed);
    }
    Ok(rest.to_vec())
}

fn welcome(r: &mut Reader<'_>) -> Result<Message, Malformed> {
    let version = r.u16()?;
    let mut offers = Vec::new();
    for _ in 0..r.u8()? {
        let name = r.str8()?.into();
        let version = r.u16()?;
        let mut grants = Vec::new();
        for _ in 0..r.u8()? {
            grants.push(r.str16()?.into());
        }
        offers.push(Offer {
            name,
            version,
            grants,
        });
    }
    Ok(Message::Welcome { version, offers })
}

impl Message {
    fn head(&self) -> (u8, u32) {
        match self {
            Self::Hello { .. } => (1, 0),
            Self::Welcome { .. } => (2, 0),
            Self::Open { channel, .. } => (3, *channel),
            Self::Opened { channel, .. } => (4, *channel),
            Self::Data { channel, .. } => (5, *channel),
            Self::Credit { channel, .. } => (6, *channel),
            Self::Request { channel, .. } => (7, *channel),
            Self::Response { channel, .. } => (8, *channel),
            Self::Error { channel, .. } => (9, *channel),
            Self::Cancel { channel, .. } => (10, *channel),
            Self::Close { channel } => (11, *channel),
        }
    }

    /// The octets.
    ///
    /// # Errors
    /// [`Malformed`] when a string, list or payload is over its bound.
    pub fn encode(&self) -> Result<Vec<u8>, Malformed> {
        let (kind, channel) = self.head();
        let mut out = Vec::new();
        out.push(kind);
        out.extend_from_slice(&channel.to_le_bytes());
        match self {
            Self::Hello { version } => out.extend_from_slice(&version.to_le_bytes()),
            Self::Welcome { version, offers } => {
                out.extend_from_slice(&version.to_le_bytes());
                out.push(u8::try_from(offers.len()).map_err(|_| Malformed)?);
                for o in offers {
                    put_str8(&mut out, &o.name)?;
                    out.extend_from_slice(&o.version.to_le_bytes());
                    out.push(u8::try_from(o.grants.len()).map_err(|_| Malformed)?);
                    for g in &o.grants {
                        let n = u16::try_from(g.len()).map_err(|_| Malformed)?;
                        out.extend_from_slice(&n.to_le_bytes());
                        out.extend_from_slice(g.as_bytes());
                    }
                }
            }
            Self::Open {
                capability,
                version,
                params,
                ..
            } => {
                put_str8(&mut out, capability)?;
                out.extend_from_slice(&version.to_le_bytes());
                put_bounded(&mut out, params)?;
            }
            Self::Opened { credit, .. } | Self::Credit { credit, .. } => {
                out.extend_from_slice(&credit.to_le_bytes());
            }
            Self::Data { data, .. } => put_bounded(&mut out, data)?,
            Self::Request {
                id,
                method,
                payload,
                ..
            } => {
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&method.to_le_bytes());
                put_bounded(&mut out, payload)?;
            }
            Self::Response { id, payload, .. } => {
                out.extend_from_slice(&id.to_le_bytes());
                put_bounded(&mut out, payload)?;
            }
            Self::Error { id, code, text, .. } => {
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&code.to_u16().to_le_bytes());
                put_str8(&mut out, text)?;
            }
            Self::Cancel { id, .. } => out.extend_from_slice(&id.to_le_bytes()),
            Self::Close { .. } => {}
        }
        if out.len() > MAX_MESSAGE {
            return Err(Malformed);
        }
        Ok(out)
    }

    /// Reads one message.
    ///
    /// # Errors
    /// [`Malformed`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() > MAX_MESSAGE {
            return Err(Malformed);
        }
        let mut r = Reader::new(bytes);
        let kind = r.u8()?;
        let channel = r.u32()?;
        // 1 and 2 are about the connection; 9 may be about either; the rest need a channel.
        match kind {
            1 | 2 if channel != 0 => return Err(Malformed),
            3..=8 | 10 | 11 if channel == 0 => return Err(Malformed),
            _ => {}
        }
        let message = match kind {
            1 => Self::Hello { version: r.u16()? },
            2 => welcome(&mut r)?,
            3 => Self::Open {
                channel,
                capability: r.str8()?.into(),
                version: r.u16()?,
                params: payload(&mut r)?,
            },
            4 => Self::Opened {
                channel,
                credit: r.u32()?,
            },
            5 => Self::Data {
                channel,
                data: payload(&mut r)?,
            },
            6 => Self::Credit {
                channel,
                credit: r.u32()?,
            },
            7 => Self::Request {
                channel,
                id: r.u32()?,
                method: r.u16()?,
                payload: payload(&mut r)?,
            },
            8 => Self::Response {
                channel,
                id: r.u32()?,
                payload: payload(&mut r)?,
            },
            9 => Self::Error {
                channel,
                id: r.u32()?,
                code: Code::from_u16(r.u16()?),
                text: r.str8()?.into(),
            },
            10 => Self::Cancel {
                channel,
                id: r.u32()?,
            },
            11 => Self::Close { channel },
            _ => return Err(Malformed),
        };
        r.end()?;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn all() -> Vec<Message> {
        vec![
            Message::Hello { version: 1 },
            Message::Welcome {
                version: 1,
                offers: vec![Offer {
                    name: "tcp.connect".into(),
                    version: 1,
                    grants: vec!["127.0.0.1:1".into()],
                }],
            },
            Message::Open {
                channel: 1,
                capability: "tcp.connect".into(),
                version: 1,
                params: b"x".to_vec(),
            },
            Message::Opened {
                channel: 1,
                credit: 5,
            },
            Message::Data {
                channel: 1,
                data: vec![7; 3],
            },
            Message::Credit {
                channel: 1,
                credit: 9,
            },
            Message::Request {
                channel: 2,
                id: 3,
                method: 4,
                payload: vec![1],
            },
            Message::Response {
                channel: 2,
                id: 3,
                payload: vec![],
            },
            Message::Error {
                channel: 0,
                id: 0,
                code: Code::Version,
                text: "no".into(),
            },
            Message::Cancel { channel: 2, id: 3 },
            Message::Close { channel: 2 },
        ]
    }

    #[test]
    fn every_message_round_trips_and_no_prefix_decodes_to_it() {
        for m in all() {
            let bytes = m.encode().unwrap();
            assert_eq!(Message::decode(&bytes), Ok(m.clone()));
            for cut in 0..bytes.len() {
                assert_ne!(Message::decode(&bytes[..cut]), Ok(m.clone()), "{m:?} {cut}");
            }
        }
        let mut long = Message::Close { channel: 1 }.encode().unwrap();
        long.push(0);
        assert_eq!(Message::decode(&long), Err(Malformed));
    }

    #[test]
    fn hostile_headers_are_refused() {
        for bytes in [
            &[0u8, 0, 0, 0, 0][..],
            &[12, 1, 0, 0, 0],
            &[1, 1, 0, 0, 0, 1, 0],
            &[5, 0, 0, 0, 0, 1],
            &[2, 0, 0, 0, 0, 1, 0, 255],
        ] {
            assert_eq!(Message::decode(bytes), Err(Malformed), "{bytes:?}");
        }
        let mut big = vec![5, 1, 0, 0, 0];
        big.resize(5 + MAX_DATA + 1, 0);
        assert_eq!(Message::decode(&big), Err(Malformed));
        let over = Message::Data {
            channel: 1,
            data: vec![0; MAX_DATA + 1],
        };
        assert_eq!(over.encode(), Err(Malformed));
    }

    #[test]
    fn debug_shows_no_payload() {
        let m = Message::Data {
            channel: 1,
            data: b"secret".to_vec(),
        };
        assert_eq!(alloc::format!("{m:?}"), "Data(1, 6 octets)");
    }
}
