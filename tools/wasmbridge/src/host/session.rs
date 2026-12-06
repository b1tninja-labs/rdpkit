//! One WebSocket connection: the hello, then channels.

use std::boxed::Box;
use std::collections::HashMap;
use std::io::Read;
use std::net::TcpStream;
use std::sync::Arc;

use super::capability::{Channel, Fault, Out, Sink};
use super::{Shared, ws};
use crate::proto::{Code, MAX_CHANNELS, Message, Offer, VERSION};

struct Open {
    channel: Box<dyn Channel>,
    sink: Sink,
}

struct Session<'a> {
    shared: &'a Shared,
    out: Arc<Out>,
    greeted: bool,
    last_channel: u32,
    channels: HashMap<u32, Open>,
}

fn broken(text: &'static str) -> Fault {
    Fault::new(Code::Protocol, text)
}

fn error(channel: u32, id: u32, fault: Fault) -> Message {
    Message::Error {
        channel,
        id,
        code: fault.code,
        text: fault.text.into(),
    }
}

impl Session<'_> {
    /// An `Err` ends the connection.
    fn message(&mut self, bytes: &[u8]) -> Result<(), Fault> {
        let message = Message::decode(bytes).map_err(|_| broken("a message does not decode"))?;
        if !self.greeted {
            let Message::Hello { version } = message else {
                return Err(broken("hello comes first"));
            };
            return self.hello(version);
        }
        match message {
            Message::Open {
                channel,
                capability,
                version,
                params,
            } => self.open(channel, &capability, version, &params),
            Message::Data { channel, data } => {
                let Some(open) = self.live(channel)? else {
                    return Ok(());
                };
                if !open.sink.take_receive(data.len()) {
                    return Err(broken("data beyond the credit"));
                }
                if let Err(fault) = open.channel.data(data) {
                    open.sink.fail(fault);
                }
                Ok(())
            }
            Message::Credit { channel, credit } => {
                if let Some(open) = self.live(channel)? {
                    open.sink.add_credit(credit);
                }
                Ok(())
            }
            Message::Request {
                channel,
                id,
                method,
                payload,
            } => self.request(channel, id, method, &payload),
            Message::Cancel { channel, id } => {
                if let Some(open) = self.live(channel)? {
                    open.channel.cancel(id);
                }
                Ok(())
            }
            Message::Close { channel } => {
                if channel > self.last_channel {
                    return Err(broken("a channel that was never opened"));
                }
                if let Some(open) = self.channels.remove(&channel) {
                    open.sink.end();
                }
                Ok(())
            }
            _ => Err(broken("not a message a client sends")),
        }
    }

    fn hello(&mut self, version: u16) -> Result<(), Fault> {
        if version != VERSION {
            return Err(Fault::new(Code::Version, "protocol version not spoken"));
        }
        self.greeted = true;
        self.out.message(&Message::Welcome {
            version: VERSION,
            offers: self
                .shared
                .capabilities
                .iter()
                .map(|c| Offer {
                    name: c.name().into(),
                    version: c.version(),
                    grants: c.grants(),
                })
                .collect(),
        });
        Ok(())
    }

    fn request(&mut self, channel: u32, id: u32, method: u16, payload: &[u8]) -> Result<(), Fault> {
        let out = Arc::clone(&self.out);
        let Some(open) = self.live(channel)? else {
            return Ok(());
        };
        let reply = match open.channel.request(method, payload) {
            Ok(payload) => Message::Response {
                channel,
                id,
                payload,
            },
            Err(fault) => error(channel, id, fault),
        };
        if reply.encode().is_ok() {
            out.message(&reply);
        } else {
            let fault = Fault::new(Code::Limit, "the answer is too large");
            out.message(&error(channel, id, fault));
        }
        Ok(())
    }

    /// The channel, `None` for one that is already over.
    fn live(&mut self, channel: u32) -> Result<Option<&mut Open>, Fault> {
        if channel > self.last_channel {
            return Err(broken("a channel that was never opened"));
        }
        if self
            .channels
            .get(&channel)
            .is_some_and(|o| o.sink.is_closed())
        {
            self.channels.remove(&channel);
        }
        Ok(self.channels.get_mut(&channel))
    }

    fn open(
        &mut self,
        channel: u32,
        capability: &str,
        version: u16,
        params: &[u8],
    ) -> Result<(), Fault> {
        if channel <= self.last_channel {
            return Err(broken("a channel identifier was reused"));
        }
        self.last_channel = channel;
        self.channels.retain(|_, o| !o.sink.is_closed());
        let sink = Sink::new(channel, Arc::clone(&self.out));
        let found = self
            .shared
            .capabilities
            .iter()
            .find(|c| c.name() == capability);
        let result = match found {
            _ if self.channels.len() >= MAX_CHANNELS => {
                Err(Fault::new(Code::Limit, "too many channels"))
            }
            None => Err(Fault::new(Code::UnknownCapability, "no such capability")),
            Some(c) if c.version() != version => {
                Err(Fault::new(Code::Version, "capability version not offered"))
            }
            Some(c) => c.open(params, sink.clone()),
        };
        match result {
            Ok(opened) => {
                self.channels.insert(
                    channel,
                    Open {
                        channel: opened,
                        sink,
                    },
                );
            }
            Err(fault) => sink.fail(fault),
        }
        Ok(())
    }
}

pub(crate) fn run(mut stream: TcpStream, early: &[u8], shared: &Shared) {
    let Ok(writer) = stream.try_clone() else {
        return;
    };
    let mut session = Session {
        shared,
        out: Arc::new(Out::new(writer)),
        greeted: false,
        last_channel: 0,
        channels: HashMap::new(),
    };
    let mut decoder = ws::Decoder::default();
    decoder.push(early);
    let mut chunk = std::vec![0u8; 16 * 1024];
    let status = 'connection: loop {
        loop {
            match decoder.next() {
                Ok(Some(ws::Incoming::Message(m))) => {
                    if let Err(fault) = session.message(&m) {
                        session.out.message(&error(0, 0, fault));
                        break 'connection ws::POLICY;
                    }
                }
                Ok(Some(ws::Incoming::Ping(data))) => session.out.frame(ws::PONG, &data),
                Ok(Some(ws::Incoming::Close)) => break 'connection ws::NORMAL,
                Ok(None) => break,
                Err(status) => break 'connection status,
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break ws::NORMAL,
            Ok(n) => decoder.push(&chunk[..n]),
        }
    };
    // Every channel ends before the socket goes, which releases threads waiting for credit.
    for (_, open) in session.channels.drain() {
        open.sink.end();
    }
    session.out.frame(ws::CLOSE, &status.to_be_bytes());
    session.out.shutdown();
}
