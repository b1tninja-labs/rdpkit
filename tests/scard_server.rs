//! Rows `scard_server.*`: the call-sending side of MS-RDPESC (3.2) over the server of the `RDPDR` channel
//! (`rdpkit::rdpdr_server::Server`), against the client of this crate (`rdpkit::rdpdr::Session` with an attached
//! `scard::ScardDevice`).
//!
//! The octets of the calls and returns are [`rdpkit::scard`]'s, whose own suite lays them out by hand; the
//! hand-typed octets here are the device control completions (MS-RDPEFS 2.2.1.5.5) and one EstablishContext
//! return (MS-RDPESC 4.2, derived in `tests/scard.rs`).

#![allow(
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::unreadable_literal,
    clippy::doc_markdown,
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

use rdpkit::Error;
use rdpkit::rdpdr::{
    CompletionBody, DeferredResult, Event, IoCompletion, NoDrives, NtStatus, Policy, Session,
};
use rdpkit::rdpdr_server::{AbortReason, Server, ServerPolicy};
use rdpkit::scard::{
    AtrMask, Blocking, Bytes, Call, CardState, CardStatus, Charset, IoRequest, ReaderStateCall,
    ReaderStateReturn, Return, SCARD_AUTOALLOCATE, ScardClient, ScardCode, ScardContext,
    ScardDevice, ScardHandle, SmartCardBackend, StringOp, TransmitResponse, TwoStringOp, ioctl,
    scope,
};
use rdpkit::scard_server::{
    DEFAULT_OUTPUT_BUFFER, ScardEvent, ScardServer, ScardServerError, ScardServerPolicy, calls,
};

const SCARD: u32 = 20;

// ---------------------------------------------------------------------------------------------
// The client's backend: a reader with a card, scripted.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Reader {
    /// Many reader names make a long reader list (the BUFFER_TOO_SMALL path).
    names: Vec<String>,
    defer: bool,
    next_context: u8,
    log: Vec<String>,
}

fn context_token(n: u8) -> [u8; 4] {
    [0, 0, n, 0xCD]
}

impl SmartCardBackend for Reader {
    fn establish_context(&mut self, _scope: u32) -> Result<ScardContext, ScardCode> {
        self.next_context += 1;
        self.log.push("establish".into());
        ScardContext::new(&context_token(self.next_context)).map_err(|_| ScardCode::E_NO_MEMORY)
    }
    fn release_context(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        self.log.push("release".into());
        Ok(())
    }
    fn cancel(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        self.log.push("cancel".into());
        Ok(())
    }
    fn list_readers(
        &mut self,
        _c: &ScardContext,
        _groups: &[String],
    ) -> Result<Vec<String>, ScardCode> {
        Ok(self.names.clone())
    }
    fn get_status_change(
        &mut self,
        _c: &ScardContext,
        _t: u32,
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        Ok(readers
            .iter()
            .map(|r| ReaderStateReturn {
                current_state: r.current_state,
                event_state: 0x22,
                atr: Bytes::from(&[0x3B, 0x00][..]),
            })
            .collect())
    }
    fn get_status_change_deferred(
        &mut self,
        c: &ScardContext,
        t: u32,
        readers: &[ReaderStateCall],
    ) -> Blocking<Vec<ReaderStateReturn>> {
        if self.defer {
            Blocking::Pending
        } else {
            Blocking::Ready(self.get_status_change(c, t, readers))
        }
    }
    fn connect(
        &mut self,
        c: &ScardContext,
        reader: &str,
        _share: u32,
        _protocols: u32,
    ) -> Result<(ScardHandle, u32), ScardCode> {
        if !self.names.iter().any(|n| n == reader) {
            return Err(ScardCode::E_UNKNOWN_READER);
        }
        Ok((
            ScardHandle::new(c.clone(), &[0, 0, 7, 0xEA]).map_err(|_| ScardCode::E_NO_MEMORY)?,
            1,
        ))
    }
    fn reconnect(&mut self, _h: &ScardHandle, _s: u32, _p: u32, _i: u32) -> Result<u32, ScardCode> {
        Ok(2)
    }
    fn disconnect(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        Ok(())
    }
    fn begin_transaction(&mut self, _h: &ScardHandle) -> Result<(), ScardCode> {
        Ok(())
    }
    fn end_transaction(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        Ok(())
    }
    fn state(&mut self, _h: &ScardHandle) -> Result<CardState, ScardCode> {
        Ok(CardState {
            state: 6,
            protocol: 1,
            atr: Bytes::from(&[0x3B, 0x16][..]),
        })
    }
    fn status(&mut self, _h: &ScardHandle) -> Result<CardStatus, ScardCode> {
        Ok(CardStatus {
            reader_names: self.names.iter().take(1).cloned().collect(),
            state: 6,
            protocol: 1,
            atr: Bytes::from(&[0x3B, 0x16][..]),
        })
    }
    fn transmit(
        &mut self,
        _h: &ScardHandle,
        _pci: &IoRequest,
        send: &[u8],
        _recv_pci: Option<&IoRequest>,
    ) -> Result<TransmitResponse, ScardCode> {
        let mut data = send.iter().rev().copied().collect::<Vec<u8>>();
        data.extend([0x90, 0x00]);
        Ok(TransmitResponse {
            recv_pci: None,
            data: Bytes(data),
        })
    }
    fn control(&mut self, _h: &ScardHandle, code: u32, input: &[u8]) -> Result<Vec<u8>, ScardCode> {
        let mut v = code.to_le_bytes().to_vec();
        v.extend_from_slice(input);
        Ok(v)
    }
    fn get_attrib(&mut self, _h: &ScardHandle, id: u32) -> Result<Vec<u8>, ScardCode> {
        Ok(id.to_le_bytes().to_vec())
    }
}

// ---------------------------------------------------------------------------------------------
// The rig: Server + Session, with the ScardServer between the server's events and the test.
// ---------------------------------------------------------------------------------------------

struct Rig {
    srv: Server,
    cli: Session<NoDrives>,
    sc: ScardServer,
    now: u64,
    client_events: Vec<Event>,
}

impl Rig {
    fn new(reader: Reader, policy: ScardServerPolicy) -> Self {
        Self::with_server(reader, policy, ServerPolicy::default())
    }

    fn with_server(reader: Reader, policy: ScardServerPolicy, sp: ServerPolicy) -> Self {
        let mut srv = Server::new(ServerPolicy {
            user_logged_on: true,
            ..sp
        })
        .unwrap();
        let mut cli = Session::new(
            NoDrives,
            Policy {
                computer_name: "RDPKIT".into(),
                ..Policy::default()
            },
            vec![],
        )
        .unwrap();
        cli.attach_device(ScardDevice::new(SCARD, ScardClient::new(reader)))
            .unwrap();
        let mut rig = Self {
            sc: ScardServer::new(SCARD, policy).unwrap(),
            srv: Server::new(ServerPolicy::default()).unwrap(),
            cli,
            now: 0,
            client_events: Vec::new(),
        };
        let first = srv.start().unwrap().send;
        rig.srv = srv;
        let ev = rig.pump(first);
        assert!(ev.is_empty());
        assert!(rig.srv.has_device(SCARD), "the smart card was announced");
        rig
    }

    /// Deliver PDUs both ways until quiet; every server event goes to the ScardServer.
    fn pump(&mut self, to_client: Vec<Vec<u8>>) -> Vec<ScardEvent> {
        self.run(to_client, Vec::new())
    }

    /// As [`Self::pump`], starting with PDUs the client produced on its own (a deferred completion).
    fn pump_from_client(&mut self, to_server: Vec<Vec<u8>>) -> Vec<ScardEvent> {
        self.run(Vec::new(), to_server)
    }

    fn run(&mut self, mut to_client: Vec<Vec<u8>>, mut to_server: Vec<Vec<u8>>) -> Vec<ScardEvent> {
        let mut events = Vec::new();
        for _ in 0..50 {
            if to_client.is_empty() && to_server.is_empty() {
                return events;
            }
            for p in to_client.drain(..) {
                let o = self.cli.receive(&p).unwrap();
                self.client_events.extend(o.events);
                to_server.extend(o.send);
            }
            for p in std::mem::take(&mut to_server) {
                let o = self.srv.receive(&p).unwrap();
                to_client.extend(o.send);
                for ev in &o.events {
                    let so = self.sc.on_event(&mut self.srv, self.now, ev).unwrap();
                    events.extend(so.events);
                    to_client.extend(so.send);
                }
            }
        }
        panic!("the ends did not go quiet");
    }

    fn open(&mut self) -> u32 {
        let (_, o) = self.sc.open(&mut self.srv, self.now).unwrap();
        let ev = self.pump(o.send);
        let ScardEvent::Opened { file_id } = ev[0] else {
            panic!("{ev:?}")
        };
        file_id
    }

    fn send(&mut self, call: Call) -> (u32, Vec<ScardEvent>) {
        let (id, o) = self.sc.send(&mut self.srv, self.now, call).unwrap();
        (id, self.pump(o.send))
    }

    /// Send a call and return its one typed reply.
    fn call(&mut self, call: Call) -> Return {
        let (id, ev) = self.send(call);
        match ev.as_slice() {
            [
                ScardEvent::Reply {
                    completion_id,
                    result,
                    ..
                },
            ] => {
                assert_eq!(*completion_id, id);
                result.clone()
            }
            e => panic!("{e:?}"),
        }
    }

    fn establish(&mut self) -> ScardContext {
        match self.call(calls::establish_context(scope::SCARD_SCOPE_SYSTEM)) {
            Return::EstablishContext { code, context } => {
                assert!(code.is_success());
                context
            }
            r => panic!("{r:?}"),
        }
    }
}

fn reader(names: &[&str]) -> Reader {
    Reader {
        names: names.iter().map(ToString::to_string).collect(),
        ..Reader::default()
    }
}

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// Type serialization version 1 (MS-RPCE 2.2.6): the headers and the body padded to eight octets.
fn pickle(mut body: Vec<u8>) -> Vec<u8> {
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let mut v = vec![1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC];
    v.extend((body.len() as u32).to_le_bytes());
    v.extend([0; 4]);
    v.extend(body);
    v
}

// ---------------------------------------------------------------------------------------------
// Calls for every IOCTL.
// ---------------------------------------------------------------------------------------------

fn ctx() -> ScardContext {
    ScardContext::new(&context_token(1)).unwrap()
}

fn hnd() -> ScardHandle {
    ScardHandle::new(ctx(), &[0, 0, 7, 0xEA]).unwrap()
}

fn charset_of(io: u32) -> Charset {
    use ioctl::*;
    if [
        SCARD_IOCTL_LISTREADERGROUPSW,
        SCARD_IOCTL_LISTREADERSW,
        SCARD_IOCTL_INTRODUCEREADERGROUPW,
        SCARD_IOCTL_FORGETREADERGROUPW,
        SCARD_IOCTL_INTRODUCEREADERW,
        SCARD_IOCTL_FORGETREADERW,
        SCARD_IOCTL_ADDREADERTOGROUPW,
        SCARD_IOCTL_REMOVEREADERFROMGROUPW,
        SCARD_IOCTL_LOCATECARDSW,
        SCARD_IOCTL_GETSTATUSCHANGEW,
        SCARD_IOCTL_CONNECTW,
        SCARD_IOCTL_STATUSW,
        SCARD_IOCTL_LOCATECARDSBYATRW,
        SCARD_IOCTL_READCACHEW,
        SCARD_IOCTL_WRITECACHEW,
    ]
    .contains(&io)
    {
        Charset::Unicode
    } else {
        Charset::Ascii
    }
}

fn reader_state() -> ReaderStateCall {
    ReaderStateCall {
        reader: "Reader 0".into(),
        current_state: 0x10,
        event_state: 0,
        atr: Bytes::from(&[0x3B, 0x16][..]),
    }
}

/// One call for each of the 47 IOCTLs, built by hand.
fn sample(io: u32) -> Call {
    use ioctl::*;
    let charset = charset_of(io);
    let context = ctx();
    let handle = hnd();
    match io {
        SCARD_IOCTL_ESTABLISHCONTEXT => Call::EstablishContext { scope: 2 },
        SCARD_IOCTL_RELEASECONTEXT => Call::ReleaseContext { context },
        SCARD_IOCTL_ISVALIDCONTEXT => Call::IsValidContext { context },
        SCARD_IOCTL_CANCEL => Call::Cancel { context },
        SCARD_IOCTL_ACCESSSTARTEDEVENT => Call::AccessStartedEvent,
        SCARD_IOCTL_LISTREADERGROUPSA | SCARD_IOCTL_LISTREADERGROUPSW => Call::ListReaderGroups {
            charset,
            context,
            groups_is_null: false,
            cch_groups: SCARD_AUTOALLOCATE,
        },
        SCARD_IOCTL_LISTREADERSA | SCARD_IOCTL_LISTREADERSW => Call::ListReaders {
            charset,
            context,
            groups: vec!["SCard$DefaultReaders".into()],
            readers_is_null: false,
            cch_readers: SCARD_AUTOALLOCATE,
        },
        SCARD_IOCTL_INTRODUCEREADERGROUPA | SCARD_IOCTL_INTRODUCEREADERGROUPW => {
            Call::ContextAndString {
                op: StringOp::IntroduceReaderGroup,
                charset,
                context,
                sz: "Group".into(),
            }
        }
        SCARD_IOCTL_FORGETREADERGROUPA | SCARD_IOCTL_FORGETREADERGROUPW => Call::ContextAndString {
            op: StringOp::ForgetReaderGroup,
            charset,
            context,
            sz: "Group".into(),
        },
        SCARD_IOCTL_FORGETREADERA | SCARD_IOCTL_FORGETREADERW => Call::ContextAndString {
            op: StringOp::ForgetReader,
            charset,
            context,
            sz: "Reader 0".into(),
        },
        SCARD_IOCTL_INTRODUCEREADERA | SCARD_IOCTL_INTRODUCEREADERW => Call::ContextAndTwoStrings {
            op: TwoStringOp::IntroduceReader,
            charset,
            context,
            sz1: "Reader 0".into(),
            sz2: "Device".into(),
        },
        SCARD_IOCTL_ADDREADERTOGROUPA | SCARD_IOCTL_ADDREADERTOGROUPW => {
            Call::ContextAndTwoStrings {
                op: TwoStringOp::AddReaderToGroup,
                charset,
                context,
                sz1: "Reader 0".into(),
                sz2: "Group".into(),
            }
        }
        SCARD_IOCTL_REMOVEREADERFROMGROUPA | SCARD_IOCTL_REMOVEREADERFROMGROUPW => {
            Call::ContextAndTwoStrings {
                op: TwoStringOp::RemoveReaderFromGroup,
                charset,
                context,
                sz1: "Reader 0".into(),
                sz2: "Group".into(),
            }
        }
        SCARD_IOCTL_LOCATECARDSA | SCARD_IOCTL_LOCATECARDSW => Call::LocateCards {
            charset,
            context,
            cards: vec!["Card".into()],
            readers: vec![reader_state()],
        },
        SCARD_IOCTL_LOCATECARDSBYATRA | SCARD_IOCTL_LOCATECARDSBYATRW => Call::LocateCardsByAtr {
            charset,
            context,
            atr_masks: vec![AtrMask {
                atr: Bytes::from(&[0x3B, 0x16][..]),
                mask: Bytes::from(&[0xFF, 0xFF][..]),
            }],
            readers: vec![reader_state()],
        },
        SCARD_IOCTL_GETSTATUSCHANGEA | SCARD_IOCTL_GETSTATUSCHANGEW => Call::GetStatusChange {
            charset,
            context,
            timeout: 0xFFFF_FFFF,
            readers: vec![reader_state()],
        },
        SCARD_IOCTL_CONNECTA | SCARD_IOCTL_CONNECTW => {
            calls::connect(&context, "Reader 0", 2, 3, charset)
        }
        SCARD_IOCTL_RECONNECT => Call::Reconnect {
            handle,
            share_mode: 2,
            preferred_protocols: 3,
            initialization: 1,
        },
        SCARD_IOCTL_DISCONNECT => calls::disconnect(&handle, 0),
        SCARD_IOCTL_BEGINTRANSACTION => calls::begin_transaction(&handle),
        SCARD_IOCTL_ENDTRANSACTION => calls::end_transaction(&handle, 0),
        SCARD_IOCTL_STATE => calls::state(&handle),
        SCARD_IOCTL_STATUSA | SCARD_IOCTL_STATUSW => calls::status(&handle, charset),
        SCARD_IOCTL_TRANSMIT => calls::transmit(&handle, 1, &[0x00, 0xA4, 0x04, 0x00], 258),
        SCARD_IOCTL_CONTROL => calls::control(&handle, 0x42000C00, &[1, 2, 3], 64),
        SCARD_IOCTL_GETATTRIB => calls::get_attrib(&handle, 0x0009_0303),
        SCARD_IOCTL_SETATTRIB => Call::SetAttrib {
            handle,
            attr_id: 0x0009_0303,
            attr: Bytes::from(&[9, 9][..]),
        },
        SCARD_IOCTL_READCACHEA | SCARD_IOCTL_READCACHEW => Call::ReadCache {
            charset,
            lookup_name: "Item".into(),
            context,
            card_identifier: Bytes::from(&[7u8; 16][..]),
            freshness_counter: 1,
            data_is_null: false,
            cb_data_len: SCARD_AUTOALLOCATE,
        },
        SCARD_IOCTL_WRITECACHEA | SCARD_IOCTL_WRITECACHEW => Call::WriteCache {
            charset,
            lookup_name: "Item".into(),
            context,
            card_identifier: Bytes::from(&[7u8; 16][..]),
            freshness_counter: 1,
            data: Bytes::from(&[1, 2, 3][..]),
        },
        SCARD_IOCTL_GETTRANSMITCOUNT => Call::GetTransmitCount { handle },
        SCARD_IOCTL_GETREADERICON => Call::GetReaderIcon {
            context,
            reader: "Reader 0".into(),
        },
        SCARD_IOCTL_GETDEVICETYPEID => Call::GetDeviceTypeId {
            context,
            reader: "Reader 0".into(),
        },
        other => panic!("not an accepted IOCTL: {other:#x}"),
    }
}

#[test]
fn every_ioctl_is_built_as_a_typed_call_with_its_input_octets() {
    assert_eq!(ioctl::ALL.len(), 47);
    for &io in ioctl::ALL {
        let call = sample(io);
        let (code, input) = ScardServer::request_parts(&call).unwrap();
        assert_eq!(code, io, "{call:?}");
        assert_eq!(call.ioctl(), io);
        // The input octets decode back to the call the server meant to send.
        assert_eq!(Call::decode(io, &input).unwrap(), call, "{io:#x}");
        // A non-strict server builds the same request with the default output buffer.
        let s = ScardServer::new(
            SCARD,
            ScardServerPolicy {
                strict_handles: false,
                ..ScardServerPolicy::default()
            },
        )
        .unwrap();
        let req = s.build(&call, None).unwrap();
        assert_eq!(
            (req.ioctl, req.input.clone(), req.output_buffer_length),
            (io, input, DEFAULT_OUTPUT_BUFFER)
        );
    }
    // The access started event is four unencoded octets (3.2.5.3.73), not a pickled structure.
    assert_eq!(
        ScardServer::request_parts(&Call::AccessStartedEvent).unwrap(),
        (ioctl::SCARD_IOCTL_ACCESSSTARTEDEVENT, vec![0; 4])
    );
    // The two spellings of one call differ only in the IOCTL and the strings.
    let a = calls::list_readers(&ctx(), &["G"], Charset::Ascii);
    let w = calls::list_readers(&ctx(), &["G"], Charset::Unicode);
    assert_eq!(a.ioctl(), ioctl::SCARD_IOCTL_LISTREADERSA);
    assert_eq!(w.ioctl(), ioctl::SCARD_IOCTL_LISTREADERSW);
    // A field outside its IDL range is an error from the encoder, not a bad packet.
    let too_many = Call::GetStatusChange {
        charset: Charset::Ascii,
        context: ctx(),
        timeout: 0,
        readers: vec![reader_state(); 12],
    };
    assert!(matches!(
        ScardServer::request_parts(&too_many),
        Err(ScardServerError::Codec(
            Error::TooLong(_) | Error::Invalid(_)
        ))
    ));
}

#[test]
fn calls_and_returns_are_paired_by_completion_id_through_the_channel() {
    let mut rig = Rig::new(reader(&["Reader 0"]), ScardServerPolicy::default());
    let file = rig.open();
    assert_eq!(rig.sc.file_id(), Some(file));
    assert!(rig.sc.is_open());

    // Establish a context (3.2.5.3.1, 3.2.5.3.2): the return is typed and the context is held.
    let (id, ev) = rig.send(calls::establish_context(scope::SCARD_SCOPE_SYSTEM));
    let [
        ScardEvent::Reply {
            completion_id,
            call,
            result,
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!(*completion_id, id);
    assert_eq!(*call, Call::EstablishContext { scope: 2 });
    let Return::EstablishContext { code, context } = result else {
        panic!("{result:?}")
    };
    assert!(code.is_success());
    assert_eq!(context.as_bytes(), &context_token(1));
    assert_eq!(rig.sc.contexts(), std::slice::from_ref(context));
    assert_eq!(rig.sc.outstanding(), 0);
    let context = context.clone();

    // Two calls in flight at once are paired by their ids, whatever order the client answers in.
    let (a, oa) = rig
        .sc
        .send(
            &mut rig.srv,
            0,
            calls::list_readers(&context, &["SCard$DefaultReaders"], Charset::Unicode),
        )
        .unwrap();
    let (b, ob) = rig
        .sc
        .send(&mut rig.srv, 0, calls::is_valid_context(&context))
        .unwrap();
    assert_ne!(a, b);
    assert_eq!(rig.sc.outstanding(), 2);
    let mut ev = rig.pump(ob.send);
    ev.extend(rig.pump(oa.send));
    assert_eq!(ev.len(), 2);
    let [
        ScardEvent::Reply {
            completion_id: first,
            call: c1,
            result: r1,
        },
        ScardEvent::Reply {
            completion_id: second,
            call: c2,
            result: r2,
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!((*first, *second), (b, a));
    assert!(matches!(c1, Call::IsValidContext { .. }) && matches!(c2, Call::ListReaders { .. }));
    assert_eq!(
        *r1,
        Return::Long {
            code: ScardCode::S_SUCCESS
        }
    );
    let Return::List { msz, .. } = r2 else {
        panic!("{r2:?}")
    };
    // The multistring of one reader name: UTF-16LE with the string and list terminators.
    let units: Vec<u8> = "Reader 0"
        .encode_utf16()
        .chain([0, 0])
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(matches!(msz, rdpkit::scard::Output::Data(d) if d.as_slice() == units));
    assert_eq!(rig.sc.outstanding(), 0);
}

#[test]
fn buffer_too_small_is_retransmitted_with_the_doubled_length() {
    // 3.2.5.2: STATUS_BUFFER_TOO_SMALL "SHOULD be retransmitted ... doubling the previously requested buffer length".
    let names: Vec<String> = (0..200).map(|i| format!("Reader number {i:03}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut rig = Rig::new(reader(&refs), ScardServerPolicy::default());
    rig.open();
    let context = rig.establish();
    let (first, ev) = rig.send(calls::list_readers(&context, &[], Charset::Ascii));
    // 200 names of 17 octets is 3,400 octets: one refusal at 2,048, an answer at 4,096.
    let [
        ScardEvent::Retried {
            old_completion_id,
            completion_id,
            output_buffer_length,
        },
        ScardEvent::Reply {
            completion_id: answered,
            result,
            ..
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!(*old_completion_id, first);
    assert_eq!(*output_buffer_length, 2 * DEFAULT_OUTPUT_BUFFER);
    assert_eq!(answered, completion_id);
    assert_ne!(answered, &first);
    let Return::List { msz, .. } = result else {
        panic!("{result:?}")
    };
    let rdpkit::scard::Output::Data(d) = msz else {
        panic!("{msz:?}")
    };
    let got = rdpkit::scard::decode_multistring(d.as_slice(), Charset::Ascii).unwrap();
    assert_eq!(got, names);
    assert_eq!(rig.sc.outstanding(), 0);

    // An explicit output buffer is honoured and doubles from there.
    let big = Reader {
        names: (0..2000).map(|i| format!("Reader number {i:04}")).collect(),
        ..Reader::default()
    };
    let mut rig = Rig::new(big, ScardServerPolicy::default());
    rig.open();
    let context = rig.establish();
    let (_, o) = rig
        .sc
        .send_with(
            &mut rig.srv,
            0,
            calls::list_readers(&context, &[], Charset::Ascii),
            Some(1000),
        )
        .unwrap();
    let ev = rig.pump(o.send);
    let lens: Vec<u32> = ev
        .iter()
        .filter_map(|e| match e {
            ScardEvent::Retried {
                output_buffer_length,
                ..
            } => Some(*output_buffer_length),
            _ => None,
        })
        .collect();
    assert_eq!(lens, [2000, 4000, 8000, 16000, 32000, 64000]);
    assert!(matches!(ev.last(), Some(ScardEvent::Reply { .. })));

    // The doubling stops at the bound: the call fails with the status that caused it.
    let mut rig = Rig::new(
        reader(&refs),
        ScardServerPolicy {
            max_output_buffer: 4000,
            ..ScardServerPolicy::default()
        },
    );
    rig.open();
    let context = rig.establish();
    let (id, ev) = rig.send(calls::list_readers(&context, &[], Charset::Ascii));
    // 2,048 doubles to 4,096 which is over the bound of 4,000: no retransmission.
    assert_eq!(
        ev,
        [ScardEvent::Failed {
            completion_id: id,
            call: calls::list_readers(&context, &[], Charset::Ascii),
            status: NtStatus::BUFFER_TOO_SMALL
        }]
    );
    assert_eq!(rig.sc.outstanding(), 0);
}

#[test]
fn contexts_and_handles_are_held_checked_and_released() {
    let mut rig = Rig::new(reader(&["Reader 0"]), ScardServerPolicy::default());
    rig.open();
    assert!(rig.sc.contexts().is_empty() && rig.sc.handles().is_empty());

    // A call on a context the server was not given never leaves it.
    let stranger = ScardContext::new(&[9, 9, 9, 9]).unwrap();
    let sent_before = rig.srv.outstanding();
    assert_eq!(
        rig.sc
            .send(
                &mut rig.srv,
                0,
                calls::list_readers(&stranger, &[], Charset::Ascii)
            )
            .unwrap_err(),
        ScardServerError::UnknownContext
    );
    assert_eq!(rig.srv.outstanding(), sent_before);
    assert_eq!(rig.sc.outstanding(), 0);
    let stray = ScardHandle::new(stranger.clone(), &[1]).unwrap();
    assert_eq!(
        rig.sc.check(&calls::begin_transaction(&stray)),
        Err(ScardServerError::UnknownHandle)
    );

    let context = rig.establish();
    assert_eq!(rig.sc.contexts().len(), 1);

    // Connect grants a handle; a failed connect grants nothing.
    let Return::Connect {
        code,
        handle,
        active_protocol,
    } = rig.call(calls::connect(&context, "Reader 0", 2, 3, Charset::Unicode))
    else {
        panic!()
    };
    assert!(code.is_success());
    assert_eq!(active_protocol, 1);
    assert_eq!(rig.sc.handles(), std::slice::from_ref(&handle));
    let Return::Connect { code, .. } = rig.call(calls::connect(
        &context,
        "No such reader",
        2,
        3,
        Charset::Ascii,
    )) else {
        panic!()
    };
    assert_eq!(code, ScardCode::E_UNKNOWN_READER);
    assert_eq!(rig.sc.handles().len(), 1);

    // Calls on the handle: state, transmit, control, attribute, transaction.
    let Return::State { state, atr, .. } = rig.call(calls::state(&handle)) else {
        panic!()
    };
    assert_eq!(state, 6);
    assert!(matches!(atr, rdpkit::scard::Output::Data(ref d) if d.as_slice() == [0x3B, 0x16]));
    let Return::Transmit { recv, .. } = rig.call(calls::transmit(&handle, 1, &[1, 2, 3], 258))
    else {
        panic!()
    };
    assert!(
        matches!(recv, rdpkit::scard::Output::Data(ref d) if d.as_slice() == [3, 2, 1, 0x90, 0])
    );
    let Return::Control { out, .. } = rig.call(calls::control(&handle, 0x42, &[7], 16)) else {
        panic!()
    };
    assert!(
        matches!(out, rdpkit::scard::Output::Data(ref d) if d.as_slice() == [0x42, 0, 0, 0, 7])
    );
    let Return::GetAttrib { attr, .. } = rig.call(calls::get_attrib(&handle, 0x0009_0303)) else {
        panic!()
    };
    assert!(matches!(attr, rdpkit::scard::Output::Data(ref d) if d.as_slice() == [3, 3, 9, 0]));
    assert_eq!(
        rig.call(calls::begin_transaction(&handle)),
        Return::Long {
            code: ScardCode::S_SUCCESS
        }
    );

    // Disconnect releases the handle (and only it).
    assert_eq!(
        rig.call(calls::disconnect(&handle, 0)),
        Return::Long {
            code: ScardCode::S_SUCCESS
        }
    );
    assert!(rig.sc.handles().is_empty());
    assert_eq!(rig.sc.contexts().len(), 1);
    assert_eq!(
        rig.sc.check(&calls::end_transaction(&handle, 0)),
        Err(ScardServerError::UnknownHandle)
    );

    // Releasing the context releases the handles under it.
    let Return::Connect { handle: h2, .. } =
        rig.call(calls::connect(&context, "Reader 0", 2, 3, Charset::Ascii))
    else {
        panic!()
    };
    assert_eq!(rig.sc.handles().len(), 1);
    assert_eq!(
        rig.call(calls::release_context(&context)),
        Return::Long {
            code: ScardCode::S_SUCCESS
        }
    );
    assert!(rig.sc.contexts().is_empty() && rig.sc.handles().is_empty());
    assert_eq!(
        rig.sc.check(&calls::status(&h2, Charset::Ascii)),
        Err(ScardServerError::UnknownHandle)
    );
    assert_eq!(
        rig.sc.check(&calls::cancel(&context)),
        Err(ScardServerError::UnknownContext)
    );
}

#[test]
fn a_server_that_is_not_strict_sends_a_bad_token_and_reads_the_failure_form() {
    let mut rig = Rig::new(
        reader(&["Reader 0"]),
        ScardServerPolicy {
            strict_handles: false,
            ..ScardServerPolicy::default()
        },
    );
    rig.open();
    // The client's resource manager answers SCARD_E_INVALID_HANDLE for a context it never granted; the
    // failure form of the return carries the code and nothing else (2.2.3).
    let r = rig.call(calls::list_readers(&ctx(), &[], Charset::Ascii));
    assert_eq!(
        r,
        Return::List {
            code: ScardCode::E_INVALID_HANDLE,
            msz: rdpkit::scard::Output::LengthOnly(0)
        }
    );
    // A failed return grants and releases nothing.
    assert!(rig.sc.contexts().is_empty());
    let r = rig.call(calls::release_context(&ctx()));
    assert_eq!(
        r,
        Return::Long {
            code: ScardCode::E_INVALID_HANDLE
        }
    );
}

#[test]
fn the_bounds_hold_before_anything_is_sent() {
    let policy = ScardServerPolicy {
        max_outstanding: 2,
        max_contexts: 1,
        max_handles: 1,
        ..ScardServerPolicy::default()
    };
    let mut rig = Rig::new(reader(&["Reader 0"]), policy);
    // Not open yet.
    assert_eq!(
        rig.sc
            .send(&mut rig.srv, 0, calls::establish_context(2))
            .unwrap_err(),
        ScardServerError::NotOpen
    );
    assert_eq!(
        rig.sc.close(&mut rig.srv, 0).unwrap_err(),
        ScardServerError::NotOpen
    );
    rig.open();
    assert_eq!(
        rig.sc.open(&mut rig.srv, 0).unwrap_err(),
        ScardServerError::AlreadyOpen
    );
    let context = rig.establish();
    assert_eq!(
        rig.sc.check(&calls::establish_context(2)),
        Err(ScardServerError::LimitExceeded("contexts"))
    );
    let Return::Connect { .. } =
        rig.call(calls::connect(&context, "Reader 0", 2, 3, Charset::Ascii))
    else {
        panic!()
    };
    assert_eq!(
        rig.sc
            .check(&calls::connect(&context, "Reader 0", 2, 3, Charset::Ascii)),
        Err(ScardServerError::LimitExceeded("handles"))
    );

    // Two calls in flight fill the table: the third is refused and nothing was sent or recorded.
    let (_, _o1) = rig
        .sc
        .send(&mut rig.srv, 0, calls::is_valid_context(&context))
        .unwrap();
    let (_, _o2) = rig
        .sc
        .send(&mut rig.srv, 0, calls::is_valid_context(&context))
        .unwrap();
    let on_wire = rig.srv.outstanding();
    assert_eq!(
        rig.sc
            .send(&mut rig.srv, 0, calls::is_valid_context(&context))
            .unwrap_err(),
        ScardServerError::LimitExceeded("outstanding calls")
    );
    assert_eq!(rig.srv.outstanding(), on_wire);
    assert_eq!(rig.sc.outstanding(), 2);

    // An output buffer of zero, or above the bound, is refused.
    let free = ScardServer::new(SCARD, ScardServerPolicy::default()).unwrap();
    for len in [0, (8 << 20) + 1] {
        assert_eq!(
            free.build(&Call::AccessStartedEvent, Some(len))
                .unwrap_err(),
            ScardServerError::Invalid("output buffer length")
        );
    }
    // The policy itself is validated.
    let d = ScardServerPolicy::default();
    for bad in [
        ScardServerPolicy {
            max_outstanding: 0,
            ..d
        },
        ScardServerPolicy {
            max_contexts: 0,
            ..d
        },
        ScardServerPolicy {
            max_handles: 0,
            ..d
        },
        ScardServerPolicy {
            output_buffer: 0,
            ..d
        },
        ScardServerPolicy {
            output_buffer: 9 << 20,
            ..d
        },
    ] {
        assert!(ScardServer::new(SCARD, bad).is_err(), "{bad:?}");
    }

    // A device the channel does not know is refused by the channel, and the state is unchanged.
    let mut other = ScardServer::new(77, ScardServerPolicy::default()).unwrap();
    assert!(matches!(
        other.open(&mut rig.srv, 0).unwrap_err(),
        ScardServerError::Session(_)
    ));
    assert!(!other.is_open());
    assert!(
        other.open(&mut rig.srv, 0).is_err(),
        "still closed, still refused"
    );
}

#[test]
fn blocking_calls_stay_outstanding_until_cancelled_or_completed() {
    let mut rig = Rig::new(
        Reader {
            names: vec!["Reader 0".into()],
            defer: true,
            ..Reader::default()
        },
        ScardServerPolicy::default(),
    );
    rig.open();
    let context = rig.establish();
    let wait =
        calls::get_status_change(&context, 0xFFFF_FFFF, vec![reader_state()], Charset::Ascii);
    let (waiting, ev) = rig.send(wait.clone());
    // The client holds the call: no reply, still outstanding on both sides.
    assert!(ev.is_empty());
    assert_eq!(rig.sc.outstanding(), 1);
    assert!(rig.client_events.iter().any(
        |e| matches!(e, Event::DevicePending { completion_id, .. } if *completion_id == waiting)
    ));

    // A Cancel on the context ends it: the cancelled call answers SCARD_E_CANCELLED, then the cancel itself.
    let (cancel, ev) = rig.send(calls::cancel(&context));
    let [
        ScardEvent::Reply {
            completion_id: c1,
            call: k1,
            result: r1,
        },
        ScardEvent::Reply {
            completion_id: c2,
            result: r2,
            ..
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!(*c1, waiting);
    assert_eq!(*k1, wait);
    assert_eq!(r1.code(), ScardCode::E_CANCELLED);
    assert_eq!(*c2, cancel);
    assert!(r2.code().is_success());
    assert_eq!(rig.sc.outstanding(), 0);

    // A second wait is completed by the client's resource manager later (3.1.4.23).
    let (waiting, ev) = rig.send(wait);
    assert!(ev.is_empty());
    let done = Return::StatusChange {
        code: ScardCode::S_SUCCESS,
        readers: vec![ReaderStateReturn {
            current_state: 0x10,
            event_state: 0x122,
            atr: Bytes::from(&[0x3B, 0x16][..]),
        }],
    };
    let o = rig
        .cli
        .complete_request(SCARD, waiting, DeferredResult::Scard(done.clone()))
        .unwrap();
    let ev = rig.pump_from_client(o.send);
    let [
        ScardEvent::Reply {
            completion_id,
            result,
            ..
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!((*completion_id, result), (waiting, &done));
}

#[test]
fn a_timed_out_call_is_still_read_when_the_late_answer_arrives() {
    let mut rig = Rig::with_server(
        reader(&["Reader 0"]),
        ScardServerPolicy::default(),
        ServerPolicy {
            request_timeout: Some(10),
            ..ServerPolicy::default()
        },
    );
    rig.open();
    let (id, o) = rig
        .sc
        .send(&mut rig.srv, 0, calls::establish_context(2))
        .unwrap();
    // The caller's clock passes the limit before the answer arrives.
    let out = rig.srv.poll_timeouts(11);
    assert_eq!(rig.sc.outstanding(), 1);
    let mut got = Vec::new();
    for ev in &out.events {
        got.extend(rig.sc.on_event(&mut rig.srv, 11, ev).unwrap().events);
    }
    assert_eq!(
        got,
        [ScardEvent::TimedOut {
            completion_id: id,
            call: Call::EstablishContext { scope: 2 }
        }]
    );
    assert_eq!(rig.sc.outstanding(), 0);
    assert!(rig.sc.contexts().is_empty());

    // The answer arrives anyway: the context it granted is not lost.
    let ev = rig.pump(o.send);
    let [
        ScardEvent::Late {
            completion_id,
            call,
            result: Some(Return::EstablishContext { .. }),
        },
    ] = ev.as_slice()
    else {
        panic!("{ev:?}")
    };
    assert_eq!(*completion_id, id);
    assert_eq!(*call, Call::EstablishContext { scope: 2 });
    assert_eq!(rig.sc.contexts().len(), 1);
}

#[test]
fn close_terminate_and_removal_end_the_outstanding_calls() {
    let new = || {
        let mut rig = Rig::new(
            Reader {
                names: vec!["Reader 0".into()],
                defer: true,
                ..Reader::default()
            },
            ScardServerPolicy::default(),
        );
        rig.open();
        let context = rig.establish();
        let (id, ev) = rig.send(calls::get_status_change(
            &context,
            0xFFFF_FFFF,
            vec![reader_state()],
            Charset::Ascii,
        ));
        assert!(ev.is_empty());
        (rig, id)
    };

    // A close: the client completes the held call with STATUS_CANCELLED first (docs/notes/scard.md), then the close.
    let (mut rig, id) = new();
    let (_, o) = rig.sc.close(&mut rig.srv, 0).unwrap();
    assert!(!rig.sc.is_open());
    let ev = rig.pump(o.send);
    assert!(matches!(
        &ev[0],
        ScardEvent::Failed { completion_id, status, .. } if *completion_id == id && *status == NtStatus::CANCELLED
    ));
    assert_eq!(ev[1], ScardEvent::Closed);
    assert_eq!(rig.sc.file_id(), None);
    assert_eq!(rig.sc.outstanding(), 0);
    // The contexts survive the file: they belong to the resource manager.
    assert_eq!(rig.sc.contexts().len(), 1);
    // The file can be opened again.
    let file = rig.open();
    assert_eq!(rig.sc.file_id(), Some(file));

    // The channel ends: every outstanding call is aborted with the reason.
    let (mut rig, id) = new();
    let t = rig.srv.terminate();
    let mut ev = Vec::new();
    for e in &t.events {
        ev.extend(rig.sc.on_event(&mut rig.srv, 0, e).unwrap().events);
    }
    assert!(matches!(
        &ev[0],
        ScardEvent::Aborted { completion_id, reason: AbortReason::ChannelClosed, .. } if *completion_id == id
    ));
    assert_eq!(ev.last(), Some(&ScardEvent::Closed));
    assert!(!rig.sc.is_open());

    // The client removes the device: the same, with the other reason.
    let (mut rig, id) = new();
    let o = rig.cli.remove_device(SCARD).unwrap();
    let ev = rig.pump_from_client(o.send);
    assert!(matches!(
        &ev[0],
        ScardEvent::Aborted { completion_id, reason: AbortReason::DeviceRemoved, .. } if *completion_id == id
    ));
    assert_eq!(ev.last(), Some(&ScardEvent::Closed));
    assert!(!rig.sc.is_open());
}

#[test]
fn replies_are_decoded_from_hand_typed_octets_and_bad_ones_are_reported() {
    let mut s = ScardServer::new(SCARD, ScardServerPolicy::default()).unwrap();
    let completion = |id: u32, status: NtStatus, body: CompletionBody| IoCompletion {
        device_id: SCARD,
        completion_id: id,
        io_status: status,
        body,
    };

    // 4.2 EstablishContext_Return: ReturnCode 0, cbContext 4, a unique pointer, the array of 4 octets.
    let mut body = words(&[0, 4, 0x2_0000, 4]);
    body.extend([0x00, 0x00, 0x01, 0xCD]);
    let octets = pickle(body);
    s.sent(10, Call::EstablishContext { scope: 2 }, 2048)
        .unwrap();
    let (ev, retry) = s
        .on_completion(&completion(
            10,
            NtStatus::SUCCESS,
            CompletionBody::DeviceControl(octets),
        ))
        .unwrap();
    assert!(retry.is_none());
    let ScardEvent::Reply {
        result: Return::EstablishContext { code, context },
        ..
    } = ev
    else {
        panic!("{ev:?}")
    };
    assert!(code.is_success());
    assert_eq!(context.as_bytes(), [0x00, 0x00, 0x01, 0xCD]);
    assert_eq!(s.contexts(), [context]);

    // The same id twice is refused when sent, and a completion that matches nothing is None.
    s.sent(11, Call::EstablishContext { scope: 2 }, 2048)
        .unwrap();
    assert_eq!(
        s.sent(11, Call::EstablishContext { scope: 2 }, 2048)
            .unwrap_err(),
        ScardServerError::Invalid("repeated CompletionId")
    );
    assert!(
        s.on_completion(&completion(
            99,
            NtStatus::SUCCESS,
            CompletionBody::DeviceControl(vec![])
        ))
        .is_none()
    );

    // Octets that are not the structure, a truncated structure, and a body of another function are Malformed.
    for body in [
        CompletionBody::DeviceControl(vec![1, 2, 3]),
        CompletionBody::DeviceControl(vec![]),
        CompletionBody::Read(vec![0; 40]),
    ] {
        s.sent(12, Call::EstablishContext { scope: 2 }, 2048)
            .unwrap();
        let (ev, _) = s
            .on_completion(&completion(12, NtStatus::SUCCESS, body))
            .unwrap();
        assert!(
            matches!(
                ev,
                ScardEvent::Malformed {
                    completion_id: 12,
                    ..
                }
            ),
            "{ev:?}"
        );
    }
    assert_eq!(s.contexts().len(), 1, "a bad reply grants nothing");

    // An IoStatus other than success is propagated with the call (3.2.5.2).
    s.sent(13, Call::EstablishContext { scope: 2 }, 2048)
        .unwrap();
    let (ev, _) = s
        .on_completion(&completion(
            13,
            NtStatus::UNSUCCESSFUL,
            CompletionBody::DeviceControl(vec![]),
        ))
        .unwrap();
    assert!(matches!(
        ev,
        ScardEvent::Failed {
            status: NtStatus::UNSUCCESSFUL,
            ..
        }
    ));

    // BUFFER_TOO_SMALL asks for a retransmission at twice the length; the pure layer does not send it.
    s.sent(14, Call::EstablishContext { scope: 2 }, 2048)
        .unwrap();
    let (ev, retry) = s
        .on_completion(&completion(
            14,
            NtStatus::BUFFER_TOO_SMALL,
            CompletionBody::DeviceControl(vec![]),
        ))
        .unwrap();
    assert!(matches!(
        ev,
        ScardEvent::Retried {
            old_completion_id: 14,
            ..
        }
    ));
    assert_eq!(retry, Some((Call::EstablishContext { scope: 2 }, 4096)));
    assert_eq!(s.outstanding(), 1);
}

#[test]
fn debug_output_shows_lengths_not_card_data() {
    let mut rig = Rig::new(reader(&["Reader 0"]), ScardServerPolicy::default());
    rig.open();
    let context = rig.establish();
    let Return::Connect { handle, .. } =
        rig.call(calls::connect(&context, "Reader 0", 2, 3, Charset::Ascii))
    else {
        panic!()
    };
    let call = calls::transmit(&handle, 1, &[0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37], 258);
    let (_, ev) = rig.send(call.clone());
    let req = rig.sc.build(&call, None).unwrap();
    let all = format!(
        "{:?} {:?} {:?} {:?} {:?}",
        ev,
        req,
        rig.sc,
        call,
        rig.sc.contexts()
    );
    for needle in ["222", "173", "190", "239", "0xde", "0xad", "DEAD", "dead"] {
        assert!(!all.contains(needle), "{needle} in {all}");
    }
    assert!(all.contains("octets"), "{all}");
}

#[test]
fn random_octets_as_completions_never_panic() {
    let mut s = ScardServer::new(
        SCARD,
        ScardServerPolicy {
            max_outstanding: 1 << 20,
            ..ScardServerPolicy::default()
        },
    )
    .unwrap();
    let mut x: u32 = 0x1234_5678;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    for i in 0..3000u32 {
        let io = ioctl::ALL[(next() as usize) % ioctl::ALL.len()];
        let call = sample(io);
        s.sent(i, call, 2048).unwrap();
        let n = (next() % 200) as usize;
        let mut body: Vec<u8> = (0..n).map(|_| next() as u8).collect();
        // Half the time start from a plausible header so the NDR reader goes deeper.
        if next() % 2 == 0 && body.len() >= 17 {
            body[..8].copy_from_slice(&[1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC]);
            let n = (body.len() - 16) as u32;
            body[8..12].copy_from_slice(&n.to_le_bytes());
            body[12..16].copy_from_slice(&[0; 4]);
            body[16] = 0;
        }
        let status = if next() % 8 == 0 {
            NtStatus::BUFFER_TOO_SMALL
        } else {
            NtStatus::SUCCESS
        };
        let c = IoCompletion {
            device_id: SCARD,
            completion_id: i,
            io_status: status,
            body: CompletionBody::DeviceControl(body),
        };
        let r = s.on_completion(&c);
        assert!(r.is_some());
    }
    assert_eq!(s.outstanding(), 0);
}

#[test]
#[ignore = "not implemented: needs a capture of a Windows smart card redirection session to confirm the chosen readings"]
fn scard_server_against_a_real_client_confirms_the_readings() {}

#[test]
fn the_doubled_buffer_length_may_equal_the_policy_bound() {
    // 200 names of 17 octets need 3,400: 2,048 is refused and its double, 4,096, is the bound itself,
    // which is allowed ("up to" the bound); a bound of 4,095 refuses it with the status that caused it.
    let names: Vec<String> = (0..200).map(|i| format!("Reader number {i:03}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut rig = Rig::new(
        reader(&refs),
        ScardServerPolicy {
            max_output_buffer: 4096,
            ..ScardServerPolicy::default()
        },
    );
    rig.open();
    let context = rig.establish();
    let (_, ev) = rig.send(calls::list_readers(&context, &[], Charset::Ascii));
    assert!(
        matches!(
            ev.as_slice(),
            [
                ScardEvent::Retried {
                    output_buffer_length: 4096,
                    ..
                },
                ScardEvent::Reply { .. }
            ]
        ),
        "{ev:?}"
    );
    assert_eq!(rig.sc.outstanding(), 0);

    let mut rig = Rig::new(
        reader(&refs),
        ScardServerPolicy {
            max_output_buffer: 4095,
            ..ScardServerPolicy::default()
        },
    );
    rig.open();
    let context = rig.establish();
    let (id, ev) = rig.send(calls::list_readers(&context, &[], Charset::Ascii));
    assert_eq!(
        ev,
        [ScardEvent::Failed {
            completion_id: id,
            call: calls::list_readers(&context, &[], Charset::Ascii),
            status: NtStatus::BUFFER_TOO_SMALL
        }]
    );
}
