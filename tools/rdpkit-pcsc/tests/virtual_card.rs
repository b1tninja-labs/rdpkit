//! `PcscBackend` against a running PC/SC service and a card, driven as a server drives it: every call is encoded, goes
//! through `ScardClient` or `ScardDevice`, and its answer is decoded. Ignored by default; `virtual-card.sh`
//! runs them in a container against `pcsc-lite`, the `vpcd` reader and `fakecard`.
//!
//! The tests share one reader: run them with `--test-threads=1`.

use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rdpkit::rdpdr::{
    CreateRequest, DeviceHandler, IoRequest as DriveRequest, NtStatus, RequestBody,
};
use rdpkit::scard::{
    Bytes, Call, Charset, ControlOutcome, IoRequest, Output, PendingToken, ReaderStateCall, Return,
    SCARD_AUTOALLOCATE, ScardClient, ScardCode, ScardContext, ScardDevice, ScardHandle,
    decode_multistring, reader_state, value,
};
use rdpkit_pcsc::{PcscBackend, finished_requests};

const READER: &str = "Virtual PCD 00 00";
/// SELECT of the PIV application (SP 800-73-5 Part 2).
const SELECT: [u8; 17] = [0, 0xA4, 4, 0, 11, 0xA0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0];
/// `TAG_IFD_ATR` (`ifdhandler.h`), an attribute the virtual reader's driver serves.
const DRIVER_ATR: u32 = 0x0303;
/// `SCARD_ATTR_ATR_STRING` (`reader.h`), one it does not.
const ATR_STRING: u32 = 0x0009_0303;

type Client = ScardClient<PcscBackend>;

fn run(client: &mut Client, call: &Call) -> Return {
    let (status, out) = client
        .handle_device_control(call.ioctl(), &call.encode().unwrap())
        .unwrap();
    assert_eq!(status, NtStatus::SUCCESS);
    Return::decode(call.ioctl(), &out).unwrap()
}

/// The answer, or the token it is left pending under.
fn start(client: &mut Client, call: &Call) -> Result<Return, PendingToken> {
    let result = client
        .handle_device_control_deferred(call.ioctl(), &call.encode().unwrap())
        .unwrap();
    match result.outcome {
        ControlOutcome::Done { out, .. } => Ok(Return::decode(call.ioctl(), &out).unwrap()),
        ControlOutcome::Pending(token) => Err(token),
    }
}

/// Waits for the waker, then takes the finished calls.
fn finished(client: &mut Client, woken: &mpsc::Receiver<()>) -> Vec<(PendingToken, Return)> {
    woken
        .recv_timeout(Duration::from_secs(10))
        .expect("no waiting call finished");
    client.backend_mut().take_finished()
}

fn client() -> (Client, mpsc::Receiver<()>) {
    let (wake, woken) = mpsc::channel();
    let mut backend = PcscBackend::new();
    backend.set_waker(move || {
        let _ = wake.send(());
    });
    (ScardClient::new(backend), woken)
}

fn establish(client: &mut Client) -> ScardContext {
    match run(client, &Call::EstablishContext { scope: 2 }) {
        Return::EstablishContext { code, context } if code.is_success() => context,
        other => panic!("{other:?}"),
    }
}

fn connect_call(context: &ScardContext, share_mode: u32) -> Call {
    Call::Connect {
        charset: Charset::Unicode,
        context: context.clone(),
        reader: READER.into(),
        share_mode,
        preferred_protocols: value::SCARD_PROTOCOL_TX,
    }
}

fn connect(client: &mut Client, context: &ScardContext) -> ScardHandle {
    match run(client, &connect_call(context, value::SCARD_SHARE_SHARED)) {
        Return::Connect {
            code,
            handle,
            active_protocol,
        } if code.is_success() => {
            assert_eq!(active_protocol, value::SCARD_PROTOCOL_T1);
            handle
        }
        other => panic!("{other:?}"),
    }
}

fn status_change(context: &ScardContext, current: u32, timeout: u32) -> Call {
    Call::GetStatusChange {
        charset: Charset::Unicode,
        context: context.clone(),
        timeout,
        readers: vec![ReaderStateCall {
            reader: READER.into(),
            current_state: current,
            event_state: 0,
            atr: Bytes::default(),
        }],
    }
}

/// Takes the card out or puts it back, with the shell command in `variable`.
fn card_command(variable: &str) {
    let command = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"));
    let done = std::process::Command::new("sh")
        .args(["-c", &command])
        .status()
        .expect("sh");
    assert!(done.success(), "{command}");
}

/// The reader's state now, as a `dwCurrentState` for the next call.
fn now(client: &mut Client, context: &ScardContext) -> u32 {
    match run(client, &status_change(context, 0, 0)) {
        Return::StatusChange { code, readers } if code.is_success() => {
            assert_ne!(
                readers[0].event_state & reader_state::SCARD_STATE_PRESENT,
                0
            );
            assert_eq!(readers[0].atr.as_slice().first(), Some(&0x3B));
            readers[0].event_state & !reader_state::SCARD_STATE_CHANGED
        }
        other => panic!("{other:?}"),
    }
}

fn transmit(handle: &ScardHandle, send: &[u8]) -> Call {
    Call::Transmit {
        handle: handle.clone(),
        send_pci: IoRequest {
            protocol: value::SCARD_PROTOCOL_T1,
            extra: Bytes::default(),
        },
        send: send.into(),
        recv_pci: None,
        recv_buffer_is_null: false,
        cb_recv_length: SCARD_AUTOALLOCATE,
    }
}

fn response(answer: Return) -> Vec<u8> {
    match answer {
        Return::Transmit {
            code,
            recv: Output::Data(data),
            ..
        } if code.is_success() => data.0,
        other => panic!("{other:?}"),
    }
}

fn long(code: ScardCode) -> Return {
    Return::Long { code }
}

fn begin(handle: &ScardHandle) -> Call {
    Call::BeginTransaction {
        handle: handle.clone(),
        disposition: 0,
    }
}

fn end(handle: &ScardHandle) -> Call {
    Call::EndTransaction {
        handle: handle.clone(),
        disposition: value::SCARD_LEAVE_CARD,
    }
}

/// Lets the threads of cancelled waits leave the service.
fn settle() {
    std::thread::sleep(Duration::from_millis(600));
}

#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_card_is_listed_connected_and_spoken_to() {
    let (mut c, _) = client();
    let context = establish(&mut c);

    let list = Call::ListReaders {
        charset: Charset::Unicode,
        context: context.clone(),
        groups: Vec::new(),
        readers_is_null: false,
        cch_readers: SCARD_AUTOALLOCATE,
    };
    match run(&mut c, &list) {
        Return::List {
            code,
            msz: Output::Data(msz),
        } if code.is_success() => {
            let readers = decode_multistring(msz.as_slice(), Charset::Unicode).unwrap();
            assert!(readers.iter().any(|r| r == READER), "{readers:?}");
        }
        other => panic!("{other:?}"),
    }

    let handle = connect(&mut c, &context);
    let answer = response(run(&mut c, &transmit(&handle, &SELECT)));
    assert_eq!(answer.first(), Some(&0x61));
    assert!(answer.ends_with(&[0x90, 0x00]), "{answer:02X?}");

    let status = Call::Status {
        charset: Charset::Unicode,
        handle: handle.clone(),
        reader_names_is_null: false,
        cch_reader_len: SCARD_AUTOALLOCATE,
    };
    let atr = match run(&mut c, &status) {
        Return::Status {
            code,
            names: Output::Data(names),
            state,
            protocol,
            atr,
        } if code.is_success() => {
            let names = decode_multistring(names.as_slice(), Charset::Unicode).unwrap();
            assert_eq!(names, [READER]);
            assert_eq!(state, value::SCARD_SPECIFICMODE);
            assert_eq!(protocol, value::SCARD_PROTOCOL_T1);
            assert_eq!(atr.as_slice().first(), Some(&0x3B));
            atr
        }
        other => panic!("{other:?}"),
    };

    let attribute = |attr_id| Call::GetAttrib {
        handle: handle.clone(),
        attr_id,
        attr_is_null: false,
        cb_attr_len: SCARD_AUTOALLOCATE,
    };
    // `pcsc-lite`'s "unsupported feature" reaches the server with the value Windows gives it.
    assert_eq!(
        run(&mut c, &attribute(ATR_STRING)).code(),
        ScardCode::E_UNSUPPORTED_FEATURE
    );
    match run(&mut c, &attribute(DRIVER_ATR)) {
        Return::GetAttrib {
            code,
            attr: Output::Data(value_),
        } if code.is_success() => assert_eq!(value_, atr),
        other => panic!("{other:?}"),
    }

    // Reconnect with a reset keeps the connection usable.
    let again = Call::Reconnect {
        handle: handle.clone(),
        share_mode: value::SCARD_SHARE_SHARED,
        preferred_protocols: value::SCARD_PROTOCOL_TX,
        initialization: value::SCARD_RESET_CARD,
    };
    match run(&mut c, &again) {
        Return::Reconnect {
            code,
            active_protocol,
        } => {
            assert_eq!(code, ScardCode::S_SUCCESS);
            assert_eq!(active_protocol, value::SCARD_PROTOCOL_T1);
        }
        other => panic!("{other:?}"),
    }
    assert!(response(run(&mut c, &transmit(&handle, &SELECT))).ends_with(&[0x90, 0x00]));

    // A handle presented under another context is not one.
    let other = establish(&mut c);
    let stolen = ScardHandle::new(other, handle.as_bytes()).unwrap();
    assert_eq!(
        run(&mut c, &transmit(&stolen, &SELECT)).code(),
        ScardCode::E_INVALID_HANDLE
    );

    let disconnect = Call::Disconnect {
        handle: handle.clone(),
        disposition: value::SCARD_LEAVE_CARD,
    };
    assert_eq!(run(&mut c, &disconnect), long(ScardCode::S_SUCCESS));
    assert_eq!(c.backend().connections(), 0);
    assert_eq!(
        run(&mut c, &transmit(&handle, &SELECT)).code(),
        ScardCode::E_INVALID_HANDLE
    );
}

#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_status_change_waits_without_holding_up_the_session() {
    let (mut c, woken) = client();
    let context = establish(&mut c);
    let current = now(&mut c, &context);

    // Nothing changes: a short wait ends with the timeout.
    let token = start(&mut c, &status_change(&context, current, 700)).unwrap_err();
    let at = Instant::now();
    let done = finished(&mut c, &woken);
    assert!(at.elapsed() >= Duration::from_millis(400));
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].0, token);
    assert_eq!(done[0].1.code(), ScardCode::E_TIMEOUT);
    c.complete(token, done[0].1.clone()).unwrap();

    // Without limit: other calls go on, and taking the card out is the change it reports.
    let token = start(&mut c, &status_change(&context, current, u32::MAX)).unwrap_err();
    let handle = connect(&mut c, &context);
    assert!(response(run(&mut c, &transmit(&handle, &SELECT))).ends_with(&[0x90, 0x00]));
    assert!(woken.try_recv().is_err());
    card_command("PCSC_TEST_REMOVE_CARD");
    let done = finished(&mut c, &woken);
    let gone = run(&mut c, &transmit(&handle, &SELECT)).code();
    card_command("PCSC_TEST_INSERT_CARD");
    assert_eq!(gone, ScardCode::W_REMOVED_CARD);
    assert_eq!(done[0].0, token);
    match &done[0].1 {
        Return::StatusChange { code, readers } => {
            assert_eq!(*code, ScardCode::S_SUCCESS);
            assert_eq!(readers[0].current_state, current);
            assert_ne!(readers[0].event_state & reader_state::SCARD_STATE_EMPTY, 0);
        }
        other => panic!("{other:?}"),
    }
    c.complete(token, done[0].1.clone()).unwrap();
}

#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn cancel_and_release_end_the_waits() {
    let (mut c, woken) = client();
    for release in [false, true] {
        let context = establish(&mut c);
        let current = now(&mut c, &context);
        start(&mut c, &status_change(&context, current, u32::MAX)).unwrap_err();
        assert_eq!(c.backend().waiting_calls(), 1);
        let ending = if release {
            Call::ReleaseContext {
                context: context.clone(),
            }
        } else {
            Call::Cancel {
                context: context.clone(),
            }
        };
        let result = c
            .handle_device_control_deferred(ending.ioctl(), &ending.encode().unwrap())
            .unwrap();
        assert_eq!(result.cancelled.len(), 1, "release: {release}");
        assert_eq!(c.backend().waiting_calls(), 0);
        assert_eq!(c.pending_calls(), 0);
    }
    // The cancelled threads end without answering.
    assert!(woken.recv_timeout(Duration::from_secs(1)).is_err());
}

#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_transaction_keeps_another_connection_waiting() {
    let (mut first, _) = client();
    let (mut second, woken) = client();
    let context = establish(&mut first);
    let one = connect(&mut first, &context);
    let context = establish(&mut second);
    let two = connect(&mut second, &context);

    assert_eq!(
        start(&mut first, &begin(&one)),
        Ok(long(ScardCode::S_SUCCESS))
    );
    let token = start(&mut second, &begin(&two)).unwrap_err();
    assert!(
        woken.recv_timeout(Duration::from_secs(1)).is_err(),
        "the second transaction started while the first was held"
    );
    // The waiting connection does not hold up the caller: other calls on it are refused.
    let state = Call::State {
        handle: two.clone(),
        atr_is_null: false,
        cb_atr_len: SCARD_AUTOALLOCATE,
    };
    assert_eq!(
        run(&mut second, &state).code(),
        ScardCode::E_SHARING_VIOLATION
    );
    assert_eq!(run(&mut first, &end(&one)), long(ScardCode::S_SUCCESS));
    let done = finished(&mut second, &woken);
    assert_eq!(done, [(token, long(ScardCode::S_SUCCESS))]);
    second.complete(token, done[0].1.clone()).unwrap();
    assert_eq!(run(&mut second, &end(&two)), long(ScardCode::S_SUCCESS));
}

/// A `BeginTransaction` that is given up on must not leave the card locked once it gets its turn.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_cancelled_transaction_is_given_back() {
    let (mut first, _) = client();
    let (mut second, _) = client();
    let (mut third, woken) = client();
    let context = establish(&mut first);
    let one = connect(&mut first, &context);
    let second_context = establish(&mut second);
    let two = connect(&mut second, &second_context);
    let context = establish(&mut third);
    let three = connect(&mut third, &context);

    assert_eq!(run(&mut first, &begin(&one)), long(ScardCode::S_SUCCESS));
    start(&mut second, &begin(&two)).unwrap_err();
    let cancel = Call::Cancel {
        context: second_context,
    };
    assert_eq!(
        run_deferred(&mut second, &cancel),
        long(ScardCode::S_SUCCESS)
    );
    assert_eq!(second.backend().waiting_calls(), 0);
    assert_eq!(run(&mut first, &end(&one)), long(ScardCode::S_SUCCESS));
    settle();

    // The second connection is still open; the card is free all the same.
    match start(&mut third, &begin(&three)) {
        Ok(answer) => assert_eq!(answer, long(ScardCode::S_SUCCESS)),
        Err(token) => {
            let done = finished(&mut third, &woken);
            assert_eq!(done, [(token, long(ScardCode::S_SUCCESS))]);
        }
    }
}

fn run_deferred(client: &mut Client, call: &Call) -> Return {
    start(client, call).expect("left pending")
}

/// The path a session takes: the device holds the request and `finished_requests` names it.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_device_answers_its_held_request() {
    let (mut c, woken) = client();
    let context = establish(&mut c);
    let current = now(&mut c, &context);
    let mut device = ScardDevice::new(3, c);
    let call = status_change(&context, current, 500);
    let request = |completion_id| DriveRequest {
        device_id: 3,
        file_id: 1,
        completion_id,
        body: RequestBody::DeviceControl {
            output_buffer_length: 2048,
            io_control_code: call.ioctl(),
            input: call.encode().unwrap(),
        },
    };
    let out = device.handle_io(&request(9)).unwrap();
    assert_eq!(out.completions.len(), 0);
    assert_eq!(finished_requests(&mut device).len(), 0);
    woken.recv_timeout(Duration::from_secs(10)).unwrap();
    let done = finished_requests(&mut device);
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].0, 9);
    device.complete(9, done[0].1.clone()).unwrap();

    // Closing the file gives up its waits.
    let call = status_change(&context, current, u32::MAX);
    let held = |completion_id, body| DriveRequest {
        device_id: 3,
        file_id: 1,
        completion_id,
        body,
    };
    device
        .handle_io(&held(
            10,
            RequestBody::Create(CreateRequest {
                desired_access: 0,
                allocation_size: 0,
                file_attributes: 0,
                shared_access: 0,
                create_disposition: 0,
                create_options: 0,
                path: Vec::new(),
            }),
        ))
        .unwrap();
    device
        .handle_io(&held(
            11,
            RequestBody::DeviceControl {
                output_buffer_length: 2048,
                io_control_code: call.ioctl(),
                input: call.encode().unwrap(),
            },
        ))
        .unwrap();
    assert_eq!(device.client().backend().waiting_calls(), 1);
    device.handle_io(&held(12, RequestBody::Close)).unwrap();
    assert_eq!(device.client().backend().waiting_calls(), 0);
}

fn disconnect(handle: &ScardHandle) -> Call {
    Call::Disconnect {
        handle: handle.clone(),
        disposition: value::SCARD_LEAVE_CARD,
    }
}

/// A call that could wait in the service for a transaction this same session holds is refused: the session thread
/// would never read the `EndTransaction` that ends the wait.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_reader_held_by_one_connection_refuses_the_others() {
    let (mut c, _) = client();
    let context = establish(&mut c);
    let a = connect(&mut c, &context);
    let b = connect(&mut c, &context);
    assert_eq!(run(&mut c, &begin(&a)), long(ScardCode::S_SUCCESS));
    // A second transaction on the same connection nests.
    assert_eq!(run(&mut c, &begin(&a)), long(ScardCode::S_SUCCESS));
    assert_eq!(run(&mut c, &end(&a)), long(ScardCode::S_SUCCESS));

    let refused = ScardCode::E_SHARING_VIOLATION;
    assert_eq!(start(&mut c, &begin(&b)), Ok(long(refused)));
    assert_eq!(c.backend().waiting_calls(), 0);
    let calls = [
        transmit(&b, &SELECT),
        Call::State {
            handle: b.clone(),
            atr_is_null: false,
            cb_atr_len: SCARD_AUTOALLOCATE,
        },
        Call::GetAttrib {
            handle: b.clone(),
            attr_id: DRIVER_ATR,
            attr_is_null: false,
            cb_attr_len: SCARD_AUTOALLOCATE,
        },
        Call::Reconnect {
            handle: b.clone(),
            share_mode: value::SCARD_SHARE_SHARED,
            preferred_protocols: value::SCARD_PROTOCOL_TX,
            initialization: value::SCARD_LEAVE_CARD,
        },
        end(&b),
    ];
    for call in &calls {
        assert_eq!(run(&mut c, call).code(), refused, "{call:?}");
    }
    // The holder goes on, and may leave: what was disconnected meanwhile closes then.
    assert!(response(run(&mut c, &transmit(&a, &SELECT))).ends_with(&[0x90, 0x00]));
    assert_eq!(run(&mut c, &disconnect(&b)), long(ScardCode::S_SUCCESS));
    assert_eq!(run(&mut c, &end(&a)), long(ScardCode::S_SUCCESS));
    let again = connect(&mut c, &context);
    assert!(response(run(&mut c, &transmit(&again, &SELECT))).ends_with(&[0x90, 0x00]));
}

/// A `BeginTransaction` cannot be interrupted, so a server that cancels and tries again must not get a new thread.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_cancelled_wait_still_holds_its_reader() {
    let (mut other, _) = client();
    let other_context = establish(&mut other);
    let held = connect(&mut other, &other_context);
    let (mut c, _) = client();
    let context = establish(&mut c);
    let first = connect(&mut c, &context);
    let second = connect(&mut c, &context);
    assert_eq!(run(&mut other, &begin(&held)), long(ScardCode::S_SUCCESS));

    start(&mut c, &begin(&first)).unwrap_err();
    let cancel = Call::Cancel {
        context: context.clone(),
    };
    assert_eq!(run_deferred(&mut c, &cancel), long(ScardCode::S_SUCCESS));
    assert_eq!(run(&mut c, &disconnect(&first)), long(ScardCode::S_SUCCESS));
    assert_eq!(
        start(&mut c, &begin(&second)),
        Ok(long(ScardCode::E_SHARING_VIOLATION))
    );
    assert_eq!(c.backend().live_threads(), 1);

    assert_eq!(run(&mut other, &end(&held)), long(ScardCode::S_SUCCESS));
    settle();
    assert_eq!(c.backend().live_threads(), 0);
    assert_eq!(
        start(&mut c, &begin(&second)),
        Ok(long(ScardCode::S_SUCCESS))
    );
}

#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn disconnecting_ends_a_pending_transaction_at_once() {
    let (mut other, _) = client();
    let other_context = establish(&mut other);
    let held = connect(&mut other, &other_context);
    let (mut c, woken) = client();
    let context = establish(&mut c);
    let handle = connect(&mut c, &context);
    assert_eq!(run(&mut other, &begin(&held)), long(ScardCode::S_SUCCESS));

    let token = start(&mut c, &begin(&handle)).unwrap_err();
    assert_eq!(
        run(&mut c, &disconnect(&handle)),
        long(ScardCode::S_SUCCESS)
    );
    let done = finished(&mut c, &woken);
    assert_eq!(done, [(token, long(ScardCode::E_INVALID_HANDLE))]);
    c.complete(token, done[0].1.clone()).unwrap();

    assert_eq!(run(&mut other, &end(&held)), long(ScardCode::S_SUCCESS));
    assert!(woken.recv_timeout(Duration::from_secs(1)).is_err());
    // The transaction granted to the dead connection was given back.
    assert_eq!(
        start(&mut other, &begin(&held)),
        Ok(long(ScardCode::S_SUCCESS))
    );
}

/// The reader's driver gets the PIN entry features of PC/SC Part 10 and nothing else, unless the owner says so.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn the_driver_is_not_given_every_control_code_or_attribute() {
    let (mut c, _) = client();
    let context = establish(&mut c);
    let holder = connect(&mut c, &context);
    let handle = connect(&mut c, &context);
    // The virtual reader's driver answers "unsupported" itself. With another connection holding the reader, a call that
    // gets past the gate answers "sharing violation" instead, so the two can be told apart.
    assert_eq!(run(&mut c, &begin(&holder)), long(ScardCode::S_SUCCESS));
    // `IOCTL_SMARTCARD_VENDOR_IFD_EXCHANGE`'s shape: function 2048.
    let control = Call::Control {
        handle: handle.clone(),
        control_code: (0x31 << 16) | (2048 << 2),
        input: [0u8; 4].as_slice().into(),
        out_buffer_is_null: false,
        cb_out_buffer_size: SCARD_AUTOALLOCATE,
    };
    let set = Call::SetAttrib {
        handle: handle.clone(),
        attr_id: DRIVER_ATR,
        attr: [1u8].as_slice().into(),
    };
    let refused = ScardCode::E_UNSUPPORTED_FEATURE;
    assert_eq!(run(&mut c, &control).code(), refused);
    assert_eq!(run(&mut c, &set).code(), refused);

    // The owner's choice lets each through.
    let reached = ScardCode::E_SHARING_VIOLATION;
    c.backend_mut().forward_every_control_code();
    assert_eq!(run(&mut c, &control).code(), reached);
    assert_eq!(run(&mut c, &set).code(), refused);
    c.backend_mut().forward_set_attribute();
    assert_eq!(run(&mut c, &set).code(), reached);
}

/// Holds a transaction in another application's place, and ends it after `longest` at the latest, so that a call that
/// waits for it returns and the test fails instead of hanging. Send on the channel to end it sooner.
fn another_holds_a_transaction(longest: Duration) -> (mpsc::Sender<()>, JoinHandle<()>) {
    let (mut other, _) = client();
    let context = establish(&mut other);
    let held = connect(&mut other, &context);
    assert_eq!(run(&mut other, &begin(&held)), long(ScardCode::S_SUCCESS));
    let (release, released) = mpsc::channel();
    let holder = std::thread::spawn(move || {
        let _ = released.recv_timeout(longest);
        assert_eq!(run(&mut other, &end(&held)), long(ScardCode::S_SUCCESS));
        // Dropping the client would reset the card under the caller's connections.
        assert_eq!(
            run(&mut other, &disconnect(&held)),
            long(ScardCode::S_SUCCESS)
        );
    });
    (release, holder)
}

const LIMIT: Duration = Duration::from_secs(1);

/// The code of a call, and how long the session thread was in it.
fn timed(client: &mut Client, call: &Call) -> (ScardCode, Duration) {
    let at = Instant::now();
    let code = run(client, call).code();
    (code, at.elapsed())
}

/// `pcsc-lite` would keep the caller until the other application ends its transaction.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn connect_does_not_wait_out_anothers_transaction() {
    let (mut c, _) = client();
    c.backend_mut().set_wait_limit(LIMIT);
    let context = establish(&mut c);
    let (release, holder) = another_holds_a_transaction(Duration::from_secs(8));
    let shared = connect_call(&context, value::SCARD_SHARE_SHARED);

    let (code, took) = timed(&mut c, &shared);
    assert_eq!(code, ScardCode::E_SHARING_VIOLATION);
    assert!(took >= LIMIT && took < LIMIT * 3, "{took:?}");
    // The reader is now known to be taken: no second wait and no second thread.
    let (code, took) = timed(&mut c, &shared);
    assert_eq!(code, ScardCode::E_SHARING_VIOLATION);
    assert!(took < LIMIT / 2, "{took:?}");
    assert_eq!(c.backend().live_threads(), 1);

    release.send(()).unwrap();
    holder.join().unwrap();
    settle();
    assert_eq!(c.backend().live_threads(), 0);
    assert_eq!(c.backend().connections(), 0);
    let handle = connect(&mut c, &context);
    assert!(response(run(&mut c, &transmit(&handle, &SELECT))).ends_with(&[0x90, 0x00]));
}

#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn card_calls_do_not_wait_out_anothers_transaction() {
    let state = |handle: &ScardHandle| Call::State {
        handle: handle.clone(),
        atr_is_null: false,
        cb_atr_len: SCARD_AUTOALLOCATE,
    };
    let reconnect = |handle: &ScardHandle| Call::Reconnect {
        handle: handle.clone(),
        share_mode: value::SCARD_SHARE_SHARED,
        preferred_protocols: value::SCARD_PROTOCOL_TX,
        initialization: value::SCARD_RESET_CARD,
    };
    let calls: [&dyn Fn(&ScardHandle) -> Call; 3] =
        [&|handle| transmit(handle, &SELECT), &state, &reconnect];
    for call in calls {
        let (mut c, _) = client();
        c.backend_mut().set_wait_limit(LIMIT);
        let context = establish(&mut c);
        let handle = connect(&mut c, &context);
        let (mut witness, _) = client();
        let witness_context = establish(&mut witness);
        let watching = connect(&mut witness, &witness_context);
        let (release, holder) = another_holds_a_transaction(Duration::from_secs(8));

        let (code, took) = timed(&mut c, &call(&handle));
        assert_eq!(code, ScardCode::E_SHARING_VIOLATION, "{:?}", call(&handle));
        assert!(took >= LIMIT && took < LIMIT * 3, "{took:?}");
        let (code, took) = timed(&mut c, &transmit(&handle, &SELECT));
        assert_eq!(code, ScardCode::E_SHARING_VIOLATION);
        assert!(took < LIMIT / 2, "{took:?}");

        release.send(()).unwrap();
        holder.join().unwrap();
        settle();
        assert_eq!(c.backend().live_threads(), 0);
        // The given-up call was not carried out: after a late reset the other connection would be told so.
        assert!(
            response(run(&mut witness, &transmit(&watching, &SELECT))).ends_with(&[0x90, 0x00])
        );
        assert!(response(run(&mut c, &transmit(&handle, &SELECT))).ends_with(&[0x90, 0x00]));
    }
}

/// A reset on the way out waits in `pcsc-lite` too: the server is answered, and it happens later.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_resetting_disconnect_does_not_wait_out_anothers_transaction() {
    let (mut c, _) = client();
    c.backend_mut().set_wait_limit(LIMIT);
    let context = establish(&mut c);
    let first = connect(&mut c, &context);
    let second = connect(&mut c, &context);
    let (release, holder) = another_holds_a_transaction(Duration::from_secs(8));

    let reset = Call::Disconnect {
        handle: first.clone(),
        disposition: value::SCARD_RESET_CARD,
    };
    let (code, took) = timed(&mut c, &reset);
    assert_eq!(code, ScardCode::S_SUCCESS);
    assert!(took >= LIMIT && took < LIMIT * 3, "{took:?}");
    // Releasing the context resets what is left; the reader is known to be taken, so that does not wait.
    let release_context = Call::ReleaseContext { context };
    let (code, took) = timed(&mut c, &release_context);
    assert_eq!(code, ScardCode::S_SUCCESS);
    assert!(took < LIMIT / 2, "{took:?}");
    assert_eq!(
        run(&mut c, &transmit(&second, &SELECT)).code(),
        ScardCode::E_INVALID_HANDLE
    );

    release.send(()).unwrap();
    holder.join().unwrap();
    settle();
    assert_eq!(c.backend().live_threads(), 0);
}

/// A `Connect` under this backend's own transaction could never return: the same thread reads the `EndTransaction`.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn connect_is_refused_under_this_backends_own_transaction() {
    let (mut c, _) = client();
    let context = establish(&mut c);
    let holder = connect(&mut c, &context);
    assert_eq!(run(&mut c, &begin(&holder)), long(ScardCode::S_SUCCESS));
    let (code, took) = timed(&mut c, &connect_call(&context, value::SCARD_SHARE_SHARED));
    assert_eq!(code, ScardCode::E_SHARING_VIOLATION);
    assert!(took < Duration::from_millis(500), "{took:?}");
    assert_eq!(c.backend().live_threads(), 0);
}

/// `pcsc-lite` keeps a `Reconnect` to exclusive access waiting while anyone else is connected.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn an_exclusive_reconnect_does_not_wait_for_the_others_to_leave() {
    let exclusive = |handle: &ScardHandle| Call::Reconnect {
        handle: handle.clone(),
        share_mode: value::SCARD_SHARE_EXCLUSIVE,
        preferred_protocols: value::SCARD_PROTOCOL_TX,
        initialization: value::SCARD_LEAVE_CARD,
    };
    let (mut c, _) = client();
    c.backend_mut().set_wait_limit(LIMIT);
    let context = establish(&mut c);
    let handle = connect(&mut c, &context);
    let own = connect(&mut c, &context);
    let (code, took) = timed(&mut c, &exclusive(&handle));
    assert_eq!(code, ScardCode::E_SHARING_VIOLATION);
    assert!(took < LIMIT / 2, "{took:?}");
    assert_eq!(run(&mut c, &disconnect(&own)), long(ScardCode::S_SUCCESS));

    // Another application stays connected for a while.
    let (mut other, _) = client();
    let other_context = establish(&mut other);
    let theirs = connect(&mut other, &other_context);
    let (release, released) = mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _ = released.recv_timeout(Duration::from_secs(8));
        assert_eq!(
            run(&mut other, &disconnect(&theirs)),
            long(ScardCode::S_SUCCESS)
        );
        other
    });
    let (code, took) = timed(&mut c, &exclusive(&handle));
    assert_eq!(code, ScardCode::E_SHARING_VIOLATION);
    assert!(took >= LIMIT && took < LIMIT * 3, "{took:?}");

    release.send(()).unwrap();
    let mut other = holder.join().unwrap();
    settle();
    assert_eq!(c.backend().live_threads(), 0);
    // The access granted too late was given up again.
    connect(&mut other, &other_context);
    assert!(response(run(&mut c, &transmit(&handle, &SELECT))).ends_with(&[0x90, 0x00]));
}

/// `pcsc-lite` would leave the connection holding a transaction, and every other application waiting for it.
#[test]
#[ignore = "needs a PC/SC service and a PIV card: virtual-card.sh"]
fn a_reconnect_from_exclusive_access_leaves_the_card_to_others() {
    let (mut c, _) = client();
    let context = establish(&mut c);
    let handle = connect(&mut c, &context);
    for share_mode in [value::SCARD_SHARE_EXCLUSIVE, value::SCARD_SHARE_SHARED] {
        let again = Call::Reconnect {
            handle: handle.clone(),
            share_mode,
            preferred_protocols: value::SCARD_PROTOCOL_TX,
            initialization: value::SCARD_LEAVE_CARD,
        };
        assert_eq!(run(&mut c, &again).code(), ScardCode::S_SUCCESS);
    }
    let (mut other, _) = client();
    other.backend_mut().set_wait_limit(LIMIT);
    let other_context = establish(&mut other);
    connect(&mut other, &other_context);
}
