//! That `--host-smartcard` gets the system backend, and that the program hands it over. No test here reaches the PC/SC
//! service or a reader: the calls made are ones the backend refuses by itself, which a fake would answer with success.

use std::process::Command;

use rdpconnect::devices::SCARD_ID;
use rdpconnect::share::ReadOnlyDir;
use rdpkit::rdpdr::{Policy, Session};
use rdpkit::rdpdr_server::{Server, ServerEvent, ServerPolicy};
use rdpkit::scard::{Return, ScardCode, ScardDevice};
use rdpkit::scard_server::{ScardEvent, ScardServer, ScardServerPolicy, calls};
use rdpkit_pcsc::PcscBackend;

#[test]
fn the_program_hands_its_backend_to_the_run() {
    // Without the backend the run stops at `--host-smartcard`; with it, it goes on to read the account, which is not
    // set. Nothing is connected to either way.
    let out = Command::new(env!("CARGO_BIN_EXE_rdpconnect-pcsc"))
        .args(["--host", "127.0.0.1:1", "--out"])
        .arg(std::env::temp_dir().join("rdpconnect-pcsc-never-written"))
        .args(["--host-smartcard", "--password-env", "RDPKIT_TEST_UNSET"])
        .env_remove("RDPKIT_TEST_UNSET")
        .env("RDP_USER", "nobody")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("smart card readers"), "{err}");
    assert!(err.contains("RDPKIT_TEST_UNSET"), "{err}");
}

/// The server's side of one `EstablishContext`, against the device the source attached.
#[test]
fn the_source_attaches_the_system_backend() {
    let directory = ReadOnlyDir::new(&std::env::temp_dir()).unwrap();
    let mut client = Session::new(directory, Policy::default(), Vec::new()).unwrap();
    let _poll = rdpconnect_pcsc::card_source().attach(&mut client).unwrap();
    assert!(
        client
            .device_mut::<ScardDevice<PcscBackend>>(SCARD_ID)
            .is_some()
    );

    let mut server = Server::new(ServerPolicy::default()).unwrap();
    let mut cards = ScardServer::new(SCARD_ID, ScardServerPolicy::default()).unwrap();
    let mut to_client = server.start().unwrap().send;
    to_client.extend(server.user_logged_on().unwrap().send);
    let mut answers = Vec::new();
    for _ in 0..20 {
        let mut to_server = Vec::new();
        for pdu in to_client.drain(..) {
            to_server.extend(client.receive(&pdu).unwrap().send);
        }
        for pdu in to_server {
            let out = server.receive(&pdu).unwrap();
            to_client.extend(out.send);
            for event in &out.events {
                if matches!(event, ServerEvent::DeviceAnnounced { .. }) {
                    to_client.extend(cards.open(&mut server, 0).unwrap().1.send);
                }
                let out = cards.on_event(&mut server, 0, event).unwrap();
                to_client.extend(out.send);
                for event in out.events {
                    match event {
                        // A scope the protocol does not define: the backend answers without asking the service.
                        ScardEvent::Opened { .. } => {
                            let call = calls::establish_context(3);
                            to_client.extend(cards.send(&mut server, 0, call).unwrap().1.send);
                        }
                        ScardEvent::Reply { result, .. } => answers.push(result),
                        other => panic!("{other:?}"),
                    }
                }
            }
        }
        if to_client.is_empty() {
            break;
        }
    }
    let [Return::EstablishContext { code, .. }] = answers.as_slice() else {
        panic!("{answers:?}");
    };
    assert_eq!(*code, ScardCode::E_INVALID_VALUE);
}
