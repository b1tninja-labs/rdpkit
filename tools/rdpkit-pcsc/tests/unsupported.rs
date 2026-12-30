//! What needs no service: handles that were never issued and calls the backend does not forward.

use rdpkit::scard::{ScardCode, ScardContext, ScardHandle, SmartCardBackend};
use rdpkit_pcsc::PcscBackend;

#[test]
fn unknown_handles_are_refused_and_nothing_is_left_waiting() {
    let mut backend = PcscBackend::new();
    let context = ScardContext::new(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let handle = ScardHandle::new(context.clone(), &[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let invalid = Err(ScardCode::E_INVALID_HANDLE);
    assert_eq!(backend.release_context(&context), invalid);
    assert_eq!(backend.is_valid_context(&context), invalid);
    assert_eq!(backend.cancel(&context), invalid);
    assert_eq!(backend.disconnect(&handle, 0), invalid);
    assert_eq!(backend.begin_transaction(&handle), invalid);
    assert_eq!(backend.end_transaction(&handle, 0), invalid);
    assert_eq!(backend.list_readers(&context, &[]).map(|_| ()), invalid);
    assert_eq!(backend.waiting_calls(), 0);
    // A scope the protocol does not define does not reach the service.
    assert_eq!(
        backend.establish_context(3),
        Err(ScardCode::E_INVALID_VALUE)
    );
}

/// The calls that would change this computer's smart card database or cache.
#[test]
fn what_is_not_forwarded_says_so() {
    let mut backend = PcscBackend::new();
    let context = ScardContext::new(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let no = Err(ScardCode::E_UNSUPPORTED_FEATURE);
    assert_eq!(backend.introduce_reader_group(&context, "g"), no);
    assert_eq!(backend.forget_reader_group(&context, "g"), no);
    assert_eq!(backend.introduce_reader(&context, "r", "d"), no);
    assert_eq!(backend.forget_reader(&context, "r"), no);
    assert_eq!(backend.add_reader_to_group(&context, "r", "g"), no);
    assert_eq!(backend.remove_reader_from_group(&context, "r", "g"), no);
    assert_eq!(backend.write_cache(&context, "n", &[0; 16], 0, &[]), no);
}

/// The calls forwarded to `WinSCard` alone check their handle first, so they are not the trait's default.
#[test]
fn what_only_windows_serves_is_forwarded() {
    let mut backend = PcscBackend::new();
    let context = ScardContext::new(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let handle = ScardHandle::new(context.clone(), &[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let invalid = Err(ScardCode::E_INVALID_HANDLE);
    assert_eq!(
        backend.locate_cards(&context, &[], &[]).map(|_| ()),
        invalid
    );
    assert_eq!(
        backend.locate_cards_by_atr(&context, &[], &[]).map(|_| ()),
        invalid
    );
    assert_eq!(
        backend.read_cache(&context, "n", &[0; 16], 0).map(|_| ()),
        invalid
    );
    assert_eq!(backend.get_transmit_count(&handle).map(|_| ()), invalid);
    assert_eq!(backend.get_reader_icon(&context, "r").map(|_| ()), invalid);
    assert_eq!(
        backend.get_device_type_id(&context, "r").map(|_| ()),
        invalid
    );
}
