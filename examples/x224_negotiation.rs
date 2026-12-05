//! Encode and decode the X.224 Connection Request and Connection Confirm that open every RDP
//! connection (MS-RDPBCGR 2.2.1.1 and 2.2.1.2), with no I/O.
//!
//! Run it with `cargo run --example x224_negotiation`.

use rdpkit::Error;
use rdpkit::x224::{ConnectionConfirm, ConnectionRequest, NegData, NegReq};

fn main() -> Result<(), Error> {
    // The client asks for TLS (0x1) or CredSSP (0x2).
    let request = ConnectionRequest {
        src_ref: 0,
        routing: b"Cookie: mstshash=example\r\n".to_vec(),
        neg_req: Some(NegReq {
            flags: 0,
            requested_protocols: 0x0000_0003,
        }),
        correlation_id: None,
    };
    let wire = request.encode()?;
    println!(
        "request: {} octets, first four {:02x?}",
        wire.len(),
        &wire[..4]
    );
    let decoded = ConnectionRequest::decode(&wire)?;
    assert_eq!(decoded, request);
    println!(
        "request decoded: protocols {:#x}",
        decoded.neg_req.map_or(0, |n| n.requested_protocols)
    );

    // The server selects CredSSP.
    let confirm = ConnectionConfirm::with_neg_data(
        0,
        0x1234,
        NegData::Response {
            flags: 0,
            selected_protocol: 0x0000_0002,
        },
    );
    let wire = confirm.encode()?;
    println!("confirm: {} octets", wire.len());
    let decoded = ConnectionConfirm::decode(&wire)?;
    match decoded.neg_data()? {
        Some(NegData::Response {
            selected_protocol, ..
        }) => println!("confirm decoded: selected protocol {selected_protocol:#x}"),
        other => println!("confirm decoded: unexpected {other:?}"),
    }

    // A truncated packet is an error, never a panic.
    println!("truncated: {:?}", ConnectionConfirm::decode(&wire[..5]));
    Ok(())
}
