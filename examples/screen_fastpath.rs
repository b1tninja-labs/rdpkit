//! Feed a fast-path Bitmap Update (carried in the fast-path output of MS-RDPBCGR 2.2.9.1.2) into a `Screen`, end to end: a
//! `ServerSession` sends it, the client `Session` frames and decodes it, `Screen` paints it.
//! No sockets, no TLS.
//!
//! The pixels are a 4 x 2 block of uncompressed 16 bpp (5-6-5) red and blue, built here from the
//! layout, not captured from a server.
//!
//! Run it with `cargo run --example screen_fastpath`.

mod support;

use rdpkit::fastpath::UpdateCode;
use rdpkit::screen::Screen;
use support::Pair;

/// The body of a Bitmap Update (`updateType` 1, one rectangle) with uncompressed 16 bpp pixels.
/// Rows are stored bottom-up.
fn bitmap_update(left: u16, top: u16, width: u16, height: u16, pixels: &[u16]) -> Vec<u8> {
    let data: Vec<u8> = pixels.iter().flat_map(|p| p.to_le_bytes()).collect();
    let mut body = vec![1, 0, 1, 0];
    for field in [
        left,
        top,
        left + width - 1,
        top + height - 1,
        width,
        height,
        16, // bits per pixel
        0,  // flags: not compressed
        u16::try_from(data.len()).expect("small"),
    ] {
        body.extend(field.to_le_bytes());
    }
    body.extend(data);
    body
}

fn main() {
    let mut pair = Pair::new();
    pair.connect();

    let mut screen = Screen::new();
    for event in &pair.client_events {
        screen.on_event(event).expect("capabilities event");
    }
    println!("canvas after connect: {:?}", screen.size());
    // The first dirty rectangle is the whole new canvas; drop it to see only the update.
    screen.take_dirty();

    // Two rows, bottom row first: the bottom row is blue (0x001F), the top row red (0xF800).
    let bottom = [0x001F; 4];
    let top = [0xF800; 4];
    let pixels: Vec<u16> = bottom.iter().chain(top.iter()).copied().collect();
    pair.server
        .send_fast_path_update(UpdateCode::Bitmap, &bitmap_update(2, 1, 4, 2, &pixels))
        .expect("server sends");

    pair.client_events.clear();
    pair.run();
    for event in &pair.client_events {
        screen.on_event(event).expect("bitmap event");
    }

    let (width, _) = screen.size().expect("canvas exists");
    let bgra = screen.bgra().expect("canvas exists");
    let at = |x: usize, y: usize| &bgra[(y * width + x) * 4..][..4];
    println!("pixel (2, 1) BGRA: {:?}", at(2, 1));
    println!("pixel (2, 2) BGRA: {:?}", at(2, 2));
    println!("pixel (0, 0) BGRA: {:?}", at(0, 0));
    println!("dirty rectangle: {:?}", screen.take_dirty());
    println!("dirty after take: {:?}", screen.take_dirty());
}
