//! Rows `rdp.rdpedc.*`: MS-RDPEDC. The order vectors are the annotated dumps of section 4 (4.1.1,
//! 4.2.1, 4.2.2, 4.3.1 to 4.3.4). The client model follows 3.2.5; what the text leaves open (which
//! orders count as duplicates, the bounds) is a CHOSEN reading, marked in `docs/notes/rdpedc.md`.

use rdpkit::Error;
use rdpkit::orders::altsec_type;
use rdpkit::rdpedc::{
    CompositionClient, CompositionLimits, DesktopMode, DrawingMode, Effect, EventType, HEADER,
    HLSURF_COMPOSEONCE, HLSURF_REDIRECTION, LogicalSurface, Order, SurfaceObject, order_len,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn round_trip(dump: &str, order: Order) {
    let raw = hex(dump);
    let (decoded, used) = Order::decode(&raw).unwrap();
    assert_eq!(decoded, order);
    assert_eq!(used, raw.len());
    assert_eq!(order_len(&raw).unwrap(), raw.len());
    assert_eq!(order.encode().unwrap(), raw);
}

#[test]
fn spec_dumps_decode_and_encode_to_the_same_octets() {
    // The header byte is the class TS_SECONDARY with order type TS_ALTSEC_COMPDESK_FIRST.
    assert_eq!(HEADER, 0x32);
    assert_eq!(HEADER >> 2, altsec_type::COMPDESK_FIRST);
    assert_eq!(HEADER & 3, 2);
    // 4.1.1: COMPOSITION_ON.
    round_trip("32 01 01 00 03", Order::Toggle(EventType::COMPOSITION_ON));
    // 4.2.1: switch to cacheId 0x8f.
    round_trip(
        "32 06 04 00 8f 00 00 00",
        Order::SwitchSurface { cache_id: 0x8F },
    );
    // 4.2.2: flush compose-once, cacheId 0xb5, hLSurface 0x170f08d8.
    round_trip(
        "32 07 0c 00 b5 00 00 00 d8 08 0f 17 00 00 00 00",
        Order::FlushComposeOnce {
            cache_id: 0xB5,
            h_lsurface: 0x170F_08D8,
        },
    );
    // 4.3.1: create logical surface 0x111201a7. The annotation of `hwnd` reads "0xc5a8" for the
    // octets 00 00 00 00 a8 c5 00 00, which are 0xc5a800000000 little-endian; the octets are used.
    round_trip(
        "32 02 22 00 01 00 a7 01 12 11 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 a8 c5 00 00 00 00
         00 00 00 00 00 00",
        Order::LogicalSurface(LogicalSurface {
            create: true,
            flags: 0,
            h_lsurface: 0x1112_01A7,
            width: 0,
            height: 0,
            hwnd: 0xC5A8_0000_0000,
            luid: 0,
        }),
    );
    // 4.3.2: create redirection surface, cacheId 9, 32 bpp, hSurf 0x7050184, 64 x 64.
    round_trip(
        "32 03 16 00 09 00 00 00 20 00 84 01 05 07 00 00
         00 00 40 00 00 00 40 00 00 00",
        Order::Surface(SurfaceObject {
            cache_id: 9,
            destroy: false,
            bpp: 32,
            flags: 0,
            h_surf: 0x0705_0184,
            cx: 64,
            cy: 64,
        }),
    );
    // 4.3.3: associate.
    round_trip(
        "32 04 11 00 01 8c 01 12 07 00 00 00 00 84 01 05
         07 00 00 00 00",
        Order::Associate {
            associate: true,
            h_lsurface: 0x0712_018C,
            h_surf: 0x0705_0184,
        },
    );
    // 4.3.4: compositor reference pending. The dump holds four octets (83 00 00 00) after the
    // twelve the order occupies, which the annotation does not explain; they are not part of the
    // order (size is 8).
    let raw = hex("32 05 08 00 58 01 12 7b 00 00 00 00 83 00 00 00");
    assert_eq!(Order::decode(&raw).unwrap().1, 12);
    round_trip(
        "32 05 08 00 58 01 12 7b 00 00 00 00",
        Order::CompositorReferencePending {
            h_lsurface: 0x7B12_0158,
        },
    );
}

#[test]
fn orders_without_a_dump_use_the_field_tables() {
    // Destroy: the highest bit of cacheId (2.2.2.2).
    let destroy = Order::Surface(SurfaceObject {
        cache_id: 9,
        destroy: true,
        bpp: 32,
        flags: 0,
        h_surf: 1,
        cx: 0,
        cy: 0,
    });
    let raw = destroy.encode().unwrap();
    assert_eq!(&raw[4..8], &[9, 0, 0, 0x80]);
    assert_eq!(Order::decode(&raw).unwrap().0, destroy);
    // A logical surface destroy and the other toggle values.
    let raw = Order::LogicalSurface(LogicalSurface {
        create: false,
        flags: 0,
        h_lsurface: 2,
        width: 0,
        height: 0,
        hwnd: 0,
        luid: 0,
    })
    .encode()
    .unwrap();
    assert_eq!(raw[4], 0);
    assert_eq!(raw.len(), 4 + 0x22);
    for v in 0..=7u8 {
        let t = Order::Toggle(EventType(v));
        assert_eq!(Order::decode(&t.encode().unwrap()).unwrap().0, t);
    }
    // Disassociation.
    let a = Order::Associate {
        associate: false,
        h_lsurface: 1,
        h_surf: 2,
    };
    let raw = a.encode().unwrap();
    assert_eq!(raw[4], 0);
    assert_eq!(Order::decode(&raw).unwrap().0, a);
}

#[test]
fn malformed_orders_are_errors_not_panics() {
    let dumps = [
        "32 01 01 00 03",
        "32 06 04 00 8f 00 00 00",
        "32 07 0c 00 b5 00 00 00 d8 08 0f 17 00 00 00 00",
        "32 03 16 00 09 00 00 00 20 00 84 01 05 07 00 00 00 00 40 00 00 00 40 00 00 00",
        "32 04 11 00 01 8c 01 12 07 00 00 00 00 84 01 05 07 00 00 00 00",
    ];
    for d in dumps {
        let raw = hex(d);
        for n in 0..raw.len() {
            assert!(Order::decode(&raw[..n]).is_err(), "prefix {n} of {d}");
        }
    }
    assert!(Order::decode(&[]).is_err());
    // A header byte of another order.
    assert_eq!(
        Order::decode(&hex("2e 01 01 00 03")),
        Err(Error::Invalid("desktop composition order header"))
    );
    // A size other than the layout's, longer or shorter.
    assert!(Order::decode(&hex("32 01 02 00 03 00")).is_err());
    assert!(Order::decode(&hex("32 01 00 00")).is_err());
    assert!(Order::decode(&hex("32 06 03 00 8f 00 00")).is_err());
    // fCreate and fAssociate other than 0 or 1.
    assert_eq!(
        Order::decode(&hex(
            "32 04 11 00 02 8c 01 12 07 00 00 00 00 84 01 05 07 00 00 00 00"
        )),
        Err(Error::Invalid("fAssociate"))
    );
    let mut raw = Order::LogicalSurface(LogicalSurface {
        create: true,
        flags: 0,
        h_lsurface: 1,
        width: 0,
        height: 0,
        hwnd: 0,
        luid: 0,
    })
    .encode()
    .unwrap();
    raw[4] = 2;
    assert_eq!(Order::decode(&raw), Err(Error::Invalid("fCreate")));
    // The highest bit of a Switch Surface cacheId MUST be 0 (2.2.3.1); a Flush ignores it (2.2.3.2).
    assert!(Order::decode(&hex("32 06 04 00 8f 00 00 80")).is_err());
    let (o, _) = Order::decode(&hex("32 07 0c 00 b5 00 00 80 d8 08 0f 17 00 00 00 00")).unwrap();
    assert_eq!(
        o,
        Order::FlushComposeOnce {
            cache_id: 0xB5,
            h_lsurface: 0x170F_08D8
        }
    );
    // An operation the specification does not define is unsupported, and still has a length.
    let raw = hex("32 08 02 00 aa bb");
    assert_eq!(
        Order::decode(&raw),
        Err(Error::Unsupported("desktop composition operation"))
    );
    assert_eq!(order_len(&raw).unwrap(), 6);
    // A cacheId of 32 bits cannot be encoded.
    assert!(
        Order::SwitchSurface {
            cache_id: 0x8000_0000
        }
        .encode()
        .is_err()
    );
    assert!(
        Order::Surface(SurfaceObject {
            cache_id: 0x8000_0000,
            destroy: false,
            bpp: 32,
            flags: 0,
            h_surf: 0,
            cx: 0,
            cy: 0
        })
        .encode()
        .is_err()
    );
}

// ---------------------------------------------------------------------------------------------
// The client model
// ---------------------------------------------------------------------------------------------

fn ls(create: bool, h: u64, flags: u8) -> Order {
    Order::LogicalSurface(LogicalSurface {
        create,
        flags,
        h_lsurface: h,
        width: 0,
        height: 0,
        hwnd: 0x1234,
        luid: 0,
    })
}

fn so(cache_id: u32, destroy: bool, h_surf: u64) -> Order {
    Order::Surface(SurfaceObject {
        cache_id,
        destroy,
        bpp: 32,
        flags: 0,
        h_surf,
        cx: 64,
        cy: 32,
    })
}

fn assoc(associate: bool, h_lsurface: u64, h_surf: u64) -> Order {
    Order::Associate {
        associate,
        h_lsurface,
        h_surf,
    }
}

#[test]
fn the_mode_follows_3_2_5_1_1_and_ignores_duplicates() {
    let mut c = CompositionClient::new();
    assert_eq!(c.drawing_mode(), DrawingMode::NonComposed);
    let t = |c: &mut CompositionClient, e| c.process(&Order::Toggle(e)).unwrap();
    // A desktop switch outside composition and a repeated OFF change nothing.
    assert!(matches!(
        t(&mut c, EventType::DWM_DESK_LEAVE),
        Effect::Ignored(_)
    ));
    assert!(matches!(
        t(&mut c, EventType::COMPOSITION_OFF),
        Effect::Ignored(_)
    ));
    assert_eq!(
        t(&mut c, EventType::COMPOSITION_ON),
        Effect::DrawingMode(DrawingMode::Composed)
    );
    assert!(matches!(
        t(&mut c, EventType::COMPOSITION_ON),
        Effect::Ignored(_)
    ));
    assert_eq!(c.desktop_mode(), DesktopMode::ComposeDesktop);
    // Leave and enter the composed desktop; the drawing mode stays composed.
    assert_eq!(
        t(&mut c, EventType::DWM_DESK_LEAVE),
        Effect::DesktopMode(DesktopMode::NonComposeDesktop)
    );
    assert!(matches!(
        t(&mut c, EventType::DWM_DESK_LEAVE),
        Effect::Ignored(_)
    ));
    assert_eq!(c.drawing_mode(), DrawingMode::Composed);
    assert_eq!(
        t(&mut c, EventType::DWM_DESK_ENTER),
        Effect::DesktopMode(DesktopMode::ComposeDesktop)
    );
    // Reserved and unknown values are ignored (the table says SHOULD).
    for v in [1, 2, 6, 255] {
        assert!(matches!(t(&mut c, EventType(v)), Effect::Ignored(_)));
    }
    assert_eq!(
        t(&mut c, EventType::COMPOSITION_OFF),
        Effect::DrawingMode(DrawingMode::NonComposed)
    );
}

#[test]
fn surfaces_associations_and_targets() {
    let mut c = CompositionClient::new();
    let flags = HLSURF_REDIRECTION | HLSURF_COMPOSEONCE;
    assert_eq!(
        c.process(&ls(true, 100, flags)).unwrap(),
        Effect::LogicalSurfaceCreated(100)
    );
    assert_eq!(c.logical_surface(100).unwrap().flags, flags);
    assert_eq!(c.logical_surface(100).unwrap().hwnd, 0x1234);
    assert_eq!(
        c.process(&so(9, false, 700)).unwrap(),
        Effect::SurfaceCreated(9)
    );
    assert_eq!(c.surface(9).unwrap().cx, 64);
    assert_eq!(
        c.process(&assoc(true, 100, 700)).unwrap(),
        Effect::Associated {
            h_lsurface: 100,
            h_surf: 700
        }
    );
    assert_eq!(c.association(100), Some(700));
    // Drawing targets the surface after a switch.
    assert_eq!(
        c.process(&Order::SwitchSurface { cache_id: 9 }).unwrap(),
        Effect::Target(9)
    );
    assert_eq!(c.target(), Some(9));
    // A flush on a compose-once surface reaches the compositor.
    assert_eq!(
        c.process(&Order::FlushComposeOnce {
            cache_id: 9,
            h_lsurface: 100
        })
        .unwrap(),
        Effect::FlushComposeOnce {
            cache_id: 9,
            h_lsurface: 100
        }
    );
    // Duplicates and unknown handles change nothing.
    for o in [
        ls(true, 100, 0),
        so(9, false, 701),
        so(10, false, 700),
        assoc(true, 101, 700),
        assoc(true, 100, 701),
        assoc(false, 100, 701),
        ls(false, 555, 0),
        so(77, true, 0),
        Order::FlushComposeOnce {
            cache_id: 9,
            h_lsurface: 555,
        },
        Order::CompositorReferencePending { h_lsurface: 555 },
    ] {
        assert!(
            matches!(c.process(&o).unwrap(), Effect::Ignored(_)),
            "{o:?}"
        );
    }
    assert_eq!(c.logical_surface_count(), 1);
    assert_eq!(c.surface_count(), 1);
    // A switch to an unknown surface leaves no stale target.
    assert!(matches!(
        c.process(&Order::SwitchSurface { cache_id: 123 }).unwrap(),
        Effect::Ignored(_)
    ));
    assert_eq!(c.target(), None);
    // A flush for a surface that is not compose-once is ignored (3.2.5.3.2).
    c.process(&ls(true, 101, HLSURF_REDIRECTION)).unwrap();
    assert!(matches!(
        c.process(&Order::FlushComposeOnce {
            cache_id: 9,
            h_lsurface: 101
        })
        .unwrap(),
        Effect::Ignored(_)
    ));
}

#[test]
fn an_association_is_unique_and_goes_with_either_end() {
    let mut c = CompositionClient::new();
    for h in [1, 2] {
        c.process(&ls(true, h, HLSURF_REDIRECTION)).unwrap();
    }
    c.process(&so(1, false, 11)).unwrap();
    c.process(&so(2, false, 12)).unwrap();
    c.process(&assoc(true, 1, 11)).unwrap();
    // The same surface for another logical surface moves the association.
    c.process(&assoc(true, 2, 11)).unwrap();
    assert_eq!(c.association(1), None);
    assert_eq!(c.association(2), Some(11));
    // Another surface for the same logical surface replaces it.
    c.process(&assoc(true, 2, 12)).unwrap();
    assert_eq!(c.association(2), Some(12));
    // Destroying the redirection surface removes the association and the target.
    c.process(&Order::SwitchSurface { cache_id: 2 }).unwrap();
    assert_eq!(
        c.process(&so(2, true, 0)).unwrap(),
        Effect::SurfaceDestroyed(2)
    );
    assert_eq!(c.association(2), None);
    assert_eq!(c.target(), None);
    assert!(c.surface(2).is_none());
    // Destroying a logical surface removes its association.
    c.process(&assoc(true, 1, 11)).unwrap();
    assert_eq!(
        c.process(&ls(false, 1, 0)).unwrap(),
        Effect::LogicalSurfaceDestroyed(1)
    );
    assert_eq!(c.association(1), None);
    // Disassociation needs the pair to match.
    c.process(&ls(true, 3, 0)).unwrap();
    c.process(&assoc(true, 3, 11)).unwrap();
    assert!(matches!(
        c.process(&assoc(false, 3, 12)).unwrap(),
        Effect::Ignored(_)
    ));
    assert_eq!(
        c.process(&assoc(false, 3, 11)).unwrap(),
        Effect::Disassociated {
            h_lsurface: 3,
            h_surf: 11
        }
    );
}

#[test]
fn a_pending_compositor_reference_holds_the_destroy_back() {
    let mut c = CompositionClient::new();
    c.process(&ls(true, 5, HLSURF_REDIRECTION)).unwrap();
    assert_eq!(
        c.process(&Order::CompositorReferencePending { h_lsurface: 5 })
            .unwrap(),
        Effect::CompositorReferencePending(5)
    );
    assert!(c.logical_surface(5).unwrap().compositor_reference_pending);
    // 3.2.5.2.4: the proxy structure is not released before the compositor opens a reference.
    assert_eq!(
        c.process(&ls(false, 5, 0)).unwrap(),
        Effect::LogicalSurfaceDestroyDeferred(5)
    );
    assert!(c.logical_surface(5).unwrap().destroy_deferred);
    assert_eq!(c.compositor_opened(6), None);
    assert_eq!(
        c.compositor_opened(5),
        Some(Effect::LogicalSurfaceDestroyed(5))
    );
    assert!(c.logical_surface(5).is_none());
    assert_eq!(c.compositor_opened(5), None);
    // With no destroy waiting, opening only clears the hold.
    c.process(&ls(true, 6, 0)).unwrap();
    c.process(&Order::CompositorReferencePending { h_lsurface: 6 })
        .unwrap();
    assert_eq!(
        c.compositor_opened(6),
        Some(Effect::CompositorReferenceOpened(6))
    );
    assert_eq!(c.compositor_opened(6), None);
    assert_eq!(
        c.process(&ls(false, 6, 0)).unwrap(),
        Effect::LogicalSurfaceDestroyed(6)
    );
}

#[test]
fn tables_and_surface_sizes_are_bounded() {
    let limits = CompositionLimits {
        max_logical_surfaces: 2,
        max_surfaces: 2,
        max_surface_pixels: 64 * 32,
    };
    let mut c = CompositionClient::with_limits(limits);
    c.process(&ls(true, 1, 0)).unwrap();
    c.process(&ls(true, 2, 0)).unwrap();
    assert_eq!(
        c.process(&ls(true, 3, 0)),
        Err(Error::TooLong("logical surfaces"))
    );
    c.process(&ls(false, 1, 0)).unwrap();
    c.process(&ls(true, 3, 0)).unwrap();
    c.process(&so(1, false, 1)).unwrap();
    c.process(&so(2, false, 2)).unwrap();
    assert_eq!(
        c.process(&so(3, false, 3)),
        Err(Error::TooLong("redirection surfaces"))
    );
    c.process(&so(1, true, 0)).unwrap();
    // 64 x 32 fits, one more column does not; a depth of 0 or above 32 is invalid.
    let big = |cx, bpp| {
        Order::Surface(SurfaceObject {
            cache_id: 4,
            destroy: false,
            bpp,
            flags: 0,
            h_surf: 4,
            cx,
            cy: 32,
        })
    };
    assert_eq!(
        c.process(&big(65, 32)),
        Err(Error::TooLong("redirection surface size"))
    );
    assert_eq!(c.process(&big(64, 0)), Err(Error::Invalid("surfaceBpp")));
    assert_eq!(c.process(&big(64, 33)), Err(Error::Invalid("surfaceBpp")));
    assert_eq!(c.process(&big(64, 32)), Ok(Effect::SurfaceCreated(4)));
    // The product of two 32-bit sizes does not overflow.
    let huge = Order::Surface(SurfaceObject {
        cache_id: 8,
        destroy: false,
        bpp: 8,
        flags: 0,
        h_surf: 8,
        cx: u32::MAX,
        cy: u32::MAX,
    });
    c.process(&so(2, true, 0)).unwrap();
    assert_eq!(
        c.process(&huge),
        Err(Error::TooLong("redirection surface size"))
    );
}

#[test]
fn bytes_are_decoded_and_processed_in_one_step() {
    let mut c = CompositionClient::new();
    let raw = hex("32 01 01 00 03");
    assert_eq!(
        c.process_bytes(&raw).unwrap(),
        (Effect::DrawingMode(DrawingMode::Composed), 5)
    );
    assert!(c.process_bytes(&raw[..4]).is_err());
    // Two orders back to back, as in an orders update.
    let mut two = hex("32 06 04 00 09 00 00 00");
    two.extend_from_slice(&hex("32 01 01 00 00"));
    c.process(&so(9, false, 1)).unwrap();
    let (e, used) = c.process_bytes(&two).unwrap();
    assert_eq!((e, used), (Effect::Target(9), 8));
    let (e, used) = c.process_bytes(&two[used..]).unwrap();
    assert_eq!(
        (e, used),
        (Effect::DrawingMode(DrawingMode::NonComposed), 5)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn orders_update_routes_compdesk_orders() {
    use rdpkit::orders::{Order as Drawing, OrderDecoder, OrderEncoder};
    use rdpkit::screen::{Screen, Unsupported};
    use rdpkit::session::Event;

    let toggle = hex("32 01 01 00 03");
    // Built from the encoder so no octet is typed twice: toggle on, create a redirection surface,
    // a primary order between them (it must still decode with its own history), associate, then
    // switch to the surface.
    let surf = Order::Surface(SurfaceObject {
        cache_id: 9,
        destroy: false,
        bpp: 32,
        flags: 0,
        h_surf: 0x0705_0184,
        cx: 64,
        cy: 64,
    });
    let assoc = Order::Associate {
        associate: true,
        h_lsurface: 0x0712_018C,
        h_surf: 0x0705_0184,
    };
    let switch = Order::SwitchSurface { cache_id: 9 };
    let lsurf = Order::LogicalSurface(LogicalSurface {
        create: true,
        flags: HLSURF_REDIRECTION,
        h_lsurface: 0x0712_018C,
        width: 0,
        height: 0,
        hwnd: 0x1234,
        luid: 0,
    });
    let dst_blt = hex("09 00 0c 48 00 37 01");
    let mut update = Vec::new();
    for part in [
        &toggle,
        &lsurf.encode().unwrap(),
        &dst_blt,
        &surf.encode().unwrap(),
        &assoc.encode().unwrap(),
        &switch.encode().unwrap(),
    ] {
        update.extend_from_slice(part);
    }
    // Fast-path framing: numberOrders, then the orders.
    let mut fast = vec![6, 0];
    fast.extend_from_slice(&update);
    let orders = OrderDecoder::new().decode_fast_path_update(&fast).unwrap();
    assert_eq!(orders.len(), 6);
    assert_eq!(
        orders[0],
        Drawing::CompDesk(Order::Toggle(EventType::COMPOSITION_ON))
    );
    assert_eq!(orders[1], Drawing::CompDesk(lsurf));
    assert!(matches!(orders[2], Drawing::Primary { .. }));
    assert_eq!(orders[3], Drawing::CompDesk(surf));
    assert_eq!(orders[4], Drawing::CompDesk(assoc));
    assert_eq!(orders[5], Drawing::CompDesk(switch));
    // The primary order decodes as it does alone: the composition orders leave its history alone.
    let alone = OrderDecoder::new()
        .decode_fast_path_update(&[1, 0, 0x09, 0x00, 0x0c, 0x48, 0x00, 0x37, 0x01])
        .unwrap();
    assert_eq!(orders[2], alone[0]);
    // The slow-path framing carries the same orders.
    let mut slow = vec![0, 0, 0, 0, 6, 0, 0, 0];
    slow.extend_from_slice(&update);
    assert_eq!(
        OrderDecoder::new().decode_slow_path_update(&slow).unwrap(),
        orders
    );
    // The encoder writes the same octets back.
    let mut enc = OrderEncoder::new();
    let mut back = Vec::new();
    enc.encode_order(&orders[1], &mut back).unwrap();
    enc.encode_order(&orders[5], &mut back).unwrap();
    assert_eq!(
        back,
        [lsurf_bytes(&orders[1]), lsurf_bytes(&orders[5])].concat()
    );

    // Malformed: an unknown operation, a wrong size and a cut-off order are errors, not panics.
    let mut d = OrderDecoder::new();
    assert!(matches!(
        d.decode_fast_path_update(&[1, 0, 0x32, 0x08, 0x01, 0x00, 0x00]),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        d.decode_fast_path_update(&[1, 0, 0x32, 0x01, 0x02, 0x00, 0x03, 0x00]),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        d.decode_fast_path_update(&[1, 0, 0x32, 0x06, 0x04, 0x00, 0x8f]),
        Err(Error::Truncated)
    );
    assert_eq!(d.decode_order(&[0x32, 0, 0]), Err(Error::Truncated));

    // Through the screen: the composition state follows, the primary order is counted and
    // nothing is refused.
    let mut screen = Screen::new();
    screen.on_event(&Event::Orders(orders)).unwrap();
    let c = screen.composition();
    assert_eq!(c.drawing_mode(), DrawingMode::Composed);
    assert_eq!(c.logical_surface_count(), 1);
    assert_eq!(c.surface(9).unwrap().h_surf, 0x0705_0184);
    assert_eq!(c.association(0x0712_018C), Some(0x0705_0184));
    assert_eq!(c.target(), Some(9));
    assert_eq!(screen.unsupported(), vec![(Unsupported::PrimaryOrder, 1)]);
    // A new surface the manager refuses (0 bits per pixel) is counted and the update goes on.
    let bad = Order::Surface(SurfaceObject {
        cache_id: 10,
        h_surf: 0x99,
        bpp: 0,
        ..match surf {
            Order::Surface(s) => s,
            _ => unreachable!(),
        }
    });
    let again = OrderDecoder::new()
        .decode_fast_path_update(&[&[2, 0][..], &bad.encode().unwrap(), &toggle].concat())
        .unwrap();
    screen.on_event(&Event::Orders(again)).unwrap();
    assert_eq!(
        screen.unsupported(),
        vec![
            (Unsupported::PrimaryOrder, 1),
            (Unsupported::CompositionOrderRefused, 1)
        ]
    );
}

fn lsurf_bytes(o: &rdpkit::orders::Order) -> Vec<u8> {
    match o {
        rdpkit::orders::Order::CompDesk(c) => c.encode().unwrap(),
        _ => unreachable!(),
    }
}

#[test]
#[ignore = "not implemented: no live-peer capture of desktop composition orders; every vector is a specification dump"]
fn live_server_exchange() {}
