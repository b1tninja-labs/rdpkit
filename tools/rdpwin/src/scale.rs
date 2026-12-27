//! The desktop inside the window: scaled to fit with its aspect kept, centred, and the way back for the mouse.

/// A rectangle of the window's client area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Area {
    /// Left edge.
    pub x: i32,
    /// Top edge.
    pub y: i32,
    /// Width.
    pub w: i32,
    /// Height.
    pub h: i32,
}

/// Where a desktop of `desk` pixels goes in a client area of `client` pixels; empty when either is.
#[must_use]
pub fn fit(client: (i32, i32), desk: (i32, i32)) -> Area {
    if client.0 <= 0 || client.1 <= 0 || desk.0 <= 0 || desk.1 <= 0 {
        return Area::default();
    }
    let (cw, ch, dw, dh) = (
        i64::from(client.0),
        i64::from(client.1),
        i64::from(desk.0),
        i64::from(desk.1),
    );
    // The side that runs out first limits the scale.
    let (w, h) = if cw * dh <= ch * dw {
        (cw, (dh * cw / dw).max(1))
    } else {
        ((dw * ch / dh).max(1), ch)
    };
    let narrow = |v: i64| i32::try_from(v).unwrap_or(i32::MAX);
    Area {
        x: narrow((cw - w) / 2),
        y: narrow((ch - h) / 2),
        w: narrow(w),
        h: narrow(h),
    }
}

/// The desktop pixel under the client point `at`, clamped to the desktop (a drag may leave the window).
#[must_use]
pub fn to_desktop(area: Area, desk: (i32, i32), at: (i32, i32)) -> (u16, u16) {
    let axis = |v: i32, from: i32, size: i32, desk: i32| {
        if size <= 0 || desk <= 0 {
            return 0;
        }
        let p = (i64::from(v) - i64::from(from)) * i64::from(desk) / i64::from(size);
        u16::try_from(p.clamp(0, i64::from(desk) - 1)).unwrap_or(u16::MAX)
    };
    (
        axis(at.0, area.x, area.w, desk.0),
        axis(at.1, area.y, area.h, desk.1),
    )
}

/// The parts of the client area the picture does not cover.
#[must_use]
pub fn bars(client: (i32, i32), area: Area) -> Vec<Area> {
    let (cw, ch) = client;
    [
        Area {
            x: 0,
            y: 0,
            w: cw,
            h: area.y,
        },
        Area {
            x: 0,
            y: area.y + area.h,
            w: cw,
            h: ch - area.y - area.h,
        },
        Area {
            x: 0,
            y: area.y,
            w: area.x,
            h: area.h,
        },
        Area {
            x: area.x + area.w,
            y: area.y,
            w: cw - area.x - area.w,
            h: area.h,
        },
    ]
    .into_iter()
    .filter(|a| a.w > 0 && a.h > 0)
    .collect()
}

/// The signed x and y packed in a mouse message's `lParam` (negative while a drag is left of or above the window).
#[must_use]
pub fn point_of(lparam: isize) -> (i32, i32) {
    let b = lparam.to_le_bytes();
    (
        i32::from(i16::from_le_bytes([b[0], b[1]])),
        i32::from(i16::from_le_bytes([b[2], b[3]])),
    )
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)] // test shorthand
mod tests {
    use super::*;

    fn area(x: i32, y: i32, w: i32, h: i32) -> Area {
        Area { x, y, w, h }
    }

    #[test]
    fn the_picture_keeps_its_aspect_and_is_centred() {
        assert_eq!(fit((800, 600), (800, 600)), area(0, 0, 800, 600));
        // Wider than the desktop: bars left and right.
        assert_eq!(fit((1000, 600), (800, 600)), area(100, 0, 800, 600));
        // Taller: bars above and below.
        assert_eq!(fit((400, 500), (800, 600)), area(0, 100, 400, 300));
        assert_eq!(fit((0, 500), (800, 600)), Area::default());
        assert_eq!(fit((800, 600), (0, 0)), Area::default());
    }

    #[test]
    fn the_mouse_maps_back_and_is_clamped() {
        let a = fit((400, 500), (800, 600));
        let desk = (800, 600);
        assert_eq!(to_desktop(a, desk, (0, 100)), (0, 0));
        assert_eq!(to_desktop(a, desk, (200, 250)), (400, 300));
        assert_eq!(to_desktop(a, desk, (399, 399)), (798, 598));
        assert_eq!(to_desktop(a, desk, (-50, 0)), (0, 0));
        assert_eq!(to_desktop(a, desk, (4000, 4000)), (799, 599));
        assert_eq!(to_desktop(Area::default(), desk, (5, 5)), (0, 0));
    }

    #[test]
    fn the_mouse_maps_after_the_window_and_the_desktop_change_size() {
        // The window grew; until the server answers, the old desktop is scaled into it.
        let client = (1001, 601);
        let old = (800, 600);
        let a = fit(client, old);
        assert_eq!(a, area(100, 0, 801, 601));
        assert_eq!(to_desktop(a, old, (100, 0)), (0, 0));
        assert_eq!(to_desktop(a, old, (900, 600)), (799, 599));
        // The desktop followed (the width rounded down to even): pixel for pixel, clamped on the spare column.
        let new = (1000, 601);
        let a = fit(client, new);
        assert_eq!(a, area(0, 0, 1000, 601));
        for at in [(0, 0), (517, 333), (999, 600)] {
            let want = (u16::try_from(at.0).unwrap(), u16::try_from(at.1).unwrap());
            assert_eq!(to_desktop(a, new, at), want);
        }
        assert_eq!(to_desktop(a, new, (1000, 600)), (999, 600));
    }

    #[test]
    fn bars_cover_what_the_picture_does_not() {
        assert!(bars((800, 600), area(0, 0, 800, 600)).is_empty());
        for client in [(1000, 600), (400, 500), (777, 333)] {
            let a = fit(client, (800, 600));
            let rest: i32 = bars(client, a).iter().map(|b| b.w * b.h).sum();
            assert_eq!(rest + a.w * a.h, client.0 * client.1, "{client:?}");
        }
    }

    #[test]
    fn mouse_lparam_is_two_signed_halves() {
        assert_eq!(point_of(0x0014_000A), (10, 20));
        assert_eq!(point_of(0xFFFF_FFFE_isize), (-2, -1));
    }
}
