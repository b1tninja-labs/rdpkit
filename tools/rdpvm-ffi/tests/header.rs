//! `include/rdpvm.h` is written by hand. This reads it and holds it against the library: the layout each structure
//! has under the x64 C rules, every `#define`, and every prototype.

#![cfg(windows)]
#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void};
use std::mem::offset_of;

use rdpvm_ffi::ffi::*;

const HEADER: &str = include_str!("../include/rdpvm.h");

/// The header without comments, preprocessor lines and line breaks, and with single spaces.
fn code() -> String {
    let mut text = HEADER.to_string();
    while let Some(start) = text.find("/*") {
        let end = start + text[start..].find("*/").unwrap() + 2;
        text.replace_range(start..end, " ");
    }
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The members of `typedef struct name { ... } name;` as (member, offset), and the size.
fn layout(name: &str) -> (Vec<(String, usize)>, usize) {
    let code = code();
    let open = format!("typedef struct {name} {{");
    let start = code.find(&open).unwrap() + open.len();
    let body = &code[start..start + code[start..].find(&format!("}} {name};")).unwrap()];
    let (mut at, mut largest, mut members) = (0_usize, 1, Vec::new());
    for field in body.split(';').map(str::trim).filter(|f| !f.is_empty()) {
        let (kind, member) = field.rsplit_once(' ').unwrap();
        let (size, align, member) = if let Some(member) = member.strip_prefix('*') {
            (8, 8, member)
        } else {
            let size = match kind {
                "uint8_t" => 1,
                "uint16_t" => 2,
                "uint32_t" | "int32_t" => 4,
                "uint64_t" => 8,
                "rdpvm_rect" => layout("rdpvm_rect").1,
                other => panic!("unknown type {other}"),
            };
            (size, if kind == "rdpvm_rect" { 4 } else { size }, member)
        };
        at = at.next_multiple_of(align);
        members.push((member.to_string(), at));
        at += size;
        largest = largest.max(align);
    }
    (members, at.next_multiple_of(largest))
}

macro_rules! same_layout {
    ($c:literal, $rust:ty, $($member:ident),+) => {{
        let ours = vec![$((stringify!($member).to_string(), offset_of!($rust, $member))),+];
        assert_eq!(layout($c), (ours, size_of::<$rust>()), "{}", $c);
        let line = format!("RDPVM_STATIC_SIZE({}, {});", $c, size_of::<$rust>());
        assert!(HEADER.contains(&line), "the header does not assert {line}");
    }};
}

#[test]
fn the_structures_have_the_libraries_layout() {
    same_layout!(
        "rdpvm_options",
        RdpvmOptions,
        struct_size,
        port,
        width,
        height,
        reserved,
        flags,
        timeout_ms,
        read_wait_ms,
        host,
        vm_id,
        pin_sha256,
        spn_host
    );
    same_layout!("rdpvm_rect", RdpvmRect, x, y, width, height);
    same_layout!(
        "rdpvm_update",
        RdpvmUpdate,
        flags,
        drawing,
        width,
        height,
        stride,
        dirty
    );
    same_layout!(
        "rdpvm_audio",
        RdpvmAudio,
        flags,
        length,
        sample_rate,
        channels,
        bits_per_sample,
        format_tag,
        block_align,
        queued,
        dropped
    );
}

#[test]
fn every_define_is_the_libraries_value() {
    let found: BTreeMap<String, u32> = HEADER
        .lines()
        .filter_map(|line| {
            let mut words = line.strip_prefix("#define RDPVM_")?.split_whitespace();
            let name = words.next()?;
            if name == "H" || name.contains('(') {
                return None;
            }
            let value = words.next().unwrap();
            let value = value.strip_prefix("0x").map_or_else(
                || value.parse().unwrap(),
                |hex| u32::from_str_radix(hex, 16).unwrap(),
            );
            Some((name.to_string(), value))
        })
        .collect();
    let status = |s: Status| u32::try_from(s as i32).unwrap();
    let ours: BTreeMap<String, u32> = [
        ("ABI_VERSION", RDPVM_ABI_VERSION),
        ("OK", status(Status::Ok)),
        ("E_ARGUMENT", status(Status::Argument)),
        ("E_HANDLE", status(Status::Handle)),
        ("E_STATE", status(Status::State)),
        ("E_CANCELLED", status(Status::Cancelled)),
        ("E_FAILED", status(Status::Failed)),
        ("E_SIZE", status(Status::Size)),
        ("E_PANIC", status(Status::Panic)),
        ("E_CERTIFICATE", status(Status::Certificate)),
        ("OPTION_ENHANCED", RDPVM_OPTION_ENHANCED),
        ("OPTION_AUDIO", RDPVM_OPTION_AUDIO),
        ("AUDIO_CHANNEL", RDPVM_AUDIO_CHANNEL),
        ("AUDIO_NEGOTIATED", RDPVM_AUDIO_NEGOTIATED),
        ("UPDATE_ENDED", RDPVM_UPDATE_ENDED),
        ("UPDATE_RESIZED", RDPVM_UPDATE_RESIZED),
        ("KEY_RELEASE", RDPVM_KEY_RELEASE),
        ("KEY_EXTENDED", RDPVM_KEY_EXTENDED),
        ("KEY_EXTENDED1", RDPVM_KEY_EXTENDED1),
        ("BUTTON_LEFT", RDPVM_BUTTON_LEFT),
        ("BUTTON_RIGHT", RDPVM_BUTTON_RIGHT),
        ("BUTTON_MIDDLE", RDPVM_BUTTON_MIDDLE),
        ("BUTTON_X1", RDPVM_BUTTON_X1),
        ("BUTTON_X2", RDPVM_BUTTON_X2),
        ("STAGE_TCP_CONNECTED", stage::TCP_CONNECTED),
        ("STAGE_PRECONNECTION_SENT", stage::PRECONNECTION_SENT),
        ("STAGE_CERTIFICATE", stage::CERTIFICATE),
        ("STAGE_TLS_ESTABLISHED", stage::TLS_ESTABLISHED),
        ("STAGE_CREDSSP", stage::CREDSSP),
        ("STAGE_CREDSSP_COMPLETE", stage::CREDSSP_COMPLETE),
        ("STAGE_CONNECTION_CONFIRMED", stage::CONNECTION_CONFIRMED),
        ("STAGE_BASIC_SETTINGS", stage::BASIC_SETTINGS),
        ("STAGE_USER_ATTACHED", stage::USER_ATTACHED),
        ("STAGE_CHANNELS_JOINED", stage::CHANNELS_JOINED),
        ("STAGE_LICENSING", stage::LICENSING),
        ("STAGE_LICENSING_COMPLETE", stage::LICENSING_COMPLETE),
        ("STAGE_DEMAND_ACTIVE", stage::DEMAND_ACTIVE),
        ("STAGE_ACTIVE", stage::ACTIVE),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value))
    .collect();
    assert_eq!(found, ours);
}

/// Each row coerces the exported function to a type, so the Rust side cannot drift from the row, and gives the
/// prototype that type is in C, which the header must hold.
#[test]
fn every_prototype_matches_an_export_and_none_is_missing() {
    macro_rules! exports {
        ($($function:ident: $type:ty => $prototype:literal;)+) => {{
            $(let _: $type = $function;)+
            [$($prototype),+]
        }};
    }
    type Options = *const RdpvmOptions;
    type User = *mut c_void;
    let prototypes = exports! {
        rdpvm_abi_version: extern "C" fn() -> u32
            => "uint32_t rdpvm_abi_version(void)";
        rdpvm_new: extern "C" fn() -> u64
            => "rdpvm_handle rdpvm_new(void)";
        rdpvm_free: extern "C" fn(u64) -> Status
            => "int32_t rdpvm_free(rdpvm_handle handle)";
        rdpvm_probe_certificate:
            unsafe extern "C" fn(u64, Options, StageFn, User, *mut c_char, usize) -> Status
            => "int32_t rdpvm_probe_certificate(rdpvm_handle handle, const rdpvm_options *options, \
                rdpvm_stage_fn callback, void *user, char *fingerprint, size_t capacity)";
        rdpvm_connect: unsafe extern "C" fn(u64, Options, StageFn, User) -> Status
            => "int32_t rdpvm_connect(rdpvm_handle handle, const rdpvm_options *options, \
                rdpvm_stage_fn callback, void *user)";
        rdpvm_poll: unsafe extern "C" fn(u64, *mut RdpvmUpdate) -> Status
            => "int32_t rdpvm_poll(rdpvm_handle handle, rdpvm_update *update)";
        rdpvm_copy_frame:
            unsafe extern "C" fn(u64, u32, u32, *const RdpvmRect, *mut u8, usize, u32) -> Status
            => "int32_t rdpvm_copy_frame(rdpvm_handle handle, uint32_t width, uint32_t height, \
                const rdpvm_rect *rect, uint8_t *destination, size_t length, uint32_t stride)";
        rdpvm_copy_audio: unsafe extern "C" fn(u64, *mut u8, usize, *mut RdpvmAudio) -> Status
            => "int32_t rdpvm_copy_audio(rdpvm_handle handle, uint8_t *destination, size_t capacity, \
                rdpvm_audio *audio)";
        rdpvm_send_scancode: extern "C" fn(u64, u8, u32) -> Status
            => "int32_t rdpvm_send_scancode(rdpvm_handle handle, uint8_t scancode, uint32_t flags)";
        rdpvm_send_unicode: extern "C" fn(u64, u16, u32) -> Status
            => "int32_t rdpvm_send_unicode(rdpvm_handle handle, uint16_t code_unit, uint32_t flags)";
        rdpvm_send_mouse_move: extern "C" fn(u64, u16, u16) -> Status
            => "int32_t rdpvm_send_mouse_move(rdpvm_handle handle, uint16_t x, uint16_t y)";
        rdpvm_send_mouse_button: extern "C" fn(u64, u32, u32, u16, u16) -> Status
            => "int32_t rdpvm_send_mouse_button(rdpvm_handle handle, uint32_t button, uint32_t down, \
                uint16_t x, uint16_t y)";
        rdpvm_send_mouse_wheel: extern "C" fn(u64, i32, u32, u16, u16) -> Status
            => "int32_t rdpvm_send_mouse_wheel(rdpvm_handle handle, int32_t delta, uint32_t horizontal, \
                uint16_t x, uint16_t y)";
        rdpvm_interrupt: extern "C" fn(u64) -> Status
            => "int32_t rdpvm_interrupt(rdpvm_handle handle)";
        rdpvm_disconnect: extern "C" fn(u64) -> Status
            => "int32_t rdpvm_disconnect(rdpvm_handle handle)";
        rdpvm_last_error: unsafe extern "C" fn(*mut c_char, usize) -> usize
            => "size_t rdpvm_last_error(char *buffer, size_t capacity)";
    };
    let code = code();
    let declared: Vec<&str> = code
        .split(';')
        .map(|d| d.trim().trim_start_matches("extern \"C\" { "))
        .filter(|d| d.contains(" rdpvm_") && d.ends_with(')') && !d.starts_with("typedef"))
        .collect();
    assert_eq!(declared, prototypes);
    assert!(code.contains("typedef uint64_t rdpvm_handle;"));
    assert!(
        code.contains(
            "typedef void (*rdpvm_stage_fn)(void *user, uint32_t stage, const char *text);"
        )
    );
}
