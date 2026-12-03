# Robustness sweep

`tests/robustness.rs` feeds every public decoder in the crate the inputs a hostile peer would send. The
failure modes of a `forbid(unsafe_code)` codec are a panic (index, arithmetic overflow, `unwrap`), an
allocation sized by a forged field, and a loop that does not end. The sweep looks for those three.

## What it runs

Per module, one `#[test]` (`sweep_<module>`), over the module's seed vectors:

- every prefix of every seed;
- every single-byte mutation (`00 01 7f 80 fe ff`);
- length-field forgery: every `u16`, `u32` and `u64` position, both byte orders, set to 0, 1, max and
  max-1;
- the seed plus 32 `ff` octets, and the seed doubled;
- 400 pseudo-random buffers (xorshift64*, fixed seed, lengths spread from 0 to 4 KiB with an occasional
  60 KB one), half of them starting with a seed's first octets so the decoder gets past its header checks;
- a discovery pass: sub-slices of every seed and short random buffers are offered to the decoder, and up to
  12 inputs of distinct lengths that decode are added to the seeds. This reaches exact-size PDUs and nested
  structures for which no seed has the right size on its own.

A case fails when it panics, takes one second or longer, or holds more than 64 MiB at once for an input
under 64 KiB. A watchdog thread aborts the process, naming the target and the input, if one case runs
30 s or one allocation asks for 1 GiB or more (an out-of-memory abort would not name the input). Whatever
decodes is re-encoded where an encoder exists; the re-encode must not panic. All findings of a module are
reported in one assertion, with the first input of each kind.

Allocation is measured by `testsupport/alloc_counter`, a per-thread counting `GlobalAlloc`. It is a
separate path dev-dependency because the crate's lint table forbids `unsafe` in every target, tests
included, and a `GlobalAlloc` impl is `unsafe`; the unsafe code lives there and the codec never links it.
`harness_detects_panic_slow_and_allocation` makes the harness fail on purpose: if it stops detecting a
panic, a slow case or a 64 MiB allocation, that test fails. The sweep was also checked once by breaking
`ChannelPduHeader::decode` (an unconditional `buf[8]`), which failed `sweep_channel` with the location and
the input, and then reverting it.

Seeds are copied from each module's own tests (byte arrays and hex strings, harvested mechanically and
embedded in the file) plus a few built by hand or with the encoders (`extra_seeds`). The seed list does not
depend on the other test files at run time.

`sweep_parameter_extremes` takes the parameters a caller picks (`max_message`, `max_output`, counts,
fragment sizes, image dimensions) to 0, 1, 2, 3, 2^16, 2^32, `usize::MAX / 2` and `usize::MAX`.

## Coverage

Decoders per module, as run (cases include derived, discovered and random inputs; one debug run):

| Module | Decoders | Cases |
| --- | --- | --- |
| x224 | `decode_tpkt_header`, `ConnectionRequest`, `ConnectionConfirm`, `NegData` | 23,783 |
| mcs | `ConnectInitial`, `ConnectResponse` | 72,528 |
| gcc | `ConferenceCreateRequest/Response`, `decode_client_blocks`, `decode_server_blocks` | 147,673 |
| caps | `CapabilitySet::decode`, `decode_list` | 81,585 |
| share | `ShareControlHeader`, `ShareDataHeader`, `DemandActive`, `ConfirmActive`, `DataPdu`, `SharePdu` | 299,424 |
| input | `InputPduData`, `FastPathEvent::decode`, `decode_fast_path_events` | 8,006 |
| info | `SecurityHeader` (3 forms), `SecurityExchange`, `InfoPacket`, `ClientInfoPdu` (3), `LicensePdu`, `LicenseDataPdu` (3) | 345,755 |
| fastpath | `pdu_length`, `InputPdu`, `OutputPdu`, `parse_update(s)`, `Reassembler`, `UpdateCode`, `bitmap_rects`, `apply_palette_update` | 37,085 |
| update | all 15 `decode` types, `decode_fastpath*`, `decode_with_limit`, `SurfaceCommand::decode_all` | 1,088,268 |
| redirect | all 11 decoders, certificate container, `decode_unicode_string` | 619,898 |
| channel | `ChannelPduHeader`, `Reassembler` | 15,539 |
| dvc | `DvcPdu` (both senders), `DvcReassembler` | 9,704 |
| clip | `ClipPdu` (both name widths) | 17,666 |
| webauthn | CBOR `Value`, `Request` (+`web_authn_payload`), `Response` | 41,612 |
| usb | 19 targets: every `decode`/`parse`, `TsUrb` (15 kinds + by function), `TsUrbResult` (5 kinds) | 558,015 |
| credssp | `TsRequest`, `TsCredentials`, `TsPasswordCreds`, the three NTLM messages, `parse_av_pairs`, `subject_public_key`, `NtlmSession::unseal_message`, `CredSsp::start/receive` | 791,486 |
| spnego | `decode_negotiation_token`, `decode_initial_context_token` | 62,149 |
| nscodec | `Header::parse`, `decode` (15x10, 32x32, 1x1) | 123,612 |
| rfx | `parse_message(s)`, tile sub-band decode and `inverse_dwt_ll2` on what parses, `rlgr_decode`, `decode_subbands` | 712,358 |
| egfx | `Header`, `Pdu::decode/_all/_segmented/_segmented_with`, `SegmentedData` (+ `into_bytes*`) | 226,067 |
| clearcodec | `decode` at 78x17, 8x9, 4x2 (primed caches), 300x40, 1x1 | 102,024 |
| bulk | `Rdp8Decompressor::decompress/_segment`, `Rdp61Level1Decompressor` (both) | 44,509 |
| display | `parse_bitmap_update`, `Framebuffer::apply_bitmap_update` (5 depths), `apply_palette_update`, `decode_rle_plane` | 149,425 |
| parameter extremes | see above | 278,250 |

About 5.8 million cases in all; the debug run takes about 30 s on eight threads, the release run about 5 s.
The slowest single case was 8.5 ms.

Not swept: `orders` and `session` (other agents are rewriting them; `security` is a placeholder). As a
throwaway probe, not committed, `OrderDecoder` (`decode_order`, both update entry points,
`decode_delta_rects`, the integer readers) and `McsPdu::decode` ran the same way against the code at
`03b0193` with no finding (about 330,000 cases). `Session::feed` was not probed. The encoders are only
exercised through "re-encode what decoded", not swept on their own.

## Findings and fixes

No decoder panicked, overflowed, or allocated more than 64 MiB for an input under 64 KiB, and no case took
a second. Three problems showed up only when a caller-chosen parameter was pushed to its extreme; each is
fixed with a regression test in `tests/robustness.rs`.

1. `display::decode_rle_plane` with `width == 0` and a huge `height` iterated every row (2^64 passes for
   `usize::MAX`) and never returned. Found as the watchdog abort `case still running after 30 s` on the
   empty input. The callers pass `u16`-sized values, so a network peer cannot reach it, but a caller can.
   Fix: return `Ok((vec![], 0))` when the plane is empty. Test:
   `rle_plane_zero_width_with_huge_height_returns`.
2. `channel::Reassembler::push` reserved `Vec::with_capacity(total)` from the announced `length` of a first
   chunk. With a large `max_message` (the sweep used `usize::MAX`) a 12-byte chunk reserved 4 GiB; the
   doc comment says the bound is what prevents this, but any bound a real client sets is far above the
   size of a chunk. Fix: reserve at most 64 KiB up front and let the buffer grow with the data received.
   Test: `channel_reassembler_does_not_reserve_the_announced_length`.
3. `dvc::DvcReassembler::push`, the same, for a Data First PDU. Test:
   `dvc_reassembler_does_not_reserve_the_announced_length`.

Both reservations were already bounded by `max_message`, so this hardens a bound that was set too high,
not a missing check. Behaviour is otherwise unchanged.

## Notes for the owners of the excluded files

- `session.rs`, `orders.rs`, `security.rs`: no finding. The sweep does not cover them (see above). When
  they land, add a target list to `tests/robustness.rs` (`targets_<module>` and a `module_test!` line;
  seeds come from `seeds()`/`extra_seeds()`), and run the parameter-extreme targets against any new
  `max_*`, count or size argument.
- `display::Framebuffer::new(width, height, bpp)` allocates `width * height * bytes_per_pixel` for
  `u16` dimensions, up to about 17 GB at 32 bpp (read from the code, not run). The caller supplies the
  dimensions from the negotiated desktop size, so this is the caller's bound, but a doc line saying so would
  help.
- `clearcodec` and `nscodec` take `width` and `height` as `u16`; the sweep ran them at 65535x65535 on small
  streams with no large allocation or slow case (ClearCodec has a `max_pixels` field). A stream that
  genuinely matches such a size was not built, so the output allocation for a valid huge image is untested.

## Release mode

`cargo test --release --test robustness` passes the same 29 tests. Release disables overflow checks, so it
cannot find arithmetic overflow; the debug run is the authoritative one. Everything else (index panics,
allocation, time) is the same. One difference in the harness itself: the self-test's 80 MiB allocation was
optimised away in release until it was routed through `black_box`.

## Limits

- Seeds are the specification dumps and round-trip vectors the tests already use: a decoder's deep states
  (for example RemoteFX with real entropy-coded tiles, ClearCodec composite streams, compressed RDP 8.0
  segments with long matches) are reached by mutation of those few vectors, not by coverage guidance.
- Mutation is byte-level. Field-aware mutation (for example every field of a PDU to every boundary value of
  its own width) would go deeper; length-field forgery at every 2, 4 and 8 octet window approximates it.
- Time is measured, not bounded: a case that never returns is caught by the 30 s watchdog, not by a
  per-operation guard.
