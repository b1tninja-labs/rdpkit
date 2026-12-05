# Mutation audit of the connection, security and authentication modules, 2026-12-04

Question: which tests of `x224`, `mcs`, `gcc`, `share`, `info`, `caps`, `redirect`, `security`, `session`,
`server_session`, `channel`, `credssp`, `credssp_server`, `spnego`, `kerberos`, `rdstls`, `rdsaad`,
`licensing_server` and `x509` cannot fail? A test that passes with the code it covers broken is not a test
(`AGENTS.md`, rules). No `src/` behaviour was changed, no bug was found, and no `#[ignore]` stub or ROADMAP row was
added.

## Method

One small textual change at a time to one line of `src/<module>.rs`, then only the test targets that exercise that
module (`cargo test --no-run`, then `cargo test`, stopping at the first failing target). The driver is a Python
script kept outside the repository (scratch directory, `audit_conn_*` prefix). Each worker had its own byte-exact
copy of the tree (no `.git`) and its own target directory, so the repository was never written while mutants ran;
after every mutant the file was written back from the original bytes and its SHA-256 compared with the original
(an assertion in the driver), and at the end `git diff --stat -- src` was empty. Proofs that a new test kills a
mutant were run once by re-applying the mutant to the real tree with the same restore-and-hash step.

Sites were sampled at random (fixed seed) from the code part of each file (everything before `#[cfg(test)]`; comment,
attribute, `use`, `assert` lines and tables of four or more hex literals excluded), one mutation per line, with a
quota per module (20 to 50, more for the large files). The mutation catalogue:

| Kind | Change |
|---|---|
| comparison | `==` and `!=` swapped; `<`, `<=`, `>`, `>=` made strict or inclusive |
| logic | `&&` and `\|\|` swapped; `if cond {` made `if !(cond) {` (56 sites) |
| arithmetic | `+` and `-` swapped; `<<` and `>>` swapped; `&`, `\|`, `^` replaced; `wrapping_add` made `wrapping_sub`; `min` and `max` swapped |
| constants | a decimal literal plus one (or minus one at 256 and up); the low bit of a hex literal flipped; `true` and `false` swapped |
| statements | a one-line statement deleted (150 sites) |

Test targets per module (the "targeted set"): the module's own file plus the second-reader and session files that
drive it, for example `session` was run against `session_flow`, `session_lifecycle`, `session_auth`,
`session_channels`, `session_server_pdus` and `transport`, `server_session` against `server_session`,
`server_session_transport`, `session_server_pdus` and `second_reader_11`, and `credssp`, `security` also against
the library's own unit tests. The robustness sweeps were not in the sets. The full suite was never run per mutant.

## Counts

| | Mutants |
|---|---|
| generated and applied | 530 |
| did not compile (for example an enum discriminant made a duplicate), discarded | 50 |
| compiled and ran | 480 |
| killed by the existing tests of the targeted set | 425 (three of them by a 420 second time-out, a loop) |
| survived the targeted set | 55 |
| of those: equivalent, explained below | 12 |
| of those: also killed by an existing test outside the targeted set (second pass, below) | 7 |
| of those: killed by a new test, each proved by re-applying the mutant | 42, by 37 new tests (some tests kill several mutants) |

Killed plus survived: 425 + 55 = 480. The 55 are 12 equivalent, 1 left to an existing test of another file (253, no
new test) and 42 with a new test; 6 of those 42 are also killed by an existing test of another file (second pass,
below), so 36 survivors were missing a test everywhere that was looked. Per module (killed, survived, discarded): `x224` 19, 1, 0; `mcs` 10, 4, 6; `gcc`
27, 1, 2; `share` 23, 1, 1; `info` 24, 0, 6; `caps` 24, 1, 5; `redirect` 20, 2, 3; `security` 36, 0, 4; `session`
34, 11, 5; `server_session` 29, 4, 7; `channel` 14, 1, 0; `credssp` 32, 3, 5; `credssp_server` 20, 4, 1; `spnego`
14, 6, 0; `kerberos` 34, 4, 2; `rdstls` 14, 1, 0; `rdsaad` 17, 2, 1; `licensing_server` 15, 3, 2; `x509` 19, 6, 0.

Second pass: the targeted sets were chosen from what each module's tests name, so a mutant that survives them may
be caught by a file that reaches the module another way. A pass over every test target that names the module was
started for the survivors and stopped after 10 mutants because it was too slow on the shared machine. Results: the
`set_multitransport_request` deletion (253) is killed by `gcc_blocks`; the `send_static_channel` joined check (247)
by `session_skip_channel_join_negotiation_matrix`; the two `redirect` ones (161, 179) by `second_reader_7`; the `mcs`
ones 24, 29 and 39 by wider targets (39 by a robustness sweep); two more (28 and 49) ended by time-out under load
and are not counted; 239 survived the wider set too (equivalent). The new tests for those survivors stay (they are
cheap and name the mutation); they are not claims that nothing else catches them. The survivors that were not
re-run against the wider sets are those for which "needed a new test" means only that the targeted set had none.

## Tests added (37)

All carry, in their doc comment, the mutation they were written for. `tests/audit_conn.rs` (18 tests): MCS BER
(trailing integer in `DomainParameters`, element after `userData`, length octet 0xFF versus a wide length, a long-form
length ending exactly at the buffer), the empty monitor list, `encode_unicode_string`, the message-channel security
flag constants, the client's default Control and Window Activation capability sets (pinned from MS-RDPBCGR 2.2.7.2.2
and 2.2.7.2.3; `session_flow` compared the Confirm Active with the same function), the reassembler limit, Kerberos
`KerberosString` and PBKDF2 limits, `HostAddress` and `TransitedEncoding` trailing fields, the CredSSP DER INTEGER
length, RDS AAD (a bad result fails the client, white space in a skipped array), and SPNEGO (a second element in each
wrapper, `MechTypeList` limit). In the module files: `tests/session_auth.rs` (target certificate size limits),
`tests/session_lifecycle.rs` (fast-path octets counted in a continuous measurement, the clock starting at zero, a known
static channel before the joins), `tests/session_flow.rs` (an unencrypted fast-path update at level 2),
`tests/server_session.rs` (salted MACs only when both General sets ask, the domain-parameter merge boundaries, a message
channel PDU without the auto-detect flag), `tests/credssp.rs` (a missing NetBIOS name hidden by other pairs),
`tests/credssp_server.rs` (replay cache capacity, the challenge `TargetName`, a session key without key exchange),
`tests/licensing_server.rs` (the default grace period), `tests/x509.rs` (six tests over a real root whose DER is
edited element by element: the dotted OID printer, the `id-at` labels, `UniversalString`, trailing octets after
`BasicConstraints`, name matching between string types, an OID arc starting with 0x80).

The mutation with the most effect on confidence: the client's default capability sets (`default_capabilities`) are
compared in `session_flow` with the function that produced them, so every literal in it survives; the Control and
Window Activation sets are now pinned, the rest of the function (General, Bitmap, Order, Input, ...) is not, and is
covered only by the independent encoders in `tests/second_reader_4.rs` for the sets as types, not for the choices
the client makes. That is the largest remaining gap this audit saw.

### Follow-up, 2026-12-04: the default capability sets are pinned

`tests/audit_caps.rs` (10 tests) writes out every set of `default_capabilities` from the field tables, not from the
code: MS-RDPBCGR 2.2.7.1.1 (General), 2.2.7.1.2 (Bitmap), 2.2.7.1.3 (Order), 2.2.7.1.5 (Pointer), 2.2.7.1.6 (Input),
2.2.7.1.7 (Brush), 2.2.7.1.10 (Virtual Channel), 2.2.7.1.11 (Sound), 2.2.7.2.4 (Share), 2.2.7.2.5 (Font) and MS-RDPEGDI
2.2.1.1 (Color Table Cache), read by reference with `openspecs_read`; Control and Window Activation were already pinned
above. Each value is the MUST or SHOULD of its table (protocol version 0x0200, the Bitmap `MUST` TRUE fields, the Order
flags `NEGOTIATEORDERSUPPORT`, `ZEROBOUNDSDELTASSUPPORT` and `COLORINDEXSUPPORT` with an all-zero `orderSupport`, the
Input flags 0x35 with `INPUT_FLAG_SCANCODES` required, `colorTableCacheSize` 6, `fontSupportFlags` 1), a test names the
set list and its order (13 sets), and one test encodes the whole list and compares it octet by octet with a layout built
by hand from the tables (`numberCapabilities` 13, each `capabilitySetType` and `lengthCapability`).

Choices that are the crate's and not the specification's, pinned as such: the Windows NT platform (1 and 3, the
specification lists them without saying which to send), `preferredBitsPerPixel` 24 (the table says the client SHOULD
send the depth it asked for in the Client Core Data, which the caller sets, so the two can disagree), the pointer cache
sizes 20 and 21, the US keyboard layout 0x0409, type 4 and 12 function keys (the table says they SHOULD match the Client
Core Data, which the caller also sets), and `BRUSH_COLOR_8x8`.

Mutation check: the 46 lines of `default_capabilities` that carry a literal or an operator each got one randomly chosen
one-token change (an integer or hexadecimal literal moved by one, a comparison or arithmetic operator flipped), applied in
a byte-exact copy of the tree outside the repository (hash-checked after every mutant) and run against
`tests/audit_caps.rs` alone: 46 killed, none survived, none failed to compile. Twelve more hand-made mutants (each
`INPUT_FLAG_*` replaced by 0 or by the RDP 5.0 flag, `Some(21)`, `Some(1)` and `None` swapped, an all-ones
`orderSupport` and `imeFileName`, a fourteenth set) were all killed. One more, swapping the order of two
shorthand fields in the `Bitmap { desktop_width, desktop_height }` literal, is not a mutation (field order in a struct
literal does not matter) and survives for that reason; the test `bitmap_set_follows_the_requested_desktop` kills the
real one (`desktop_width: desktop_height`). The gap is closed for the literals; the unpinned part is whether a server
accepts these sets, which no test here can say.

## Equivalent mutants (12)

| Id | Site | Why no test can tell |
|---|---|---|
| 9 | `x224` 302: `with_capacity(TPKT_HEADER_LEN + li + 1)` made `- 1` | a capacity hint |
| 86 | `share` 625: `uncompressed_length: Some(0)` made `Some(1)` | the field is overwritten with the real length right after the encode |
| 130 | `caps` 1447: glyph cache `entries: 0` made 1 | the array is filled by the loop that follows, every element |
| 220 | `session` 3205: dry-run `signature: Some([0; 8])` made `[1; 8]` | the dry-run encode only checks that the PDU fits; its output is dropped |
| 239 | `session` 4347: `licensing_done \|=` deleted in `on_security_pdu` | the flag is read only in `on_verified_security_pdu`, which runs only with a security context; this path runs only without one |
| 249 | `session` 2048: `bw_generation: 0` made 1 | the generation is only compared for change, never for value |
| 271 | `server_session` 3426: history cleared with 1 instead of 0 | the match search reads history only below the block it just wrote, and the hash table is cleared with it |
| 343 | `credssp` 2450: `with_capacity(magic.len() + 32 + ...)` made `- 32` | a capacity hint |
| 366 | `credssp_server` 1497: `mic_exchanged = true` in the Kerberos path | written, never read on that path (the NTLM path reads it) |
| 452 | `rdstls` 436: `self.fail()` deleted before "credential used twice" | unreachable: a client in `AwaitCapabilities` always holds its credential |
| 501 | `licensing_server` 56: `wipe` writing 1 instead of 0 | zeroising memory that is dropped next; unobservable from safe code |
| 503 | `licensing_server` 167: `with_capacity(16 + 48 + 20)` made `17 + ...` | a capacity hint |

## What was not done

* The mutation set is a sample (530 of several thousand mutable lines; for `session` 50 of about 1300 candidate
  lines, for `kerberos` 40 of about 1650). A surviving class not sampled is not excluded.
* Equality-by-capacity and similar equivalence claims rest on reading the code, not on a proof.
* The robustness sweeps and the full suite were not run per mutant; see the second pass above.
* No mutation was applied to `tests/`, to the tools under `tools/` or to modules outside the list.
