# The matrix check: `tests/roadmap_rows.rs`

Measured 2026-12-02. The test reads `ROADMAP.md` (`include_str!`) and needs no dependency; it calls the crate's own
`security::sha1` for the row ids.

## Rules enforced

For every row of the `Status | Obligation | Anchor | Test` table:

1. Status is `[ok]` or `[open]`.
2. The Test cell names tests as `module::test_name`, separated by `;`. `review, no test` is accepted only for a row
   listed in `REVIEW_ONLY` (none today).
3. `tests/<module>.rs` exists and holds `fn test_name(` carrying `#[test]`. Only `tests/` is scanned; no row names a
   `src` unit test today.
4. An `[ok]` row's tests are not `#[ignore]`d.
5. An `[open]` row's first test is `#[ignore]`d with a reason beginning `not implemented`.
6. Every `#[ignore]`d test under `tests/` is the first test of some `[open]` row (no orphan stubs).
7. No test is named by two rows (list it in `SHARED_TESTS` to allow it).
8. Row ids are unique under the `projecthub` rule (`roadmap-ids.md`: first six words cut at 40 characters, plus six
   hex digits of the SHA-1 of the first 80 normalised characters; the collision suffix `-2` is not applied, a
   collision is the failure). The id of the Connection Request row was cross-checked against Python's `hashlib`.
9. Every backticked `src/`, `docs/` or `tests/` path in an Anchor cell exists.

Known mismatches sit in one table, `KNOWN`, in the test file. A mismatch not in it fails the test, and an entry that no
longer matches anything fails it too. Subjects use the row id, not a line number, so inserting a row does not
invalidate them. Mutations tried and caught: a renamed test, a removed `#[ignore]` on an open row, a missing anchor
path.

## Known mismatches (parent to fix)

| Row | Problem |
|---|---|
| Typed capability sets beyond the first five; Capability set list framing, opaque unknown sets | Both name `caps::capability_sets_round_trip`. Give the second row its own test, or add the test to `SHARED_TESTS` and say so in both rows. |
| USB IO control codes and URB function numbers | The stub `usb::driver_kit_defined_values` is ignored with `unbuilt remainder: ...`, not `not implemented...`. |
| A byte stream reaches an active session over a Hyper-V socket | The stub `transport::stream_reaches_active_session_over_hv_socket` is ignored with `transport outside the codec core; ...`, not `not implemented...`. A deliberate non-goal of the core; reword the reason or relax rule 5 for it. |

Everything else passed: all 49 rows parse, every named test exists with `#[test]`, every anchor path exists, and no
ids collide.
