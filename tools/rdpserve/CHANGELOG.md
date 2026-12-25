# Changelog

## Unreleased

- `--disp`: the Display Control server end on `drdynvc`. It sends its capabilities, checks each monitor layout
  (`check_layout`, `check_geometry`) and resizes the desktop with a Deactivate All and a Demand Active carrying the new
  Bitmap size. Bitmap Updates only: with the graphics pipeline in use the layout is counted and not applied.

- Builds against a `tlskit-pki` with more private key types: a P-521 or RSA-PSS key is refused with a message.

## 0.1.0

First release to crates.io. A lab tool built on `rdpkit` 0.1.0 and `tlskit` 0.1.0, with no third-party dependency. See the
README for what was verified against a Windows Server 2025 and what was not.
