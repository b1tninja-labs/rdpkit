# Roadmap row ids and retiring a stale issue

Measured 2026-12-02 against `projecthub` `main` (`db/parser.py::derived_id`, `github/sync.py`).

## How an id is made

`roadmap.<first six words, at most 40 characters>-<sha1 of the first 80 normalised characters, 6 hex>`. Words and the
hash use the Obligation cell lower-cased with every run of non-alphanumerics read as one space. Two rows that agree on
those 80 characters get `-2`, `-3` in file order.

An edit to the first 80 characters renames the row. An edit after them does not. The slug part is only for reading; the
hash decides.

## What went wrong

Rows were reworded as work landed: an open row was rewritten to describe what was built, and its remainder became a new
open row. Four rows were renamed that way in one day, and each time `sync --check` reported the old issue as "no longer
a row" and the new row as open with no issue.

## Retiring an issue whose row was renamed on purpose

`sync` reads issues with `--state all`, so closing the issue does not clear the drift: a closed issue whose marker names
a row that no longer exists is still reported. The marker is the hidden line `<!-- roadmap:<id> -->` in the issue body.
To retire it, close the issue with a comment naming its replacement, then change that line to
`<!-- roadmap-retired:<id> -->`. `sync` no longer matches it, and the history stays readable.
