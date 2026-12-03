//! The obligation matrix in `ROADMAP.md` is checked against the test suite.
//!
//! Every row of the `Status | Obligation | Anchor | Test` table must have a status of `[ok]` or `[open]`, and
//! name tests as `module::test_name`, where `tests/<module>.rs` holds a `#[test] fn test_name`. An `[ok]` row's
//! tests are live; an `[open]` row's first test is an `#[ignore = "not implemented..."]` stub. Row ids derived by
//! `projecthub` (see `docs/notes/roadmap-ids.md`) are unique, a test is named by one row, and every path an
//! Anchor cell names exists.
//!
//! Known mismatches are listed in [`KNOWN`], one entry each. A new mismatch fails the test, and so does an entry
//! that no longer matches anything, so the table cannot go stale. Rows named here are the parent's to fix;
//! `docs/notes/roadmap-rows.md` explains each.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rdpkit::security::sha1;

const ROADMAP: &str = include_str!("../ROADMAP.md");

/// Rows whose Test cell may say `review, no test` instead of naming a test. None today.
const REVIEW_ONLY: &[&str] = &[];

/// Tests that more than one row may name, because the rows describe the same behaviour from two sides.
const SHARED_TESTS: &[&str] = &[];

/// Known mismatches, each `"<kind>: <subject>"`. Known mismatch, parent to fix.
const KNOWN: &[&str] = &[
    // Known mismatch, parent to fix: two rows (typed capability sets beyond the first five; capability set list
    // framing) name the same test.
    "shared test: caps::capability_sets_round_trip named by typed-capability-sets-beyond-the-first-0cefab and capability-set-list-framing-opaque-unkno-0eecd8",
    // Known mismatch, parent to fix: the stub's reason does not begin `not implemented`.
    "ignore reason: row usb-io-control-codes-and-urb-ee2efc: usb::driver_kit_defined_values does not begin `not implemented`",
    // Known mismatch, parent to fix: the stub's reason reads `transport outside the codec core...`.
    "ignore reason: row a-byte-stream-reaches-an-active-291fa0: transport::stream_reaches_active_session_over_hv_socket does not begin `not implemented`",
];

struct Row {
    status: String,
    obligation: String,
    anchor: String,
    tests: Vec<String>,
    test_cell: String,
}

fn cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    inner.split('|').map(|c| c.trim().to_owned()).collect()
}

fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    let mut in_table = false;
    for (i, line) in ROADMAP.lines().enumerate() {
        if line.starts_with("| Status | Obligation | Anchor | Test |") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !line.starts_with('|') {
            in_table = false;
            continue;
        }
        if line.starts_with("|---") {
            continue;
        }
        let c = cells(line);
        assert_eq!(
            c.len(),
            4,
            "ROADMAP.md line {}: a row has four cells",
            i + 1
        );
        let tests = c[3]
            .split(';')
            .map(|t| t.trim().trim_matches('`').trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();
        out.push(Row {
            status: c[0].clone(),
            obligation: c[1].clone(),
            anchor: c[2].clone(),
            tests,
            test_cell: c[3].clone(),
        });
    }
    out
}

/// The `projecthub` id of a row, without the scope and without the `-2` collision suffix: six words of at most 40
/// characters, then six hex digits of the SHA-1 of the first 80 normalised characters.
fn derived_id(obligation: &str) -> String {
    let lower = obligation.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .collect();
    let mut slug = words.iter().take(6).copied().collect::<Vec<_>>().join("-");
    slug.truncate(40);
    let slug = slug.trim_matches('-');
    let joined = words.join(" ");
    let head = &joined.as_bytes()[..joined.len().min(80)];
    let digest = sha1(head);
    let hex = format!("{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2]);
    format!("{slug}-{hex}")
}

struct TestFn {
    ignored: bool,
    ignore_reason: String,
    has_test_attr: bool,
}

/// Find `fn <name>(` at the start of a line (after `pub`) in a test file and read the attributes above it.
fn find_fn(source: &str, name: &str) -> Option<TestFn> {
    let lines: Vec<&str> = source.lines().collect();
    let needle = format!("fn {name}(");
    let at = lines.iter().position(|l| {
        let t = l.trim_start();
        let t = t.strip_prefix("pub ").unwrap_or(t);
        t.starts_with(&needle)
    })?;
    let mut f = TestFn {
        ignored: false,
        ignore_reason: String::new(),
        has_test_attr: false,
    };
    let mut j = at;
    while j > 0 {
        j -= 1;
        let t = lines[j].trim();
        if t == "#[test]" {
            f.has_test_attr = true;
        } else if let Some(rest) = t.strip_prefix("#[ignore") {
            f.ignored = true;
            f.ignore_reason = rest
                .trim_start_matches([' ', '='])
                .trim_start_matches('"')
                .to_owned();
        } else if !(t.starts_with("#[") || t.starts_with("///")) {
            break;
        }
    }
    Some(f)
}

fn read_test_file(
    root: &Path,
    module: &str,
    cache: &mut BTreeMap<String, Option<String>>,
) -> Option<String> {
    cache
        .entry(module.to_owned())
        .or_insert_with(|| {
            std::fs::read_to_string(root.join("tests").join(format!("{module}.rs"))).ok()
        })
        .clone()
}

/// Paths an Anchor cell names between backticks: `src/..`, `docs/..`, `tests/..`.
fn anchor_paths(anchor: &str) -> Vec<String> {
    anchor
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|s| ["src/", "docs/", "tests/"].iter().any(|p| s.starts_with(p)))
        .map(str::to_owned)
        .collect()
}

/// Every ignored test under tests/ must be the first test of some open row.
fn orphan_stubs(root: &Path, all: &[Row], out: &mut Vec<String>) {
    let open_first: BTreeSet<String> = all
        .iter()
        .filter(|r| r.status == "[open]")
        .filter_map(|r| r.tests.first().cloned())
        .collect();
    let dir = root.join("tests");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("tests directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .collect();
    files.sort();
    for path in files {
        let module = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if !l.trim_start().starts_with("#[ignore") {
                continue;
            }
            let name = lines[i + 1..]
                .iter()
                .find_map(|l| l.trim_start().strip_prefix("fn "))
                .and_then(|r| r.split('(').next())
                .unwrap_or("?");
            let full = format!("{module}::{name}");
            if !open_first.contains(&full) {
                out.push(format!(
                    "orphan stub: {full} is #[ignore]d but no open row names it first"
                ));
            }
        }
    }
}

fn problems() -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut cache = BTreeMap::new();
    let mut out = Vec::new();
    let all = rows();
    assert!(all.len() > 20, "the matrix was not found in ROADMAP.md");

    let mut ids: BTreeMap<String, String> = BTreeMap::new();
    let mut named: BTreeMap<String, String> = BTreeMap::new();

    for row in &all {
        let id = derived_id(&row.obligation);
        let who = format!("row {id}");
        if row.status != "[ok]" && row.status != "[open]" {
            out.push(format!("status: {who} has status {:?}", row.status));
        }
        if let Some(first) = ids.insert(id.clone(), id.clone()) {
            out.push(format!("duplicate id: {who} repeats {first}"));
        }
        for p in anchor_paths(&row.anchor) {
            if !root.join(&p).exists() {
                out.push(format!("anchor path: {who} names missing {p}"));
            }
        }

        let review = row
            .test_cell
            .trim_matches('`')
            .starts_with("review, no test");
        if review {
            if !REVIEW_ONLY.iter().any(|w| row.obligation.starts_with(w)) {
                out.push(format!(
                    "review row: {who} says `review, no test` but is not allowed"
                ));
            }
            continue;
        }
        if row.tests.is_empty() {
            out.push(format!("no test: {who} names no test"));
        }
        for (n, t) in row.tests.iter().enumerate() {
            let Some((module, name)) = t.split_once("::") else {
                out.push(format!(
                    "test form: {who} names {t:?}, not module::test_name"
                ));
                continue;
            };
            if module.is_empty() || name.contains("::") || name.is_empty() {
                out.push(format!(
                    "test form: {who} names {t:?}, not module::test_name"
                ));
                continue;
            }
            if let Some(first) = named.insert(t.clone(), id.clone()) {
                if !SHARED_TESTS.contains(&t.as_str()) {
                    out.push(format!("shared test: {t} named by {first} and {id}"));
                }
            }
            let Some(source) = read_test_file(root, module, &mut cache) else {
                out.push(format!("missing file: {who}: {t} has no tests/{module}.rs"));
                continue;
            };
            let Some(f) = find_fn(&source, name) else {
                out.push(format!("missing test: {who}: {t} has no fn {name}"));
                continue;
            };
            if !f.has_test_attr && !f.ignored {
                out.push(format!("not a test: {who}: {t} has no #[test]"));
            }
            if row.status == "[ok]" && f.ignored {
                out.push(format!("ok but ignored: {who}: {t}"));
            }
            if row.status == "[open]" && n == 0 {
                if !f.ignored {
                    out.push(format!("open but live: {who}: {t} is not #[ignore]d"));
                } else if !f.ignore_reason.starts_with("not implemented") {
                    out.push(format!(
                        "ignore reason: {who}: {t} does not begin `not implemented`",
                    ));
                }
            }
        }
    }

    orphan_stubs(root, &all, &mut out);
    out
}

#[test]
fn roadmap_rows_match_the_test_suite() {
    let found = problems();
    let known: BTreeSet<&str> = KNOWN.iter().copied().collect();
    let unexpected: Vec<&String> = found
        .iter()
        .filter(|p| !known.contains(p.as_str()))
        .collect();
    let stale: Vec<&&str> = known
        .iter()
        .filter(|k| !found.iter().any(|p| p == **k))
        .collect();
    assert!(
        unexpected.is_empty() && stale.is_empty(),
        "new mismatches (fix the row or the test):\n{}\nstale KNOWN entries (delete them):\n{}",
        unexpected
            .iter()
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n"),
        stale
            .iter()
            .map(|s| format!("  {s}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
}

#[test]
fn derived_id_matches_the_projecthub_rule() {
    // The slug is the first six words cut at 40 characters; the hash is over the first 80 normalised characters.
    let id = derived_id("Class 0 X.224 Connection Request: TPKT header, fixed part (rung 1)");
    assert_eq!(id, "class-0-x-224-connection-request-934f3e"); // value computed with hashlib.sha1 in Python
    // An edit after the first 80 normalised characters does not rename the row; one inside them does.
    let base = "word ".repeat(20);
    assert_eq!(
        derived_id(&format!("{base}tail one")),
        derived_id(&format!("{base}tail two"))
    );
    assert_ne!(
        derived_id("alpha beta gamma"),
        derived_id("alpha beta delta")
    );
    // Punctuation and case do not matter.
    assert_eq!(derived_id("A, B; C!"), derived_id("a b c"));
}

#[test]
fn every_row_parses() {
    let all = rows();
    assert!(
        all.iter()
            .all(|r| !r.obligation.is_empty() && !r.anchor.is_empty())
    );
}
