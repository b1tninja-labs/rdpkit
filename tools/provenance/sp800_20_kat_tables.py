#!/usr/bin/env python3
"""Extract the DES/TDEA known-answer tables A.1 to A.4 of NIST SP 800-20 and compare with tests/security.rs.

What it checks: the 171 rows of Tables A.1 (variable plaintext), A.2 (inverse permutation), A.3 (variable key)
and A.4 (the three-key table), parsed from the pinned PDF. With --check every extracted hex value must occur as
a string literal in the test file (the tests embed them in the `A1` to `A4` tables), and the row counts are
printed. Without --check the tables are printed as Rust tuples.

Reads: NIST SP 800-20 Appendix A, Tables A.1 to A.4. No specification text is embedded.
Needs: Python 3, `pdftotext` (poppler) on PATH, a local copy of the PDF.
Run:   python tools/provenance/sp800_20_kat_tables.py [--check tests/security.rs] [path/to/sp800-20.pdf]
       (default PDF: D:\\reference\\nist\\corpus\\sp800-20.pdf)
"""
import re
import subprocess
import sys

args = sys.argv[1:]
check = None
if args[:1] == ['--check']:
    check = args[1]
    args = args[2:]
pdf = args[0] if args else r'D:\reference\nist\corpus\sp800-20.pdf'
raw = subprocess.run(['pdftotext', '-raw', pdf, '-'], capture_output=True, check=True).stdout
L = raw.decode('utf-8', errors='replace').split('\n')


def find(s, after=0):
    for i in range(after, len(L)):
        if L[i].startswith(s):
            return i
    raise SystemExit('not found in the extracted text: %r' % s)


# The appendix comes after the body; the tables' captions also occur in the list of tables, so start late.
start = max(0, len(L) // 2)
a1 = find('Table A.1 Resulting', start)
a2 = find('Table A.2 Resulting', start)
a3 = find('Table A.3 Values', start)
a4 = find('Table A.4 Values', start)
a5 = find('Table A.5 Resulting', start)


def rows(lo, hi, nb):
    out = []
    for i in range(lo, hi):
        t = L[i].split()
        if len(t) == 1 + nb and t[0].isdigit() and all(re.fullmatch(r'[0-9A-Fa-f]{2}', x) for x in t[1:]):
            out.append((int(t[0]), ''.join(t[1:]).lower()))
    return out


r = [rows(a1, a2, 16), rows(a2, a3, 16), rows(a3, a4, 16), rows(a4, a5, 24)]
for x in r:
    assert [n for n, _ in x] == list(range(len(x))), 'row numbers are not consecutive'
print('rows per table:', [len(x) for x in r], 'total', sum(len(x) for x in r), file=sys.stderr)

split = [(16, 32), (16, 32), (16, 32), (16, 32, 48)]
tables = []
for x, cuts in zip(r, split):
    tup = []
    for _, h in x:
        parts, prev = [], 0
        for c in cuts:
            parts.append(h[prev:c])
            prev = c
        tup.append(parts)
    tables.append(tup)

if check:
    src = open(check, encoding='utf-8').read().lower()
    missing = 0
    for ti, tup in enumerate(tables):
        for row in tup:
            for part in row:
                if '"%s"' % part not in src:
                    missing += 1
    assert missing == 0, '%d extracted values are not in %s' % (missing, check)
    print('ok: every value of Tables A.1 to A.4 occurs in', check)
else:
    for name, tup in zip(('A1', 'A2', 'A3', 'A4'), tables):
        print('pub const %s: &[(%s)] = &[' % (name, ', '.join(['&str'] * len(tup[0]))))
        for row in tup:
            print('    (%s),' % ', '.join('"%s"' % p for p in row))
        print('];')
