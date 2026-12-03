#!/usr/bin/env python3
"""Extract the DES tables from FIPS 46-3 and compare them with the ones in src/security.rs.

What it checks: IP, IP-1, E, P, PC-1, PC-2, the shift schedule and the eight S-boxes of FIPS 46-3 as
printed in the pinned PDF, after shape checks (IP, IP-1, P and PC-1 are permutations, every row of every
S-box holds 0..15, IP-1 is the inverse of IP). With --check it parses the `const IP/FP/E/P/PC1/PC2/SHIFTS/SBOX`
arrays of src/security.rs and fails if any number differs.

Reads: FIPS 46-3 (the tables, its Appendix 1 for P and the S-boxes). No specification text is embedded.
Needs: Python 3, `pdftotext` (poppler) on PATH, a local copy of the PDF.
Run:   python tools/provenance/fips46_3_des_tables.py [--check src/security.rs] [path/to/fips46-3.pdf]
       (default PDF: D:\\reference\\nist\\corpus\\fips46-3.pdf)
Without --check the tables are printed as Rust arrays.
"""
import re
import subprocess
import sys

args = sys.argv[1:]
check = None
if args[:1] == ['--check']:
    check = args[1]
    args = args[2:]
pdf = args[0] if args else r'D:\reference\nist\corpus\fips46-3.pdf'
raw = subprocess.run(['pdftotext', '-raw', pdf, '-'], capture_output=True, check=True).stdout
L = raw.decode('utf-8', errors='replace').split('\n')


def grab(start, n):
    out = []
    i = start
    while len(out) < n:
        s = L[i].strip()
        i += 1
        if re.fullmatch(r'[\d ]+', s) and len(s.split()) >= 3:
            out += [int(x) for x in s.split()]
    assert len(out) == n, (start, len(out))
    return out


def idx(name, after=0):
    for k in range(after, len(L)):
        if L[k].strip() == name:
            return k + 1
    raise SystemExit('heading not found in the extracted text: %r' % name)


t = {}
t['IP'] = grab(idx('IP'), 64)
t['FP'] = grab(idx('IP-1'), 64)
t['E'] = grab(idx('E BIT-SELECTION TABLE'), 48)
app = [k for k, l in enumerate(L) if l.strip() == 'APPENDIX 1'][0]
sb = [grab(idx('S%d' % s, app), 64) for s in range(1, 9)]
t['P'] = grab(idx('The primitive function P is:', app), 32)
t['PC1'] = grab(idx('PC-1'), 56)
t['PC2'] = grab(idx('PC-2'), 48)
k = idx('Iteration Number of')
sh = []
while len(sh) < 16:
    p = L[k].split()
    k += 1
    if len(p) == 2 and all(x.isdigit() for x in p) and int(p[0]) == len(sh) + 1:
        sh.append(int(p[1]))
t['SHIFTS'] = sh

assert sorted(t['IP']) == list(range(1, 65)) and sorted(t['FP']) == list(range(1, 65))
assert sorted(t['P']) == list(range(1, 33))
assert sorted(t['PC1']) == [x for x in range(1, 65) if x % 8]
assert len(set(t['PC2'])) == 48
for b in sb:
    for r in range(4):
        assert sorted(b[r * 16:r * 16 + 16]) == list(range(16))
inv = [0] * 64
for i, v in enumerate(t['IP']):
    inv[v - 1] = i + 1
assert inv == t['FP'], 'FP is not the inverse of IP'


def rust_arrays(src):
    """Return {name: [numbers]} for the DES consts of a Rust source (SBOX flattened to 8 x 64)."""
    found = {}
    for name in ('IP', 'FP', 'E', 'P', 'PC1', 'PC2', 'SHIFTS', 'SBOX'):
        m = re.search(r'const %s: [^=]*= (\[.*?\n?\]);' % name, src, re.S)
        if not m:
            raise SystemExit('const %s not found' % name)
        found[name] = [int(x) for x in re.findall(r'\d+', m.group(1))]
    return found


if check:
    have = rust_arrays(open(check, encoding='utf-8').read())
    for name in ('IP', 'FP', 'E', 'P', 'PC1', 'PC2', 'SHIFTS'):
        assert have[name] == t[name], 'mismatch in %s' % name
    flat = [x for b in sb for x in b]
    assert have['SBOX'] == flat, 'mismatch in SBOX'
    print('ok: all tables of %s equal the FIPS 46-3 extraction' % check)
else:
    def arr(n, v, w):
        return 'const %s: [u8; %d] = [\n%s];\n' % (n, len(v), ''.join(
            '    ' + ', '.join(str(x) for x in v[i:i + w]) + ',\n' for i in range(0, len(v), w)))
    o = arr('IP', t['IP'], 8) + arr('FP', t['FP'], 8) + arr('E', t['E'], 6) + arr('P', t['P'], 8)
    o += arr('PC1', t['PC1'], 7) + arr('PC2', t['PC2'], 6) + arr('SHIFTS', sh, 16)
    o += 'const SBOX: [[u8; 64]; 8] = [\n' + ''.join(
        '    [\n' + ''.join('        ' + ', '.join(str(x) for x in b[i:i + 16]) + ',\n'
                            for i in range(0, 64, 16)) + '    ],\n' for b in sb) + '];\n'
    sys.stdout.write(o)
