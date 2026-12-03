#!/usr/bin/env python3
"""Re-verify the embedded RSA private-operation vectors of tests/security.rs with Python's pow().

What it checks: every (n, d, m, want) tuple of `PRIV_VECTORS` in tests/security.rs (octet strings in the
little-endian order of MS-RDPBCGR's key blobs, as the crate uses them) satisfies want == m^d mod n, computed with
Python's built-in big integers. This replaces the original generating script, which was not kept: it re-derives
the expected column from the first three, so a wrong expected value in the test would show here.

Reads: no document; RSA modular exponentiation only. Crate test that embeds the vectors:
`security::rsa_private_op_matches_independent_python_pow` (tests/security.rs).
Needs: Python 3 only.
Run:   python tools/provenance/rsa_private_op_python_pow.py [tests/security.rs]
"""
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'tests/security.rs'
src = open(path, encoding='utf-8').read()
m = re.search(r'PRIV_VECTORS[^=]*=\s*&\[(.*?)\n\];', src, re.S)
if not m:
    raise SystemExit('PRIV_VECTORS not found in ' + path)
rows = re.findall(r'\(\s*"([0-9a-f]*)",\s*"([0-9a-f]*)",\s*"([0-9a-f]*)",\s*"([0-9a-f]*)",?\s*\)', m.group(1))
assert rows, 'no vectors parsed'


def le(h):
    return int.from_bytes(bytes.fromhex(h), 'little')


for i, (n, d, msg, want) in enumerate(rows):
    got = pow(le(msg), le(d), le(n)).to_bytes(len(bytes.fromhex(n)), 'little')
    assert got.hex() == want, 'vector %d differs' % i
print('ok: %d vectors agree with Python pow' % len(rows))
