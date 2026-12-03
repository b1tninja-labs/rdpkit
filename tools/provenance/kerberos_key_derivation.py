#!/usr/bin/env python3
"""Independent check of the Kerberos key derivation behind src/kerberos.rs (n-fold, DK, AES string-to-key).

What it checks: a from-scratch pure-Python AES (encryption only), RFC 3961 n-fold and the simplified-profile DK
function reproduce
  * the n-fold test vectors of RFC 3961 Appendix A.1, and
  * the AES-128 and AES-256 keys of RFC 3962 Appendix B for iteration count 1, pass phrase "password" and salt
    "ATHENA.MIT.EDUraeburn" (PBKDF2-HMAC-SHA1 from hashlib, then DK(tkey, "kerberos")).
It uses nothing from the crate, so a shared misreading would show as a mismatch with the RFC vectors.

Reads: RFC 3961 5.1 and A.1, RFC 3962 4 and Appendix B (vectors cited by section, not copied from the crate).
Crate tests that embed the same vectors: tests/kerberos.rs (the RFC 3961 and 3962 vector tests).
Needs: Python 3 only; no documents are read at run time.
Run:   python tools/provenance/kerberos_key_derivation.py        (prints ok, or fails an assertion)
"""
import hashlib
from math import gcd


def _xt(a):
    return ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r


def _sbox():
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _mul(a, b) == 1:
                inv[a] = b
                break
    s = []
    for x in range(256):
        b = inv[x]
        r = b
        for i in range(1, 5):
            r ^= ((b << i) | (b >> (8 - i))) & 0xFF
        s.append(r ^ 0x63)
    return s


S = _sbox()


def expand(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rc = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1][:]
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [S[x] for x in t]
            t[0] ^= rc
            rc = _xt(rc)
        elif nk > 6 and i % nk == 4:
            t = [S[x] for x in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def enc_block(rk, b):
    s = [x ^ k for x, k in zip(b, rk[0])]
    nr = len(rk) - 1
    for r in range(1, nr + 1):
        s = [S[x] for x in s]
        s = [s[4 * ((i // 4 + i % 4) % 4) + i % 4] for i in range(16)]  # ShiftRows
        if r < nr:
            o = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                o += [_mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3],
                      a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3],
                      a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3),
                      _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)]
            s = o
        s = [x ^ k for x, k in zip(s, rk[r])]
    return bytes(s)


def cbc_zero_iv(key, data):
    rk = expand(key)
    prev = bytes(16)
    out = b''
    for i in range(0, len(data), 16):
        prev = enc_block(rk, bytes(a ^ b for a, b in zip(data[i:i + 16], prev)))
        out += prev
    return out


def nfold(inp, n):
    """RFC 3961 5.1: replicate to lcm(len, n) with a 13-bit right rotation per copy, add with end-around carry."""
    k = len(inp)
    l = k * n // gcd(k, n)
    nbits = k * 8

    def rot(x, r):
        v = int.from_bytes(x, 'big')
        r %= nbits
        v = ((v >> r) | (v << (nbits - r))) & ((1 << nbits) - 1)
        return v.to_bytes(k, 'big')

    s = b''.join(rot(inp, 13 * i) for i in range(l // k))
    acc = 0
    for i in range(0, l, n):
        acc += int.from_bytes(s[i:i + n], 'big')
    mask = (1 << (8 * n)) - 1
    while acc > mask:
        acc = (acc & mask) + (acc >> (8 * n))
    return acc.to_bytes(n, 'big')


def dk(key, const):
    """DK(key, constant) with the AES block size 16: chain CBC-zero-IV encryptions of n-fold(constant, 16)."""
    cur = nfold(const, 16)
    out = b''
    while len(out) < len(key):
        cur = cbc_zero_iv(key, cur)
        out += cur
    return out[:len(key)]


def h(s):
    return bytes.fromhex(s.replace(' ', ''))


# RFC 3961 A.1 (n-fold)
assert nfold(b'012345', 8) == h('be072631276b1955')
assert nfold(b'password', 7) == h('78a07b6caf85fa')
assert nfold(b'Rough Consensus, and Running Code', 8) == h('bb6ed30870b7f0e0')
assert nfold(b'password', 21) == h('59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e')
assert nfold(b'MASSACHVSETTS INSTITVTE OF TECHNOLOGY', 24) == h(
    'db3b0d8f0b061e603282b308a50841229ad798fab9540c1b')
assert nfold(b'Q', 21) == h('518a54a215a8452a518a54a215a8452a518a54a215')
assert nfold(b'ba', 21) == h('fb25d531ae8974499f52fd92ea9857c4ba24cf297e')
assert nfold(b'kerberos', 8) == h('6b657262 65726f73')
assert nfold(b'kerberos', 16) == h('6b657262 65726f73 7b9b5b2b 93132b93')
assert nfold(b'kerberos', 21) == h('8372c236344e5f1550cd0747e15d62ca7a5a3bcea4')
assert nfold(b'kerberos', 32) == h('6b657262 65726f73 7b9b5b2b 93132b93 5c9bdcda d95c9899 c4cae4de e6d6cae4')

# RFC 3962 Appendix B, iteration count 1
pw, salt = b'password', b'ATHENA.MIT.EDUraeburn'
t128 = hashlib.pbkdf2_hmac('sha1', pw, salt, 1, 16)
assert t128 == h('cded b528 1bb2 f801 565a 1122 b256 3515')
assert dk(t128, b'kerberos') == h('42263c6e 89f4fc28 b8df68ee 09799f15')
t256 = hashlib.pbkdf2_hmac('sha1', pw, salt, 1, 32)
assert t256 == h('cdedb5281bb2f801565a1122b2563515 0ad1f7a04bb9f3a333ecc0e2e1f70837')
assert dk(t256, b'kerberos') == h('fe697b52bc0d3ce14432ba036a92e65b bb52280990a2fa27883998d72af30161')
print('ok: n-fold (RFC 3961 A.1) and AES string-to-key (RFC 3962 B, iteration 1) reproduced')
