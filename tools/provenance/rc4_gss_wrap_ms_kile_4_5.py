#!/usr/bin/env python3
"""Reproduce the MS-KILE 4.5 RC4-HMAC GSS_WrapEx example from scratch (no library beyond hmac, hashlib, struct).

What it checks: with the readings of RFC 4757 7.3 recorded in docs/notes/kerberos-interop.md (V2), a stand-alone
RC4, HMAC-MD5 and MD5 implementation yields all 45 octets of the printed signature and the 16 octets of data of the
MS-KILE 4.5 example. It also prints the literal "append a second MD5" reading of the checksum, which does not match
(0c f8 a4 90 73 cd 49 09 against the printed eb aa 61 92 44 a1 56 a1), to show why the notes read the pseudo-code as
one MD5 continued over the data.

Reads: MS-KILE 4.5 (inputs and expected outputs), RFC 4757 7.3, and the verified errata the notes name (1372, 1674,
1675). Crate test that embeds the same vector: the RC4-HMAC GSS wrap tests in tests/kerberos.rs and
tests/kerberos_credssp.rs (see docs/notes/kerberos-interop.md, V2).
Needs: Python 3 only.
Run:   python tools/provenance/rc4_gss_wrap_ms_kile_4_5.py     (fails an assertion if the vector is not reproduced)
"""
import hashlib
import hmac
import struct


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


def hmac_md5(k, m):
    return hmac.new(k, m, hashlib.md5).digest()


def wrap(kss, seq, conf, data, initiator=True, encrypt=True):
    d = data + b'\x01'  # one padding octet 01 (data length 15 becomes 16)
    hdr = bytes.fromhex('0201' + '1100' + ('1000' if encrypt else 'ffff') + 'ffff')
    ksign = hmac_md5(kss, b'signaturekey\x00')
    inner = hashlib.md5(struct.pack('<I', 13) + hdr + conf + d).digest()  # salt 13 for Wrap; one MD5 over all
    sgn = hmac_md5(ksign, inner)[:8]
    klocal = bytes(b ^ 0xF0 for b in kss)
    kc = hmac_md5(hmac_md5(klocal, struct.pack('<I', 0)), struct.pack('>I', seq))  # seq big-endian in the key
    ct = rc4(kc, conf + d)  # confounder and data are one RC4 stream
    kseq = hmac_md5(hmac_md5(kss, struct.pack('<I', 0)), sgn)
    snd = rc4(kseq, struct.pack('>I', seq) + (b'\x00' if initiator else b'\xff') * 4)
    return hdr + snd + sgn + ct[:8], ct[8:]


kss = bytes.fromhex('81a2cb90af7fc2d19554a150d8185359')
seq = 0x60CBACD3
conf = bytes.fromhex('5256f3fb630cf12a')
plain = bytes.fromhex('112233445566778899aabbccddeeff')

token, data = wrap(kss, seq, conf, plain)
oid = bytes.fromhex('06092a864886f712010202')
full = bytes([0x60, len(token) + len(oid) + len(data)]) + oid + token
expected = bytes.fromhex(
    '603b06092a864886f712010202' + '0201110010' + '00ffff' + 'e29e8bbc6348e740' + 'ebaa619244a156a1'
    + '3b5cf65e3c21b9aa')
assert full == expected, (full.hex(), expected.hex())
assert data == bytes.fromhex('8ed63f0ac83815335b72e293bae1f660')

# the literal reading (two MD5 outputs concatenated) that does not match
hdr = bytes.fromhex('020111001000ffff')
lit = hmac_md5(hmac_md5(kss, b'signaturekey\x00'),
               hashlib.md5(struct.pack('<I', 13) + hdr + conf).digest() + hashlib.md5(plain + b'\x01').digest())[:8]
assert lit.hex() == '0cf8a49073cd4909', lit.hex()
print('ok: MS-KILE 4.5 reproduced (45 octet token and 16 octets of data); literal two-MD5 reading gives', lit.hex())
