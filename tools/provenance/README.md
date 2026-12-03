# Provenance scripts

Small Python scripts that reproduce tables and vectors the crate embeds, so a reader can check them without
trusting the crate or the notes. An independent review (`docs/notes/review-2026-12-02.md`) found that these scripts
had been kept outside the repository and could not be re-run; this directory is the part of them that could be
recovered and made self-contained.

They are **not part of the crate or CI**. Each needs Python 3 and, where the table says so, `pdftotext` (poppler) and a
local copy of the document. The default document locations are the pinned copies under `D:\reference`. A script reads
no credential and holds no personal path other than those `D:\reference` defaults. Each header says what it checks and
how to run it; run from the crate directory. No specification text is stored here.

| Script | What it reproduces | Source documents | Crate test that embeds the output |
|---|---|---|---|
| `fips46_3_des_tables.py` | IP, IP-1, E, P, PC-1, PC-2, the shift schedule and the eight S-boxes, after permutation and S-box shape checks; `--check src/security.rs` compares them number by number | FIPS 46-3 (`D:\reference\nist\corpus\fips46-3.pdf`) | the DES tables in `src/security.rs`, exercised by `des_matches_the_sp_800_20_variable_plaintext_table` and the other SP 800-20 tests in `tests/security.rs` |
| `sp800_20_kat_tables.py` | the 171 rows of Tables A.1 to A.4 (64, 56, 32 and 19 rows); `--check tests/security.rs` confirms each value occurs there | NIST SP 800-20 Appendix A (`D:\reference\nist\corpus\sp800-20.pdf`) | `KAT_A1` to `KAT_A4` in `tests/security.rs` |
| `kerberos_key_derivation.py` | a from-scratch AES, RFC 3961 n-fold and DK, and the AES-128 and AES-256 string-to-key of RFC 3962 Appendix B (iteration count 1); the RFC 3961 A.1 n-fold vectors | RFC 3961 5.1 and A.1; RFC 3962 Appendix B (vectors written into the script, no document read at run time) | `kerberos_n_fold_rfc3961_a1`, `kerberos_string_to_key_rfc3962_appendix_b` in `tests/kerberos.rs` |
| `rc4_gss_wrap_ms_kile_4_5.py` | the MS-KILE 4.5 RC4-HMAC `GSS_WrapEx` example: all 45 octets of the token and the 16 octets of data, with the readings of RFC 4757 7.3 recorded in `docs/notes/kerberos-interop.md` (salt 13, one MD5 continued over the data, confounder inside the RC4 stream, big-endian sequence number in the key); it also shows that the literal two-MD5 reading does not match | MS-KILE 4.5; RFC 4757 7.3 and the verified errata 1372, 1674, 1675 | `kerberos_rc4_gss_wrap_matches_ms_kile_4_5` in `tests/kerberos.rs` |
| `rsa_private_op_python_pow.py` | recomputes the expected column of every `PRIV_VECTORS` tuple with Python's `pow` and compares (the original generator was not kept, so this is a re-derivation, not that script) | none (RSA arithmetic) | `rsa_private_op_matches_independent_python_pow` in `tests/security.rs` |

## Not recovered

| Result | State |
|---|---|
| The RSA, SHA-1, HMAC-SHA1 and RC4 differential runs of the third review (about 170,000 RSA cases, the SHA-1 and HMAC edge sizes, the RFC 6229 RC4 vectors) | script not found as a self-contained file. The copies that exist (`rsa_diff.py`, `sec_diff.py`, `rc4_diff.py`, `sweep.py` in a scratch directory) drive a built test binary given on the command line, and that binary is not in the repository, so they were not copied. The embedded RSA values are covered by `rsa_private_op_python_pow.py` above, the RC4 and SHA-1 values by RFC 6229, RFC 3174 and RFC 2202 vectors in `tests/security.rs` |
| The RemoteFX inverse DWT and colour-matrix fit (the 18 rounding variants against the 4.2.4.3 and 4.2.4.4 dumps) | script not found as a self-contained file: the scratch prototypes are a chain of scripts that `exec` one another and read a generated dump file, so they were not copied. The conclusions are in `docs/notes/rfx.md`; `inverse_dwt_matches_every_value_of_the_spec_y_plane_and_ll1` and `inverse_dwt_matches_every_value_of_the_spec_cb_and_cr_planes` (`tests/rfx.rs`) pin them |
| The Kerberos interoperability checks other than MS-KILE 4.5 (`D:\temp\kx` scratch) | script not found beyond the two copied above; `docs/notes/kerberos-interop.md` records the vectors inline |
| The drawing-order ROP3 table and NCRUSH code-table checks (Kraft sum, canonical-code derivation) | script not found as a reviewed, self-contained file: scratch scripts with related names exist (`ncheck.py`, `bulkgen_ncrush.py`) but were not examined for self-containment and were not copied. The checks are described in `docs/notes/orders.md` and `docs/notes/bulk.md` |
