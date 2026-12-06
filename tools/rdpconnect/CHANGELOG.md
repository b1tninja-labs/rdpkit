# Changelog

## Unreleased

`rdgprobe` (RD Gateway HTTP transport and RDGUDP probe) and `rpcprobe` (endpoint mapper probe); the TLS loop ignores the
`CertificateStatus` event of current `tlskit`.

## 0.1.0

First release to crates.io. A lab tool built on `rdpkit` 0.1.0 and `tlskit` 0.1.0, with no third-party dependency. See the
README for what was verified against a Windows Server 2025 and what was not.
