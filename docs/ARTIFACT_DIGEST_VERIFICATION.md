# Byte-level artifact integrity gate

`lib/verify_artifact.mjs` verifies a real in-memory artifact's SHA-256
against a supplied expected 64-character lowercase digest, rejecting empty,
over-limit or non-byte inputs and comparing hashes using constant-time
`timingSafeEqual`.

A successful digest comparison is deliberately named
`BYTES_MATCH_DIGEST_UNAUTHENTICATED`, not `PASS`. It proves that supplied
bytes match a supplied digest, but not that either originated from a trusted
compiler, from a pinned AttoLang source tree, from codesigning, or from a
legitimate delivery mechanism. That provenance requires independent CI
and signer identity checks. No new backend/guest parity is claimed.
