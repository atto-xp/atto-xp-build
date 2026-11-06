# AttoXP provenance v2 audit note

The source-set checksum used by axp compile is now **versioned** as attolang.atto-xp.guest-provenance/2. It must not silently be interpreted as /1.

## Why the migration is needed

The v1 source digest hashed the simple concatenation of .atto file bytes. Files a.atto="ab", b.atto="c" and a.atto="a", b.atto="bc" produced the same hash input, without a cryptographic hash collision. Renaming a file without changing bytes also left that checksum unchanged.

In v2, sourceSha256 means SHA-256 over these exact bytes:
- UTF-8 prefix with NUL terminator: atto-xp-source-set-v2
- u64 little-endian file count
- for each file in ascending UTF-8 slash-normalized relative path order: u64 LE path byte length, UTF-8 path bytes, u64 LE source byte length, source bytes

The manifest's sourceHashFormat field is "atto-xp-source-set-v2". Empty source sets, duplicate paths, non-UTF8 names, directory symlinks and source-file symlinks fail closed. Existing /1 receipts are **not** automatically upgraded; rebuild and regenerate provenance for the /2 format. Test evidence must still bind the actual compiler artifact, source git tree, and native binary independently.

## Trust boundary and remaining work

- Vendor sync/check reject traversal, duplicate entries, empty inventories, malformed hashes and symlinked source paths.
- The current Rust std::fs canonicalize/open sequence is **not atomic** against a concurrent local attacker changing filesystem nodes between checks and reads. For hostile concurrent writers, use OS-specific descriptor-relative open (openat2 with RESOLVE_BENEATH/NO_SYMLINKS on Linux or equivalents) and pin directory descriptors.
- A JSON manifest written by the CLI is an assertion, **not** a signed/attested Actions job receipt. No compiler-built AttoLang native guest or mobile/desktop adapter execution is established by these host checks.
- Downstream consumers that accept schema /1 must be migrated to /2 and fail closed for unknown fields before calling this a release gate.
