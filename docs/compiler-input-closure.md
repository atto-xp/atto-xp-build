# Compiler-input closure inventory (local only)

The previous "atto-xp-source-set-v2" digest covers .atto files under an app directory, but does **not** include transitive imports from vendor/ or other paths outside that directory. It is **not** a complete compiler-input-closure attestation; see issue #14. This implementation creates a NEW, distinct "attolang.atto-xp.compiler-input-closure/1" format. It does not relabel or replace provenance /2 or the current build-plan schema.

## Run

node bin/verify-input-closure.mjs --root /path/to/atto-xp-examples --entry apps/counter/main.atto

The tool requires an explicit repository root and entry. It inventories all .atto sources beneath the app directory and recursively resolves imports written as "import module alias from \"./relative\"" or "import module alias from \"+root/path\"". Relative parents are allowed only while the resolved file remains inside the supplied root. Both generated strings.atto and its strings.axp input are bound, where present. Input role, file path, file length, exact bytes, entry and canonical LLVM compiler options are framed into a separate SHA-256 digest.

It rejects missing imports, unsupported import syntax, duplicate aliases and logical module identities, cycles, symlink components, out-of-root traversal, invalid UTF-8 and excess file sizes/counts. It records an ordered manifest and import edges. Tests prove changing ONLY a transitive vendored source changes the digest while the application entry remains unchanged.

## Important evidence limits

- Every result is labeled **LOCAL_UNAUTHENTICATED_NOT_CERTIFIED**. Never call it an authenticated compiler output or release receipt.
- This lexical scanner is intentionally a restricted subset, not a proof of the real compiler's resolved module graph. Unexpected syntax is denied, but compiler-parser equivalence is **NOT_ESTABLISHED**.
- File checks use Node filesystem APIs, not descriptor-relative, race-free openat2. An attacker racing filesystem changes can invalidate the observation. The stronger openat2 proposal remains separate in PR #8.
- Generated strings.axp and strings.atto are included, but equality between the generated output and the generator's output is not proven here.
- A real source-to-binary attestable compiler, pinned Git object identities, signed provenance, verified source closure at compile time, stepful hosted tests, linked native guests, simulators and physical-device execution are all separate gates.
- This guard is **not** integrated into axp compile or axp plan and does not authenticate or promote either. Do not use its digest as a replacement for build-plan fixtureSha256 until an independently reviewed, versioned source-to-binary migration is implemented.

## Test

node --test tests/input_closure.test.mjs

The CI job runs 20 native Node tests, including CLI subprocess success/failure, transitive vendor mutation, generated strings mutation, same-content import rename, cycles, duplicate module identity, missing/escaped paths, symlinked components, comments/quoted text, target compiler options, deterministic input ordering, invalid UTF-8, token flood rejection, and an executed import-walk mutation witness. Zero-step hosted jobs are NOT_EXECUTED, never passing evidence. See atto-xp/.github#4.

Security promotion also requires independent review, actual branch rules, and exact-head evidence. No private compiler source should be copied across organizations to bypass runner or access controls.

Import-edge display ordering uses deterministic code-unit comparison, independent of the host locale. The closure digest framing is unchanged; edges remain a local inventory observation.
