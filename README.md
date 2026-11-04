# AttoXP Build

Deterministic cross-platform build/package/release admission.

**Status:** `cli/` is the `axp` command line, covering compile, build, run, smoke, vendoring and macOS ad-hoc packaging. Build it with `cargo build --release --manifest-path cli/Cargo.toml`. Release signing for iOS and Android is not implemented.


## Scope

Pin compiler source/binary, exact source tree and fixture, target artifact digest, native linker results, signing and test steps.

## First AttoLang source

`src/build_policy.atto` — Pure fail-closed release gate predicate; caller-supplied flags alone are not cryptographic attestation.

## First acceptance milestone

Implement actual build tooling and receipt authentication, then signed iOS and Android artifacts from compiler-produced .atto code.

## Project conventions

- Language: **AttoLang**, source extension `.atto`. Legacy `.ores` and older repository naming remain compatibility concerns outside this seed.
- Status per target, and what is not done: [STATUS.md](https://github.com/atto-xp/atto-xp-docs/blob/main/docs/STATUS.md). `.atto` files under `src/` are still pure policy references unless stated otherwise.
- Every native mutation must execute on the platform UI thread, after fresh lifecycle/ownership and relevant permission checks. Messages carry serializable values only, never native views or functions.
- Evidence classes are separate: source/host reference, ABI link, compiler-produced guest, simulator/emulator, and physical device. Zero-step CI is `NOT_EXECUTED`.

## Tracking and dependencies

See [M0 security and evidence gates](https://github.com/ores-truffle-oreslang/oreslang-platform-conformance/issues/329) and its [draft conformance contract](https://github.com/ores-truffle-oreslang/oreslang-platform-conformance/pull/330). Native and compiler work depends on existing AttoLang LLVM, Java/GraalVM, Wasm, .NET and Forge repositories; this repository does not fork a compiler. Cross-organization copying of private code is not authorized merely by linking these resources.
