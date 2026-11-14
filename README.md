# AttoXP Build

Deterministic cross-platform build/package/release admission.

**Status:** `cli/` is the `axp` command line, covering compile, build, run, smoke, vendoring and macOS ad-hoc packaging. Build it with `cargo build --release --manifest-path cli/Cargo.toml`. Release signing for iOS and Android is not implemented.


## Scope

## Compiler-produced guest admission (strict mode)

To run an app as **compiler-backed evidence**, use `--guest-origin compiler`.
This path **never** uses `guest/*.ll` as a fallback:

```sh
cargo build --release --manifest-path cli/Cargo.toml
cli/target/release/axp smoke --target linux \
  --app ../atto-xp-examples/apps/counter \
  --workspace .. \
  --guest-origin compiler \
  --compiler /absolute/path/to/oreslang-llvmc \
  --compiler-sha256 <reviewed-64-hex-binary-hash> \
  --compiler-source-head <reviewed-40-hex-source-commit>
```

The pinned compiler must be an ordinary non-symlink file inside a Git checkout.
AttoXP hashes its bytes before and after compilation, compares the Git HEAD,
checks all ten signed-i64 ABI exports and their arities, and hashes the complete
recursive `.atto` source graph (including imported UI modules) before and after
compiler execution. The resulting provenance is schema `/3`, source format
`atto-xp-source-graph-v3`.

Plain `axp run/build/smoke` retains the existing checked-in-IR development
fallback; this is explicitly **not compiler-produced guest evidence**. Even
strict mode is a local, operator-supplied pin check, not a signed builder
attestation, simulator receipt, or proof of independent review.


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
