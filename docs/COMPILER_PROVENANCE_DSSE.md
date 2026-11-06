# Signed compiler source-to-binary binding (host verifier only)

The AttoXP build verifier \`lib/compiler_provenance.mjs\` implements a small,
explicit **DSSE v1 pre-authenticated encoding** for an in-toto statement
signed using Ed25519. The statement binds:

- the exact compiler binary SHA-256 \`oreslang-llvmc\`;
- \`ores-truffle-oreslang/oreslang-source.llvm\` Git source head and tree;
- an identified builder URI, run ID, run attempt and nonempty step names.

The trusted Ed25519 public key's SHA-256 is computed over its SPKI DER bytes
and must match a distinct **independently reviewed policy pin**. The
algorithm verifies that the signature covers the exact statement, and that
the pinned bytes, source, tree, builder, key identity and schema match the
caller's independently reviewed expectations. Unknown fields, ambiguous
JSON, duplicate JSON fields, accessor objects and noncanonical base64 are
rejected.

Call \`verifyCompilerSourceBinaryBinding({envelopeJson,publicKeyPem,compilerBinary,expected})\`
with \`expected\` exactly:
\`{sourceHead,sourceTree,compilerSha256,builderId,trustedKeySha256}\`.
Only \`SIGNED_SOURCE_BINARY_BINDING_EXTERNAL_BUILDER_REVIEW_REQUIRED\`
indicates cryptographically verified **signer assertions**. This is
deliberately NOT an automated “provenance approved” classification. All
other results are \`INVALID\`.

The signer identity is **not** automatically authorized merely because a
signature can be verified. An administrator must separately review and pin
the signing trust root, actual builder identity, source head/tree, signer
workload identity, build steps and the corresponding GitHub Actions run.
A signer can lie about build steps or what source was built. The verifier
does not construct a reproducible compiler, independently verify Github
Actions, provide a SLSA attestation, or determine signed native release
status. The standard in-toto statement wrapper with a product-specific
predicate is not itself a SLSA provenance claim.

The host CI creates **ephemeral synthetic Ed25519 keys** to check the
cryptographic verifier and mutate its real source so that a bypassed
signature check must be caught by tests. Such CI is \`HOST_CRYPTO_TEST_ONLY\`,
not a real production compiler signature. A test generating its own signer
does not authenticate an external build, and \`steps=[]\` or \`steps=null\`
still means no executed build evidence.

### Producer and consumer integration still needed

1. Independently approve the compiler's source and authorize a trustworthy
   builder with a protected signing key and traceable run evidence.
2. Publish a versioned DSSE/in-toto statement signed by that builder,
   with the compiler SHA-256 and exact compiler Git source head/tree.
3. Verify the full source-to-binary statement and independently compare
   its run ID/attempt/steps against GitHub's executed jobs.
4. Review the AttoXP ABI [official LLVM guest admission PR #13](
   https://github.com/atto-xp/atto-xp-abi/pull/13) independently before
   integrating its runner with this verifier. Do not copy private source
   across organization boundaries without independent authorization.

The native AttoXP scalar ABI, native UI adapters, simulator/device checks
and five-compiler parity are separate execution obligations. This module
does not promote any of them.
