# M1 deterministic build plan

This repository now validates a strictly bounded, canonical JSON build-plan
schema with explicit `.atto` entry, mobile target, ABI major/minor,
compiler provenance **shape**, code-delivery policy and requested permissions.

The manifest has illustrative digest strings, not hashes of a real toolchain.
The checker returns `PLAN_SHAPE_VALID_UNAUTHENTICATED` — never `PASS`
or a signing/release authority. Actual compiler execution, binary digest
readback, signing/codesign identity, reproducibility and stepful CI receipts
remain pending. No unreviewed code download is admissible on iOS release.
