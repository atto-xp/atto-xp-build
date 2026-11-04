# Executable local artifact SHA-256 verification

`node bin/verify-artifact.mjs DIR FILE SHA256` opens a real regular file,
reads up to 20 MiB and compares actual bytes to a 256-bit SHA-256 digest.
It rejects invalid paths, absolute/traversal paths, symlink escape,
empty/non-file input and changed payloads. Tests spawn the actual CLI.
The result `LOCAL_BYTES_VERIFIED` is **not** compiler provenance,
a release signature, a CI receipt or a native guest-execution claim.
