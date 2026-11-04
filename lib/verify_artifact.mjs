/* Byte-level SHA256 verification only. Not codesigning or provenance proof. */
import {createHash,timingSafeEqual} from 'node:crypto';

const SHA256=/^[0-9a-f]{64}$/;
const MAX_ARTIFACT_BYTES=128 * 1024 * 1024;
export function verifyArtifactBytes(bytes,expectedSha256) {
  if (!(Buffer.isBuffer(bytes) || bytes instanceof Uint8Array) ||
      bytes.byteLength===0 || bytes.byteLength>MAX_ARTIFACT_BYTES ||
      typeof expectedSha256!=='string' || !SHA256.test(expectedSha256))
    return Object.freeze({classification:'INVALID'});
  // Fully digest provided bytes; never trust a manifest-provided assertion
  // that an artifact is itself the signed/built package.
  const actual=createHash('sha256').update(bytes).digest();
  const expected=Buffer.from(expectedSha256,'hex');
  return Object.freeze({classification:timingSafeEqual(actual,expected) ?
    'BYTES_MATCH_DIGEST_UNAUTHENTICATED' : 'DIGEST_MISMATCH'});
}
