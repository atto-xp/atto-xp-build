import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyArtifactBytes} from '../lib/verify_artifact.mjs';
const sample=Buffer.from('attoxp-native-42','utf8');
const digest=createHash('sha256').update(sample).digest('hex');
test('real SHA256 verification accepts only exact artifact bytes',()=>{
 assert.equal(verifyArtifactBytes(sample,digest).classification,
              'BYTES_MATCH_DIGEST_UNAUTHENTICATED');
 assert.equal(verifyArtifactBytes(Buffer.from('attoxp-native-41'),digest).classification,
              'DIGEST_MISMATCH');
 assert.equal(verifyArtifactBytes(sample,'a'.repeat(64)).classification,
              'DIGEST_MISMATCH');
});
test('reject missing/ill-formed digests and non-binary objects',()=>{
 for(const payload of [null,'binary-as-string',{},new Uint8Array(0)])
  assert.equal(verifyArtifactBytes(payload,digest).classification,'INVALID');
 for(const hash of [null,'z'.repeat(64),'ABCDEF'.repeat(10)+'ABCD'])
  assert.equal(verifyArtifactBytes(sample,hash).classification,'INVALID');
});
test('caller cannot trick hash verification by modifying expected length',()=>{
 assert.equal(verifyArtifactBytes(sample,digest.slice(0,63)).classification,'INVALID');
 assert.equal(verifyArtifactBytes(sample,digest+'00').classification,'INVALID');
});
