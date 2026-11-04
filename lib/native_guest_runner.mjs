/* Execute a pinned local native artifact only after checking its bytes.
 * Not cryptographic publisher authentication, code-signature verification,
 * secure sandboxing or permission to execute arbitrary untrusted binaries. */
import {spawnSync} from 'node:child_process';
import {resolve} from 'node:path';
import {verifyLocalArtifact} from './artifact_integrity.mjs';

export function runPinnedNativeFixture(root,file,sha256,expectedExit=42){
 if(typeof file!=='string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(file) ||
    !Number.isInteger(expectedExit) || expectedExit<0 || expectedExit>255)
   throw new TypeError('invalid executable fixture request');
 const proof=verifyLocalArtifact(root,file,sha256);
 const path=resolve(root,file);
 const outcome=spawnSync(path,[],{
   cwd:resolve(root),shell:false,encoding:'utf8',
   timeout:5000,maxBuffer:4096,input:''
 });
 if(outcome.error || outcome.signal || outcome.status!==expectedExit ||
    outcome.stdout!=='' || outcome.stderr!=='')
   throw new Error('native fixture failed, trapped or mismatched exit');
 return Object.freeze({
   classification:'LOCAL_NATIVE_EXIT_VERIFIED',
   executableSha256:proof.sha256,
   bytes:proof.bytes,
   actualExit:outcome.status
 });
}
