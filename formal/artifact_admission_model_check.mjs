// Finite adversarial refinement of REAL artifact-byte admission.
// It proves bounded host behavior only, not publisher trust, signing or AOT.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdirSync,mkdtempSync,symlinkSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
import {verifyLocalArtifact} from '../lib/artifact_integrity.mjs';
const source=readFileSync(new URL('../lib/artifact_integrity.mjs',import.meta.url),'utf8');
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const bytesCases=[
  Buffer.from('42\n'),
  Buffer.from('43\n'),
  Buffer.from([0,1,2,3,4]),
  Buffer.from('AttoXP bounded byte provenance')
];
function suite(verifier) {
  const dir=mkdtempSync(join(tmpdir(),'attoxp-formal-bytes-'));
  let total=0,admitted=0;
  try {
    mkdirSync(join(dir,'nested'));
    mkdirSync(join(dir,'folder'));
    symlinkSync(join(dir,'nested'),join(dir,'alias'));
    symlinkSync(join(dir,'nested','asset.bin'),join(dir,'link.bin'));
    writeFileSync(join(dir,'empty.bin'),Buffer.alloc(0));
    const emptyDigest=sha(Buffer.alloc(0));
    function check(file,digest,expected) {
      let accepted=false;
      try {
        const outcome=verifier(dir,file,digest);
        accepted=outcome?.classification==='LOCAL_BYTES_VERIFIED';
      } catch (error) {
        if(!(error instanceof Error))throw error;
      }
      total++;
      assert.equal(accepted,expected,
        'MODEL_MISMATCH case='+file+' digest='+digest.slice(0,8));
      if(accepted)admitted++;
    }
    for(const payload of bytesCases) {
      writeFileSync(join(dir,'artifact.bin'),payload);
      writeFileSync(join(dir,'nested','asset.bin'),payload);
      const digest=sha(payload);
      const wrong='0'.repeat(64);
      for(const file of ['artifact.bin','nested/asset.bin']) {
        check(file,digest,true);
        check(file,wrong,false);
      }
      // Aliases, traversal, missing inputs and nonfiles never gain authority
      // even when the supplied SHA-256 matches real bytes inside the root.
      for(const file of [
        'link.bin','alias/asset.bin','nested/../artifact.bin',
        './artifact.bin','nested//asset.bin','../artifact.bin',
        'folder','missing.bin','/tmp/escape','artifact.bin/'
      ])check(file,digest,false);
      check('empty.bin',emptyDigest,false);
    }
    return {total,admitted};
  } finally {
    rmSync(dir,{recursive:true,force:true});
  }
}
const baseline=suite(verifyLocalArtifact);
assert.ok(baseline.total>=50 && baseline.admitted===8,
  'expected bounded corpus under-executed');
async function mutant(name,before,after) {
  assert.equal(source.split(before).length,2,
    'reviewed production guard drift: '+name);
  const code=source.replace(before,after);
  const url='data:text/javascript;base64,'+Buffer.from(code).toString('base64');
  const {verifyLocalArtifact:changed}=await import(url);
  let killed=false;
  try{suite(changed);}
  catch(e) {
    if(e instanceof assert.AssertionError &&
       e.message.includes('MODEL_MISMATCH'))killed=true;
    else throw e; // Imports/parse/runtime errors are NOT mutation evidence.
  }
  assert.ok(killed,'undetected source mutation '+name);
}
await mutant('digest-bypass',
  'if(!timingSafeEqual(observed,expected))','if(false)');
await mutant('symlink-admission',
  'if(info.isSymbolicLink() || (i<components.length-1 && !info.isDirectory()))',
  'if(false)');
await mutant('empty-artifact-admission','st.size===0','false');
console.log(JSON.stringify({classification:'LOCAL_HOST_BYTES_ONLY',
  finiteCases:baseline.total,admitted:baseline.admitted,
  sourceMutantsKilled:3,publisherProvenance:'NOT_VERIFIED',
  signing:'NOT_VERIFIED',attoGuest:'NOT_EXECUTED'}));
