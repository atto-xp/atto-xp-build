import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {runPinnedNativeFixture} from '../lib/native_guest_runner.mjs';

test('Clang LLVM IR native executable hash is verified before running exit 42',()=>{
 const dir=mkdtempSync(join(tmpdir(),'attoxp-llvm-build-'));
 try{
   const source=readFileSync(new URL('../fixtures/counter-42.ll',import.meta.url));
   const ll=join(dir,'counter.ll');writeFileSync(ll,source);
   for(const opt of ['-O0','-O2']){
     const file='counter_'+opt.slice(2);
     const cc=spawnSync('clang',['-Wno-override-module',opt,'-x','ir',
       ll,'-o',join(dir,file)],{encoding:'utf8',timeout:30000});
     assert.equal(cc.status,0,cc.stderr);
     const sha=createHash('sha256').update(readFileSync(join(dir,file))).digest('hex');
     assert.deepEqual(runPinnedNativeFixture(dir,file,sha).classification,
       'LOCAL_NATIVE_EXIT_VERIFIED');
     assert.throws(()=>runPinnedNativeFixture(dir,file,'0'.repeat(64)),/SHA-256 mismatch/);
     assert.throws(()=>runPinnedNativeFixture(dir,file,sha,41),/mismatched exit/);
     assert.throws(()=>runPinnedNativeFixture(dir,'../'+file,sha),/invalid executable/);
   }
 }finally{rmSync(dir,{recursive:true,force:true});}
});
test('denies invalid paths, SHA and out-of-range expected status',()=>{
 assert.throws(()=>runPinnedNativeFixture('/tmp','binary','not-digest'),/digest/);
 assert.throws(()=>runPinnedNativeFixture('/tmp','binary','0'.repeat(64),256),
   /invalid executable/);
});
