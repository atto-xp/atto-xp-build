import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,readFileSync,rmSync,chmodSync} from 'node:fs';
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

test('rejects shell and text despite valid SHA-256 and executable permissions',()=>{
 const dir=mkdtempSync(join(tmpdir(),'attoxp-script-denial-'));
 try {
   const script='#!/bin/sh\nexit 42\n';
   writeFileSync(join(dir,'claimed-native'),script,{mode:0o700});
   const sha=createHash('sha256').update(script).digest('hex');
   assert.throws(()=>runPinnedNativeFixture(dir,'claimed-native',sha),/native binary/);
   chmodSync(join(dir,'claimed-native'),0o600);
   assert.throws(()=>runPinnedNativeFixture(dir,'claimed-native',sha),/executable/);
 } finally {rmSync(dir,{recursive:true,force:true});}
});

test('native executable runs from private staged snapshot without inherited environment',()=>{
 const dir=mkdtempSync(join(tmpdir(),'attoxp-staging-'));
 const original=process.env.ATTOXP_UNTRUSTED_ENV;
 try {
   const source=join(dir,'check.c');
   writeFileSync(source,[
     '#include <stdlib.h>',
     '#include <string.h>',
     'int main(int argc, char **argv) {',
     '  (void)argc;',
     '  if (!argv[0] || !strstr(argv[0], "/attoxp-native-")) return 41;',
     '  if (getenv("ATTOXP_UNTRUSTED_ENV")) return 41;',
     '  return 42;',
     '}'
   ].join('\n'));
   const file=join(dir,'check');
   const cc=spawnSync('cc',['-std=c11','-O2',source,'-o',file],
     {encoding:'utf8',timeout:30000});
   assert.equal(cc.status,0,cc.stderr);
   const sha=createHash('sha256').update(readFileSync(file)).digest('hex');
   process.env.ATTOXP_UNTRUSTED_ENV='poisoned';
   assert.equal(runPinnedNativeFixture(dir,'check',sha).actualExit,42);
   chmodSync(file,0o600);
   assert.throws(()=>runPinnedNativeFixture(dir,'check',sha),/executable/);
 } finally {
   if(original===undefined) delete process.env.ATTOXP_UNTRUSTED_ENV;
   else process.env.ATTOXP_UNTRUSTED_ENV=original;
   rmSync(dir,{recursive:true,force:true});
 }
});
