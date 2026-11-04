import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,mkdirSync,symlinkSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {verifyLocalArtifact} from '../lib/artifact_integrity.mjs';
test('real bytes are verified with SHA-256 and CLI executes',()=>{
 const root=mkdtempSync(join(tmpdir(),'attoxp-artifact-'));
 try{
   writeFileSync(join(root,'counter.bin'),Buffer.from('42\n'));
   const hash=createHash('sha256').update('42\n').digest('hex');
   const r=verifyLocalArtifact(root,'counter.bin',hash);
   assert.equal(r.bytes,3);
   assert.equal(r.classification,'LOCAL_BYTES_VERIFIED');
   const cli=new URL('../bin/verify-artifact.mjs',import.meta.url);
   const run=spawnSync(process.execPath,[cli.pathname,root,'counter.bin',hash],{encoding:'utf8'});
   assert.equal(run.status,0,run.stderr);
   assert.match(run.stdout,/LOCAL_BYTES_VERIFIED/);
   assert.throws(()=>verifyLocalArtifact(root,'counter.bin','a'.repeat(64)),/mismatch/);
   writeFileSync(join(root,'counter.bin'),Buffer.from('41\n'));
   assert.throws(()=>verifyLocalArtifact(root,'counter.bin',hash),/mismatch/);
 }finally{rmSync(root,{recursive:true,force:true});}
});
test('symlink escape, empty payload, traversal and non-file fail closed',()=>{
 const root=mkdtempSync(join(tmpdir(),'attoxp-artifact-'));
 try {
  mkdirSync(join(root,'sub'));
  writeFileSync(join(root,'empty'),'');
  symlinkSync('/etc/passwd',join(root,'escape'));
  mkdirSync(join(root,'real'));
  writeFileSync(join(root,'real','internal.bin'),'safe');
  symlinkSync(join(root,'real'),join(root,'alias'));
  const hash='a'.repeat(64);
  for(const file of ['../foo','/etc/passwd','sub','empty','escape','', 'sub/../../foo',
    './real/internal.bin','real/../real/internal.bin','alias/internal.bin','real//internal.bin'])
    assert.throws(()=>verifyLocalArtifact(root,file,hash),file);
  assert.throws(()=>verifyLocalArtifact(root,'empty','BAD'));
 }finally{rmSync(root,{recursive:true,force:true});}
});
