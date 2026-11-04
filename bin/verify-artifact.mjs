#!/usr/bin/env node
import {verifyLocalArtifact} from '../lib/artifact_integrity.mjs';
if(process.argv.length!==5){
  console.error('usage: node bin/verify-artifact.mjs ROOT RELATIVE_PATH SHA256');
  process.exit(2);
}
try{
  const r=verifyLocalArtifact(process.argv[2],process.argv[3],process.argv[4]);
  console.log('LOCAL_BYTES_VERIFIED '+r.sha256+' '+r.bytes);
}catch(e){
  console.error('REJECTED '+(e instanceof Error?e.message:'invalid'));
  process.exitCode=1;
}
