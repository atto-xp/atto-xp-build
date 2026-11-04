/* Execute only a freshly staged, hash-verified native fixture.
 * This is local host evidence, NOT proof of code signing, guest compilation,
 * sandbox isolation, or private-source authorization. */
import {spawnSync} from 'node:child_process';
import {
  mkdtempSync,openSync,closeSync,fstatSync,readSync,writeSync,
  fchmodSync,rmSync,constants
} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {verifyLocalArtifact} from './artifact_integrity.mjs';

const MAX_EXECUTABLE_BYTES=20*1024*1024;
function stageExecutable(root,file,stagedPath) {
  // The caller verified the original path's contents. Copy by descriptor,
  // without following a final symlink, into an owner-private fresh directory.
  // Verify the staged bytes again *after* the copy, before execution.
  const input=openSync(resolve(root,file),
    constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const st=fstatSync(input);
    if(!st.isFile() || st.size<=0 || st.size>MAX_EXECUTABLE_BYTES ||
       !(st.mode & 0o111))
      throw new TypeError('native fixture must be a bounded executable file');
    const output=openSync(stagedPath,
      constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
    try {
      const buffer=Buffer.allocUnsafe(8192);
      let total=0;
      while(true) {
        const count=readSync(input,buffer,0,buffer.length,null);
        if(!count) break;
        total+=count;
        if(total>MAX_EXECUTABLE_BYTES)
          throw new TypeError('native fixture grew past quota');
        let written=0;
        while(written<count) {
          const n=writeSync(output,buffer,written,count-written);
          if(n<=0) throw new Error('short native fixture staging write');
          written+=n;
        }
      }
      if(!total) throw new TypeError('native fixture is empty');
      fchmodSync(output,0o500);
    } finally {closeSync(output);}
  } finally {closeSync(input);}
}

function requireNativeBinary(executable) {
  // A shell script can exit 42 as well, but is not a native executable.
  // Reject shebangs, text fixtures and alien formats before claiming native.
  const fd=openSync(executable,constants.O_RDONLY|constants.O_NOFOLLOW);
  try {
    const magic=Buffer.alloc(4);
    if(readSync(fd,magic,0,4,0)!==4)
      throw new TypeError('native binary header missing');
    const elf=magic.equals(Buffer.from([0x7f,0x45,0x4c,0x46]));
    const macho=magic.equals(Buffer.from([0xcf,0xfa,0xed,0xfe])) ||
      magic.equals(Buffer.from([0xfe,0xed,0xfa,0xcf])) ||
      magic.equals(Buffer.from([0xca,0xfe,0xba,0xbe])) ||
      magic.equals(Buffer.from([0xbe,0xba,0xfe,0xca]));
    if((process.platform==='linux' && !elf) ||
       (process.platform==='darwin' && !macho) ||
       (process.platform!=='linux' && process.platform!=='darwin'))
      throw new TypeError('native binary format not supported');
  } finally {closeSync(fd);}
}

export function runPinnedNativeFixture(root,file,sha256,expectedExit=42){
  if(typeof file!=='string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(file) ||
     !Number.isInteger(expectedExit) || expectedExit<0 || expectedExit>255)
    throw new TypeError('invalid executable fixture request');
  verifyLocalArtifact(root,file,sha256);
  const isolated=mkdtempSync(join(tmpdir(),'attoxp-native-'));
  try {
    const executable=join(isolated,'guest');
    stageExecutable(root,file,executable);
    const proof=verifyLocalArtifact(isolated,'guest',sha256);
    requireNativeBinary(executable);
    const outcome=spawnSync(executable,[],{
      cwd:isolated,shell:false,encoding:'utf8',
      timeout:5000,maxBuffer:4096,input:'',
      // Never inherit LD_PRELOAD, DYLD_*, or an application-controlled
      // environment into a claimed local native execution receipt.
      env:{PATH:'/usr/bin:/bin',HOME:isolated,LANG:'C',LC_ALL:'C'}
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
  } finally {rmSync(isolated,{recursive:true,force:true});}
}
