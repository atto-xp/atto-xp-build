/* Read and SHA-256 check a REAL local artifact.
 * This validates bytes, NOT origin, provenance, signing, or target execution. */
import {openSync,closeSync,fstatSync,readSync,realpathSync,constants} from 'node:fs';
import {resolve,sep,relative,isAbsolute} from 'node:path';
import {createHash,timingSafeEqual} from 'node:crypto';
const HEX=/^[a-f0-9]{64}$/;
export function verifyLocalArtifact(root,file,expectedSha256) {
  if(typeof root!=='string' || typeof file!=='string' ||
     typeof expectedSha256!=='string' || !HEX.test(expectedSha256) ||
     !file || isAbsolute(file) || file.includes('\\') || file.includes('\0'))
    throw new TypeError('invalid root/path/digest');
  const rootPath=realpathSync(root);
  const selected=resolve(rootPath,file);
  const rel=relative(rootPath,selected);
  if(!rel || rel==='..' || rel.startsWith('..'+sep) || isAbsolute(rel))
    throw new TypeError('artifact outside root');
  const resolved=realpathSync(selected);
  const actualRel=relative(rootPath,resolved);
  if(!actualRel || actualRel==='..' || actualRel.startsWith('..'+sep) ||
     isAbsolute(actualRel))throw new TypeError('symlink escape');
  // O_NOFOLLOW prevents a final-component symlink swap at open time.
  const fd=openSync(selected,constants.O_RDONLY|constants.O_NOFOLLOW);
  try {
    const st=fstatSync(fd);
    if(!st.isFile() || st.size===0 || st.size>20*1024*1024)
      throw new TypeError('artifact is empty, oversized or not a file');
    const h=createHash('sha256');
    const buffer=Buffer.allocUnsafe(8192);
    let total=0;
    while(true){
      const count=readSync(fd,buffer,0,buffer.length,null);
      if(count===0)break;
      total+=count;
      if(total>20*1024*1024)throw new TypeError('artifact grew past quota');
      h.update(buffer.subarray(0,count));
    }
    const observed=h.digest();
    const expected=Buffer.from(expectedSha256,'hex');
    if(!timingSafeEqual(observed,expected))throw new Error('SHA-256 mismatch');
    return Object.freeze({sha256:expectedSha256,bytes:total,classification:'LOCAL_BYTES_VERIFIED'});
  } finally {closeSync(fd);}
}
