/* Byte-level SHA256 verification only. Not codesigning or provenance proof. */
import {types} from 'node:util';
import {createHash,timingSafeEqual} from 'node:crypto';

const SHA256=/^[0-9a-f]{64}$/;
const MAX_ARTIFACT_BYTES=128 * 1024 * 1024;
const VIEW_PROTOTYPES=new Set([Buffer.prototype,Uint8Array.prototype]);
const INDEX=/^(0|[1-9][0-9]*)$/;
function ownedBytes(value){
  if(types.isProxy(value)||!ArrayBuffer.isView(value)||
     !VIEW_PROTOTYPES.has(Object.getPrototypeOf(value))) return null;
  const descriptors=Object.getOwnPropertyDescriptors(value);
  const names=Reflect.ownKeys(descriptors);
  const length=names.length;
  if(length===0||length>MAX_ARTIFACT_BYTES||
     names.some(name=>typeof name!=='string'||
       !INDEX.test(name)||Number(name)>=length)) return null;
  for(let i=0;i<length;i++){
    const cell=descriptors[i];
    if(!cell||!Object.hasOwn(cell,'value')||!cell.enumerable)return null;
  }
  const owned=Buffer.alloc(length);
  owned.set(new Uint8Array(value.buffer,value.byteOffset,length));
  return owned;
}
export function verifyArtifactBytes(bytes,expectedSha256) {
  const owned=ownedBytes(bytes);
  if (!owned ||
      typeof expectedSha256!=='string' || !SHA256.test(expectedSha256))
    return Object.freeze({classification:'INVALID'});
  // Fully digest provided bytes; never trust a manifest-provided assertion
  // that an artifact is itself the signed/built package.
  const actual=createHash('sha256').update(owned).digest();
  const expected=Buffer.from(expectedSha256,'hex');
  return Object.freeze({classification:timingSafeEqual(actual,expected) ?
    'BYTES_MATCH_DIGEST_UNAUTHENTICATED' : 'DIGEST_MISMATCH'});
}
