/* AttoXP compiled-LLVM provenance verifier.
 * Verify a narrowly scoped DSSE Ed25519 source/binary binding assertion.
 * A mathematically valid signature is NOT proof the builder is trustworthy,
 * that the reported CI steps ran, or that the claimed source was built.
 */
import {types} from 'node:util';
import {createHash,createPublicKey,verify,timingSafeEqual} from 'node:crypto';

const H40=/^[0-9a-f]{40}$/;
const H64=/^[0-9a-f]{64}$/;
const PT='application/vnd.in-toto+json';
const ST='https://in-toto.io/Statement/v1';
const PRED='https://attolang.dev/attestations/compiler-source-binary-binding/v1';
const REPO='ores-truffle-oreslang/oreslang-source.llvm';
const VIEW_PROTOTYPES=new Set([Buffer.prototype,Uint8Array.prototype]);
const INDEX=/^(0|[1-9][0-9]*)$/;
const MAX_BINARY=128*1024*1024;

function deny(reason) { throw new TypeError(reason); }
function exactly(value,fields) {
  if(!value || Array.isArray(value) || typeof value!=='object' ||
     types.isProxy(value) || Object.getPrototypeOf(value)!==Object.prototype)
    deny('non-object');
  const ds=Object.getOwnPropertyDescriptors(value);
  const names=Reflect.ownKeys(ds);
  if(names.some(name=>typeof name!=='string') ||
     names.length!==fields.length ||
     fields.some(field=>!Object.hasOwn(ds,field)))
    deny('missing or extra fields');
  for(const name of names)
    if(!Object.hasOwn(ds[name],'value')) deny('accessor field');
  return ds;
}
function parseCanonical(raw,cap) {
  if(typeof raw!=='string' || Buffer.byteLength(raw,'utf8')>cap || !raw)
    deny('payload size');
  const value=JSON.parse(raw);
  if(JSON.stringify(value)!==raw) deny('noncanonical or ambiguous JSON');
  return value;
}
function decodeStrictBase64(s,cap) {
  if(typeof s!=='string' || s.length===0 || s.length>cap*2 ||
     !/^[A-Za-z0-9+/]+={0,2}$/.test(s))
    deny('bad base64');
  const b=Buffer.from(s,'base64');
  if(b.length===0 || b.length>cap || b.toString('base64')!==s)
    deny('noncanonical base64');
  return b;
}
function pae(type,payload) {
  const t=Buffer.from(type,'utf8');
  return Buffer.concat([
    Buffer.from('DSSEv1 '+t.length+' ','ascii'),t,
    Buffer.from(' '+payload.length+' ','ascii'),payload
  ]);
}
function positive(x) { return Number.isSafeInteger(x) && x>0; }
function hash(x) { return createHash('sha256').update(x).digest(); }
function eqHashHex(expected,b) {
  return H64.test(expected) &&
    timingSafeEqual(Buffer.from(expected,'hex'),hash(b));
}
function ownedCompilerBinary(value) {
  if(types.isProxy(value)||!ArrayBuffer.isView(value)||
     !VIEW_PROTOTYPES.has(Object.getPrototypeOf(value))) return null;
  const descriptors=Object.getOwnPropertyDescriptors(value);
  const names=Reflect.ownKeys(descriptors);
  const length=names.length;
  if(length===0||length>MAX_BINARY||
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
export const COMPILER_ATTESTATION_PAYLOAD_TYPE=PT;
export const COMPILER_ATTESTATION_PREDICATE_TYPE=PRED;

/* Both trusted public key SHA-256 (SPKI DER) and expected compiler source
 * identity MUST come from a separate reviewed trust-policy configuration.
 * These function parameters are NOT themselves an authenticated trust root.
 */
export function verifyCompilerSourceBinaryBinding(options) {
  try {
    if(!options || typeof options!=='object' || types.isProxy(options) ||
       Array.isArray(options) || Object.getPrototypeOf(options)!==Object.prototype)
      deny('invalid verifier arguments');
    const optionDescriptors=Object.getOwnPropertyDescriptors(options);
    const optionNames=Reflect.ownKeys(optionDescriptors);
    const optionFields=['envelopeJson','publicKeyPem','compilerBinary','expected'];
    if(optionNames.some(name=>typeof name!=='string') ||
       optionNames.length!==optionFields.length ||
       optionFields.some(name=>!Object.hasOwn(optionDescriptors,name)))
      deny('invalid verifier arguments');
    for(const name of optionNames)
      if(!Object.hasOwn(optionDescriptors[name],'value'))
        deny('accessor verifier argument');
    const envelopeJson=optionDescriptors.envelopeJson.value;
    const publicKeyPem=optionDescriptors.publicKeyPem.value;
    const compilerBinary=optionDescriptors.compilerBinary.value;
    const expected=optionDescriptors.expected.value;

    exactly(expected,['sourceHead','sourceTree','compilerSha256',
                      'builderId','trustedKeySha256']);
    if(!H40.test(expected.sourceHead) || !H40.test(expected.sourceTree) ||
       !H64.test(expected.compilerSha256) || !H64.test(expected.trustedKeySha256) ||
       typeof expected.builderId!=='string' ||
       !/^https:\/\/[A-Za-z0-9./_@:-]{1,384}$/.test(expected.builderId))
      deny('invalid policy constraints');
    const binary=ownedCompilerBinary(compilerBinary);
    if(!binary) deny('compiler bytes absent');
    if(!eqHashHex(expected.compilerSha256,binary))
      deny('compiler byte digest mismatch');
    if(typeof publicKeyPem!=='string' || publicKeyPem.length>4096)
      deny('untrusted key input');
    const pub=createPublicKey(publicKeyPem);
    if(pub.asymmetricKeyType!=='ed25519') deny('expected Ed25519 key');
    const der=pub.export({format:'der',type:'spki'});
    if(!eqHashHex(expected.trustedKeySha256,der))
      deny('key not pinned to independent trust root');

    const e=parseCanonical(envelopeJson,16*1024);
    exactly(e,['payloadType','payload','signatures']);
    if(e.payloadType!==PT || !Array.isArray(e.signatures) ||
       e.signatures.length!==1) deny('unknown DSSE payload or signatures');
    const entry=e.signatures[0];
    exactly(entry,['keyid','sig']);
    if(entry.keyid!==expected.trustedKeySha256)
      deny('unapproved signing identity');
    const signature=decodeStrictBase64(entry.sig,64);
    if(signature.length!==64) deny('invalid Ed25519 signature size');
    const bytes=decodeStrictBase64(e.payload,8*1024);
    const statement=parseCanonical(bytes.toString('utf8'),8*1024);
    exactly(statement,['_type','subject','predicateType','predicate']);
    if(statement._type!==ST || statement.predicateType!==PRED ||
       !Array.isArray(statement.subject) || statement.subject.length!==1)
      deny('unexpected statement type/subjects');
    const subject=statement.subject[0];
    exactly(subject,['name','digest']);
    exactly(subject.digest,['sha256']);
    if(subject.name!=='oreslang-llvmc' ||
       subject.digest.sha256!==expected.compilerSha256)
      deny('unbound compiler subject');
    const p=statement.predicate;
    exactly(p,['repository','sourceHead','sourceTree','builderId',
               'buildRunId','buildAttempt','executedSteps']);
    if(p.repository!==REPO || p.sourceHead!==expected.sourceHead ||
       p.sourceTree!==expected.sourceTree || p.builderId!==expected.builderId ||
       !positive(p.buildRunId) || !positive(p.buildAttempt) ||
       !Array.isArray(p.executedSteps) ||
       p.executedSteps.length===0 || p.executedSteps.length>80 ||
       p.executedSteps.some(x=>typeof x!=='string' ||
         !/^[A-Za-z0-9 _./()-]{1,100}$/.test(x)) ||
       new Set(p.executedSteps).size!==p.executedSteps.length)
      deny('source/build provenance mismatch');
    // These are claims *made by the signer*. Validate the independent
    // GitHub run/attempt/steps against GitHub separately before promotion.
    if (!verify(null,pae(PT,bytes),pub,signature))
      deny('Ed25519 signature invalid');
    return Object.freeze({
      classification:'SIGNED_SOURCE_BINARY_BINDING_EXTERNAL_BUILDER_REVIEW_REQUIRED',
      sourceHead:expected.sourceHead,
      sourceTree:expected.sourceTree,
      compilerSha256:expected.compilerSha256,
      signedRunId:p.buildRunId,
      signedAttempt:p.buildAttempt,
      claimedStepCount:p.executedSteps.length
    });
  } catch(error) {
    return Object.freeze({classification:'INVALID',
      reason:error instanceof Error?error.message:'invalid attestation'});
  }
}
