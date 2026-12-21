import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createHash,generateKeyPairSync,sign,createPublicKey
} from 'node:crypto';
import {
  verifyCompilerSourceBinaryBinding,
  COMPILER_ATTESTATION_PAYLOAD_TYPE as PT,
  COMPILER_ATTESTATION_PREDICATE_TYPE as PRED
} from '../lib/compiler_provenance.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const h40='a'.repeat(40),tree='b'.repeat(40);
const binary=Buffer.from([0x7f,0x45,0x4c,0x46,1,2,3,4,5]);
const keys=generateKeyPairSync('ed25519');
const other=generateKeyPairSync('ed25519');
const pem=keys.publicKey.export({format:'pem',type:'spki'});
const keyid=sha(keys.publicKey.export({format:'der',type:'spki'}));
const builderId='https://github.com/ores-truffle-oreslang/oreslang-source.llvm/actions/workflows/compiler-attest.yml@main';
const policy={
  sourceHead:h40,sourceTree:tree,compilerSha256:sha(binary),
  builderId,trustedKeySha256:keyid
};
function pae(type,payload) {
  const t=Buffer.from(type);
  return Buffer.concat([
    Buffer.from('DSSEv1 '+t.length+' '),t,
    Buffer.from(' '+payload.length+' '),payload
  ]);
}
function fixture(predicatePatch={},statementPatch={},signer=keys.privateKey) {
  const p={
    repository:'ores-truffle-oreslang/oreslang-source.llvm',
    sourceHead:h40,sourceTree:tree,builderId,
    buildRunId:424242,buildAttempt:1,
    executedSteps:['Checkout','Build official compiler','Run source tests'],
    ...predicatePatch
  };
  const s={
    _type:'https://in-toto.io/Statement/v1',
    subject:[{name:'oreslang-llvmc',digest:{sha256:sha(binary)}}],
    predicateType:PRED,predicate:p,...statementPatch
  };
  const bytes=Buffer.from(JSON.stringify(s));
  const signature=sign(null,pae(PT,bytes),signer);
  return {
    payloadType:PT,payload:bytes.toString('base64'),
    signatures:[{keyid,sig:signature.toString('base64')}]
  };
}
const verify=e=>verifyCompilerSourceBinaryBinding({
  envelopeJson:JSON.stringify(e),compilerBinary:binary,
  publicKeyPem:pem,expected:policy
});
const invalid=e=>assert.equal(verify(e).classification,'INVALID');

test('valid Ed25519 DSSE signature binds exact source HEAD/tree, compiler bytes and builder',()=>{
  const result=verify(fixture());
  assert.equal(result.classification,
    'SIGNED_SOURCE_BINARY_BINDING_EXTERNAL_BUILDER_REVIEW_REQUIRED');
  assert.equal(result.sourceHead,h40);
  assert.equal(result.sourceTree,tree);
  assert.equal(result.claimedStepCount,3);
  assert.equal(result.signedAttempt,1);
  assert.notEqual(result.classification,'GUEST_EXECUTED');
});

test('signed payload byte mutation rejected despite correct compiler SHA',()=>{
  const e=fixture();
  const decoded=Buffer.from(e.payload,'base64').toString('utf8');
  e.payload=Buffer.from(decoded.replace('"buildRunId":424242','"buildRunId":424243'))
    .toString('base64');
  invalid(e);
});

test('independent trusted signer identity cannot be swapped',()=>{
  const e=fixture({}, {},other.privateKey);
  invalid(e);
  const otherPem=other.publicKey.export({format:'pem',type:'spki'});
  const x=verifyCompilerSourceBinaryBinding({
    envelopeJson:JSON.stringify(e),compilerBinary:binary,
    publicKeyPem:otherPem,expected:policy
  });
  assert.equal(x.classification,'INVALID');
});

test('source HEAD, tree, builder and digest are signed, not caller-inferred',()=>{
  for(const change of [
    {sourceHead:'c'.repeat(40)}, {sourceTree:'d'.repeat(40)},
    {builderId:'https://evil.example/build'},
    {repository:'attacker/fork'},
    {buildRunId:0},{buildAttempt:0},{executedSteps:[]},
    {executedSteps:['Checkout','Checkout']},
    {executedSteps:['Checkout','Run\nforged job']}
  ]) invalid(fixture(change));
  invalid(fixture({},{
    subject:[{name:'oreslang-llvmc',digest:{sha256:'f'.repeat(64)}}]
  }));
  invalid(fixture({},{
    subject:[{name:'compiler',digest:{sha256:sha(binary)}}]
  }));
});

test('wrong compiler binary rejected even with correctly signed source claim',()=>{
  const e=fixture();
  const observed=verifyCompilerSourceBinaryBinding({
    envelopeJson:JSON.stringify(e),
    compilerBinary:Buffer.from([0x7f,0x45,0x4c,0x46,0,0]),
    publicKeyPem:pem,expected:policy
  });
  assert.equal(observed.classification,'INVALID');
});

test('ambiguous, duplicate, uncanonical and unexpected DSSE keys rejected',()=>{
  const e=fixture();
  for(const wrong of [
    {...e,payloadType:'application/unknown'},
    {...e,signatures:[]},
    {...e,signatures:[...e.signatures,...e.signatures]},
    {...e,extra:true},
    {...e,signatures:[{...e.signatures[0],keyid:'f'.repeat(64)}]},
    {...e,signatures:[{...e.signatures[0],sig:'$INVALID'}]},
    {...e,signatures:[{...e.signatures[0],sig:'AAAA'}]}
  ]) invalid(wrong);
  for(const raw of [
    JSON.stringify(e)+'\n',
    '{'+JSON.stringify(e).slice(1,-1)+',"payloadType":"'+PT+'"}',
    JSON.stringify(e).replace('"payload":','"payload":"@@","payload":')
  ]) {
    const x=verifyCompilerSourceBinaryBinding({
      envelopeJson:raw,compilerBinary:binary,publicKeyPem:pem,expected:policy
    });
    assert.equal(x.classification,'INVALID');
  }
});

test('canonical signed statement unknown type and unknown fields are rejected',()=>{
  invalid(fixture({}, {_type:'wrong'}));
  invalid(fixture({}, {unknown:true}));
  invalid(fixture({extra:true}));
  invalid(fixture({}, {subject:[]}));
  invalid(fixture({}, {predicateType:'https://slsa.dev/provenance/v1'}));
});

test('untrusted policy shape, key type and malformed binary are rejected',()=>{
  const e=fixture();
  for(const wrong of [
    {...policy,sourceHead:'h'.repeat(40)},
    {...policy,trustedKeySha256:'f'.repeat(64)},
    {...policy,extra:true},
    {...policy,builderId:'not-https'},
  ]) {
    const x=verifyCompilerSourceBinaryBinding({
      envelopeJson:JSON.stringify(e),compilerBinary:binary,
      publicKeyPem:pem,expected:wrong
    });
    assert.equal(x.classification,'INVALID');
  }
  const ec=generateKeyPairSync('ec',{namedCurve:'P-256'});
  const x=verifyCompilerSourceBinaryBinding({
    envelopeJson:JSON.stringify(e),compilerBinary:binary,
    publicKeyPem:ec.publicKey.export({format:'pem',type:'spki'}),
    expected:policy
  });
  assert.equal(x.classification,'INVALID');
  const noBytes=verifyCompilerSourceBinaryBinding({
    envelopeJson:JSON.stringify(e),compilerBinary:Buffer.alloc(0),
    publicKeyPem:pem,expected:policy
  });
  assert.equal(noBytes.classification,'INVALID');
});

test('provenance verifier rejects proxies, subclasses and hidden keys without traps',()=>{
 const e=fixture();
 let traps=0;
 const trap={get(){traps++;throw Error('get trap');},
   getPrototypeOf(){traps++;throw Error('prototype trap');},
   ownKeys(){traps++;throw Error('ownKeys trap');},
   getOwnPropertyDescriptor(){traps++;throw Error('descriptor trap');}};
 const options={envelopeJson:JSON.stringify(e),compilerBinary:binary,
   publicKeyPem:pem,expected:policy};
 assert.equal(verifyCompilerSourceBinaryBinding(new Proxy(options,trap)).classification,'INVALID');
 assert.equal(traps,0);
 class Bytes extends Uint8Array {}
 assert.equal(verifyCompilerSourceBinaryBinding({...options,
   compilerBinary:new Bytes(binary)}).classification,'INVALID');
 let called=0;const shadow=Buffer.from(binary);
 Object.defineProperty(shadow,'byteLength',{enumerable:false,configurable:true,
   get(){called++;return binary.length;}});
 assert.equal(verifyCompilerSourceBinaryBinding({...options,
   compilerBinary:shadow}).classification,'INVALID');
 assert.equal(called,0);
 const hidden={...policy,[Symbol('hidden')]:true};
 assert.equal(verifyCompilerSourceBinaryBinding({...options,expected:hidden}).classification,'INVALID');
 assert.equal(verifyCompilerSourceBinaryBinding({...options,
   expected:new Proxy(policy,trap)}).classification,'INVALID');
 assert.equal(traps,0);
});
