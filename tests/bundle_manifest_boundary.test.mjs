import test from 'node:test';
import assert from 'node:assert/strict';
import {examinePlan,parseManifest} from '../lib/bundle_manifest.mjs';
const forty='a'.repeat(40),sixtyfour='b'.repeat(64);
function valid(){return {
  schema:'attolang.atto-xp.build-plan/1',target:'ios-arm64',abi:{major:1,minor:0},
  source:{entry:'src/counter.atto',commit:forty,tree:forty,fixtureSha256:sixtyfour},
  compiler:{backend:'llvm',sourceCommit:forty,binarySha256:sixtyfour},
  delivery:{kind:'bundled-aot',downloadedExecutableCode:false,signatureRequired:true},
  permissions:{network:false,camera:false,location:false}
};}
function hostileProxy(value,called){
  return new Proxy(value,{
    getPrototypeOf(){called.push('getPrototypeOf');throw Error('executed getPrototypeOf');},
    ownKeys(){called.push('ownKeys');throw Error('executed ownKeys');},
    getOwnPropertyDescriptor(){called.push('getOwnPropertyDescriptor');throw Error('executed descriptor');},
    get(){called.push('get');throw Error('executed get');}
  });
}
test('untrusted root Proxy is rejected before any reflection or property trap',()=>{
  const called=[];
  assert.equal(examinePlan(hostileProxy(valid(),called)).classification,'INVALID');
  assert.deepEqual(called,[]);
});
test('each nested evidence or permission Proxy is rejected before traps',()=>{
  for(const field of ['abi','source','compiler','delivery','permissions']){
    const p=valid(),called=[];
    p[field]=hostileProxy(p[field],called);
    assert.equal(examinePlan(p).classification,'INVALID',field);
    assert.deepEqual(called,[],field);
  }
});
test('revoked root and nested Proxies reject fail closed without entering traps',()=>{
  const root=Proxy.revocable(valid(),{});root.revoke();
  assert.equal(examinePlan(root.proxy).classification,'INVALID');
  const p=valid(),nested=Proxy.revocable(p.permissions,{});
  nested.revoke();p.permissions=nested.proxy;
  assert.equal(examinePlan(p).classification,'INVALID');
});
test('symbol-own keys do not silently bypass exact manifest shape',()=>{
  for(const field of [null,'abi','source','compiler','delivery','permissions']){
    const p=valid(),target=field?p[field]:p;
    Object.defineProperty(target,Symbol('hiddenAuthority'),{value:true,enumerable:false});
    assert.equal(examinePlan(p).classification,'INVALID',String(field));
  }
});
test('delimiter-combined names do not impersonate separate required keys',()=>{
  const p=valid();
  delete p.abi.major; delete p.abi.minor;
  p.abi['major|minor']=1;
  assert.equal(examinePlan(p).classification,'INVALID');
});
test('valid plain and parsed canonical input remains shape-valid and non-promoting',()=>{
  const p=valid();
  assert.equal(examinePlan(p).classification,'PLAN_SHAPE_VALID_UNAUTHENTICATED');
  assert.equal(examinePlan(parseManifest(JSON.stringify(p))).classification,
    'PLAN_SHAPE_VALID_UNAUTHENTICATED');
});

test('hidden plan fields are rejected',()=>{
  const plan=valid();
  Object.defineProperty(plan,'target',{value:'ios-arm64',enumerable:false});
  assert.equal(examinePlan(plan).classification,'INVALID');
});
