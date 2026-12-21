import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync, readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, dirname} from 'node:path';
import {spawnSync} from 'node:child_process';
import {inspectInputClosure} from '../lib/input_closure.mjs';

const ENTRY='apps/counter/main.atto';
function fixture(t) {
  const root=mkdtempSync(join(tmpdir(),'attoxp-closure-'));
  t.after(() => rmSync(root,{recursive:true,force:true}));
  const write=(path,bytes)=>{
    const target=join(root,path);
    mkdirSync(dirname(target),{recursive:true});
    writeFileSync(target,bytes);
  };
  write(ENTRY,'import module ui from "../../vendor/attoxp/ui";\nimport module strings from "./strings";\npub fnc main(): int { return ui.answer(); }\n');
  write('apps/counter/strings.atto','define module strings as\nend\n');
  write('apps/counter/strings.axp','title = "Count: 0"\n');
  write('vendor/attoxp/ui.atto','import module helper from "./helper";\ndefine module ui as\nend\n');
  write('vendor/attoxp/helper.atto','define module helper as\nend\n');
  return {root,write,scan:()=>inspectInputClosure({root,entry:ENTRY})};
}

test('E2E CLI inventory includes vendor transitive imports, generator inputs and exact frame',t=>{
  const f=fixture(t);
  const result=spawnSync(process.execPath,[new URL('../bin/verify-input-closure.mjs',import.meta.url).pathname,
    '--root',f.root,'--entry',ENTRY],{encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);
  const parsed=JSON.parse(result.stdout);
  assert.equal(parsed.schema,'attolang.atto-xp.compiler-input-closure/1');
  assert.equal(parsed.classification,'LOCAL_UNAUTHENTICATED_NOT_CERTIFIED');
  assert.equal(parsed.closureSha256.length,64);
  assert.deepEqual(parsed.inputs.map(x=>x.path),[
    'apps/counter/main.atto','apps/counter/strings.atto','apps/counter/strings.axp',
    'vendor/attoxp/helper.atto','vendor/attoxp/ui.atto']);
  assert.equal(parsed.inputs.find(x=>x.path.endsWith('strings.axp')).role,'generator-input');
  assert.equal(parsed.imports.length,3);
});
test('changing only a transitive vendored import changes the closure digest',t=>{
  const f=fixture(t);const first=f.scan().closureSha256;
  f.write('vendor/attoxp/helper.atto','define module helper as\nfnc answer(): int { return 42; }\nend\n');
  assert.notEqual(f.scan().closureSha256,first);
});
test('changing only a direct imported vendor source changes the digest',t=>{
  const f=fixture(t);const first=f.scan().closureSha256;
  f.write('vendor/attoxp/ui.atto','import module helper from "./helper";\n// security relevant change\n');
  assert.notEqual(f.scan().closureSha256,first);
});
test('generated strings input changes closure without rewriting main.atto',t=>{
  const f=fixture(t);const initial=f.scan().closureSha256;
  f.write('apps/counter/strings.axp','title = "Count: 1"\n');
  assert.notEqual(f.scan().closureSha256,initial);
});
test('generated strings .atto must exist when strings.axp is present',t=>{
  const f=fixture(t);rmSync(join(f.root,'apps/counter/strings.atto'));
  assert.throws(()=>f.scan(),/strings\.axp exists without generated strings\.atto/);
});
test('same-content renaming of an imported module changes closure hash',t=>{
  const f=fixture(t), before=f.scan().closureSha256;
  f.write('vendor/attoxp/helper2.atto',readFileSync(join(f.root,'vendor/attoxp/helper.atto')));
  f.write('vendor/attoxp/ui.atto','import module helper from "./helper2";\ndefine module ui as\nend\n');
  assert.notEqual(f.scan().closureSha256,before);
});
test('import cycle is denied including through vendor transitive edges',t=>{
  const f=fixture(t);
  f.write('vendor/attoxp/helper.atto','import module ui from "./ui";\n');
  assert.throws(()=>f.scan(),/cyclic import/);
});
test('duplicate alias and same resolved module identity are both denied',t=>{
  const f=fixture(t);
  f.write(ENTRY,'import module one from "../../vendor/attoxp/ui";\nimport module one from "./strings";\n');
  assert.throws(()=>f.scan(),/duplicate import alias/);
  f.write(ENTRY,'import module one from "../../vendor/attoxp/ui";\nimport module two from "../../vendor/attoxp/ui.atto";\n');
  assert.throws(()=>f.scan(),/duplicate logical module identity/);
});
test('unsupported, escaped, missing and absolute imports are denied',t=>{
  const f=fixture(t);
  for (const spec of ['/etc/passwd','../../../escape','./missing','http://evil','./x\\y','./file.js']) {
    f.write(ENTRY,'import module bad from "' + spec + '";\n');
    assert.throws(()=>f.scan(),undefined,'accepted import ' + spec);
  }
  f.write(ENTRY,'import ui from "./strings";\n');
  assert.throws(()=>f.scan(),/unsupported or ambiguous import/);
});
test('symlinked leaf and symlinked ancestor directories are denied',t=>{
  const f=fixture(t);
  symlinkSync(join(f.root,'vendor/attoxp/helper.atto'),join(f.root,'vendor/attoxp/linked.atto'));
  f.write('vendor/attoxp/ui.atto','import module linked from "./linked";\n');
  assert.throws(()=>f.scan(),/symlink/);
  rmSync(join(f.root,'vendor/attoxp/linked.atto'));
  mkdirSync(join(f.root,'outside'));
  symlinkSync(join(f.root,'outside'),join(f.root,'vendor/attoxp/linkdir'));
  f.write('vendor/attoxp/ui.atto','import module linked from "./linkdir/lib";\n');
  assert.throws(()=>f.scan(),/symlink/);
});
test('root-prefixed + module discovery is restricted to the supplied root',t=>{
  const f=fixture(t);
  f.write('lib/extra.atto','define module extra as\nend\n');
  f.write(ENTRY,'import module extra from "+lib/extra";\n');
  assert.ok(f.scan().inputs.some(x=>x.path==='lib/extra.atto'));
  f.write(ENTRY,'import module extra from "+../outside";\n');
  assert.throws(()=>f.scan(),/root|path/);
});
test('comments and ordinary string literals do not synthesize phantom imports',t=>{
  const f=fixture(t);
  f.write(ENTRY,'// import module fake from "./absent";\n/* import module fake from "./absent"; */\nfnc f(): int { let msg = "import module fake from ./absent;"; return 1; }\n');
  assert.equal(f.scan().imports.length,0);
});
test('same bytes with different compiler target or roots cannot share closure hash',t=>{
  const f=fixture(t), base=f.scan();
  const ios=inspectInputClosure({root:f.root,entry:ENTRY,compilerOptions:{backend:'llvm',target:'ios-sim',treeShakeRoots:['axp_guest_init']}});
  const android=inspectInputClosure({root:f.root,entry:ENTRY,compilerOptions:{backend:'llvm',target:'android',treeShakeRoots:['axp_guest_init']}});
  assert.notEqual(base.closureSha256,ios.closureSha256);
  assert.notEqual(ios.closureSha256,android.closureSha256);
});
test('noncanonical compiler options and oversized source reject',t=>{
  const f=fixture(t);
  assert.throws(()=>inspectInputClosure({root:f.root,entry:ENTRY,
    compilerOptions:{backend:'llvm',target:'host',treeShakeRoots:['same','same']}}),/options/);
  f.write('vendor/attoxp/helper.atto','x'.repeat(1024*1024+1));
  assert.throws(()=>f.scan(),/oversize/);
});
test('CLI returns nonzero on tampered input and never produces certified PASS',t=>{
  const f=fixture(t);
  f.write(ENTRY,'import module broken from "../../../outside";\n');
  const result=spawnSync(process.execPath,[new URL('../bin/verify-input-closure.mjs',import.meta.url).pathname,
    '--root',f.root,'--entry',ENTRY],{encoding:'utf8'});
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/ATTOXP_INPUT_CLOSURE_DENIED/);
  assert.equal(result.stdout,'');
});

test('mutation witness: removing recursive import traversal makes vendor mutation invisible',async t=>{
  const {pathToFileURL}=await import('node:url');
  const f=fixture(t);
  const original=readFileSync(new URL('../lib/input_closure.mjs',import.meta.url),'utf8');
  assert.ok(original.includes('visit(next);'));
  const mutant=original.replace('visit(next);','/* deliberately broken recursive dependency walk */');
  const isolated=join(f.root,'mutant.mjs');
  writeFileSync(isolated,mutant);
  const broken=await import(pathToFileURL(isolated).href);
  const before=broken.inspectInputClosure({root:f.root,entry:ENTRY}).closureSha256;
  f.write('vendor/attoxp/helper.atto','define module helper as\nfnc edited(): int { return 999; }\nend\n');
  const after=broken.inspectInputClosure({root:f.root,entry:ENTRY}).closureSha256;
  // This is the test-only vulnerable implementation. It must NOT notice
  // the changed imported vendor input, so the real requirement kills it.
  assert.equal(before,after);
  assert.throws(()=>assert.notEqual(before,after));
});
test('closure digest is independent of absolute checkout location',t=>{
  const first=fixture(t), second=fixture(t);
  assert.notEqual(first.root,second.root);
  assert.equal(first.scan().closureSha256,second.scan().closureSha256);
});
test('a new unimported .atto app source is conservatively bound',t=>{
  const f=fixture(t), before=f.scan().closureSha256;
  f.write('apps/counter/extra.atto','define module extra as\nend\n');
  assert.notEqual(f.scan().closureSha256,before);
});
test('invalid UTF-8 and lexical token floods are rejected',t=>{
  const f=fixture(t);
  f.write('vendor/attoxp/helper.atto',Buffer.from([0xff,0xfe]));
  assert.throws(()=>f.scan(),/UTF-8/);
  f.write('vendor/attoxp/helper.atto','.'.repeat(100500));
  assert.throws(()=>f.scan(),/lexer token budget exceeded/);
});
test('CLI rejects an omitted transitive vendor input with an explicit fail-closed marker',t=>{
  const f=fixture(t);
  rmSync(join(f.root,'vendor/attoxp/helper.atto'));
  const result=spawnSync(process.execPath,[new URL('../bin/verify-input-closure.mjs',import.meta.url).pathname,
    '--root',f.root,'--entry',ENTRY],{encoding:'utf8'});
  assert.notEqual(result.status,0);
  assert.equal(result.stdout,'');
  assert.match(result.stderr,/ATTOXP_INPUT_CLOSURE_DENIED/);
});

test('inventory edges use locale-independent code-unit ordering',t=>{
  const f=fixture(t);
  f.write(ENTRY,'import module z from "./strings";\nimport module a from "../../vendor/attoxp/ui";\n');
  f.write('apps/counter/Z.atto','import module one from "./strings";\n');
  f.write('apps/counter/a.atto','import module one from "./strings";\n');
  const report=f.scan();
  const keys=report.imports.map(x=>x.from+'\\0'+x.alias+'\\0'+x.to);
  assert.deepEqual(keys,[...keys].sort());
  assert.equal(report.imports[0].from,'apps/counter/Z.atto');
});

test('compiler options reject proxies, accessors, symbols and proxied root arrays',t=>{
 const f=fixture(t);
 let traps=0;
 const trap={get(){traps++;throw Error('get trap');},
   getPrototypeOf(){traps++;throw Error('prototype trap');},
   ownKeys(){traps++;throw Error('ownKeys trap');},
   getOwnPropertyDescriptor(){traps++;throw Error('descriptor trap');}};
 const opts={backend:'llvm',target:'host',treeShakeRoots:['axp_guest_init']};
 assert.throws(()=>inspectInputClosure({root:f.root,entry:ENTRY,
   compilerOptions:new Proxy(opts,trap)}),/noncanonical compiler options/);
 assert.throws(()=>inspectInputClosure({root:f.root,entry:ENTRY,
   compilerOptions:{...opts,treeShakeRoots:new Proxy(['axp_guest_init'],trap)}}),
   /noncanonical compiler options/);
 assert.equal(traps,0);
 let called=0;
 const accessor={...opts};
 Object.defineProperty(accessor,'backend',{enumerable:true,get(){called++;return 'llvm';}});
 assert.throws(()=>inspectInputClosure({root:f.root,entry:ENTRY,
   compilerOptions:accessor}),/noncanonical compiler options/);
 const rootGetter=[...opts.treeShakeRoots];
 Object.defineProperty(rootGetter,0,{enumerable:true,configurable:true,
   get(){called++;return 'axp_guest_init';}});
 assert.throws(()=>inspectInputClosure({root:f.root,entry:ENTRY,
   compilerOptions:{...opts,treeShakeRoots:rootGetter}}),/noncanonical compiler options/);
 assert.equal(called,0);
 assert.throws(()=>inspectInputClosure({root:f.root,entry:ENTRY,
   compilerOptions:{...opts,[Symbol('hidden')]:true}}),/noncanonical compiler options/);
 assert.ok(inspectInputClosure({root:f.root,entry:ENTRY,compilerOptions:opts}).closureSha256);
});

test('closure request rejects proxies, accessors and hidden or extra envelope fields',t=>{
 const f=fixture(t);
 let traps=0;
 const trap={get(){traps++;throw Error('get trap');},
   getPrototypeOf(){traps++;throw Error('prototype trap');},
   ownKeys(){traps++;throw Error('ownKeys trap');},
   getOwnPropertyDescriptor(){traps++;throw Error('descriptor trap');}};
 assert.throws(()=>inspectInputClosure(new Proxy({root:f.root,entry:ENTRY},trap)),
   /noncanonical closure request/);
 assert.equal(traps,0);
 let called=0;
 const accessor={root:f.root,entry:ENTRY};
 Object.defineProperty(accessor,'entry',{enumerable:true,get(){called++;return ENTRY;}});
 assert.throws(()=>inspectInputClosure(accessor),/noncanonical closure request/);
 assert.equal(called,0);
 assert.throws(()=>inspectInputClosure({root:f.root,entry:ENTRY,extra:true}),
   /noncanonical closure request/);
 assert.throws(()=>inspectInputClosure({root:f.root,entry:ENTRY,
   [Symbol('hidden')]:true}),/noncanonical closure request/);
 const hidden={root:f.root,entry:ENTRY};
 Object.defineProperty(hidden,'root',{value:f.root,enumerable:false});
 assert.throws(()=>inspectInputClosure(hidden),/noncanonical closure request/);
 assert.ok(inspectInputClosure({root:f.root,entry:ENTRY}).closureSha256);
});
