/* Local, non-promoting AttoXP compiler-input closure inventory.
 * This is not compiler-resolved input attestation, a signed build receipt,
 * or symlink-race-free proof. No v2 source-set digest is reinterpreted here. */
import {createHash} from 'node:crypto';
import {existsSync, lstatSync, readFileSync, readdirSync} from 'node:fs';
import {dirname, extname, isAbsolute, join, relative, resolve, sep} from 'node:path';
import {TextDecoder,types} from 'node:util';

const utf8 = new TextDecoder('utf-8', {fatal: true});
const MAX_FILES = 2048, MAX_BYTES = 32 * 1024 * 1024, MAX_FILE = 1024 * 1024;
const GUEST_EXPORTS = Object.freeze([
  'axp_guest_abi_major','axp_guest_abi_minor','axp_guest_init',
  'axp_guest_update','axp_guest_node_count','axp_guest_node_kind',
  'axp_guest_node_parent','axp_guest_node_action','axp_guest_node_text_len',
  'axp_guest_node_text_byte'
]);
function fail(message) { throw new Error('ATTOXP_INPUT_CLOSURE_DENIED: ' + message); }
function plainRelative(p) {
  return typeof p === 'string' && p.length > 0 && p.length <= 1024 &&
    !isAbsolute(p) && !p.includes('\\') && !p.includes(':') &&
    !/[\u0000-\u001f\u007f]/u.test(p) &&
    p.split('/').every(v => v && v !== '.' && v !== '..');
}
function inRoot(root, absolute) {
  const rel = relative(root, absolute).split(sep).join('/');
  if (!plainRelative(rel)) fail('path leaves or ambiguously names root');
  return rel;
}
function regularNoLinks(root, absolute, directory = false) {
  const rel = inRoot(root, absolute);
  let current = root;
  for (const part of rel.split('/')) {
    current = join(current, part);
    let stat;
    try { stat = lstatSync(current); }
    catch { fail('missing source or inaccessible component: ' + rel); }
    if (stat.isSymbolicLink()) fail('symlink source component: ' + rel);
  }
  const stat = lstatSync(absolute);
  if (directory ? !stat.isDirectory() : !stat.isFile())
    fail('non-' + (directory ? 'directory' : 'file') + ' source: ' + rel);
  if (!directory && stat.size > MAX_FILE) fail('oversize source: ' + rel);
  return rel;
}
function lex(source) {
  const tokens = [];
  let i = 0;
  while (i < source.length) {
    if (tokens.length > 100000) fail('lexer token budget exceeded');
    const c = source[i], d = source[i + 1];
    if (/\s/u.test(c)) { i++; continue; }
    if (c === '/' && d === '/') {
      i = source.indexOf('\n', i + 2);
      if (i < 0) break;
      continue;
    }
    if (c === '/' && d === '*') {
      const end = source.indexOf('*/', i + 2);
      if (end < 0) fail('unterminated block comment');
      i = end + 2; continue;
    }
    if (c === '"' || c === "'") {
      const quote = c, start = ++i;
      while (i < source.length && source[i] !== quote) {
        if (source[i] === '\\') i++;
        i++;
      }
      if (i >= source.length) fail('unterminated string');
      tokens.push({kind: 'string', value: source.slice(start, i)});
      i++; continue;
    }
    if (/[A-Za-z_]/u.test(c)) {
      const start = i++;
      while (i < source.length && /[A-Za-z0-9_]/u.test(source[i])) i++;
      tokens.push({kind: 'word', value: source.slice(start, i)});
      continue;
    }
    tokens.push({kind: 'punct', value: c});
    i++;
  }
  return tokens;
}
function imports(source) {
  const tokens = lex(source), found = [], aliases = new Set(), paths = new Set();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].kind !== 'word' || tokens[i].value !== 'import') continue;
    const a = tokens.slice(i + 1, i + 6);
    if (a.length !== 5 || a[0].value !== 'module' ||
        a[1].kind !== 'word' || !/^[a-z][a-z0-9_]*$/u.test(a[1].value) ||
        a[2].value !== 'from' || a[3].kind !== 'string' ||
        a[4].value !== ';') fail('unsupported or ambiguous import syntax');
    const alias = a[1].value, spec = a[3].value;
    if (aliases.has(alias) || paths.has(spec)) fail('duplicate import alias or path');
    aliases.add(alias); paths.add(spec);
    found.push({alias, spec});
    i += 5;
  }
  return found;
}
function resolveImport(root, from, spec) {
  if (typeof spec !== 'string' || spec.length === 0 || spec.length > 512 ||
      spec.includes('\\') || spec.includes(':') || spec.includes('//') ||
      /[\u0000-\u001f\u007f"']/u.test(spec)) fail('unsafe import path');
  let path;
  if (spec.startsWith('+')) {
    const trimmed = spec.slice(1).replace(/^\//u, '');
    if (!trimmed || trimmed.startsWith('/') || trimmed.startsWith('.')) fail('unsafe project-root import');
    path = resolve(root, trimmed);
  } else if (spec.startsWith('./') || spec.startsWith('../')) {
    path = resolve(dirname(from), spec);
  } else fail('import must use project-root + or explicit relative path');
  if (!extname(path)) path += '.atto';
  if (extname(path) !== '.atto') fail('import must resolve to .atto');
  inRoot(root, path);
  return path;
}
function u64(hash, value) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(value)); hash.update(b);
}
function frame(hash, bytes) { u64(hash, bytes.length); hash.update(bytes); }
function exactDataObject(value,fields,kind){
  if(!value||typeof value!=='object'||types.isProxy(value)||Array.isArray(value)||
     Object.getPrototypeOf(value)!==Object.prototype) fail('noncanonical '+kind);
  const descriptors=Object.getOwnPropertyDescriptors(value);
  const names=Reflect.ownKeys(descriptors);
  if(names.some(name=>typeof name!=='string')||names.length!==fields.length||
     fields.some(field=>!Object.hasOwn(descriptors,field)))
    fail('noncanonical '+kind);
  const result={};
  for(const field of fields){
    const descriptor=descriptors[field];
    if(!descriptor||!Object.hasOwn(descriptor,'value')||!descriptor.enumerable)
      fail('noncanonical '+kind);
    result[field]=descriptor.value;
  }
  return result;
}
function stringArray(value,kind){
  if(types.isProxy(value)||!Array.isArray(value)||
     Object.getPrototypeOf(value)!==Array.prototype)
    fail('noncanonical '+kind);
  const descriptors=Object.getOwnPropertyDescriptors(value);
  const names=Reflect.ownKeys(descriptors);
  const length=value.length;
  if(names.some(name=>typeof name!=='string')||
     names.length!==length+1||
     !Object.hasOwn(descriptors,'length')||
     !Object.hasOwn(descriptors.length,'value')||
     descriptors.length.value!==length)
    fail('noncanonical '+kind);
  const values=[];
  for(let i=0;i<length;i++){
    const cell=descriptors[i];
    if(!cell||!Object.hasOwn(cell,'value')||!cell.enumerable||
       typeof cell.value!=='string'||
       !/^[a-z][a-z0-9_]{0,127}$/u.test(cell.value))
      fail('noncanonical '+kind);
    values.push(cell.value);
  }
  return values;
}
function optionsFor(input) {
  const opt = input ?? {backend:'llvm', target:'host', treeShakeRoots:GUEST_EXPORTS};
  const options=exactDataObject(opt,['backend','target','treeShakeRoots'],
    'compiler options');
  if(options.backend!=='llvm'||typeof options.target!=='string'||
     !/^[a-z0-9-]{1,32}$/u.test(options.target))
    fail('noncanonical compiler options');
  const roots=stringArray(options.treeShakeRoots,'compiler options');
  if(roots.length===0||roots.length>128||new Set(roots).size!==roots.length)
    fail('noncanonical compiler options');
  return {backend:options.backend,target:options.target,
    treeShakeRoots:[...roots].sort()};
}
export function inspectInputClosure(args) {
  if (!args || typeof args !== 'object' || types.isProxy(args) ||
      Array.isArray(args) || Object.getPrototypeOf(args) !== Object.prototype)
    fail('noncanonical closure request');
  const argDescriptors = Object.getOwnPropertyDescriptors(args);
  const argNames = Reflect.ownKeys(argDescriptors);
  if (argNames.some(name => typeof name !== 'string') ||
      argNames.some(name => !['root','entry','compilerOptions'].includes(name)) ||
      !Object.hasOwn(argDescriptors, 'root') ||
      !Object.hasOwn(argDescriptors, 'entry') ||
      !Object.hasOwn(argDescriptors.root, 'value') ||
      !argDescriptors.root.enumerable ||
      !Object.hasOwn(argDescriptors.entry, 'value') ||
      !argDescriptors.entry.enumerable ||
      (Object.hasOwn(argDescriptors, 'compilerOptions') &&
       (!Object.hasOwn(argDescriptors.compilerOptions, 'value') ||
        !argDescriptors.compilerOptions.enumerable)))
    fail('noncanonical closure request');
  const rootArg = argDescriptors.root.value;
  const entry = argDescriptors.entry.value;
  const compilerOptions = Object.hasOwn(argDescriptors, 'compilerOptions') ?
    argDescriptors.compilerOptions.value : undefined;
  if (typeof rootArg !== 'string' || !rootArg) fail('explicit repository root required');
  if (!plainRelative(entry) || !entry.endsWith('.atto')) fail('entry must be a canonical relative .atto file');
  const root = resolve(rootArg);
  if (!lstatSync(root).isDirectory() || lstatSync(root).isSymbolicLink())
    fail('non-directory or symlink repository root');
  const entryAbs = resolve(root, entry), appDir = dirname(entryAbs);
  regularNoLinks(root, appDir, true);
  regularNoLinks(root, entryAbs);
  const options = optionsFor(compilerOptions);
  const files = new Map(), active = new Set(), done = new Set(), edges = [];
  let total = 0;
  function readSource(abs, role) {
    const rel = regularNoLinks(root, abs);
    if (files.has(rel)) {
      if (files.get(rel).role !== role) fail('input assigned conflicting roles');
      return files.get(rel).text;
    }
    const data = readFileSync(abs);
    if (data.length > MAX_FILE) fail('file changed size while reading');
    total += data.length;
    if (total > MAX_BYTES || files.size >= MAX_FILES) fail('input closure budget exceeded');
    let text;
    try { text = utf8.decode(data); } catch { fail('input is not valid UTF-8'); }
    files.set(rel, {role, data, text});
    return text;
  }
  function visit(abs) {
    const rel = inRoot(root, abs);
    if (active.has(rel)) fail('cyclic import: ' + rel);
    if (done.has(rel)) return;
    active.add(rel);
    const text = readSource(abs, 'atto-source');
    const seenResolved = new Set();
    for (const {alias, spec} of imports(text)) {
      const next = resolveImport(root, abs, spec);
      const to = inRoot(root, next);
      if (seenResolved.has(to)) fail('duplicate logical module identity in ' + rel);
      seenResolved.add(to);
      edges.push({from:rel, alias, to});
      visit(next);
    }
    active.delete(rel);
    done.add(rel);
  }
  // Conservative app source set, plus all direct and transitive external imports.
  function scanApp(dir, depth) {
    if (depth > 32) fail('app source directory nesting exceeded');
    regularNoLinks(root, dir, true);
    for (const dirent of readdirSync(dir, {withFileTypes:true})) {
      const child = join(dir, dirent.name);
      if (dirent.isSymbolicLink()) fail('symlink in app source tree');
      if (dirent.isDirectory()) scanApp(child, depth + 1);
      else if (dirent.isFile() && child.endsWith('.atto')) visit(child);
    }
  }
  const stringsSource = join(appDir, 'strings.axp');
  if (existsSync(stringsSource) && !existsSync(join(appDir, 'strings.atto')))
    fail('strings.axp exists without generated strings.atto');
  scanApp(appDir, 0);
  if (!done.has(entry)) visit(entryAbs);
  if (existsSync(stringsSource)) {
    readSource(stringsSource, 'generator-input');
  }
  const ordered = [...files].sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0);
  const h = createHash('sha256');
  h.update(Buffer.from('atto-xp-compiler-input-closure-v1\0'));
  frame(h, Buffer.from(entry));
  frame(h, Buffer.from(JSON.stringify(options)));
  u64(h, ordered.length);
  for (const [path, f] of ordered) {
    frame(h, Buffer.from(f.role));
    frame(h, Buffer.from(path));
    frame(h, f.data);
  }
  return {
    schema:'attolang.atto-xp.compiler-input-closure/1',
    classification:'LOCAL_UNAUTHENTICATED_NOT_CERTIFIED',
    entry, options, closureSha256:h.digest('hex'),
    inputs:ordered.map(([path,f]) => ({path, role:f.role, bytes:f.data.length,
      sha256:createHash('sha256').update(f.data).digest('hex')})),
    imports:edges.sort((a,b) => {
      const left=a.from+'\0'+a.alias+'\0'+a.to, right=b.from+'\0'+b.alias+'\0'+b.to;
      return left < right ? -1 : left > right ? 1 : 0;
    }),
  };
}
