/* Local, non-promoting AttoXP compiler-input closure inventory.
 * This is not compiler-resolved input attestation, a signed build receipt,
 * or symlink-race-free proof. No v2 source-set digest is reinterpreted here. */
import {createHash} from 'node:crypto';
import {existsSync, lstatSync, readFileSync, readdirSync} from 'node:fs';
import {dirname, extname, isAbsolute, join, relative, resolve, sep} from 'node:path';
import {TextDecoder, types} from 'node:util';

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
function optionsFor(input) {
  const opt = input ?? {backend:'llvm', target:'host', treeShakeRoots:GUEST_EXPORTS};
  // Library callers may supply options from untrusted data. Proxy reflection
  // and accessor reads must never run while checking compiler-input identity.
  if (!opt || typeof opt !== 'object' || types.isProxy(opt) || Array.isArray(opt) ||
      Object.getPrototypeOf(opt) !== Object.prototype) fail('noncanonical compiler options');
  const keys = Reflect.ownKeys(opt);
  const fields = ['backend','target','treeShakeRoots'];
  if (keys.length !== fields.length ||
      keys.some(k => typeof k !== 'string' || !fields.includes(k)))
    fail('noncanonical compiler options');
  const descriptors = Object.getOwnPropertyDescriptors(opt);
  if (Object.values(descriptors).some(d => !Object.hasOwn(d, 'value')))
    fail('compiler options must be own data');
  const backend = descriptors.backend.value;
  const target = descriptors.target.value;
  const roots = descriptors.treeShakeRoots.value;
  if (backend !== 'llvm' || typeof target !== 'string' ||
      !/^[a-z0-9-]{1,32}$/u.test(target) || types.isProxy(roots) ||
      !Array.isArray(roots) || Object.getPrototypeOf(roots) !== Array.prototype ||
      roots.length === 0 || roots.length > 128) fail('noncanonical compiler options');
  const rootDescriptors = Object.getOwnPropertyDescriptors(roots);
  // A dense ordinary array has exactly the own keys 0..N-1 and 'length'.
  // Reject sparse indices, hidden Symbols, custom fields and accessors.
  if (Reflect.ownKeys(rootDescriptors).length !== roots.length + 1)
    fail('noncanonical compiler options');
  const treeShakeRoots = [];
  for (let i = 0; i < roots.length; i++) {
    const descriptor = rootDescriptors[String(i)];
    if (!descriptor || !Object.hasOwn(descriptor, 'value') ||
        typeof descriptor.value !== 'string' ||
        !/^[a-z][a-z0-9_]{0,127}$/u.test(descriptor.value))
      fail('noncanonical compiler options');
    treeShakeRoots.push(descriptor.value);
  }
  if (new Set(treeShakeRoots).size !== treeShakeRoots.length)
    fail('duplicate compiler tree-shake roots');
  return {backend, target, treeShakeRoots:treeShakeRoots.sort()};
}
export function inspectInputClosure(request = {}) {
  // The outer request is also an untrusted object: destructuring a Proxy or
  // accessor here would execute caller code before any options validation.
  if (!request || typeof request !== 'object' || types.isProxy(request) ||
      Array.isArray(request) || Object.getPrototypeOf(request) !== Object.prototype)
    fail('noncanonical closure request');
  const requestKeys = Reflect.ownKeys(request);
  const allowed = ['root','entry','compilerOptions'];
  if (requestKeys.length < 2 || requestKeys.length > allowed.length ||
      !requestKeys.includes('root') || !requestKeys.includes('entry') ||
      requestKeys.some(k => typeof k !== 'string' || !allowed.includes(k)))
    fail('noncanonical closure request');
  const requestDescriptors = Object.getOwnPropertyDescriptors(request);
  if (Object.values(requestDescriptors).some(d => !Object.hasOwn(d,'value')))
    fail('closure request must be own data');
  const rootArg = requestDescriptors.root.value;
  const entry = requestDescriptors.entry.value;
  const compilerOptions = requestDescriptors.compilerOptions?.value;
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
    imports:edges.sort((a,b) => (a.from+'\0'+a.alias+'\0'+a.to).localeCompare(b.from+'\0'+b.alias+'\0'+b.to)),
  };
}
