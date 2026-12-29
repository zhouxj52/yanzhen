'use strict';
// Runs inside the immutable, offline dependency image. Never load package code.
const fs = require('node:fs');
const path = require('node:path');
const hash = data => require('node:crypto').createHash('sha256').update(data).digest('hex');
function read(name) {
  if (!fs.lstatSync(name).isFile()) throw Error('not a regular file');
  return fs.readFileSync(name);
}
const manifest = read('package.json');
const lock = read('package-lock.json');
const material = read('node_modules/.package-lock.json');
const expected = JSON.parse(lock).packages;
const actual = JSON.parse(material).packages;
const projection = process.argv[1] === 'npm-git-proof';
let staged, proof;
if (projection) {
  const pkg = read('install-proof/package.json');
  const frozen = read('install-proof/package-lock.json');
  proof = {'package.json':hash(pkg), 'package-lock.json':hash(frozen)};
  staged = JSON.parse(frozen).packages;
}
const workspace = Boolean(expected['']?.workspaces);
const members = new Map();
let need = 0;
let missingOptional = 0;
for (const [key, info] of Object.entries(expected)) {
  if (!key) continue;
  if (info.optional === true) {
    if (!Object.hasOwn(actual, key)) {
      if (fs.lstatSync(key, {throwIfNoEntry:false})) throw Error('unbound optional node');
      missingOptional++;
    }
  } else {
    need++;
    if (!Object.hasOwn(actual, key)) throw Error('missing required node');
  }
}
for (const [key, info] of Object.entries(actual)) {
  if (!Object.hasOwn(expected, key) || (!workspace && !key.startsWith('node_modules/')) ||
      key.split('/').some(part => !part || part === '.' || part === '..')) {
    throw Error('unknown node');
  }
  const pinned = expected[key];
  const dir = path.resolve(key);
  if (info.link || pinned.link) {
    if (!workspace || info.link !== true || pinned.link !== true ||
        !key.startsWith('node_modules/') || info.resolved !== pinned.resolved ||
        !Object.hasOwn(actual, pinned.resolved) || !fs.lstatSync(dir).isSymbolicLink() ||
        fs.readlinkSync(dir) !== path.relative(path.dirname(dir), path.resolve(pinned.resolved)) ||
        fs.realpathSync(dir) !== path.resolve(pinned.resolved)) throw Error('invalid workspace link');
    continue;
  }
  if (fs.realpathSync(dir) !== dir || !fs.lstatSync(dir).isDirectory()) throw Error('linked node');
  const bytes = read(path.join(dir, 'package.json'));
  const pkg = JSON.parse(bytes);
  if (workspace && !key.split('/').includes('node_modules')) {
    const link = actual['node_modules/' + pkg.name];
    if (!link?.link || link.resolved !== key || pinned.version !== info.version ||
        info.version !== pkg.version) throw Error('invalid workspace manifest');
    members.set(key + '/package.json', hash(bytes));
    continue;
  }
  let resolved = pinned.resolved;
  if (projection && resolved.startsWith('git+')) {
    resolved = staged[key]?.resolved;
    const name = key.slice('node_modules/'.length);
    if (!/^file:locked\/[a-f0-9]{64}\.tgz$/.test(resolved) || pkg.name !== name ||
        pinned.integrity !== 'sha512-' + require('node:crypto').createHash('sha512')
          .update(read(resolved.slice(5))).digest('base64')) throw Error('unverified archive');
  }
  if (!pinned.version || pinned.version !== info.version || pkg.version !== info.version ||
      pinned.integrity !== info.integrity || resolved !== info.resolved ||
      (!info.integrity && !(pinned.inBundle === true && info.inBundle === true))) {
    throw Error('lock mismatch');
  }
}
process.stdout.write(JSON.stringify({
  package_sha256: hash(manifest), lock_sha256: hash(lock), tree_sha256: hash(material),
  ...(workspace ? {member_sha256:Object.fromEntries(members)} : {}),
  ...(projection ? {staged_sha256:proof} : {}),
  required: need, installed: Object.keys(actual).length, omitted_optional: missingOptional
}));
