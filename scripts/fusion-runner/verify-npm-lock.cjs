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
let need = 0;
let missingOptional = 0;
for (const [key, info] of Object.entries(expected)) {
  if (!key) continue;
  if (info.optional === true) {
    if (!Object.hasOwn(actual, key)) missingOptional++;
  } else {
    need++;
    if (!Object.hasOwn(actual, key)) throw Error('missing required node');
  }
}
for (const [key, info] of Object.entries(actual)) {
  if (!Object.hasOwn(expected, key) || !key.startsWith('node_modules/') ||
      key.split('/').some(part => !part || part === '.' || part === '..') || info.link) {
    throw Error('unknown node');
  }
  const pinned = expected[key];
  const dir = path.resolve(key);
  if (fs.realpathSync(dir) !== dir || !fs.lstatSync(dir).isDirectory()) throw Error('linked node');
  const pkg = JSON.parse(read(path.join(dir, 'package.json')));
  if (!pinned.version || pinned.version !== info.version || pkg.version !== info.version ||
      pinned.integrity !== info.integrity || pinned.resolved !== info.resolved ||
      (!info.integrity && !(pinned.inBundle === true && info.inBundle === true))) {
    throw Error('lock mismatch');
  }
}
process.stdout.write(JSON.stringify({
  package_sha256: hash(manifest), lock_sha256: hash(lock), tree_sha256: hash(material),
  required: need, installed: Object.keys(actual).length, omitted_optional: missingOptional
}));
