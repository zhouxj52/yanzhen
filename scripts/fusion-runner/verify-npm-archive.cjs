'use strict';
// Injected only for verified Git archive installs, including already cached ones.
// The caller executes this in the same process as verify-npm-lock.cjs.
function verifyFiles(archive, dir) {
  // Only npm's own tar reader may process the SRI-validated archive.
  // No modules, setup scripts, or hooks are loaded from the checked tree.
  const npm = require('node:module').createRequire(
    path.resolve(process.execPath, '../../lib/node_modules/npm/package.json')
  );
  const members = new Set();
  let done = 0;
  npm('tar').t({file:archive, sync:true, strict:true, onentry(entry) {
    const [prefix, ...parts] = entry.path.split('/');
    if (prefix !== 'package' || entry.type !== 'File' || !parts.length ||
        parts.some(part => !part || ['.', '..', 'node_modules'].includes(part))) {
      throw Error('unsupported package member');
    }
    const name = path.join(dir, ...parts);
    if (members.has(name) || fs.realpathSync(name) !== name) throw Error('linked or duplicate package member');
    members.add(name);
    const sha = require('node:crypto').createHash('sha256');
    entry.on('data', chunk => sha.update(chunk));
    entry.on('end', () => {
      if (hash(read(name)) !== sha.digest('hex')) throw Error('installed package content mismatch');
      done++;
    });
  }});
  if (!members.has(path.join(dir, 'package.json')) || done !== members.size) {
    throw Error('incomplete package verification');
  }
  const folders = [dir];
  while (folders.length) {
    const folder = folders.pop();
    for (const entry of fs.readdirSync(folder, {withFileTypes:true})) {
      const name = path.join(folder, entry.name);
      if (entry.isDirectory()) {
        if (folder !== dir || entry.name !== 'node_modules') folders.push(name);
      } else if (!members.has(name)) throw Error('undeclared package member');
    }
  }
}

if (!projection) throw Error('missing source proof');
for (const [key, info] of Object.entries(expected)) {
  if (!info.resolved?.startsWith('git+')) continue;
  if (!Object.hasOwn(actual, key)) throw Error('Git package absent');
  verifyFiles(staged[key].resolved.slice(5), path.resolve(key));
}
