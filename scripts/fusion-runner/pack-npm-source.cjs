'use strict';
// Read a public codeload archive from stdin in an offline, disposable /tmp.
// No git checkout, npm config, package imports or lifecycle commands.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const npm = require('node:module').createRequire(
  path.resolve(process.execPath, '../../lib/node_modules/npm/package.json')
);
const tar = npm('tar');
const Arborist = npm('@npmcli/arborist');
const packlist = npm('npm-packlist');
const {DirFetcher} = npm('pacote');
const commit = process.argv[1];

function check(value) {
  if (!value) throw Error('invalid public archive');
}
async function repack(cwd) {
  check(/^[a-f0-9]{40}$/.test(commit));
  const parser = new (tar.Parser || tar.Parse)({ strict: true });
  let root;
  const paths = new Set();
  parser.on('entry', entry => {
    const directory = entry.type === 'Directory';
    check((directory || entry.type === 'File') && entry.globalExtended?.comment === commit);
    const [folder, ...parts] = entry.path.replace(/\/$/, '').split('/');
    if (!root) root = folder;
    check(root === folder && folder.endsWith('-' + commit) && !entry.path.includes('\\'));
    check(parts.every(name => !['', '.', '..', 'node_modules', '.npmrc', '.git'].includes(name)));
    const relative = parts.join('/');
    check(!paths.has(relative) && !relative.startsWith('@'));
    paths.add(relative);
    const dest = path.join(cwd, relative);
    if (directory) {
      check(entry.size === 0);
      fs.mkdirSync(dest, {recursive: true});
    } else {
      check(relative);
      fs.mkdirSync(path.dirname(dest), {recursive: true});
      const fd = fs.openSync(dest, 'wx', entry.mode & 0o111 ? 0o755 : 0o644);
      entry.on('data', chunk => check(fs.writeSync(fd, chunk) === chunk.length));
      entry.on('end', () => fs.closeSync(fd));
    }
    entry.resume();
  });
  await new Promise((resolve, reject) => {
    parser.once('error', reject);
    parser.once('end', resolve);
    process.stdin.pipe(parser);
  });
  const spec = JSON.parse(fs.readFileSync(path.join(cwd, 'package.json')));
  const expected = JSON.parse(process.argv[2]);
  const {isDeepStrictEqual} = require('node:util');
  check(spec.name === expected.name && spec.version === expected.version);
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    check(isDeepStrictEqual(spec[field], expected[field]));
  }
  check(!spec.workspaces && !spec.bundleDependencies && !spec.bundledDependencies);
  check(!['preinstall', 'install', 'postinstall', 'prepare', 'prepack'].some(k => spec.scripts?.[k]));
  const tree = await new Arborist({
    path: cwd, ignoreScripts: true, offline: true, workspaces: false
  }).loadActual();
  const files = await packlist(tree, {path: cwd});
  check(files.length && files.every(file => paths.has(file)));
  const options = DirFetcher.tarCreateOptions({...tree.package, _resolved: cwd});
  for await (const chunk of tar.c(options, files)) {
    if (!process.stdout.write(chunk)) {
      await new Promise(resolve => process.stdout.once('drain', resolve));
    }
  }
}
const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-pack-'));
process.once('exit', () => fs.rmSync(cwd, {recursive:true, force:true}));
repack(cwd).catch(() => { process.exitCode = 1; });
