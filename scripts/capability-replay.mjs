#!/usr/bin/env node
/**
 * Development replay of plugin updates (ADR-0004, section 4).
 *
 * Reads the git history of a marketplace manifest, finds plugin entries whose
 * pinned commit (`sha`) changed, checks out each plugin at the old and the
 * new commit, scans both with the built Casefile, and measures:
 *   - how many updates add, widen, change, remove, or narrow capabilities;
 *   - whether each manifest is identical across two paths and two runs.
 *
 * The harness clones repositories itself; Casefile never fetches. Nothing it
 * fetches is executed or checked out: no hooks, no install, no submodules, no
 * LFS smudge. Snapshots are written from raw blobs (`ls-tree` + `cat-file`),
 * so no attribute, filter driver, or `export-ignore` applies, and symlinks
 * are written last. Only HTTPS remotes are fetched, and manifest-supplied
 * paths are checked before git sees them. Results are development regression
 * evidence under ADR-0001, not public claims. This file is not part of the
 * published package.
 *
 * Usage:
 *   npm run build
 *   node scripts/capability-replay.mjs --work <empty-dir> \
 *     [--marketplace https://github.com/anthropics/claude-plugins-official.git] \
 *     [--manifest .claude-plugin/marketplace.json] [--commits 200] [--limit 40] \
 *     [--out results.json]
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const { scanArtifact } = await import(pathToFileURL(path.join(dist, 'scan.js')).href);
const { classifyCapabilityDrift, CAPABILITY_KINDS } = await import(pathToFileURL(path.join(dist, 'capabilities.js')).href);

function option(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i === -1 ? fallback : process.argv[i + 1];
}

const work = option('work');
if (!work) {
  console.error('usage: node scripts/capability-replay.mjs --work <empty-dir> [--marketplace <git url or path>] [--commits N] [--limit N] [--out file]');
  process.exit(2);
}
const marketplaceUrl = option('marketplace', 'https://github.com/anthropics/claude-plugins-official.git');
const manifestPath = option('manifest', '.claude-plugin/marketplace.json');
const commitCount = Number(option('commits', '200'));
const limit = Number(option('limit', '40'));
const outFile = option('out');

// Never run anything from the fetched repositories. The user's global config
// is kept (it can hold proxy settings); no command below checks out files,
// archives a tree, or applies attributes, so no filter driver it defines runs.
const GIT_ENV = {
  ...process.env,
  GIT_LFS_SKIP_SMUDGE: '1',
  GIT_TERMINAL_PROMPT: '0',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_LITERAL_PATHSPECS: '1',
};
const GIT_SAFE = [
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'protocol.allow=never',
  '-c', 'protocol.https.allow=always',
  '-c', 'submodule.recurse=false',
];

function git(cwd, args, options = {}) {
  return execFileSync('git', [...GIT_SAFE, ...args], {
    cwd,
    env: GIT_ENV,
    encoding: options.encoding === null ? undefined : 'utf-8',
    input: options.input,
    maxBuffer: 512 * 1024 * 1024,
    stdio: [options.input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
    timeout: options.timeout ?? 300_000,
  });
}

const HTTPS_URL = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?\/[A-Za-z0-9._~%\/@+-]*$/;
const REPO_NAME = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;

/** A repository-relative path from a manifest, or undefined when git could read it as an option or it leaves the tree. */
function safeRelative(text) {
  const rel = text.replace(/^(?:\.\/)+|\/+$/g, '');
  if (rel === '') return '';
  if (!/^[A-Za-z0-9._@+][A-Za-z0-9._@+\/-]*$/.test(rel)) return undefined;
  const segments = rel.split('/');
  if (segments.some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git')) return undefined;
  return rel;
}

function slug(text) {
  return createHash('sha256').update(text).digest('hex').slice(0, 16);
}

function cloneOnce(url, dir) {
  if (fs.existsSync(path.join(dir, '.git'))) return;
  if (!HTTPS_URL.test(url)) throw new Error('only plain HTTPS remotes are fetched');
  fs.mkdirSync(dir, { recursive: true });
  git(dir, ['init', '-q']);
  git(dir, ['remote', 'add', 'origin', '--', url]);
}

function fetchCommit(dir, sha) {
  try {
    git(dir, ['cat-file', '-e', `${sha}^{commit}`]);
    return;
  } catch {
    // not present yet
  }
  git(dir, ['fetch', '-q', '--depth=1', 'origin', sha]);
}

/** Tree entries under `subdir` at `sha`: regular files and symlinks only (submodules are skipped). */
function treeEntries(repoDir, sha, subdir) {
  const out = git(repoDir, ['ls-tree', '-r', '-z', '--full-tree', sha, '--', ...(subdir ? [subdir] : [])]);
  const entries = [];
  for (const record of out.split('\0')) {
    if (record === '') continue;
    const tab = record.indexOf('\t');
    const [mode, type, oid] = record.slice(0, tab).split(' ');
    const rel = record.slice(tab + 1);
    if (type !== 'blob' || !/^[0-9a-f]{40,64}$/.test(oid)) continue;
    if (mode !== '100644' && mode !== '100755' && mode !== '120000') continue;
    const segments = rel.split('/');
    if (rel.startsWith('/') || segments.some((seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git')) {
      throw new Error('tree holds a path that leaves the snapshot');
    }
    entries.push({ mode, oid, rel });
  }
  return entries;
}

/** Raw blob contents, read with one `cat-file --batch` per chunk (no filters or attributes apply). */
function blobs(repoDir, oids) {
  const contents = new Map();
  for (let i = 0; i < oids.length; i += 500) {
    const chunk = [...new Set(oids.slice(i, i + 500))];
    const out = git(repoDir, ['cat-file', '--batch'], { input: chunk.join('\n') + '\n', encoding: null });
    let at = 0;
    for (const oid of chunk) {
      const eol = out.indexOf(0x0a, at);
      const [got, type, size] = out.subarray(at, eol).toString('utf-8').split(' ');
      if (got !== oid || type !== 'blob') throw new Error(`object ${oid} is not a blob`);
      const start = eol + 1;
      contents.set(oid, out.subarray(start, start + Number(size)));
      at = start + Number(size) + 1;
    }
  }
  return contents;
}

/**
 * Write `subdir` of `sha` into a fresh directory from raw blobs: files first,
 * then symlinks, so no file is ever written through a symlink.
 */
function snapshot(repoDir, sha, subdir, destDir) {
  const dest = path.resolve(destDir);
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });
  const realDest = fs.realpathSync(dest);
  const entries = treeEntries(repoDir, sha, subdir);
  // A tree whose paths collide (also when case is ignored), or that puts a
  // file or symlink where another entry needs a directory, is not replayed:
  // writing it could follow a link the tree itself planted.
  const leaves = new Set();
  for (const entry of entries) {
    const key = entry.rel.toLowerCase();
    if (leaves.has(key)) throw new Error('tree holds two entries at one path');
    leaves.add(key);
  }
  for (const entry of entries) {
    const parts = entry.rel.toLowerCase().split('/');
    for (let i = 1; i < parts.length; i++) {
      if (leaves.has(parts.slice(0, i).join('/'))) throw new Error('tree holds an entry under a file or symlink');
    }
  }
  const contents = blobs(repoDir, entries.map((e) => e.oid));
  const target = (rel) => {
    const abs = path.resolve(dest, rel);
    if (!abs.startsWith(dest + path.sep)) throw new Error('tree holds a path that leaves the snapshot');
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const parent = fs.realpathSync(path.dirname(abs));
    if (parent !== realDest && !parent.startsWith(realDest + path.sep)) throw new Error('tree holds a path that leaves the snapshot');
    return abs;
  };
  for (const entry of entries.filter((e) => e.mode !== '120000')) {
    fs.writeFileSync(target(entry.rel), contents.get(entry.oid), { mode: entry.mode === '100755' ? 0o755 : 0o644, flag: 'wx' });
  }
  for (const entry of entries.filter((e) => e.mode === '120000')) {
    fs.symlinkSync(contents.get(entry.oid).toString('utf-8'), target(entry.rel));
  }
  const root = subdir ? path.join(dest, subdir) : dest;
  if (!fs.existsSync(root) || fs.lstatSync(root).isSymbolicLink() || !fs.lstatSync(root).isDirectory()) {
    throw new Error('plugin path is not a directory in the tree');
  }
  const realRoot = fs.realpathSync(root);
  if (realRoot !== realDest && !realRoot.startsWith(realDest + path.sep)) throw new Error('plugin path leaves the snapshot');
  return root;
}

function remoteOf(source) {
  if (source === null || typeof source !== 'object') return undefined;
  const sha = typeof source.sha === 'string' ? source.sha : undefined;
  if (!sha || !/^[0-9a-f]{40}$/i.test(sha)) return undefined;
  if (source.source === 'github' && typeof source.repo === 'string' && REPO_NAME.test(source.repo)) {
    return { url: `https://github.com/${source.repo}.git`, path: '', sha };
  }
  if ((source.source === 'url' || source.source === 'git') && typeof source.url === 'string') return { url: source.url, path: '', sha };
  if (source.source === 'git-subdir' && typeof source.url === 'string' && typeof source.path === 'string') {
    // A path git could read as an option, or one that leaves the repository, is not replayed.
    const rel = safeRelative(source.path);
    return rel === undefined ? undefined : { url: source.url, path: rel, sha };
  }
  return undefined;
}

function entriesAt(repoDir, commit) {
  try {
    const manifest = JSON.parse(git(repoDir, ['show', `${commit}:${manifestPath}`]));
    const map = new Map();
    for (const plugin of Array.isArray(manifest.plugins) ? manifest.plugins : []) {
      const remote = plugin && typeof plugin.name === 'string' ? remoteOf(plugin.source) : undefined;
      if (remote) map.set(plugin.name, remote);
    }
    return map;
  } catch {
    return new Map();
  }
}

function manifestKey(report) {
  return JSON.stringify(report.capabilities);
}

function scanTwice(root, copyRoot) {
  const first = scanArtifact(root);
  const again = scanArtifact(root);
  fs.rmSync(copyRoot, { recursive: true, force: true });
  fs.cpSync(root, copyRoot, { recursive: true, verbatimSymlinks: true });
  const moved = scanArtifact(copyRoot);
  return {
    report: first,
    stableRun: manifestKey(first) === manifestKey(again),
    stablePath: manifestKey(first) === manifestKey(moved) && first.identity.digest === moved.identity.digest,
  };
}

fs.mkdirSync(work, { recursive: true });
// A local checkout with history is read in place; a URL is cloned into the work directory.
const local = fs.existsSync(marketplaceUrl) && fs.statSync(marketplaceUrl).isDirectory();
const marketDir = local ? path.resolve(marketplaceUrl) : path.join(work, 'marketplace');
if (!local && !fs.existsSync(path.join(marketDir, '.git'))) {
  git(work, ['clone', '-q', '--filter=blob:none', '--no-checkout', marketplaceUrl, marketDir], { timeout: 600_000 });
}
const commits = git(marketDir, ['log', '--format=%H', `-n${commitCount}`, 'HEAD', '--', manifestPath]).trim().split('\n').filter(Boolean);

const bumps = [];
const seen = new Set();
for (const commit of commits) {
  if (bumps.length >= limit) break;
  const after = entriesAt(marketDir, commit);
  const before = entriesAt(marketDir, `${commit}^`);
  for (const [name, now] of after) {
    const old = before.get(name);
    if (!old || old.sha === now.sha || old.url !== now.url || old.path !== now.path) continue;
    const key = `${name}\0${old.sha}\0${now.sha}`;
    if (seen.has(key)) continue;
    seen.add(key);
    bumps.push({ name, url: now.url, path: now.path, from: old.sha, to: now.sha, marketplaceCommit: commit });
    if (bumps.length >= limit) break;
  }
}

const results = [];
for (const bump of bumps) {
  const repoDir = path.join(work, 'repos', slug(bump.url));
  const snapDir = path.join(work, 'snapshots', slug(`${bump.name}\0${bump.from}\0${bump.to}`));
  const result = { ...bump };
  try {
    cloneOnce(bump.url, repoDir);
    fetchCommit(repoDir, bump.from);
    fetchCommit(repoDir, bump.to);
    const oldRoot = snapshot(repoDir, bump.from, bump.path, path.join(snapDir, 'old'));
    const newRoot = snapshot(repoDir, bump.to, bump.path, path.join(snapDir, 'new'));
    // The moved copies live outside the snapshots, so no tree can reach them.
    const movedDir = path.join(work, 'moved', path.basename(snapDir));
    const before = scanTwice(oldRoot, path.join(movedDir, 'old', 'artifact'));
    const after = scanTwice(newRoot, path.join(movedDir, 'new', 'artifact'));
    const drift = classifyCapabilityDrift(before.report.capabilities, after.report.capabilities);
    Object.assign(result, {
      status: 'scanned',
      bytesChanged: before.report.artifact.contentHash !== after.report.artifact.contentHash,
      stable: before.stableRun && before.stablePath && after.stableRun && after.stablePath,
      entries: { before: before.report.capabilities.length, after: after.report.capabilities.length },
      counts: Object.fromEntries(Object.entries(drift).map(([k, v]) => [k, v.length])),
      kinds: Object.fromEntries(
        ['added', 'widened'].map((cls) => [cls, CAPABILITY_KINDS.filter((kind) => drift[cls].some((e) => e.kind === kind))]),
      ),
      drift,
    });
  } catch (error) {
    Object.assign(result, { status: 'failed', error: String(error.message ?? error).split('\n')[0].slice(0, 300) });
  }
  results.push(result);
  const line =
    result.status === 'scanned'
      ? `${result.counts.added} added, ${result.counts.widened} widened, ${result.counts.changed} changed, ${result.counts.removed} removed, ${result.counts.narrowed} narrowed${result.stable ? '' : ' (UNSTABLE)'}`
      : `failed: ${result.error}`;
  console.log(`${bump.name} ${bump.from.slice(0, 8)}→${bump.to.slice(0, 8)}: ${line}`);
}

const scanned = results.filter((r) => r.status === 'scanned');
const share = (n) => (scanned.length === 0 ? '0%' : `${((100 * n) / scanned.length).toFixed(1)}%`);
const addsOrWidens = scanned.filter((r) => r.counts.added > 0 || r.counts.widened > 0).length;
const summary = {
  note: 'Development evidence only (ADR-0001); not a public claim.',
  marketplace: marketplaceUrl,
  marketplaceCommitsRead: commits.length,
  bumpsFound: bumps.length,
  scanned: scanned.length,
  failed: results.length - scanned.length,
  bytesChanged: scanned.filter((r) => r.bytesChanged).length,
  addsOrWidens,
  addsOrWidensShare: share(addsOrWidens),
  capabilityUnchanged: scanned.filter((r) => Object.values(r.counts).every((n) => n === 0)).length,
  unstable: scanned.filter((r) => !r.stable).length,
  addedKinds: Object.fromEntries(CAPABILITY_KINDS.map((k) => [k, scanned.filter((r) => r.kinds.added.includes(k)).length]).filter(([, n]) => n > 0)),
  widenedKinds: Object.fromEntries(CAPABILITY_KINDS.map((k) => [k, scanned.filter((r) => r.kinds.widened.includes(k)).length]).filter(([, n]) => n > 0)),
};
console.log(JSON.stringify(summary, null, 2));
if (outFile) fs.writeFileSync(outFile, JSON.stringify({ summary, results }, null, 2) + '\n');
