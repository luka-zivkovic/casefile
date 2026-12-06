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
 * checks out is executed: no hooks, no install, no submodules, no LFS smudge.
 * Results are development regression evidence under ADR-0001, not public
 * claims. This file is not part of the published package.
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

// Never run anything from the checked-out repositories.
const GIT_ENV = {
  ...process.env,
  GIT_LFS_SKIP_SMUDGE: '1',
  GIT_TERMINAL_PROMPT: '0',
  GIT_CONFIG_NOSYSTEM: '1',
};
const GIT_SAFE = ['-c', 'core.hooksPath=/dev/null', '-c', 'protocol.file.allow=never', '-c', 'submodule.recurse=false'];

function git(cwd, args, options = {}) {
  return execFileSync('git', [...GIT_SAFE, ...args], {
    cwd,
    env: GIT_ENV,
    encoding: 'utf-8',
    maxBuffer: 64 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: options.timeout ?? 300_000,
  });
}

function slug(text) {
  return createHash('sha256').update(text).digest('hex').slice(0, 16);
}

function cloneOnce(url, dir) {
  if (fs.existsSync(path.join(dir, '.git'))) return;
  fs.mkdirSync(dir, { recursive: true });
  git(dir, ['init', '-q']);
  git(dir, ['remote', 'add', 'origin', url]);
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

/** Copy `subdir` of `sha` into a fresh directory, without following symlinks. */
function snapshot(repoDir, sha, subdir, dest) {
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });
  const archive = path.join(path.dirname(dest), `${path.basename(dest)}.tar`);
  git(repoDir, ['archive', '--format=tar', `--output=${archive}`, sha, ...(subdir ? [subdir] : [])]);
  execFileSync('tar', ['-xf', archive, '-C', dest, '--no-same-owner', '--no-same-permissions'], { stdio: 'ignore' });
  fs.rmSync(archive, { force: true });
  return subdir ? path.join(dest, subdir) : dest;
}

function remoteOf(source) {
  if (source === null || typeof source !== 'object') return undefined;
  const sha = typeof source.sha === 'string' ? source.sha : undefined;
  if (!sha || !/^[0-9a-f]{40}$/i.test(sha)) return undefined;
  if (source.source === 'github' && typeof source.repo === 'string') return { url: `https://github.com/${source.repo}.git`, path: '', sha };
  if ((source.source === 'url' || source.source === 'git') && typeof source.url === 'string') return { url: source.url, path: '', sha };
  if (source.source === 'git-subdir' && typeof source.url === 'string' && typeof source.path === 'string') {
    return { url: source.url, path: source.path.replace(/^\.?\/+|\/+$/g, ''), sha };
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
    const before = scanTwice(oldRoot, path.join(snapDir, 'old-moved', 'artifact'));
    const after = scanTwice(newRoot, path.join(snapDir, 'new-moved', 'artifact'));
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
