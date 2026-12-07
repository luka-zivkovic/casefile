import * as fs from 'node:fs';
import * as path from 'node:path';
import type {
  ArtifactType,
  MarketplaceEntryRef,
  MarketplaceRef,
  MarketplaceSourceResolution,
  PluginRef,
  SkillRef,
} from './types.js';
import { readSmallUtf8File } from './io.js';
import { SKIP_DIRS, VENDORED_DIRS } from './walk.js';

export class DiscoveryError extends Error {}

export const MARKETPLACE_MANIFEST = '.claude-plugin/marketplace.json';
export const PLUGIN_MANIFEST = '.claude-plugin/plugin.json';

/** Name used for a plugin whose root is the artifact root and that declares
 * no name: the root folder's name is not artifact content, so it must not
 * leak into findings or report identity. */
const ROOT_PLUGIN_PLACEHOLDER = '<root-plugin>';

export interface DiscoveredArtifact {
  type: ArtifactType;
  /** Absolute artifact root. */
  root: string;
  skills: SkillRef[];
  plugins: PluginRef[];
  /** The root marketplace manifest, when there is one. */
  marketplace?: MarketplaceRef;
}

function isSkillDir(dir: string): boolean {
  return fs.existsSync(path.join(dir, 'SKILL.md'));
}

function isPluginDir(dir: string): boolean {
  return fs.existsSync(path.join(dir, '.claude-plugin', 'plugin.json'));
}

function hasMarketplaceManifest(dir: string): boolean {
  return fs.existsSync(path.join(dir, '.claude-plugin', 'marketplace.json'));
}

function pluginDirsUnder(root: string): string[] {
  const pluginsDir = path.join(root, 'plugins');
  if (!fs.existsSync(pluginsDir)) return [];
  try {
    return fs
      .readdirSync(pluginsDir, { withFileTypes: true })
      .filter((e) => e.isDirectory() && !e.isSymbolicLink())
      .map((e) => path.join(pluginsDir, e.name))
      .filter(isPluginDir)
      .sort();
  } catch {
    return [];
  }
}

/** True when `candidate` is `root` or inside it, lexically. */
export function isWithin(root: string, candidate: string): boolean {
  const relative = path.relative(root, candidate);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

/**
 * Find every real SKILL.md under `root`, pruning `.git` and vendored dirs.
 * A SKILL.md inside node_modules etc. is third-party code: its files are
 * still content-scanned and hashed, but it is not treated as one of the
 * artifact's own skills for structural/resource quality rules.
 */
function findSkillDirs(root: string): string[] {
  const found: string[] = [];
  const walk = (dir: string) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    if (entries.some((e) => e.isFile() && e.name === 'SKILL.md')) found.push(dir);
    for (const e of entries) {
      if (e.isDirectory() && !e.isSymbolicLink() && !SKIP_DIRS.has(e.name) && !VENDORED_DIRS.has(e.name)) {
        walk(path.join(dir, e.name));
      }
    }
  };
  walk(root);
  return found.sort();
}

function pluginNameFor(plugin: PluginRef, artifactRoot: string): string {
  try {
    const raw = readSmallUtf8File(path.join(plugin.dir, '.claude-plugin', 'plugin.json'), 'plugin.json');
    const parsed = JSON.parse(raw) as { name?: unknown };
    if (typeof parsed.name === 'string' && parsed.name !== '') return parsed.name;
  } catch {
    /* fall through */
  }
  if (plugin.entry?.name) return plugin.entry.name;
  return plugin.dir === artifactRoot ? ROOT_PLUGIN_PLACEHOLDER : path.basename(plugin.dir);
}

/** The `skills` paths a plugin's manifest or marketplace entry declares. */
function declaredSkillPaths(plugin: PluginRef): unknown[] {
  const out: unknown[] = [];
  const add = (listed: unknown) => {
    if (typeof listed === 'string') out.push(listed);
    else if (Array.isArray(listed)) out.push(...listed);
  };
  add(plugin.entry?.value['skills']);
  try {
    const manifest = JSON.parse(readSmallUtf8File(path.join(plugin.dir, '.claude-plugin', 'plugin.json'), 'plugin.json')) as unknown;
    if (isRecord(manifest)) add(manifest['skills']);
  } catch {
    // An unreadable or invalid manifest is reported by the structural and surface checks.
  }
  return out;
}

/**
 * Skill directories a plugin declares by path: a skill directory itself, or a
 * directory of skills. Only paths that name a walked directory are followed.
 */
function listedSkillDirs(plugin: PluginRef, artifactRoot: string): string[] {
  const out: string[] = [];
  let realRoot: string;
  try {
    realRoot = fs.realpathSync(artifactRoot);
  } catch {
    return out;
  }
  const seen = new Set<string>();
  for (const p of declaredSkillPaths(plugin)) {
    if (typeof p !== 'string' || p === '' || path.isAbsolute(p)) continue;
    const dir = path.resolve(plugin.dir, p.replace(/^\$\{CLAUDE_PLUGIN_ROOT\}\/?/, './'));
    if (seen.has(dir)) continue;
    seen.add(dir);
    if (!isWithin(artifactRoot, dir) || directPath(artifactRoot, realRoot, dir) !== 'direct') continue;
    if (isSkillDir(dir)) out.push(dir);
    else out.push(...findSkillDirs(dir));
  }
  return out;
}

/**
 * Assign every skill under any plugin to the most specific plugin that
 * contains it, so a root plugin (`source: "./"`) and nested plugins do not
 * report the same skill twice.
 */
function skillsOfPlugins(plugins: PluginRef[], artifactRoot: string): SkillRef[] {
  const owner = new Map<string, PluginRef>();
  for (const plugin of plugins) {
    for (const dir of [...findSkillDirs(plugin.dir), ...listedSkillDirs(plugin, artifactRoot)]) {
      const current = owner.get(dir);
      if (current === undefined || plugin.dir.length > current.dir.length) owner.set(dir, plugin);
    }
  }
  return [...owner.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([dir, plugin]) => ({ dir, plugin: pluginNameFor(plugin, artifactRoot) }));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * How a path inside the artifact reaches its bytes. Only a path that names a
 * walked entry exactly is analyzed there: one that passes through a symlink
 * (`symlink`, or `escapes` when the target is outside the root), lies in the
 * root `.git` (`git`, never walked), or does not exist as spelled (`missing`,
 * which includes a match by letter case alone on a case-insensitive file
 * system, so every platform reports the same) is not.
 */
export function directPath(root: string, realRoot: string, target: string): 'direct' | 'symlink' | 'escapes' | 'git' | 'missing' {
  const rel = path.relative(root, target);
  if (rel.split(path.sep)[0] === '.git') return 'git';
  let real: string;
  let exact: string;
  try {
    real = fs.realpathSync(target);
    exact = fs.realpathSync.native(target);
  } catch {
    return 'missing';
  }
  if (!isWithin(realRoot, real)) return 'escapes';
  const expected = path.join(realRoot, rel);
  if (real !== expected) return 'symlink';
  let exactRoot: string;
  try {
    exactRoot = fs.realpathSync.native(root);
  } catch {
    return 'missing';
  }
  return exact === path.join(exactRoot, rel) ? 'direct' : 'missing';
}

/** Resolve a marketplace entry's `source` without fetching or executing anything. */
function resolveSource(source: unknown, root: string, realRoot: string, pluginRoot: unknown): MarketplaceSourceResolution {
  if (typeof source === 'string') {
    if (source === '' || path.isAbsolute(source) || /^[a-z][a-z0-9+.-]*:/i.test(source)) {
      return source === '' ? { kind: 'unrecognized' } : { kind: 'outside', path: source };
    }
    const explicit = source.startsWith('./') || source.startsWith('../') || source === '.' || source === '..';
    const candidates =
      typeof pluginRoot === 'string' && pluginRoot !== '' && !explicit
        ? [path.resolve(root, pluginRoot, source), path.resolve(root, source)]
        : [path.resolve(root, source)];
    for (const dir of candidates) {
      if (!isWithin(root, dir)) return { kind: 'outside', path: source };
    }
    for (const dir of candidates) {
      // A symlinked source is followed by the installer but never by the
      // walker, so its content is not analyzed even when it stays inside.
      switch (directPath(root, realRoot, dir)) {
        case 'missing':
          continue;
        case 'git':
          return { kind: 'outside', path: source, reason: 'is inside the root .git directory, which is not part of the analyzed artifact' };
        case 'escapes':
          return { kind: 'outside', path: source };
        case 'symlink':
          return { kind: 'missing', path: source, reason: 'is reached through a symlink, which Casefile does not follow; its content was not analyzed at that path' };
        case 'direct':
          if (fs.statSync(dir).isDirectory()) return { kind: 'local', dir };
          continue;
      }
    }
    return { kind: 'missing', path: source };
  }
  if (isRecord(source) && typeof source['source'] === 'string') {
    if (source['source'] === 'command') {
      return typeof source['command'] === 'string' ? { kind: 'command', command: source['command'] } : { kind: 'unrecognized' };
    }
    if (['github', 'url', 'git', 'git-subdir', 'npm', 'pip'].includes(source['source'])) {
      return { kind: 'remote', source };
    }
  }
  return { kind: 'unrecognized' };
}

/** Read the root marketplace manifest and resolve every entry's source. */
function readMarketplace(root: string): MarketplaceRef {
  const ref: MarketplaceRef = { file: MARKETPLACE_MANIFEST, entries: [] };
  let parsed: unknown;
  try {
    parsed = JSON.parse(readSmallUtf8File(path.join(root, MARKETPLACE_MANIFEST), 'marketplace.json'));
  } catch (error) {
    ref.error = `marketplace.json could not be parsed: ${(error as Error).message}`;
    return ref;
  }
  if (!isRecord(parsed)) {
    ref.error = 'marketplace.json must be a JSON object';
    return ref;
  }
  const plugins = parsed['plugins'];
  if (plugins === undefined) return ref;
  if (!Array.isArray(plugins)) {
    ref.error = "marketplace.json 'plugins' must be an array";
    return ref;
  }
  const metadata = parsed['metadata'];
  const pluginRoot = isRecord(metadata) ? metadata['pluginRoot'] : undefined;
  let realRoot: string;
  try {
    realRoot = fs.realpathSync(root);
  } catch {
    realRoot = root;
  }
  plugins.forEach((raw, index) => {
    const value = isRecord(raw) ? raw : {};
    const entry: MarketplaceEntryRef = {
      index,
      value,
      source: isRecord(raw) ? resolveSource(raw['source'], root, realRoot, pluginRoot) : { kind: 'unrecognized' },
    };
    if (typeof value['name'] === 'string' && value['name'] !== '') entry.name = value['name'];
    ref.entries.push(entry);
  });
  return ref;
}

/** Merge plugin refs by directory, keeping the first marketplace entry seen. */
function mergePlugins(refs: PluginRef[]): PluginRef[] {
  const byDir = new Map<string, PluginRef>();
  for (const ref of refs) {
    const current = byDir.get(ref.dir);
    if (current === undefined) byDir.set(ref.dir, ref);
    else if (current.entry === undefined && ref.entry !== undefined) byDir.set(ref.dir, ref);
  }
  return [...byDir.values()].sort((a, b) => (a.dir < b.dir ? -1 : a.dir > b.dir ? 1 : 0));
}

/**
 * Classify `inputPath` as a skill dir, plugin dir, or marketplace root and
 * enumerate the skills/plugins it contains. A root marketplace manifest wins:
 * it declares what installing from this directory brings in, so every entry
 * is resolved, and entries whose bytes are not in the artifact are recorded
 * for the coverage checks rather than silently skipped.
 */
export function discover(inputPath: string): DiscoveredArtifact {
  const root = path.resolve(inputPath);
  let stat: fs.Stats;
  try {
    stat = fs.statSync(root);
  } catch {
    throw new DiscoveryError(`path does not exist: ${root}`);
  }
  if (!stat.isDirectory()) {
    throw new DiscoveryError(`path is not a directory: ${root}`);
  }

  if (hasMarketplaceManifest(root)) {
    const marketplace = readMarketplace(root);
    const refs: PluginRef[] = [];
    if (isPluginDir(root)) refs.push({ dir: root });
    for (const dir of pluginDirsUnder(root)) refs.push({ dir });
    for (const entry of marketplace.entries) {
      if (entry.source.kind === 'local') refs.push({ dir: entry.source.dir, entry });
    }
    const plugins = mergePlugins(refs);
    return { type: 'marketplace', root, skills: skillsOfPlugins(plugins, root), plugins, marketplace };
  }
  if (isPluginDir(root)) {
    const plugins: PluginRef[] = [{ dir: root }];
    return { type: 'plugin', root, skills: skillsOfPlugins(plugins, root), plugins };
  }
  if (isSkillDir(root)) {
    return { type: 'skill', root, skills: [{ dir: root }], plugins: [] };
  }
  const pluginDirs = pluginDirsUnder(root);
  if (pluginDirs.length > 0) {
    const plugins = pluginDirs.map((dir) => ({ dir }));
    return { type: 'marketplace', root, skills: skillsOfPlugins(plugins, root), plugins };
  }
  throw new DiscoveryError(
    `cannot classify ${root}: expected a skill dir (SKILL.md), a plugin dir (.claude-plugin/plugin.json), or a marketplace root`,
  );
}
