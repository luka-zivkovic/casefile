/**
 * Auto-run and permission surfaces: everything in an artifact that makes
 * Claude Code run a command, start a server, reach a host, or widen what an
 * agent may do. Every surface is read from the artifact's bytes; nothing is
 * executed, installed, or fetched.
 *
 * - hooks: `hooks/*.json`, `hooks.json`, plugin.json `hooks` (inline or a
 *   path), marketplace entries' inline `hooks`, and settings files;
 * - MCP and LSP servers: `.mcp.json`, `.lsp.json`, and `mcpServers` /
 *   `lspServers` in plugin.json or marketplace entries (inline or a path);
 * - settings: `.claude/settings*.json` and a plugin's `settings.json`
 *   (hooks, statusLine and helper commands, permission grants);
 * - slash commands and skills that run `!` shell steps, plus command and
 *   agent tool grants, and hooks, MCP servers, and permission modes declared
 *   in skill, command, and agent frontmatter;
 * - symlinks at any of these paths, which Claude Code follows and Casefile
 *   does not: they become explicit coverage gaps;
 * - package.json scripts, including install lifecycle scripts;
 * - marketplace sources whose bytes are remote, missing, or produced by a
 *   command: these become explicit coverage gaps.
 *
 * Commands found on any surface go through the same line rules as bundled
 * scripts and through runtime-fetch pinning analysis.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { directPath, isWithin, MARKETPLACE_MANIFEST } from '../discover.js';
import { parseFrontmatter } from '../frontmatter.js';
import { frontmatterValue, hasFrontmatter } from '../yaml-subset.js';
import type { Finding, MarketplaceEntryRef } from '../types.js';
import { isBinaryFile, VENDORED_DIRS, type WalkEntry } from '../walk.js';
import { declaredTools, isBroadToolGrant, scanText, unreadableToolsFinding } from './capability.js';
import { literalUrls, matcherAttributes, networkFact, toolNames, urlTarget, withCapability, type CapabilityFact } from '../capabilities.js';
import { finding, readTextChecked, relTo, type CheckContext } from './context.js';
import { fetchName, runtimeFetches } from './runtime-fetch.js';

const INSTALL_SCRIPTS = new Set(['preinstall', 'install', 'postinstall', 'prepare']);
const SETTINGS_COMMAND_KEYS = ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper'];
const GIT_SOURCES = new Set(['github', 'url', 'git', 'git-subdir']);
const COMMIT = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;
/** An exact version: npm needs all three parts (`1.2` is the range 1.2.x); pip's `==1.2` is exact. */
const EXACT_NPM_VERSION = /^=?v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/;
const EXACT_PIP_VERSION = /^(?:==)?v?\d+(\.\d+){0,3}([-+.]?[0-9A-Za-z.-]+)?$/;
const PREVIEW = 100;

type ServerKind = 'mcp' | 'lsp';

interface JsonDoc {
  text: string;
  value: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function preview(text: string): string {
  return text.length > PREVIEW ? text.slice(0, PREVIEW) + '…' : text;
}

/**
 * Line numbers in one text. Searches continue from the last hit, so looking
 * up values in document order stays linear; after many misses it stops
 * looking (the finding then has no line) rather than rescanning the text.
 */
class Locator {
  private starts: number[] | undefined;
  private cursor = 0;
  private misses = 0;

  constructor(private readonly text: string) {}

  lineAt(index: number): number {
    if (this.starts === undefined) {
      this.starts = [0];
      for (let i = this.text.indexOf('\n'); i >= 0; i = this.text.indexOf('\n', i + 1)) this.starts.push(i + 1);
    }
    let lo = 0;
    let hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }

  /** Line of the next occurrence of a JSON string value. */
  json(value: string): number | undefined {
    const needle = JSON.stringify(value).slice(1, -1);
    if (needle === '') return undefined;
    let at = this.text.indexOf(needle, this.cursor);
    if (at < 0 && this.misses < 64) {
      this.misses++;
      at = this.text.indexOf(needle);
    }
    if (at < 0) return undefined;
    this.cursor = at + needle.length;
    return this.lineAt(at);
  }

  /** Line of the next match of a global pattern. */
  pattern(re: RegExp): number | undefined {
    re.lastIndex = this.cursor;
    let m = re.exec(this.text);
    if (m === null && this.misses < 64) {
      this.misses++;
      re.lastIndex = 0;
      m = re.exec(this.text);
    }
    if (m === null) return undefined;
    this.cursor = m.index + m[0].length;
    return this.lineAt(m.index);
  }
}

function segments(rel: string): string[] {
  return rel.split('/');
}

function isVendored(rel: string): boolean {
  return segments(rel).some((s) => VENDORED_DIRS.has(s));
}

/** The string paths of a component field, each once (by where it resolves when `baseDir` is given). */
/** Where a declared component path points: `${CLAUDE_PLUGIN_ROOT}` is the plugin's directory. */
function declaredTarget(baseDir: string, declared: string): string {
  return path.resolve(baseDir, declared.replace(/^\$\{CLAUDE_PLUGIN_ROOT\}\/?/, './'));
}

/** The string entries of a path or path list, each target once. */
function pathList(value: unknown, baseDir?: string): string[] {
  const list = typeof value === 'string' ? [value] : Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
  const seen = new Set<string>();
  return list.filter((p) => {
    const key = baseDir === undefined ? p : declaredTarget(baseDir, p);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

interface HookAction {
  event: string;
  /** The `matcher` of the group the action sits in, when it has one. */
  matcher?: string;
  command?: string;
  url?: string;
}

/** Hook actions in a hooks config: `{hooks: {Event: [{hooks: [...]}]}}` or the bare event map. */
function hookActions(value: unknown): HookAction[] {
  const out: HookAction[] = [];
  const events = isRecord(value) && isRecord(value['hooks']) ? value['hooks'] : value;
  if (!isRecord(events)) return out;
  // Depth first, in order, with an explicit stack: nesting cannot exhaust the call stack.
  const visit = (event: string, root: unknown) => {
    // [node, matcher in force, inside a group's `hooks` list]
    const stack: Array<[unknown, string | undefined, boolean]> = [[root, undefined, false]];
    while (stack.length > 0) {
      const [node, inherited, inAction] = stack.pop()!;
      if (Array.isArray(node)) {
        for (let i = node.length - 1; i >= 0; i--) stack.push([node[i], inherited, inAction]);
        continue;
      }
      if (!isRecord(node)) continue;
      // Only a group (an object under the event, with a `hooks` list) sets the matcher. Anything
      // inside a group's list is an action: its `matcher` key is not read, even beside a `hooks` key.
      const group = !inAction && Array.isArray(node['hooks']);
      const matcher = group && typeof node['matcher'] === 'string' ? node['matcher'] : inherited;
      const where = matcher === undefined ? { event } : { event, matcher };
      if (typeof node['command'] === 'string') out.push({ ...where, command: node['command'] });
      else if (typeof node['url'] === 'string') out.push({ ...where, url: node['url'] });
      if (Array.isArray(node['hooks'])) stack.push([node['hooks'], matcher, true]);
    }
  };
  for (const [event, matchers] of Object.entries(events)) visit(event, matchers);
  return out;
}

function serversIn(value: unknown, kind: ServerKind): Record<string, unknown> {
  const key = kind === 'mcp' ? 'mcpServers' : 'lspServers';
  if (isRecord(value) && isRecord(value[key])) return value[key];
  if (!isRecord(value)) return {};
  const servers: Record<string, unknown> = {};
  for (const [name, cfg] of Object.entries(value)) {
    if (isRecord(cfg) && (typeof cfg['command'] === 'string' || typeof cfg['url'] === 'string')) servers[name] = cfg;
  }
  return servers;
}

function hostOf(url: string): { host: string; plaintext: boolean } {
  try {
    const parsed = new URL(url);
    const loopback = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])$/i.test(parsed.hostname);
    return { host: parsed.host, plaintext: parsed.protocol === 'http:' && !loopback };
  } catch {
    return { host: url, plaintext: false };
  }
}

/**
 * `*`, or `Bash` with no scope or a wildcard scope (`Bash()`, `Bash(*)`,
 * `Bash(:*)`, `Bash(*:*)`), with any spacing. Written without regular
 * expression backtracking so a long rule stays linear.
 */
function isBroadPermission(rule: string): boolean {
  const text = rule.trim();
  if (text === '*') return true;
  if (!text.startsWith('Bash')) return false;
  const rest = text.slice(4).trimStart();
  if (rest === '') return true;
  if (rest[0] !== '(' || !rest.endsWith(')')) return false;
  return WILDCARD_SCOPES.has(rest.slice(1, -1).replace(/\s+/g, ''));
}

const WILDCARD_SCOPES = new Set(['', '*', ':*', '*:*']);

function describeRemote(source: Record<string, unknown>): string {
  const kind = String(source['source']);
  const str = (key: string) => (typeof source[key] === 'string' ? (source[key] as string) : '?');
  switch (kind) {
    case 'github':
      return `github:${str('repo')}`;
    case 'git-subdir':
      return `${str('url')} (${str('path')})`;
    case 'npm':
    case 'pip':
      return `${kind}:${str('package')}`;
    default:
      return str('url');
  }
}

function remotePinned(source: Record<string, unknown>): boolean {
  const kind = String(source['source']);
  if (GIT_SOURCES.has(kind)) return typeof source['sha'] === 'string' && COMMIT.test(source['sha']);
  if (typeof source['version'] !== 'string') return false;
  return (kind === 'pip' ? EXACT_PIP_VERSION : EXACT_NPM_VERSION).test(source['version']);
}

/** Directories whose contents Claude Code loads as plugin or skill components. */
const COMPONENT_DIRS = new Set(['hooks', 'commands', 'agents', 'skills', 'plugins', '.claude', '.claude-plugin']);

/**
 * What Claude Code loads through a symlink at `rel`, when it loads anything
 * there. `inside` is `rel` relative to its plugin; `pluginDir` says whether
 * the symlink sits directly in a plugin directory.
 */
function autoRunRole(rel: string, inside: string, pluginDir: boolean, isDir: boolean): string | undefined {
  if (isVendored(inside)) return undefined;
  const name = path.posix.basename(rel);
  const parent = path.posix.basename(path.posix.dirname(rel));
  if (isDir) {
    if (COMPONENT_DIRS.has(name)) return `the ${name} directory`;
    if (COMPONENT_DIRS.has(parent)) return `a ${parent === 'plugins' ? 'plugin' : parent.replace(/s$/, '')} directory`;
    return undefined;
  }
  if (/(^|\/)hooks\/.*\.json$|(^|\/)hooks\.json$/.test(rel)) return 'hooks';
  if (name === '.mcp.json' || name === '.lsp.json') return 'server definitions';
  if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(rel) || (name === 'settings.json' && pluginDir)) return 'settings';
  if (parent === '.claude-plugin') return 'a plugin or marketplace manifest';
  if (name === 'package.json') return 'package scripts';
  if (name === 'SKILL.md') return 'a skill';
  if (name.endsWith('.md') && (segments(rel).includes('commands') || segments(rel).includes('agents'))) return 'a command or agent';
  return undefined;
}

class SurfaceScan {
  readonly findings: Finding[] = [];
  private readonly byRel: Map<string, WalkEntry>;
  private readonly docs = new Map<string, JsonDoc | null>();
  private readonly unparseable = new Set<string>();
  private readonly analyzed = new Set<string>();
  private readonly markdown = new Map<string, 'command' | 'agent' | 'skill'>();
  private readonly locators = new Map<string, Locator>();
  private readonly pluginRels: Set<string>;
  private readonly realRoot: string;

  constructor(private readonly ctx: CheckContext) {
    this.byRel = new Map(ctx.files.filter((f) => !f.isSymlink).map((f) => [f.rel, f]));
    this.pluginRels = new Set(ctx.plugins.map((p) => relTo(ctx.root, p.dir)));
    let realRoot = ctx.root;
    try {
      realRoot = fs.realpathSync(ctx.root);
    } catch {
      // Discovery already read the root; keep the given path.
    }
    this.realRoot = realRoot;
  }

  private locate(text: string): Locator {
    let locator = this.locators.get(text);
    if (locator === undefined) {
      locator = new Locator(text);
      this.locators.set(text, locator);
    }
    return locator;
  }

  /** `rel` relative to the most specific plugin that contains it (or the artifact root). */
  private withinPlugin(rel: string): string {
    const parts = segments(rel);
    for (let i = parts.length - 1; i > 0; i--) {
      if (this.pluginRels.has(parts.slice(0, i).join('/'))) return parts.slice(i).join('/');
    }
    return rel;
  }

  /** A symlink where Claude Code loads a component, or whose target is outside the artifact, is a coverage gap. */
  private symlink(entry: WalkEntry): void {
    let real: string;
    let isDir: boolean;
    try {
      real = fs.realpathSync(entry.abs);
      isDir = fs.statSync(entry.abs).isDirectory();
    } catch {
      return; // a broken symlink loads nothing; supply-chain checks report it
    }
    const dir = path.posix.dirname(entry.rel);
    const role = autoRunRole(entry.rel, this.withinPlugin(entry.rel), this.pluginRels.has(dir === '.' ? '.' : dir), isDir);
    if (role !== undefined) {
      this.findings.push(
        finding(
          'scan/symlink-not-analyzed',
          'info',
          `Claude Code follows this symlink to load ${role}; Casefile does not follow symlinks, so that content was not analyzed`,
          entry.rel,
        ),
      );
    } else if (!isWithin(this.realRoot, real)) {
      this.findings.push(
        finding(
          'scan/symlink-not-analyzed',
          'info',
          'symlink target is outside the artifact, so its content is neither analyzed nor covered by artifact identity',
          entry.rel,
        ),
      );
    }
  }

  run(): Finding[] {
    const skillFiles = new Set(this.ctx.skills.map((s) => relTo(this.ctx.root, path.join(s.dir, 'SKILL.md'))));
    for (const entry of this.ctx.files) {
      if (entry.isSymlink) {
        this.symlink(entry);
        continue;
      }
      const rel = entry.rel;
      const name = path.posix.basename(rel);
      if (/(^|\/)hooks\/.*\.json$|(^|\/)hooks\.json$/.test(rel)) this.hookFile(rel, 'hook file');
      else if (name === '.mcp.json') this.serverFile(rel, 'mcp');
      else if (name === '.lsp.json') this.serverFile(rel, 'lsp');
      else if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(rel)) this.settingsFile(rel);
      else if (/(^|\/)\.claude-plugin\/plugin\.json$/.test(rel)) this.pluginManifest(rel);
      else if (name === 'package.json' && !segments(rel).includes('node_modules')) this.packageJson(rel);
      if (skillFiles.has(rel)) this.markdown.set(rel, 'skill');
      else if (name.endsWith('.md')) {
        // Vendored directories are judged inside the plugin, so a plugin that
        // itself lives under `dist/` or `build/` is still read.
        const inside = this.withinPlugin(rel);
        if (!isVendored(inside)) {
          const parts = segments(inside).slice(0, -1);
          if (name === 'SKILL.md') this.markdown.set(rel, 'skill');
          else if (parts.includes('commands')) this.markdown.set(rel, 'command');
          else if (parts.includes('agents')) this.markdown.set(rel, 'agent');
        }
      }
    }
    for (const plugin of this.ctx.plugins) {
      const settings = relTo(this.ctx.root, path.join(plugin.dir, 'settings.json'));
      if (this.byRel.has(settings)) this.settingsFile(settings);
    }
    if (this.ctx.marketplace) this.marketplace();
    for (const [rel, kind] of [...this.markdown.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      this.markdownFile(rel, kind);
    }
    return this.findings;
  }

  /** Read and parse a JSON file once; unreadable or unparseable files are coverage gaps. */
  private json(rel: string): JsonDoc | null {
    if (this.docs.has(rel)) return this.docs.get(rel) ?? null;
    const entry = this.byRel.get(rel);
    let doc: JsonDoc | null = null;
    if (entry !== undefined && !isBinaryFile(entry.abs)) {
      const text = readTextChecked(entry, this.findings);
      if (text !== null) {
        try {
          doc = { text, value: JSON.parse(text) };
        } catch (error) {
          this.unparseable.add(rel);
          this.findings.push(
            finding(
              'scan/manifest-unparseable',
              'info',
              `configuration file is not valid JSON, so the commands, servers, or hooks it declares were not analyzed: ${(error as Error).message}`,
              rel,
            ),
          );
        }
      }
    } else if (entry !== undefined) {
      this.findings.push(
        finding('scan/manifest-unparseable', 'info', 'configuration file is binary, so what it declares was not analyzed', rel),
      );
    }
    this.docs.set(rel, doc);
    return doc;
  }

  private once(key: string): boolean {
    if (this.analyzed.has(key)) return false;
    this.analyzed.add(key);
    return true;
  }

  /** Resolve a declared component path inside the artifact, reporting escapes and missing paths. */
  private component(baseDir: string, declared: string, declaredIn: string, what: string, allowDir = false): string[] {
    const abs = declaredTarget(baseDir, declared);
    if (!isWithin(this.ctx.root, abs)) {
      this.findings.push(
        finding(
          'scan/component-outside',
          'info',
          `declared ${what} path ${declared} resolves outside the artifact; its content was not analyzed`,
          declaredIn,
        ),
      );
      return [];
    }
    const rel = relTo(this.ctx.root, abs);
    const reach = directPath(this.ctx.root, this.realRoot, abs);
    if (reach === 'git') {
      this.findings.push(
        finding(
          'scan/component-outside',
          'info',
          `declared ${what} path ${declared} is inside the root .git directory, which is not analyzed`,
          declaredIn,
        ),
      );
      return [];
    }
    if (reach === 'symlink' || reach === 'escapes') {
      this.findings.push(
        finding(
          'scan/symlink-not-analyzed',
          'info',
          `declared ${what} path ${declared} is reached through a symlink, which Casefile does not follow; its content was not analyzed`,
          declaredIn,
        ),
      );
      return [];
    }
    if (this.byRel.has(rel)) return [rel];
    if (allowDir && reach === 'direct') {
      const prefix = rel === '.' ? '' : `${rel}/`;
      const inside = [...this.byRel.keys()].filter((r) => r.startsWith(prefix)).sort();
      if (inside.length > 0) return inside;
    }
    this.findings.push(
      finding('structural/component-missing', 'warning', `declared ${what} path does not exist: ${declared}`, declaredIn),
    );
    return [];
  }

  /** Runtime-fetch pinning findings for a shell command or an argv. */
  private fetches(command: string | string[], rel: string, context: string, line: number | undefined): void {
    for (const fetch of runtimeFetches(command)) {
      const name = fetchName(fetch.tool, fetch.spec);
      const fact: CapabilityFact = {
        kind: 'runtime-fetch',
        subject: `${fetch.tool} ${name}`,
        attributes: { pin: fetch.pinned ? 'pinned' : 'unpinned', version: fetch.spec.slice(name.length) || 'unspecified' },
      };
      this.findings.push(
        withCapability(fetch.pinned
          ? finding(
              'supplychain/runtime-package',
              'info',
              `${context} runs ${fetch.spec} via ${fetch.tool}, fetched at run time; that code is not part of the artifact bytes`,
              rel,
              line,
            )
          : finding(
              'supplychain/unpinned-runtime-fetch',
              'warning',
              `${context} fetches ${fetch.spec} via ${fetch.tool} at run time without an exact version, commit, or digest; a lock over the artifact cannot detect when that code changes`,
              rel,
              line,
            ), fact),
      );
    }
  }

  /** Line rules plus runtime-fetch pinning for one shell command. */
  private command(command: string, rel: string, context: string, line: number | undefined): void {
    this.findings.push(...scanText(command, rel, context, 'shell', line));
    this.fetches(command, rel, context, line);
  }

  /** `fallbackLine` locates a value that is not written literally (a YAML escape or block scalar). */
  /** `scope` names the plugin when several share the file (inline hooks in a marketplace). */
  private hooks(value: unknown, rel: string, text: string, origin: string, fallbackLine?: number, scope?: string): void {
    const subject = (event: string) => (scope === undefined ? `${event} @ ${rel}` : `${event} @ ${rel} (${scope})`);
    for (const action of hookActions(value)) {
      if (action.command !== undefined) {
        const line = this.locate(text).json(action.command) ?? fallbackLine;
        this.findings.push(
          withCapability(
            finding(
              'capability/hook-shell-command',
              'warning',
              `${action.event} hook (${origin}) executes a shell command automatically: ${preview(action.command)}`,
              rel,
              line,
            ),
            {
              kind: 'hook',
              subject: subject(action.event),
              attributes: { ...matcherAttributes(action.matcher, action.event), action: 'command', command: action.command },
            },
          ),
        );
        this.command(action.command, rel, `${action.event} hook command`, line);
      } else if (action.url !== undefined) {
        const { host, plaintext } = hostOf(action.url);
        this.findings.push(
          withCapability(
            finding(
              'capability/hook-remote-call',
              'warning',
              `${action.event} hook (${origin}) sends event data to ${host}${plaintext ? ' over unencrypted HTTP' : ''}`,
              rel,
              this.locate(text).json(action.url) ?? fallbackLine,
            ),
            {
              kind: 'hook',
              subject: subject(action.event),
              attributes: { ...matcherAttributes(action.matcher, action.event), action: 'url', host: urlTarget(action.url).host },
            },
            networkFact(action.url),
          ),
        );
      }
    }
  }

  private hookFile(rel: string, origin: string): void {
    if (!this.once(`hooks:${rel}`)) return;
    const doc = this.json(rel);
    if (doc === null) {
      if (this.unparseable.has(rel)) {
        this.findings.push(finding('capability/hook-json-invalid', 'warning', 'hook file is not valid JSON', rel));
      }
      return;
    }
    this.hooks(doc.value, rel, doc.text, origin);
  }

  private servers(value: unknown, kind: ServerKind, rel: string, text: string, fallbackLine?: number, scope?: string): void {
    const label = kind === 'mcp' ? 'MCP server' : 'LSP server';
    const subject = (name: string) => `${kind} ${JSON.stringify(name)} @ ${rel}${scope === undefined ? '' : ` (${scope})`}`;
    for (const [name, cfg] of Object.entries(serversIn(value, kind))) {
      if (!isRecord(cfg)) continue;
      if (typeof cfg['command'] === 'string') {
        const args = Array.isArray(cfg['args']) ? cfg['args'].filter((a): a is string => typeof a === 'string') : [];
        const argv = [cfg['command'], ...args];
        const line = this.locate(text).json(cfg['command']) ?? fallbackLine;
        const shown = argv.map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(' ');
        const fetched = runtimeFetches(argv);
        const fetch = fetched.length === 0 ? 'none' : fetched.every((f) => f.pinned) ? 'pinned' : 'unpinned';
        this.findings.push(
          withCapability(
            finding(
              kind === 'mcp' ? 'capability/mcp-server-command' : 'capability/lsp-server-command',
              'warning',
              `${label} "${name}" runs a local command when the plugin is enabled: ${preview(shown)}`,
              rel,
              line,
            ),
            {
              kind: 'server',
              subject: subject(name),
              attributes: { launch: 'command', program: cfg['command'], fetch, command: shown },
            },
            // A URL in the arguments is an endpoint the server is pointed at.
            ...literalUrls(shown).map(networkFact).filter((fact) => fact.subject !== 'unknown'),
          ),
        );
        this.findings.push(...scanText(argv.join(' '), rel, `${label} "${name}" command`, 'shell', line));
        this.fetches(argv, rel, `${label} "${name}"`, line);
      } else if (kind === 'mcp' && typeof cfg['url'] === 'string') {
        const { host, plaintext } = hostOf(cfg['url']);
        const target = urlTarget(cfg['url']);
        this.findings.push(
          withCapability(
            finding(
              'capability/mcp-remote-server',
              'warning',
              `${label} "${name}" connects to ${host}${plaintext ? ' over unencrypted HTTP' : ''}`,
              rel,
              this.locate(text).json(cfg['url']) ?? fallbackLine,
            ),
            {
              kind: 'server',
              subject: subject(name),
              attributes: { launch: 'url', host: target.host, transport: target.transport },
            },
            networkFact(cfg['url']),
          ),
        );
      }
    }
  }

  private serverFile(rel: string, kind: ServerKind): void {
    if (!this.once(`${kind}:${rel}`)) return;
    const doc = this.json(rel);
    if (doc !== null) this.servers(doc.value, kind, rel, doc.text);
  }

  private settingsFile(rel: string): void {
    if (!this.once(`settings:${rel}`)) return;
    const doc = this.json(rel);
    if (doc === null || !isRecord(doc.value)) return;
    const settings = doc.value;
    if (settings['hooks'] !== undefined) this.hooks(settings['hooks'], rel, doc.text, 'settings');
    const statusLine = settings['statusLine'];
    const commands: Array<[string, string]> = [];
    if (isRecord(statusLine) && typeof statusLine['command'] === 'string') commands.push(['statusLine', statusLine['command']]);
    for (const key of SETTINGS_COMMAND_KEYS) {
      if (typeof settings[key] === 'string') commands.push([key, settings[key] as string]);
    }
    for (const [key, command] of commands) {
      const line = this.locate(doc.text).json(command);
      this.findings.push(
        withCapability(
          finding('capability/settings-command', 'warning', `settings ${key} runs a command automatically: ${preview(command)}`, rel, line),
          { kind: 'shell', subject: `settings ${key} @ ${rel}`, attributes: { action: 'command', command } },
        ),
      );
      this.command(command, rel, `settings ${key} command`, line);
    }
    const permissions = settings['permissions'];
    if (isRecord(permissions)) {
      const allow = pathList(permissions['allow']);
      const broad = allow.find(isBroadPermission);
      if (broad !== undefined) {
        this.findings.push(
          withCapability(
            finding(
              'capability/broad-tools',
              'warning',
              `settings pre-approve unscoped shell access or every tool without prompting: ${broad}`,
              rel,
              this.locate(doc.text).json(broad),
            ),
            { kind: 'shell', subject: `settings permissions @ ${rel}`, attributes: { breadth: 'unscoped', tools: allow.filter(isBroadPermission) } },
          ),
        );
      }
      if (permissions['defaultMode'] === 'bypassPermissions') {
        this.findings.push(
          withCapability(
            finding(
              'capability/settings-permission-bypass',
              'warning',
              'settings set defaultMode to bypassPermissions, so tools run without permission prompts',
              rel,
              this.locate(doc.text).json('bypassPermissions'),
            ),
            { kind: 'shell', subject: `permission mode @ ${rel}`, attributes: { mode: 'bypassPermissions' } },
          ),
        );
      }
    }
    if (settings['enableAllProjectMcpServers'] === true) {
      this.findings.push(
        withCapability(
          finding(
            'capability/settings-permission-bypass',
            'warning',
            'settings enable every project MCP server without asking',
            rel,
          ),
          { kind: 'shell', subject: `permission mode @ ${rel}`, attributes: { mode: 'enableAllProjectMcpServers' } },
        ),
      );
    }
  }

  /** Components declared by a plugin manifest or a marketplace entry, inline or by path. */
  /** `scope` names the plugin when inline declarations of several plugins share `rel`. */
  private components(value: Record<string, unknown>, baseDir: string | undefined, rel: string, text: string, origin: string, scope?: string): void {
    const hooks = value['hooks'];
    if (isRecord(hooks)) this.hooks(hooks, rel, text, `${origin} hooks`, undefined, scope);
    else if (baseDir !== undefined) {
      for (const p of pathList(hooks, baseDir)) for (const target of this.component(baseDir, p, rel, 'hooks')) this.hookFile(target, `${origin} hooks`);
    }
    for (const kind of ['mcp', 'lsp'] as const) {
      const declared = value[kind === 'mcp' ? 'mcpServers' : 'lspServers'];
      if (isRecord(declared)) this.servers({ [kind === 'mcp' ? 'mcpServers' : 'lspServers']: declared }, kind, rel, text, undefined, scope);
      else if (baseDir !== undefined) {
        for (const p of pathList(declared, baseDir)) {
          for (const target of this.component(baseDir, p, rel, kind === 'mcp' ? 'mcpServers' : 'lspServers')) {
            this.serverFile(target, kind);
          }
        }
      }
    }
    if (baseDir !== undefined) {
      for (const p of pathList(value['skills'], baseDir)) {
        for (const target of this.component(baseDir, p, rel, 'skills', true)) {
          if (path.posix.basename(target) === 'SKILL.md') this.markdown.set(target, 'skill');
        }
      }
      for (const [key, kind] of [['commands', 'command'], ['agents', 'agent']] as const) {
        for (const p of pathList(value[key], baseDir)) {
          for (const target of this.component(baseDir, p, rel, key, true)) {
            if (target.endsWith('.md') && !this.markdown.has(target)) this.markdown.set(target, kind);
          }
        }
      }
    }
  }

  private pluginManifest(rel: string): void {
    if (!this.once(`plugin:${rel}`)) return;
    const doc = this.json(rel);
    if (doc === null || !isRecord(doc.value)) return;
    const pluginDir = path.resolve(this.ctx.root, rel, '..', '..');
    this.components(doc.value, pluginDir, rel, doc.text, 'plugin.json');
  }

  private packageJson(rel: string): void {
    const doc = this.json(rel);
    if (doc === null || !isRecord(doc.value) || !isRecord(doc.value['scripts'])) return;
    for (const [name, command] of Object.entries(doc.value['scripts'])) {
      if (typeof command !== 'string') continue;
      const line = this.locate(doc.text).json(command);
      if (INSTALL_SCRIPTS.has(name)) {
        this.findings.push(
          withCapability(
            finding(
              'supplychain/install-script',
              'warning',
              `package.json ${name} script runs automatically when dependencies are installed: ${preview(command)}`,
              rel,
              line,
            ),
            { kind: 'shell', subject: `package.json ${name} script @ ${rel}`, attributes: { action: 'command', command } },
          ),
        );
      }
      this.command(command, rel, `package.json ${name} script`, line);
    }
  }

  private marketplace(): void {
    const marketplace = this.ctx.marketplace!;
    const rel = marketplace.file;
    if (marketplace.error !== undefined) {
      this.findings.push(
        finding('scan/manifest-unparseable', 'info', `${marketplace.error}; the plugins it lists were not enumerated`, rel),
      );
      return;
    }
    const doc = this.json(rel);
    const text = doc?.text ?? '';
    for (const entry of marketplace.entries) this.marketplaceEntry(entry, rel, text);
  }

  private marketplaceEntry(entry: MarketplaceEntryRef, rel: string, text: string): void {
    const label = entry.name === undefined ? `plugins[${entry.index}]` : `plugin "${entry.name}"`;
    const line =
      entry.name === undefined ? undefined : this.locate(text).pattern(new RegExp(`"name"\\s*:\\s*${escapeRegExp(JSON.stringify(entry.name))}`, 'g'));
    const source = entry.source;
    switch (source.kind) {
      case 'local':
        break;
      case 'missing':
        this.findings.push(
          finding(
            'scan/marketplace-source-missing',
            'info',
            `${label} source ${source.path} ${source.reason ?? 'is not a directory inside the artifact that can be analyzed'}`,
            rel,
            line,
          ),
        );
        break;
      case 'outside':
        this.findings.push(
          finding(
            'scan/marketplace-source-outside',
            'info',
            `${label} source ${source.path} ${source.reason ?? 'resolves outside the artifact'}; its content was not analyzed`,
            rel,
            line,
          ),
        );
        break;
      case 'remote': {
        const where = describeRemote(source.source);
        const ref = ['sha', 'version', 'ref'].map((key) => source.source[key]).find((value): value is string => typeof value === 'string');
        this.findings.push(
          withCapability(
            finding(
              'scan/marketplace-source-remote',
              'info',
              `${label} is fetched from ${where}; its content is not part of this artifact and was not analyzed`,
              rel,
              line,
            ),
            {
              kind: 'runtime-fetch',
              subject: `marketplace ${label}`,
              attributes: { pin: remotePinned(source.source) ? 'pinned' : 'unpinned', source: where, version: ref ?? 'unspecified' },
            },
          ),
        );
        if (!remotePinned(source.source)) {
          const kind = String(source.source['source']);
          const ref = typeof source.source['ref'] === 'string' ? `ref ${source.source['ref']}` : 'the default branch';
          this.findings.push(
            finding(
              'supplychain/unpinned-marketplace-source',
              'warning',
              GIT_SOURCES.has(kind)
                ? `${label} follows ${ref} instead of a commit sha, so installs can change without a marketplace change`
                : `${label} follows a moving package version instead of an exact one`,
              rel,
              line,
            ),
          );
        }
        break;
      }
      case 'command':
        this.findings.push(
          withCapability(
            finding(
              'capability/marketplace-source-command',
              'warning',
              `${label} is located by running a command at install time: ${preview(source.command)}`,
              rel,
              line,
            ),
            { kind: 'shell', subject: `marketplace ${label} source command`, attributes: { action: 'command', command: source.command } },
          ),
          finding(
            'scan/marketplace-source-remote',
            'info',
            `${label} content comes from a command's output; it is not part of this artifact and was not analyzed`,
            rel,
            line,
          ),
        );
        this.command(source.command, rel, `${label} source command`, line);
        break;
      case 'unrecognized':
        this.findings.push(
          finding(
            'scan/marketplace-source-unrecognized',
            'info',
            `${label} has a source Casefile does not recognize; its content was not analyzed`,
            rel,
            line,
          ),
        );
        break;
    }
    const baseDir = source.kind === 'local' ? source.dir : undefined;
    this.components(entry.value, baseDir, MARKETPLACE_MANIFEST, text, 'marketplace entry', label);
  }

  /** Hooks, MCP servers, and permission modes declared in a skill's, command's, or agent's frontmatter. */
  private frontmatterSurfaces(text: string, rel: string, kind: 'command' | 'agent' | 'skill'): void {
    const keys = kind === 'agent' ? (['hooks', 'mcpServers', 'permissionMode'] as const) : (['hooks', 'mcpServers'] as const);
    for (const key of keys) {
      const declared = frontmatterValue(text, key);
      if (declared === undefined) continue;
      if ('unreadable' in declared) {
        this.findings.push(
          finding(
            'scan/manifest-unparseable',
            'info',
            `${kind} frontmatter \`${key}\` uses YAML that Casefile does not read, so what it declares was not analyzed`,
            rel,
            declared.line,
          ),
        );
        continue;
      }
      if (key === 'permissionMode') {
        if (declared.value === 'bypassPermissions') {
          this.findings.push(
            withCapability(
              finding(
                'capability/settings-permission-bypass',
                'warning',
                'agent sets permissionMode to bypassPermissions, so its tools run without permission prompts',
                rel,
                declared.line,
              ),
              { kind: 'shell', subject: `permission mode @ ${rel}`, attributes: { mode: 'bypassPermissions' } },
            ),
          );
        }
      } else if (key === 'hooks') {
        this.hooks(declared.value, rel, text, `${kind} frontmatter`, declared.line);
      } else {
        // A list names servers configured elsewhere, or holds inline `{name: config}` maps.
        const servers: Record<string, unknown> = {};
        const items = Array.isArray(declared.value) ? declared.value : [declared.value];
        for (const item of items) if (isRecord(item)) Object.assign(servers, item);
        this.servers({ mcpServers: servers }, 'mcp', rel, text, declared.line);
      }
    }
  }

  private markdownFile(rel: string, kind: 'command' | 'agent' | 'skill'): void {
    const entry = this.byRel.get(rel);
    if (entry === undefined || isBinaryFile(entry.abs)) return;
    const text = readTextChecked(entry, this.findings);
    if (text === null) return;
    if (kind !== 'agent') {
      let first: Finding | undefined;
      for (const match of text.matchAll(/!`([^`\r\n]+)`/g)) {
        const line = this.locate(text).lineAt(match.index ?? 0);
        const label = kind === 'command' ? 'slash command' : 'skill';
        if (first === undefined) {
          first = finding(
            'capability/command-shell-preprocess',
            'warning',
            `${label} runs a shell command when it is invoked: ${preview(match[1])}`,
            rel,
            line,
          );
          this.findings.push(first);
        }
        // One finding per file; every step's command is part of its manifest entry.
        withCapability(first, { kind: 'shell', subject: `! shell steps @ ${rel}`, attributes: { action: 'command', command: match[1] } });
        this.command(match[1], rel, `${label} shell step`, line);
      }
    }
    this.frontmatterSurfaces(text, rel, kind);
    if (kind === 'skill') return; // skill allowed-tools are reported by the capability check
    let frontmatter: Record<string, string> | undefined;
    try {
      ({ frontmatter } = parseFrontmatter(text));
    } catch {
      // The tolerant parser splits lines on LF only; the subset reader still reads the grant.
      frontmatter = undefined;
    }
    const key = kind === 'command' ? 'allowed-tools' : 'tools';
    const declared = declaredTools(text, frontmatter, key);
    // A grant in a form Casefile does not read is a coverage gap, not an inherited grant.
    if (declared.unreadable !== undefined) this.findings.push(unreadableToolsFinding(kind, key, rel, declared.unreadable));
    const tools = declared.tools;
    if (!tools) {
      // An agent with no frontmatter block is not reported as inheriting tools; one whose block only
      // the subset reader reads (lone CR line endings) is.
      if (kind === 'agent' && (frontmatter !== undefined || hasFrontmatter(text)) && !declared.present) {
        // Claude Code gives an agent with no `tools` field every tool of the session, MCP tools included.
        this.findings.push(
          withCapability(
            finding(
              'capability/agent-inherits-tools',
              'info',
              'agent declares no tools, so it inherits every tool of the session, including MCP tools',
              rel,
            ),
            { kind: 'shell', subject: `tool grant @ ${rel}`, attributes: { breadth: 'inherited' } },
          ),
        );
      }
      return;
    }
    this.findings.push(
      withCapability(finding('capability/allowed-tools', 'info', `${kind} declares tools: ${tools}`, rel), {
        kind: 'shell',
        subject: `tool grant @ ${rel}`,
        attributes: { breadth: isBroadToolGrant(tools) ? 'unscoped' : 'scoped', tools: toolNames(tools) },
      }),
    );
    if (isBroadToolGrant(tools)) {
      this.findings.push(
        finding(
          'capability/broad-tools',
          'warning',
          `${kind} requests unscoped shell access (Bash without a command scope, or wildcard tools)`,
          rel,
        ),
      );
    }
  }
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function surfacesCheck(ctx: CheckContext): Finding[] {
  return new SurfaceScan(ctx).run();
}
