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
 *   agent tool grants;
 * - package.json scripts, including install lifecycle scripts;
 * - marketplace sources whose bytes are remote, missing, or produced by a
 *   command: these become explicit coverage gaps.
 *
 * Commands found on any surface go through the same line rules as bundled
 * scripts and through runtime-fetch pinning analysis.
 */
import * as path from 'node:path';
import { isWithin, MARKETPLACE_MANIFEST } from '../discover.js';
import { parseFrontmatter } from '../frontmatter.js';
import type { Finding, MarketplaceEntryRef } from '../types.js';
import { isBinaryFile, VENDORED_DIRS, type WalkEntry } from '../walk.js';
import { isBroadToolGrant, scanText } from './capability.js';
import { finding, readTextChecked, relTo, type CheckContext } from './context.js';
import { runtimeFetches } from './runtime-fetch.js';

const INSTALL_SCRIPTS = new Set(['preinstall', 'install', 'postinstall', 'prepare']);
const SETTINGS_COMMAND_KEYS = ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper'];
const GIT_SOURCES = new Set(['github', 'url', 'git', 'git-subdir']);
const COMMIT = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;
const EXACT_VERSION = /^=?=?v?\d+(\.\d+){1,3}([-+][0-9A-Za-z.-]+)?$/;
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

/** 1-indexed line of the first occurrence of a JSON string value in `text`. */
function jsonLineOf(text: string, value: string): number | undefined {
  const needle = JSON.stringify(value).slice(1, -1);
  const index = text.indexOf(needle);
  return index < 0 ? undefined : text.slice(0, index).split('\n').length;
}

function textLineOf(text: string, index: number): number {
  return text.slice(0, index).split('\n').length;
}

function segments(rel: string): string[] {
  return rel.split('/');
}

function isVendored(rel: string): boolean {
  return segments(rel).some((s) => VENDORED_DIRS.has(s));
}

function pathList(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string');
  return [];
}

interface HookAction {
  event: string;
  command?: string;
  url?: string;
}

/** Hook actions in a hooks config: `{hooks: {Event: [{hooks: [...]}]}}` or the bare event map. */
function hookActions(value: unknown): HookAction[] {
  const out: HookAction[] = [];
  const events = isRecord(value) && isRecord(value['hooks']) ? value['hooks'] : value;
  if (!isRecord(events)) return out;
  const visit = (event: string, node: unknown) => {
    if (Array.isArray(node)) {
      for (const item of node) visit(event, item);
      return;
    }
    if (!isRecord(node)) return;
    if (typeof node['command'] === 'string') out.push({ event, command: node['command'] });
    else if (typeof node['url'] === 'string') out.push({ event, url: node['url'] });
    if (Array.isArray(node['hooks'])) visit(event, node['hooks']);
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

function isBroadPermission(rule: string): boolean {
  return /^\s*\*\s*$/.test(rule) || /^\s*Bash\s*(\(\s*\*?\s*(:\s*\*\s*)?\))?\s*$/.test(rule);
}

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
  return typeof source['version'] === 'string' && EXACT_VERSION.test(source['version']);
}

class SurfaceScan {
  readonly findings: Finding[] = [];
  private readonly byRel: Map<string, WalkEntry>;
  private readonly docs = new Map<string, JsonDoc | null>();
  private readonly unparseable = new Set<string>();
  private readonly analyzed = new Set<string>();
  private readonly markdown = new Map<string, 'command' | 'agent' | 'skill'>();

  constructor(private readonly ctx: CheckContext) {
    this.byRel = new Map(ctx.files.filter((f) => !f.isSymlink).map((f) => [f.rel, f]));
  }

  run(): Finding[] {
    for (const entry of this.ctx.files) {
      if (entry.isSymlink) continue;
      const rel = entry.rel;
      const name = path.posix.basename(rel);
      if (/(^|\/)hooks\/.*\.json$|(^|\/)hooks\.json$/.test(rel)) this.hookFile(rel, 'hook file');
      else if (name === '.mcp.json') this.serverFile(rel, 'mcp');
      else if (name === '.lsp.json') this.serverFile(rel, 'lsp');
      else if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(rel)) this.settingsFile(rel);
      else if (/(^|\/)\.claude-plugin\/plugin\.json$/.test(rel)) this.pluginManifest(rel);
      else if (name === 'package.json' && !segments(rel).includes('node_modules')) this.packageJson(rel);
      if (name.endsWith('.md') && !isVendored(rel)) {
        const parts = segments(rel).slice(0, -1);
        if (name === 'SKILL.md') this.markdown.set(rel, 'skill');
        else if (parts.includes('commands')) this.markdown.set(rel, 'command');
        else if (parts.includes('agents')) this.markdown.set(rel, 'agent');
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
    const abs = path.resolve(baseDir, declared.replace(/^\$\{CLAUDE_PLUGIN_ROOT\}\/?/, './'));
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
    if (this.byRel.has(rel)) return [rel];
    if (allowDir) {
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
      this.findings.push(
        fetch.pinned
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
            ),
      );
    }
  }

  /** Line rules plus runtime-fetch pinning for one shell command. */
  private command(command: string, rel: string, context: string, line: number | undefined): void {
    this.findings.push(...scanText(command, rel, context, 'shell', line));
    this.fetches(command, rel, context, line);
  }

  private hooks(value: unknown, rel: string, text: string, origin: string): void {
    for (const action of hookActions(value)) {
      if (action.command !== undefined) {
        const line = jsonLineOf(text, action.command);
        this.findings.push(
          finding(
            'capability/hook-shell-command',
            'warning',
            `${action.event} hook (${origin}) executes a shell command automatically: ${preview(action.command)}`,
            rel,
            line,
          ),
        );
        this.command(action.command, rel, `${action.event} hook command`, line);
      } else if (action.url !== undefined) {
        const { host, plaintext } = hostOf(action.url);
        this.findings.push(
          finding(
            'capability/hook-remote-call',
            'warning',
            `${action.event} hook (${origin}) sends event data to ${host}${plaintext ? ' over unencrypted HTTP' : ''}`,
            rel,
            jsonLineOf(text, action.url),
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

  private servers(value: unknown, kind: ServerKind, rel: string, text: string): void {
    const label = kind === 'mcp' ? 'MCP server' : 'LSP server';
    for (const [name, cfg] of Object.entries(serversIn(value, kind))) {
      if (!isRecord(cfg)) continue;
      if (typeof cfg['command'] === 'string') {
        const args = Array.isArray(cfg['args']) ? cfg['args'].filter((a): a is string => typeof a === 'string') : [];
        const argv = [cfg['command'], ...args];
        const line = jsonLineOf(text, cfg['command']);
        const shown = argv.map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(' ');
        this.findings.push(
          finding(
            kind === 'mcp' ? 'capability/mcp-server-command' : 'capability/lsp-server-command',
            'warning',
            `${label} "${name}" runs a local command when the plugin is enabled: ${preview(shown)}`,
            rel,
            line,
          ),
        );
        this.findings.push(...scanText(argv.join(' '), rel, `${label} "${name}" command`, 'shell', line));
        this.fetches(argv, rel, `${label} "${name}"`, line);
      } else if (kind === 'mcp' && typeof cfg['url'] === 'string') {
        const { host, plaintext } = hostOf(cfg['url']);
        this.findings.push(
          finding(
            'capability/mcp-remote-server',
            'warning',
            `${label} "${name}" connects to ${host}${plaintext ? ' over unencrypted HTTP' : ''}`,
            rel,
            jsonLineOf(text, cfg['url']),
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
      const line = jsonLineOf(doc.text, command);
      this.findings.push(
        finding('capability/settings-command', 'warning', `settings ${key} runs a command automatically: ${preview(command)}`, rel, line),
      );
      this.command(command, rel, `settings ${key} command`, line);
    }
    const permissions = settings['permissions'];
    if (isRecord(permissions)) {
      const allow = pathList(permissions['allow']);
      const broad = allow.find(isBroadPermission);
      if (broad !== undefined) {
        this.findings.push(
          finding(
            'capability/broad-tools',
            'warning',
            `settings pre-approve unscoped shell access or every tool without prompting: ${broad}`,
            rel,
            jsonLineOf(doc.text, broad),
          ),
        );
      }
      if (permissions['defaultMode'] === 'bypassPermissions') {
        this.findings.push(
          finding(
            'capability/settings-permission-bypass',
            'warning',
            'settings set defaultMode to bypassPermissions, so tools run without permission prompts',
            rel,
            jsonLineOf(doc.text, 'bypassPermissions'),
          ),
        );
      }
    }
    if (settings['enableAllProjectMcpServers'] === true) {
      this.findings.push(
        finding(
          'capability/settings-permission-bypass',
          'warning',
          'settings enable every project MCP server without asking',
          rel,
        ),
      );
    }
  }

  /** Components declared by a plugin manifest or a marketplace entry, inline or by path. */
  private components(value: Record<string, unknown>, baseDir: string | undefined, rel: string, text: string, origin: string): void {
    const hooks = value['hooks'];
    if (isRecord(hooks)) this.hooks(hooks, rel, text, `${origin} hooks`);
    else if (baseDir !== undefined) {
      for (const p of pathList(hooks)) for (const target of this.component(baseDir, p, rel, 'hooks')) this.hookFile(target, `${origin} hooks`);
    }
    for (const kind of ['mcp', 'lsp'] as const) {
      const declared = value[kind === 'mcp' ? 'mcpServers' : 'lspServers'];
      if (isRecord(declared)) this.servers({ [kind === 'mcp' ? 'mcpServers' : 'lspServers']: declared }, kind, rel, text);
      else if (baseDir !== undefined) {
        for (const p of pathList(declared)) {
          for (const target of this.component(baseDir, p, rel, kind === 'mcp' ? 'mcpServers' : 'lspServers')) {
            this.serverFile(target, kind);
          }
        }
      }
    }
    if (baseDir !== undefined) {
      for (const [key, kind] of [['commands', 'command'], ['agents', 'agent']] as const) {
        for (const p of pathList(value[key])) {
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
      const line = jsonLineOf(doc.text, command);
      if (INSTALL_SCRIPTS.has(name)) {
        this.findings.push(
          finding(
            'supplychain/install-script',
            'warning',
            `package.json ${name} script runs automatically when dependencies are installed: ${preview(command)}`,
            rel,
            line,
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
    const nameMatch = entry.name === undefined ? null : new RegExp(`"name"\\s*:\\s*${escapeRegExp(JSON.stringify(entry.name))}`).exec(text);
    const line = nameMatch === null ? undefined : textLineOf(text, nameMatch.index);
    const source = entry.source;
    switch (source.kind) {
      case 'local':
        break;
      case 'missing':
        this.findings.push(
          finding(
            'scan/marketplace-source-missing',
            'info',
            `${label} source ${source.path} is not a directory inside the artifact that can be analyzed`,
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
            `${label} source ${source.path} resolves outside the artifact; its content was not analyzed`,
            rel,
            line,
          ),
        );
        break;
      case 'remote': {
        const where = describeRemote(source.source);
        this.findings.push(
          finding(
            'scan/marketplace-source-remote',
            'info',
            `${label} is fetched from ${where}; its content is not part of this artifact and was not analyzed`,
            rel,
            line,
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
          finding(
            'capability/marketplace-source-command',
            'warning',
            `${label} is located by running a command at install time: ${preview(source.command)}`,
            rel,
            line,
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
    this.components(entry.value, baseDir, MARKETPLACE_MANIFEST, text, 'marketplace entry');
  }

  private markdownFile(rel: string, kind: 'command' | 'agent' | 'skill'): void {
    const entry = this.byRel.get(rel);
    if (entry === undefined || isBinaryFile(entry.abs)) return;
    const text = readTextChecked(entry, this.findings);
    if (text === null) return;
    if (kind !== 'agent') {
      let first = true;
      for (const match of text.matchAll(/!`([^`\r\n]+)`/g)) {
        const line = textLineOf(text, match.index ?? 0);
        const label = kind === 'command' ? 'slash command' : 'skill';
        if (first) {
          this.findings.push(
            finding(
              'capability/command-shell-preprocess',
              'warning',
              `${label} runs a shell command when it is invoked: ${preview(match[1])}`,
              rel,
              line,
            ),
          );
          first = false;
        }
        this.command(match[1], rel, `${label} shell step`, line);
      }
    }
    if (kind === 'skill') return; // skill allowed-tools are reported by the capability check
    let frontmatter: Record<string, string>;
    try {
      ({ frontmatter } = parseFrontmatter(text));
    } catch {
      return;
    }
    const tools = kind === 'command' ? frontmatter['allowed-tools'] : frontmatter['tools'];
    if (!tools) return;
    this.findings.push(finding('capability/allowed-tools', 'info', `${kind} declares tools: ${tools}`, rel));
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
