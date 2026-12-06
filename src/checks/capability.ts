/**
 * Capability audit: declared skill tool access and bundled scripts scanned
 * for network calls, pipe-to-shell, secret env reads, out-of-tree writes,
 * destructive deletes, and eval/exec of downloaded content. The same line
 * rules run over every command the surfaces check extracts from manifests.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { lineNetworkFacts, toolNames, withCapability, type CapabilityFact } from '../capabilities.js';
import { parseFrontmatter } from '../frontmatter.js';
import { frontmatterValue } from '../yaml-subset.js';
import type { Finding } from '../types.js';
import { isBinaryFile } from '../walk.js';
import { finding, readTextChecked, relTo, splitLinesCapped, truncationFinding, type CheckContext } from './context.js';
import { detectThreats, type Dialect } from './threats.js';

const SCRIPT_EXTENSIONS = new Set([
  '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.rb', '.pl', '.ps1',
]);

interface LineRule {
  ruleId: string;
  severity: 'critical' | 'warning';
  /** Exactly one of pattern / matcher is set. Matchers are plain code for rules
   * whose natural regex would need nested quantifiers (ReDoS risk). */
  pattern?: RegExp;
  matcher?: (line: string) => boolean;
  message: string;
}

interface RmInvocation {
  recursive: boolean;
  force: boolean;
  /** Target is `/`, `~`, `~/`, `$HOME` or `${HOME}` (optionally with a trailing slash path for $HOME). */
  dangerousTarget: boolean;
}

/**
 * Analyze `rm` invocations on a line in plain code instead of a regex: the
 * regex form needs nested quantifiers over overlapping character classes
 * (`(-[a-zA-Z]*[rR][a-zA-Z]*\s+)*...`) which is catastrophically backtracking
 * (a ~200-char `rm -rar -rar ...` line hangs the scanner). Tokenizing and
 * inspecting flag tokens iteratively is strictly linear.
 */
function analyzeRmInvocations(line: string): RmInvocation[] {
  const out: RmInvocation[] = [];
  const tokens = line.split(/\s+/);
  for (let i = 0; i < tokens.length; i++) {
    // `rm` as its own token, or trailing a shell separator (e.g. `foo&&rm`).
    if (tokens[i] !== 'rm' && !/(^|[;&|(`])rm$/.test(tokens[i])) continue;
    const inv: RmInvocation = { recursive: false, force: false, dangerousTarget: false };
    for (let j = i + 1; j < tokens.length; j++) {
      const tok = tokens[j];
      if (tok === '--recursive') { inv.recursive = true; continue; }
      if (tok === '--force') { inv.force = true; continue; }
      if (tok === '--') continue;
      if (/^-[a-zA-Z]+$/.test(tok)) {
        if (/[rR]/.test(tok)) inv.recursive = true;
        if (tok.includes('f')) inv.force = true;
        continue;
      }
      // First non-flag token is the delete target.
      const target = tok.replace(/^["']+|["']+$/g, '');
      inv.dangerousTarget =
        target === '/' ||
        target === '~' ||
        target === '~/' ||
        target === '$HOME' ||
        target.startsWith('$HOME/') ||
        target === '${HOME}' ||
        target.startsWith('${HOME}/');
      break;
    }
    out.push(inv);
  }
  return out;
}

// Order matters: the first matching rule in a category wins per line, and
// critical pipe-to-shell / eval-of-download rules must outrank the plain
// network-call rule.
const LINE_RULES: LineRule[] = [
  {
    ruleId: 'capability/pipe-to-shell',
    severity: 'critical',
    pattern: /\b(curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^\n])*\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?|node|perl|ruby)\b/,
    message: 'downloads content and pipes it directly into an interpreter',
  },
  {
    ruleId: 'capability/eval-download',
    severity: 'critical',
    pattern:
      /(\b(eval|source|exec)\b(?:(?!\b(?:eval|source|exec)\b)[^\n])*\$\(\s*(curl|wget)\b)|(\b(sh|bash|zsh)\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b)|(\b(sh|bash|zsh)\s+<\(\s*(curl|wget)\b)|(\beval\s*\(\s*(await\s+)?(fetch|[^\n]{0,200}\.(text|body))\b)/,
    message: 'evaluates or executes downloaded content',
  },
  {
    ruleId: 'capability/network-call',
    severity: 'warning',
    pattern:
      /(\b(curl|wget)\b)|(\bfetch\s*\()|(\bhttps?\.(request|get)\s*\()|(\burllib\.request\b)|(\brequests\.(get|post|put|delete|request)\b)|(\bXMLHttpRequest\b)|(\bnet\.(connect|createConnection)\b)|(\bsocket\.socket\b)/,
    message: 'makes a network call',
  },
  {
    ruleId: 'capability/secret-env-read',
    severity: 'warning',
    // Two cases with different case rules: `$FOO_TOKEN` shell expansions must be
    // UPPER_CASE (a case-insensitive match here fires on ordinary JS template
    // literals like `${tokens.join(', ')}`), while explicit env APIs
    // (process.env / os.environ / getenv) may use any casing.
    matcher: (line) =>
      /\$\{?[A-Z0-9_]*(API_?KEY|TOKEN|SECRET|PASSW(OR)?D|CREDENTIALS?)[A-Z0-9_]*\}?/.test(line) ||
      /(process\.env|os\.environ|getenv)\s*[[(.]?\s*['"`]?[A-Za-z0-9_]*(API_?KEY|TOKEN|SECRET|PASSW(OR)?D|CREDENTIALS?)[A-Za-z0-9_]*/i.test(
        line,
      ),
    message: 'reads a secret-looking environment variable (API key / token / secret)',
  },
  {
    ruleId: 'capability/destructive-delete',
    severity: 'critical',
    matcher: (line) => analyzeRmInvocations(line).some((rm) => rm.recursive && rm.force && rm.dangerousTarget),
    message: 'recursive force-delete of a root or home directory',
  },
  {
    ruleId: 'capability/rm-rf',
    severity: 'warning',
    matcher: (line) => analyzeRmInvocations(line).some((rm) => rm.recursive && rm.force),
    message: 'uses rm -rf (recursive force delete)',
  },
  {
    ruleId: 'capability/write-outside-artifact',
    severity: 'warning',
    pattern:
      /((>>?\s*)(\/(?!tmp\b|dev\/null)[A-Za-z0-9_.-]|~\/|\$HOME\b))|(\b(cp|mv|tee|install)\b(?:(?!\b(?:cp|mv|tee|install)\b)[^\n])*\s(\/(?!tmp\b|dev\/null)[A-Za-z0-9_.-][^\s]*|~\/[^\s]+|\$HOME[^\s]*))/,
    message: 'writes to an absolute or home path outside the artifact directory',
  },
];

/**
 * Comment syntax of the text being scanned. Comment lines are skipped only in
 * languages where they really are comments: in shell, `//bin/sh -c ...` is a
 * command, and in JavaScript `#field = ...` is code.
 */
export type ScriptLanguage = 'shell' | 'hash' | 'slash';

const HASH_COMMENT_EXTENSIONS = new Set(['.py', '.rb', '.pl', '.ps1']);
const SLASH_COMMENT_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts']);

/**
 * A call that can execute a shell command from JavaScript, TypeScript,
 * Python, Ruby, or Perl source: a process call, Ruby `%x(...)`, or Perl
 * `qx(...)`. Without one on the line or the lines around it, shell download
 * syntax in such a file is text (a test string, a message, documentation).
 */
const EXEC_SINK =
  /\b(eval|exec\w*|spawn\w*|system|popen|Popen|check_output|check_call|call|run|shell_exec|passthru)\s*\(|child_process|subprocess|os\.system|shell\s*=\s*True|\bqx\s*[({[\/|!'"]|%x[({[]|\bIO\.popen\b|\bOpen3\b/;
/** Ruby and Perl backticks run their contents as a shell command. */
const BACKTICK_COMMAND = /`[^`]*\b(?:curl|wget)\b[^`]*`/;
/** Lines before and after a match where the call that runs it may sit (a command built on one line, run on the next). */
const EXEC_WINDOW_BEFORE = 2;
const EXEC_WINDOW_AFTER = 3;

const SHELL_DOWNLOAD_RULES = new Set(['capability/pipe-to-shell', 'capability/eval-download']);

/** Rules whose line reaches the network: their literal hosts become `network` facts. */
const NETWORK_RULES = ['capability/pipe-to-shell', 'capability/eval-download', 'capability/network-call'];
/** Critical line rules that are behavior signals in the capability manifest. */
const BEHAVIOR_RULES = new Set(['capability/pipe-to-shell', 'capability/eval-download', 'capability/destructive-delete']);

const SECRET_SHELL_VARIABLE = /\$\{?([A-Z0-9_]*(?:API_?KEY|TOKEN|SECRET|PASSW(?:OR)?D|CREDENTIALS?)[A-Z0-9_]*)/g;
const SECRET_ENV_API =
  /(?:process\.env|os\.environ|getenv)\s*[[(.]?\s*['"`]?([A-Za-z0-9_]*(?:API_?KEY|TOKEN|SECRET|PASSW(?:OR)?D|CREDENTIALS?)[A-Za-z0-9_]*)/gi;

/** Names of the secret-looking environment variables a line reads. */
function secretNames(line: string): string[] {
  const names = new Set<string>();
  for (const m of line.matchAll(SECRET_SHELL_VARIABLE)) names.add(m[1]);
  for (const m of line.matchAll(SECRET_ENV_API)) names.add(m[1]);
  return [...names].slice(0, 16);
}

/** Path class a line writes to outside the artifact: the home directory or another absolute path. */
function writeTargets(line: string): string[] {
  const targets = new Set<string>();
  if (/(?:>>?\s*|\s)(?:~\/|\$HOME\b|\$\{HOME\})/.test(line)) targets.add('home directory');
  if (/(?:>>?\s*|\s)\/(?!tmp\b|dev\/null)[A-Za-z0-9_.-]/.test(line)) targets.add('absolute path');
  return targets.size === 0 ? ['outside the artifact'] : [...targets];
}

/** Capability facts for a line on which `ruleId` matched. */
function lineFacts(ruleId: string, line: string, relFile: string): CapabilityFact[] {
  if (NETWORK_RULES.includes(ruleId)) {
    const facts = lineNetworkFacts(line);
    if (BEHAVIOR_RULES.has(ruleId)) facts.push({ kind: 'behavior', subject: relFile, attributes: { signal: ruleId.slice('capability/'.length) } });
    return facts;
  }
  if (ruleId === 'capability/secret-env-read') return secretNames(line).map((name) => ({ kind: 'secret-read', subject: name }));
  if (ruleId === 'capability/write-outside-artifact') return writeTargets(line).map((target) => ({ kind: 'write-outside', subject: target }));
  if (BEHAVIOR_RULES.has(ruleId)) return [{ kind: 'behavior', subject: relFile, attributes: { signal: ruleId.slice('capability/'.length) } }];
  return [];
}

function isCommentLine(trimmed: string, language: ScriptLanguage): boolean {
  if (language === 'slash') return trimmed.startsWith('//');
  return trimmed.startsWith('#') && !trimmed.startsWith('#!');
}

/**
 * Run the line rules over `text`. `line`, when given, is reported for every
 * finding instead of the line within `text` (used for commands extracted from
 * a manifest, where the manifest line is the useful location).
 */
export function scanText(
  text: string,
  relFile: string,
  context: string,
  language: ScriptLanguage = 'shell',
  line?: number,
): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>(); // one finding per (rule, file)
  // The finding each rule reported in this text, and whether it reads as behavior
  // (not text): later lines that match the same rule add their facts to it.
  const reported = new Map<string, Finding | null>();
  const { lines, truncatedLines } = splitLinesCapped(text);
  if (truncatedLines.length > 0) findings.push(truncationFinding(relFile, truncatedLines));
  const dialect = language === 'shell' ? undefined : scriptDialect(relFile, text);
  for (let i = 0; i < lines.length; i++) {
    const current = lines[i];
    if (isCommentLine(current.trim(), language)) continue;
    // A pipe-to-shell / eval-download match on THIS line subsumes the generic
    // network-call rule for THIS line only (other lines still report freely).
    let networkSubsumedHere = false;
    // A download on this line that reads as text: the line's plain network call adds no host either.
    let textHere = false;
    for (const rule of LINE_RULES) {
      if (rule.ruleId === 'capability/network-call' && networkSubsumedHere) continue;
      if (!(rule.matcher ? rule.matcher(current) : rule.pattern!.test(current))) continue;
      const textOnly =
        language !== 'shell' &&
        SHELL_DOWNLOAD_RULES.has(rule.ruleId) &&
        !(dialect !== undefined && BACKTICK_COMMAND.test(current)) &&
        !lines.slice(Math.max(0, i - EXEC_WINDOW_BEFORE), i + EXEC_WINDOW_AFTER + 1).some((l) => EXEC_SINK.test(l));
      if (textOnly) textHere = true;
      if (!seen.has(rule.ruleId)) {
        seen.add(rule.ruleId);
        // Only the line that reports the download hides the plain network-call finding.
        if (SHELL_DOWNLOAD_RULES.has(rule.ruleId)) networkSubsumedHere = true;
        const f = finding(
          rule.ruleId,
          textOnly ? 'warning' : rule.severity,
          `${context} ${rule.message}${textOnly ? ' (as text, with no exec call nearby)' : ''}`,
          relFile,
          line ?? i + 1,
        );
        findings.push(f);
        reported.set(rule.ruleId, textOnly ? null : f);
      }
      // A download that only appears as text is not a capability; neither is a
      // rule whose reported finding was text, since its evidence would not hold.
      const target = reported.get(rule.ruleId);
      // A download that reads as text adds no facts here, nor does the line's plain network
      // call, which is that text too; the line's other matches (a secret read) still do.
      if (target && !textOnly && !(textHere && rule.ruleId === 'capability/network-call')) {
        withCapability(target, ...lineFacts(rule.ruleId, current, relFile));
      }
    }
  }
  findings.push(...detectThreats(text, relFile, context, language, line === undefined ? { dialect } : { line, dialect }));
  return findings;
}

/**
 * Perl or Ruby source, from its extension or, with none, its shebang: there
 * backticks run a command.
 */
export function scriptDialect(relFile: string, text: string): Dialect | undefined {
  const ext = path.extname(relFile).toLowerCase();
  if (ext === '.pl' || ext === '.pm') return 'perl';
  if (ext === '.rb') return 'ruby';
  if (ext !== '') return undefined;
  const shebang = /^#![^\n]*/.exec(text)?.[0] ?? '';
  if (/\bperl\b/.test(shebang)) return 'perl';
  if (/\bruby\b/.test(shebang)) return 'ruby';
  return undefined;
}

/** Comment syntax for a bundled script, from its extension or shebang. */
export function scriptLanguage(abs: string, text: string): ScriptLanguage {
  const ext = path.extname(abs).toLowerCase();
  if (SLASH_COMMENT_EXTENSIONS.has(ext)) return 'slash';
  if (HASH_COMMENT_EXTENSIONS.has(ext)) return 'hash';
  if (ext !== '') return 'shell';
  const shebang = /^#!([^\n]*)/.exec(text)?.[1] ?? '';
  if (/\b(node|nodejs|deno|bun|tsx|ts-node)\b/.test(shebang)) return 'slash';
  if (/\b(python[0-9.]*|ruby|perl|pwsh)\b/.test(shebang)) return 'hash';
  return 'shell';
}

function isScriptFile(abs: string, rel: string): boolean {
  const ext = path.extname(abs).toLowerCase();
  if (SCRIPT_EXTENSIONS.has(ext)) return true;
  if (ext !== '') return false;
  // Extensionless files: treat as script when executable or shebanged.
  try {
    const stat = fs.statSync(abs);
    if (!stat.isFile()) return false;
    if ((stat.mode & 0o111) !== 0 && !isBinaryFile(abs)) return true;
    const fd = fs.openSync(abs, 'r');
    try {
      const buf = Buffer.alloc(2);
      const n = fs.readSync(fd, buf, 0, 2, 0);
      return n === 2 && buf.toString('utf-8') === '#!';
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return false;
  }
}

/** True when a tool list grants unscoped shell access or every tool. */
export function isBroadToolGrant(tools: string): boolean {
  return /(^|\s|,)["']?\*["']?(\s|,|$)/.test(tools) || hasUnscopedBash(tools);
}

const ASCII_WORD = /[A-Za-z0-9_]/;
const SPACE = /\s/;

/**
 * `Bash` as a whole word, with no scope after it or an empty or `*` scope
 * (`Bash`, `Bash()`, `Bash( * )`). Scans each occurrence once instead of
 * using a lookahead that backtracks over long runs of spaces.
 */
function hasUnscopedBash(tools: string): boolean {
  for (let at = tools.indexOf('Bash'); at !== -1; at = tools.indexOf('Bash', at + 4)) {
    if (at > 0 && ASCII_WORD.test(tools[at - 1])) continue;
    let i = at + 4;
    if (i < tools.length && ASCII_WORD.test(tools[i])) continue;
    while (i < tools.length && SPACE.test(tools[i])) i++;
    if (tools[i] !== '(') return true;
    i++;
    while (i < tools.length && SPACE.test(tools[i])) i++;
    if (tools[i] === '*') i++;
    while (i < tools.length && SPACE.test(tools[i])) i++;
    if (tools[i] === ')') return true;
  }
  return false;
}

/** What a frontmatter declares under a tool-grant key such as `tools` or `allowed-tools`. */
export type DeclaredTools = { tools: string } | { present: boolean } | { unreadable: number };

/**
 * The tool grant under `key`. The tolerant parser reads the usual forms; a key
 * it does not see, such as a quoted key with escapes, is looked up with the
 * YAML subset reader, which reports a form it does not follow as unreadable.
 */
export function declaredTools(text: string, frontmatter: Record<string, string>, key: string): DeclaredTools {
  if (Object.prototype.hasOwnProperty.call(frontmatter, key)) return frontmatter[key] ? { tools: frontmatter[key] } : { present: true };
  const declared = frontmatterValue(text, key);
  if (declared === undefined) return { present: false };
  if ('unreadable' in declared) return { unreadable: declared.line };
  const value = declared.value;
  if (typeof value === 'string' && value.trim() !== '') return { tools: value };
  if (Array.isArray(value) && value.length > 0 && value.every((item) => typeof item === 'string')) return { tools: value.join(', ') };
  return { present: true };
}

/** The finding for a tool grant written in YAML that Casefile does not read. */
export function unreadableToolsFinding(owner: string, key: string, file: string, line: number): Finding {
  return finding(
    'scan/manifest-unparseable',
    'info',
    `${owner} frontmatter \`${key}\` uses YAML that Casefile does not read, so its tool grant was not analyzed`,
    file,
    line,
  );
}

export function capabilityCheck(ctx: CheckContext): Finding[] {
  const findings: Finding[] = [];

  // 1. Declared allowed-tools in skill frontmatter.
  for (const skill of ctx.skills) {
    const skillFile = path.join(skill.dir, 'SKILL.md');
    if (!fs.existsSync(skillFile)) continue;
    const relSkill = relTo(ctx.root, skillFile);
    const text = readTextChecked({ abs: skillFile, rel: relSkill }, findings);
    if (text === null) continue;
    let fm: Record<string, string>;
    try {
      ({ frontmatter: fm } = parseFrontmatter(text));
    } catch {
      continue;
    }
    const declared = declaredTools(text, fm, 'allowed-tools');
    if ('unreadable' in declared) findings.push(unreadableToolsFinding('skill', 'allowed-tools', relSkill, declared.unreadable));
    const tools = 'tools' in declared ? declared.tools : '';
    if (tools) {
      findings.push(
        withCapability(finding('capability/allowed-tools', 'info', `skill declares allowed-tools: ${tools}`, relSkill), {
          kind: 'shell',
          subject: `tool grant @ ${relSkill}`,
          attributes: { breadth: isBroadToolGrant(tools) ? 'unscoped' : 'scoped', tools: toolNames(tools) },
        }),
      );
      if (isBroadToolGrant(tools)) {
        findings.push(
          finding(
            'capability/broad-tools',
            'warning',
            'skill requests unscoped shell access (Bash without a command scope, or wildcard tools)',
            relSkill,
          ),
        );
      }
    }
  }

  // 2. Bundled scripts. Hooks, MCP/LSP servers, settings, slash commands,
  //    and package scripts are analyzed by the surfaces check.
  for (const entry of ctx.files) {
    if (entry.isSymlink) continue;
    if (!isScriptFile(entry.abs, entry.rel)) continue;
    if (isBinaryFile(entry.abs)) continue;
    const text = readTextChecked(entry, findings);
    if (text === null) continue;
    findings.push(...scanText(text, entry.rel, 'bundled script', scriptLanguage(entry.abs, text)));
  }

  return findings;
}
