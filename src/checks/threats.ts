/**
 * Threat signals: deterministic patterns of malicious behavior in code that
 * runs. They are applied to bundled scripts, to commands that manifests and
 * slash commands run, and to fenced code blocks in model-facing markdown,
 * which a skill tells the agent to run.
 *
 * Each signal names a behavior, not a word: a reverse shell, a download that
 * is then executed, decoded content that is then executed, credentials or the
 * whole environment read and sent off the machine, a crypto miner,
 * persistence that installs a network or background payload, privilege
 * escalation, mass encryption of the user's files, a fork bomb. A match only
 * in a detection pattern (a regex or a `grep` for the same text, as security
 * scanners carry) or in a human-facing document is a warning, not critical.
 *
 * File signals cover content that cannot be reviewed: password-protected
 * archives, Python bytecode with no source, and whitespace padding that
 * pushes text out of view.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { isServiceHost, literalUrls, MAX_SUBJECTS_PER_FINDING, networkFact, threatNetworkFacts, withCapability, type CapabilityFact } from '../capabilities.js';
import type { Finding, Severity } from '../types.js';
import { isBinaryFile } from '../walk.js';
import type { ScriptLanguage } from './capability.js';
import { bodyStart, fenceRanges, finding, humanDocTest, readTextChecked, splitLinesCapped, type CheckContext, type Fence } from './context.js';

interface CodeLine {
  /** Line number reported for a finding. */
  n: number;
  text: string;
  /**
   * The line with string literal contents and comments removed, for
   * program-level matching (a call to `eval` named in a string or a prompt is
   * not a call). Empty when the whole line is inside a multi-line string. For
   * shell, the line itself.
   */
  code: string;
}

interface LexState {
  /** The quote of a string that continues onto the next line. */
  quote: string | null;
  /** Inside a block comment that continues onto the next line. */
  blockComment: boolean;
}

/** Index of the first unescaped `quote` at or after `from`, or -1. Linear. */
function closingQuote(line: string, from: number, quote: string): number {
  for (let j = from; j < line.length; j++) {
    if (line[j] === '\\') j++;
    else if (line.startsWith(quote, j)) return j;
  }
  return -1;
}

const PERL_QUOTE_OPS = new Set(['q', 'qq', 'qw', 'qx', 'qr', 'm', 's', 'tr', 'y']);
const PERL_CLOSE: Record<string, string> = { '{': '}', '(': ')', '[': ']', '<': '>' };
/** Words after which `/` starts a Perl match rather than a division. */
const PERL_MATCH_AFTER = /^(?:split|grep|map|if|unless|and|or|not|return|when|while|until)$/;

/** Index of the delimiter that closes a Perl quote part opened at `at`, or -1. Linear. */
function perlPartEnd(line: string, at: number): number {
  const open = line[at];
  const close = PERL_CLOSE[open];
  if (close === undefined) return closingQuote(line, at + 1, open);
  let depth = 1;
  for (let j = at + 1; j < line.length; j++) {
    const c = line[j];
    if (c === '\\') j++;
    else if (c === open) depth++;
    else if (c === close && --depth === 0) return j;
  }
  return -1;
}

/**
 * Perl: when the character at `at` opens a quote-like operator (`qx#cmd#`,
 * `q{text}`, `s|a|b|`, `qx~cmd~`: any delimiter that is not a word
 * character or whitespace) or a match (`=~ /a#b/`), the index just after it
 * ends, or the line's end when it does not close on the line; otherwise -1.
 * Their contents are strings, so a `#` inside them does not start a comment.
 */
function perlQuoteEnd(line: string, at: number): number {
  const open = line[at];
  if (open === undefined || /[\w\s\\]/.test(open)) return -1;
  let j = at - 1;
  while (j >= 0 && (line[j] === ' ' || line[j] === '\t')) j--;
  let k = j;
  while (k >= 0 && /[A-Za-z_]/.test(line[k])) k--;
  const word = line.slice(k + 1, j + 1);
  // Not an operator: a variable (`$s`), a method (`->s`), a package name (`A::s`), a file test (`-s $f`).
  const free = k < 0 || (!/[\w$@%&-]/.test(line[k]) && !(line[k] === '>' && line[k - 1] === '-') && !(line[k] === ':' && line[k - 1] === ':'));
  let parts: number;
  if (
    PERL_QUOTE_OPS.has(word) &&
    free &&
    (open !== '#' || j === at - 1) &&
    // `q => 1` is a hash key, `$h{s}` a subscript.
    !(open === '=' && line[at + 1] === '>') &&
    !(open === '}' && line[k] === '{')
  ) {
    parts = word === 's' || word === 'tr' || word === 'y' ? 2 : 1;
  } else if (open === '/' && (j < 0 || (word === '' ? /[(,=~!{;&|?:]/.test(line[j]) : free && PERL_MATCH_AFTER.test(word)))) {
    parts = 1;
  } else {
    return -1;
  }
  let start = at;
  for (; parts > 0; parts--) {
    const end = perlPartEnd(line, start);
    if (end < 0) return line.length;
    if (parts === 1) return end + 1;
    // `s{a}{b}` opens its second part with a new delimiter; `s#a#b#` reuses the closing one.
    start = end;
    if (PERL_CLOSE[line[at]] !== undefined) {
      start = end + 1;
      while (start < line.length && /\s/.test(line[start])) start++;
      if (start >= line.length) return line.length;
    }
  }
  return line.length;
}

/**
 * Ruby: when the `%` at `at` opens a percent literal (`%x(cmd)`, `%q{text}`,
 * `%w[a b]`, `%(text)`), the index just after it ends, or the line's end;
 * otherwise -1. Without a type letter, `%` after a value is the modulo
 * operator.
 */
function rubyQuoteEnd(line: string, at: number): number {
  if (line[at] !== '%') return -1;
  const typed = /[qQwWiIxrs]/.test(line[at + 1] ?? '');
  const open = at + (typed ? 2 : 1);
  if (open >= line.length || /[\w\s\\]/.test(line[open])) return -1;
  if (!typed) {
    let j = at - 1;
    while (j >= 0 && (line[j] === ' ' || line[j] === '\t')) j--;
    if ((j >= 0 && /[\w)\]}'"]/.test(line[j])) || line[open] === '=') return -1;
  }
  const end = perlPartEnd(line, open);
  return end < 0 ? line.length : end + 1;
}

/** Perl or Ruby: the end of a quote-like literal that opens at `at`, or -1. */
function quoteLikeEnd(line: string, at: number, dialect: Dialect | undefined): number {
  return dialect === 'perl' ? perlQuoteEnd(line, at) : dialect === 'ruby' ? rubyQuoteEnd(line, at) : -1;
}

/**
 * The code of one line in a program: string contents collapsed to empty
 * quotes and comments dropped, tracking strings and block comments that span
 * lines. Python triple quotes and JavaScript template literals continue onto
 * later lines; other quotes end with the line, and a quote with no closing
 * quote on its line is kept as code. Linear in the line.
 */
function stripLine(line: string, state: LexState, language: 'hash' | 'slash', dialect?: Dialect): string {
  let out = '';
  const unclosed = new Set<string>();
  let i = 0;
  while (i < line.length) {
    if (state.blockComment) {
      const end = line.indexOf('*/', i);
      if (end < 0) return out;
      state.blockComment = false;
      out += ' ';
      i = end + 2;
      continue;
    }
    if (state.quote !== null) {
      const close = closingQuote(line, i, state.quote);
      if (close < 0) return out;
      out += state.quote;
      i = close + state.quote.length;
      state.quote = null;
      continue;
    }
    const ch = line[i];
    if (dialect !== undefined) {
      const end = quoteLikeEnd(line, i, dialect);
      if (end >= 0) {
        // Ruby keeps the literal's type (`%x""`), so a command literal is still seen.
        out += dialect === 'ruby' ? `${line.slice(i, /[qQwWiIxrs]/.test(line[i + 1]) ? i + 2 : i + 1)}""` : '""';
        i = end;
        continue;
      }
      // Perl and Ruby backticks run a command; a `#` inside them is not a comment.
      if (ch === '`') {
        const close = closingQuote(line, i + 1, '`');
        out += '``';
        i = close < 0 ? line.length : close + 1;
        continue;
      }
    }
    // Perl's `$#array` (last index) is not a comment.
    if (language === 'hash' && ch === '#' && line[i - 1] !== '$') return out;
    if (language === 'slash' && ch === '/' && line[i + 1] === '/') return out;
    if (language === 'slash' && ch === '/' && line[i + 1] === '*') {
      state.blockComment = true;
      i += 2;
      continue;
    }
    const multiline =
      language === 'hash' && (line.startsWith('"""', i) || line.startsWith("'''", i))
        ? line.slice(i, i + 3)
        : language === 'slash' && ch === '`'
          ? '`'
          : null;
    if (multiline !== null) {
      out += multiline;
      state.quote = multiline;
      i += multiline.length;
      continue;
    }
    if ((ch === '"' || ch === "'") && !unclosed.has(ch)) {
      const close = closingQuote(line, i + 1, ch);
      if (close >= 0) {
        out += ch + ch;
        i = close + 1;
        continue;
      }
      unclosed.add(ch);
    }
    out += ch;
    i += 1;
  }
  return out;
}

/** Where a comment starts on a line that does not begin inside a string, or -1. Linear. */
function commentStart(line: string, language: ScriptLanguage, dialect?: Dialect): number {
  const unclosed = new Set<string>();
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (dialect !== undefined) {
      const end = quoteLikeEnd(line, i, dialect);
      if (end >= 0) {
        i = end - 1;
        continue;
      }
    }
    if ((ch === '"' || ch === "'" || ch === '`') && !unclosed.has(ch)) {
      // In shell, a single quote has no escapes; the difference does not matter for finding `#`.
      const close = closingQuote(line, i + 1, ch);
      if (close >= 0) {
        i = close;
        continue;
      }
      unclosed.add(ch);
      continue;
    }
    if (language === 'slash') {
      if (ch === '/' && line[i + 1] === '/') return i;
    } else if (ch === '#' && (language === 'hash' ? line[i - 1] !== '$' : i === 0 || /[\s;&|(]/.test(line[i - 1]))) {
      return i;
    }
  }
  return -1;
}

/** End of a shell command segment that starts at `from`: the next unquoted `|`, `;`, `&`, or `)`. */
function segmentEnd(text: string, from: number): number {
  const unclosed = new Set<string>();
  for (let i = from; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if ((ch === '"' || ch === "'") && !unclosed.has(ch)) {
      const close = closingQuote(text, i + 1, ch);
      if (close >= 0) {
        i = close;
        continue;
      }
      unclosed.add(ch);
      continue;
    }
    if (ch === '|' || ch === ';' || ch === '&' || ch === ')' || ch === '`') return i;
  }
  return text.length;
}

/** Index of the `)` that closes a call whose arguments start at `from`, or the end of the text. */
function closingParen(text: string, from: number): number {
  let depth = 1;
  const unclosed = new Set<string>();
  for (let i = from; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if ((ch === '"' || ch === "'" || ch === '`') && !unclosed.has(ch)) {
      const close = closingQuote(text, i + 1, ch);
      if (close >= 0) {
        i = close;
        continue;
      }
      unclosed.add(ch);
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return i;
  }
  return text.length;
}

/** Commands that search for text: their arguments are patterns, not behavior. */
const SEARCH_COMMAND = /\b(?:[efz]|rip|u|pcre)?grep\b|\b(?:rg|ag)\s+[-"'$]|\back\b|\bsemgrep\b|\bSelect-String\b|\bfindstr\b/g;
/** A search tool named as a process's program: `["grep", ...]`, `spawn("rg", ...)`. */
const SEARCH_TOOL = String.raw`(?:[efz]|rip|u|pcre)?grep|rg|ack|ag|semgrep|findstr`;
/** Calls whose arguments are patterns or text to compare against. */
const PATTERN_CALL =
  /\b(?:re|regex)\.(?:compile|search|match|findall|fullmatch|finditer)\s*\(|\bRegExp\s*\(|\bRegexp\.(?:new|compile|union)\s*\(|\bPattern\.compile\s*\(|\bpreg_(?:match|match_all|grep|split|quote)\s*\(|\.(?:test|match|matchAll|includes|startswith|endswith)\s*\(/g;
/** String contents that read as a regular expression. */
const REGEX_LIKE = /\\{1,2}[dswbDSWB](?:[+*?{})\]|]|$)|\.\*|\.\+|\(\?[:!=<]|\[\^|^[\w.-]+(?:\|[\w.-]+)+$/;
/** A character after which `/` starts a regex literal rather than a division. */
const REGEX_LITERAL_AFTER = /[=(,:!&|?{};[~]/;

/**
 * How a line's string literals are read in the behavior view:
 * - `keep`: as written, because code runs them;
 * - `barrier`: a string that reads as a regex is cut at its regex syntax
 *   (escapes, `.*`, groups, classes, counted repeats): the line keeps the
 *   piece before the first cut, and each later piece is read as a line of
 *   its own, so `curl .* \| sh` falls apart while a command with `#.*`
 *   tacked on stays whole, in its line, up to the `#`;
 * - `regex`: a string that reads as a regex is emptied;
 * - `remove`: every string is emptied, because the line only builds patterns
 *   that a regex call or a search command reads.
 */
type StringMode = 'keep' | 'barrier' | 'regex' | 'remove';
/** Joins a line and the later pieces of its strings until they are read as lines of their own. */
const BARRIER = '\n\u0000\n';
/** Regex syntax: an escape, `.*`, `.+`, `.?`, a group opener, a character class, a counted repeat. */
const REGEX_TOKEN = /\\+[^\\]?|\.[*+?]|\(\?[:!=<]?|\[\^?[^\]\n]{0,100}\]|\{\d+(?:,\d*)?\}/g;
const ALTERNATION_ONLY = /^[\w.-]+(?:\|[\w.-]+)+$/;

/**
 * A string's contents as `mode` reads them. With a barrier, the line keeps
 * the piece before the first regex token, and the other pieces go to
 * `pieces`, each to be read as a line of its own.
 */
function stringBody(body: string, mode: StringMode, pieces: string[]): string {
  if (mode === 'remove') return '';
  if (mode === 'keep' || !REGEX_LIKE.test(body)) return body;
  // A list of words joined by `|` is an alternation, never a command.
  if (mode === 'regex' || ALTERNATION_ONLY.test(body)) return '';
  const [first, ...rest] = body.split(REGEX_TOKEN);
  for (const piece of rest) if (piece.trim() !== '') pieces.push(piece);
  return first;
}

/** Remove regex literals, and read string literals as `mode` says. Linear. */
function removePatternLiterals(text: string, language: ScriptLanguage, mode: StringMode, pieces: string[] = []): string {
  let out = '';
  const unclosed = new Set<string>();
  let regexLiterals = language !== 'shell';
  let last = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') {
      out += text.slice(i, i + 2);
      i++;
      continue;
    }
    if ((ch === '"' || ch === "'" || ch === '`') && !unclosed.has(ch)) {
      const close = closingQuote(text, i + 1, ch);
      if (close >= 0) {
        out += ch + stringBody(text.slice(i + 1, close), mode, pieces) + ch;
        i = close;
        last = ch;
        continue;
      }
      unclosed.add(ch);
    } else if (regexLiterals && ch === '/' && (last === '' || REGEX_LITERAL_AFTER.test(last)) && text[i + 1] !== '/' && text[i + 1] !== '*') {
      let end = -1;
      let inClass = false;
      for (let j = i + 1; j < text.length; j++) {
        const c = text[j];
        if (c === '\\') j++;
        else if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) {
          end = j;
          break;
        }
      }
      if (end < 0) {
        regexLiterals = false; // no later `/` closes one either
      } else {
        out += '""';
        i = end;
        while (/[a-z]/.test(text[i + 1] ?? '')) i++;
        last = '"';
        continue;
      }
    }
    out += ch;
    if (!/\s/.test(ch)) last = ch;
  }
  return out;
}

/**
 * The line without what only names or searches for a behavior: a trailing
 * comment, the arguments of a search command (`grep ...` up to the next
 * pipe), the arguments of a pattern call (`re.search(...)`, `.includes(...)`),
 * regex literals, and strings as `mode` says. What is left is what the line
 * does. On a line that runs a string, a pattern call's arguments are kept
 * with a barrier in their regex syntax, so a runner nested in them is seen.
 */
function withoutPatterns(text: string, language: ScriptLanguage, cutComment: boolean, mode: StringMode = 'regex', dialect?: Dialect, runner = false): string {
  let t = text;
  if (cutComment) {
    const c = commentStart(t, language, dialect);
    if (c >= 0) t = t.slice(0, c);
  }
  if (SEARCH_COMMAND.test(t)) {
    let out = '';
    let at = 0;
    SEARCH_COMMAND.lastIndex = 0;
    for (let m = SEARCH_COMMAND.exec(t); m !== null; m = SEARCH_COMMAND.exec(t)) {
      if (m.index < at) continue;
      out += t.slice(at, m.index);
      at = segmentEnd(t, m.index + m[0].length);
      SEARCH_COMMAND.lastIndex = at;
    }
    t = out + t.slice(at);
  }
  SEARCH_COMMAND.lastIndex = 0;
  /** The pieces of barrier strings after the first, appended after barriers. */
  const pieces: string[] = [];
  const withPieces = (line: string): string => (pieces.length === 0 ? line : [line, ...pieces].join(BARRIER));
  const hasCall = PATTERN_CALL.test(t);
  PATTERN_CALL.lastIndex = 0;
  if (!hasCall) return withPieces(removePatternLiterals(t, language, mode, pieces));
  let out = '';
  let at = 0;
  for (let m = PATTERN_CALL.exec(t); m !== null; m = PATTERN_CALL.exec(t)) {
    if (m.index < at) continue;
    const args = m.index + m[0].length;
    out += removePatternLiterals(t.slice(at, args), language, mode, pieces);
    at = closingParen(t, args);
    if (runner) out += removePatternLiterals(t.slice(args, at), language, 'barrier', pieces);
    PATTERN_CALL.lastIndex = Math.max(at, args);
  }
  PATTERN_CALL.lastIndex = 0;
  return withPieces(out + removePatternLiterals(t.slice(at), language, mode, pieces));
}

/*
 * Code that runs a string as a command or as code: a process or eval call in
 * a program, or `sh -c`, `eval`, `source`, or a pipe into a shell in shell.
 * Where such code, or a value it runs, holds a string, the string is kept
 * whole, however it reads, so an artifact cannot lower a finding by adding
 * `.*` to a command.
 */

/**
 * Calls that run a string outside a process call or a code sink: Ruby and
 * Perl `system` / `exec` with a string, Perl `qx`, Ruby `%x` and
 * `Kernel.system`, PHP's shell functions, PowerShell's `Invoke-Expression`,
 * and runners reached without a name (`require("child_process").exec(...)`,
 * `__import__("os").system(...)`) or from a library (`execa`, `shell.exec`).
 */
const OTHER_RUNNER = new RegExp(
  [
    String.raw`\bshell\s*=\s*True\b`,
    String.raw`\bchild_process\.\w+\s*\(`,
    String.raw`\bsubprocess\.\w+\s*\(`,
    String.raw`(?<![\w.$])(?:system|exec|spawn)\s*[("'$]`,
    String.raw`(?<![\w.$])(?:popen|shell_exec|passthru|proc_open|getoutput|getstatusoutput)\s*\(`,
    String.raw`(?<![\w$@%])qx\s*[({[\/|!'"#<~]`,
    String.raw`%x[^\w\s]`,
    String.raw`\bIO\.popen\b`,
    String.raw`\bOpen3\.\w+`,
    String.raw`\bKernel\s*\.\s*(?:system|exec|spawn)\b`,
    String.raw`\b(?:iex|Invoke-Expression|Invoke-Command)\b`,
    String.raw`\brequire\s*\(\s*(?:""|''|\x60\x60)\s*\)\s*\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\(`,
    String.raw`\b__import__\s*\(\s*(?:""|'')\s*\)\s*\.\s*(?:system|popen|exec\w*|spawn\w*|getoutput|getstatusoutput|run|call|check_output|check_call|Popen|startfile)\s*\(`,
    String.raw`\bcreate_subprocess_(?:shell|exec)\s*\(`,
    String.raw`\bexeca\w*\s*\(`,
    String.raw`\b(?:shell|shelljs)\s*\.\s*exec\s*\(`,
  ].join('|'),
);
/**
 * A runner bound to another name, or a module of runners imported under one:
 * `sh = os.system`, `from subprocess import run as sh`, `import subprocess as sp`,
 * `const cp = require('child_process')`, `const { exec: run } = require('child_process')`,
 * `import cp = require('child_process')`.
 */
const RUNNER_MODULE = String.raw`["'\x60](?:node:)?child_process["'\x60]`;
const RUNNER_REF = String.raw`(?:os\.(?:system|popen|exec\w*|spawn\w*|startfile)|subprocess\.\w+|child_process\.\w+|require\s*\(\s*["'\x60](?:(?:node:)?child_process|shelljs|execa|cross-spawn|zx)["'\x60]\s*\)(?:\.\w+)?|import\s*\(\s*${RUNNER_MODULE}\s*\)|__import__\s*\(\s*["'](?:os|subprocess|pty|commands)["']\s*\)(?:\.\w+)?|(?:eval|exec|Function|compile)\b)`;
const RUNNER_ALIAS = new RegExp(
  String.raw`^\s*(?:(?:const|let|var|my|local|import)\s+)?\$?([A-Za-z_]\w*)\s*=\s*(?:await\s+)?${RUNNER_REF}\s*(?:;\s*)?(?:(?:#|\/\/).*)?$`,
);
const RUNNER_IMPORT = new RegExp(
  String.raw`^\s*(?:from\s+(?<fromModule>subprocess|os|pty|commands|asyncio)\s+import\s+(?<from>[^#\n]+)` +
    String.raw`|(?:const|let|var)\s*\{(?<destructured>[^}]*)\}\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*${RUNNER_MODULE}` +
    String.raw`|import\s*\{(?<named>[^}]*)\}\s*from\s*${RUNNER_MODULE}` +
    String.raw`|import\s+(?:\*\s+as\s+)?(?<module>\w+)\s+from\s*${RUNNER_MODULE}` +
    String.raw`|import\s+(?<modules>[^#\n]+))`,
);
/** The names in a Python module that run a command. */
const RUNNER_NAMES: Record<string, RegExp> = {
  subprocess: /^(?:run|call|Popen|check_call|check_output|getoutput|getstatusoutput)$/,
  os: /^(?:system|popen|startfile|exec\w*|spawn\w*|posix_spawnp?)$/,
  pty: /^spawn$/,
  commands: /^(?:getoutput|getstatusoutput)$/,
  asyncio: /^create_subprocess_(?:shell|exec)$/,
};
/** What `from <module> import *` binds that runs a command. */
const STAR_NAMES: Record<string, string[]> = {
  subprocess: ['run', 'call', 'Popen', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'],
  os: ['system', 'popen', 'startfile', 'execl', 'execle', 'execlp', 'execlpe', 'execv', 'execve', 'execvp', 'execvpe', 'spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'spawnv', 'spawnve', 'spawnvp', 'spawnvpe', 'posix_spawn', 'posix_spawnp'],
  pty: ['spawn'],
  commands: ['getoutput', 'getstatusoutput'],
  asyncio: [],
};
/** Names that a destructured or `from` import binds: `run as sh`, `exec: run`. */
function importedNames(list: string): [string, string][] {
  const out: [string, string][] = [];
  for (const part of list.split(',')) {
    const words = part.replace(/[()]/g, ' ').trim().split(/\s+as\s+|\s*:\s*/);
    const [name, bound] = [words[0].trim(), words[words.length - 1].trim()];
    if (/^[A-Za-z_]\w*$/.test(name) && /^[A-Za-z_]\w*$/.test(bound)) out.push([name, bound]);
  }
  return out;
}
/** A process call whose program is a search tool: its arguments are patterns. */
const SEARCH_ARGV = new RegExp(
  String.raw`(?:\bsubprocess\.(?:run|call|Popen|check_call|check_output)|(?<![\w.$])Popen|\b(?:execFile|execFileSync|spawn|spawnSync|execa|execaSync))\s*\(\s*(?:\[\s*)?(["'\x60])(?:${SEARCH_TOOL})\1\s*[,\])]`,
);

interface ShellBare {
  /** The line with quoted text emptied and a trailing comment cut, or the raw line when a quote does not close. */
  bare: string;
  /** A `$(...)` or backtick inside double quotes: it runs. */
  substitution: boolean;
  /** A quote that does not close on the line. */
  open?: boolean;
}

/** A shell line read without its quoted text and trailing comment. Linear. */
function shellBare(raw: string): ShellBare {
  let bare = '';
  let substitution = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\\') {
      bare += raw.slice(i, i + 2);
      i++;
    } else if (ch === "'") {
      const close = raw.indexOf("'", i + 1);
      if (close < 0) return { bare: raw, substitution, open: true };
      bare += "''";
      i = close;
    } else if (ch === '"') {
      const close = closingQuote(raw, i + 1, '"');
      if (close < 0) return { bare: raw, substitution, open: true };
      const body = raw.slice(i + 1, close);
      if (body.includes('$(') || body.includes('`')) substitution = true;
      bare += '""';
      i = close;
    } else if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      break;
    } else {
      bare += ch;
    }
  }
  return { bare, substitution };
}

/** A bare shell line that holds one command: no `;`, `|`, `&`, or command substitution. */
function soleCommand(bare: string): boolean {
  return !/[;|&`]|\$\(/.test(bare);
}

/** `(` minus `)` on a bare shell line, escapes skipped. */
function parenDelta(bare: string): number {
  let delta = 0;
  for (let i = 0; i < bare.length; i++) {
    const ch = bare[i];
    if (ch === '\\') i++;
    else if (ch === '(') delta++;
    else if (ch === ')') delta--;
  }
  return delta;
}

/**
 * A bare shell line that only assigns: `X=value`, `export X=value`, an array
 * `X=(a b)` or the first line of one, `X=(`.
 */
const PURE_ASSIGNMENT = /^\s*(?:(?:export|local|readonly|declare|typeset)\s+(?:-\w+\s+)*)?[A-Za-z_]\w*(?:\[[^\]\n]{0,80}\])?\+?=(?:\([^()]*(?:\)\s*)?|[^\s()]*\s*)$/;

const INTERPRETER = String.raw`(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php)`;
/**
 * A bare shell line that runs a string: `sh -c`, `eval`, `source`, `exec`, a
 * pipe into an interpreter, a command substitution, a here-string or other
 * input redirected into an interpreter (`bash <<< "$cmd"`, `bash <(...)`),
 * or a dot-sourced file or command output (`. ./env`, `. <(...)`).
 */
const SHELL_RUNNER = new RegExp(
  String.raw`\b(?:ba|z|da|k)?sh\s+(?:-[a-zA-Z]+\s+){0,6}-[a-zA-Z]*c\b` +
    String.raw`|\b(?:eval|source|exec)\b` +
    String.raw`|\|\s*(?:sudo\s+)?(?:[^\s|;&]*\/)?${INTERPRETER}\b` +
    String.raw`|\$\(|\x60` +
    String.raw`|\b${INTERPRETER}\s+(?:-[\w-]+\s+){0,6}<` +
    String.raw`|(?:^|[;&|({]|\b(?:then|do|else)\b)\s*\.\s+\S`,
);
/** Lines before and after a program line where the call that runs it may sit. */
const RUNNER_BEFORE = 2;
const RUNNER_AFTER = 3;
/** Lines of a runner call's argument list, opened on its line, whose strings are kept. */
const RUNNER_ARGUMENT_LINES = 50;
/** A line that opens a function body: `=> {`, `function (...) {`, `do |x|`, `sub {`, `lambda`. */
const FUNCTION_BODY = /=>\s*\{|\bfunction\b[^{\n]{0,200}\{|\bdo(?:\s*\|[^|\n]{0,200}\|)?\s*$|\bsub\s*\{/;
/** A shell by name, as a here-document's command. */
const SHELL_HEAD = /^(?:ba|z|da|k|c|tc|mk|y)?sh$/;

/**
 * The word after `<<` that ends a here-document, as bash reads it: up to a
 * blank or a metacharacter, with its quotes removed (`'EOF'`, `E"O"F`,
 * `\EOF`). Linear.
 */
function heredocWord(raw: string, from: number): string {
  let i = from;
  if (raw[i] === '-') i++;
  while (raw[i] === ' ' || raw[i] === '\t') i++;
  let word = '';
  while (i < raw.length && !/[\s;&|<>()]/.test(raw[i])) {
    const ch = raw[i];
    if (ch === "'" || ch === '"') {
      const close = raw.indexOf(ch, i + 1);
      if (close < 0) return '';
      word += raw.slice(i + 1, close);
      i = close + 1;
    } else if (ch === '\\') {
      word += raw[i + 1] ?? '';
      i += 2;
    } else {
      word += ch;
      i++;
    }
  }
  return word;
}

/**
 * Where a shell line opens a here-document, and its terminator: the first
 * `<<` outside quotes, a comment, and arithmetic (`(( a << b ))`) that is
 * not a here-string (`<<<`). Linear.
 */
function heredocStart(raw: string): { index: number; terminator: string } | undefined {
  let quote: string | null = null;
  let arithmetic = 0;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote !== null) {
      if (ch === '\\' && quote === '"') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) return undefined;
    if (ch === '(' && raw[i + 1] === '(') {
      arithmetic++;
      i++;
    } else if (ch === ')' && raw[i + 1] === ')' && arithmetic > 0) {
      arithmetic--;
      i++;
    } else if (ch === '<' && raw[i + 1] === '<') {
      if (raw[i + 2] === '<' || arithmetic > 0) {
        while (raw[i + 1] === '<') i++;
        continue;
      }
      const terminator = heredocWord(raw, i + 2);
      if (terminator !== '') return { index: i, terminator };
      i++;
    }
  }
  return undefined;
}
/** Programs whose here-document is code in another language. */
const HEREDOC_PROGRAMS = /^(?:python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|ruby|perl|php|osascript)$/;
/** Here-document programs whose code is read as that language. */
const HEREDOC_LANGUAGES: Array<[RegExp, ScriptLanguage, Dialect?]> = [
  [/^(?:python[0-9.]*|pypy[0-9.]*)$/, 'hash'],
  [/^ruby$/, 'hash', 'ruby'],
  [/^perl$/, 'hash', 'perl'],
  [/^(?:node|nodejs|deno|bun)$/, 'slash'],
];
/** Shell commands that read their quoted arguments as text patterns or programs over text. */
const TEXT_TOOLS = new Set(['sed', 'gsed', 'awk', 'gawk', 'mawk', 'nawk', 'jq', 'yq']);
/** Shell commands that search: their arguments are patterns. */
const SEARCH_HEADS = new Set(['grep', 'egrep', 'fgrep', 'zgrep', 'ripgrep', 'ugrep', 'pcregrep', 'rg', 'ag', 'ack', 'semgrep']);
/** Words a shell command may start with before its name; the commands among them run what follows. */
const COMMAND_PREFIXES = new Set(['sudo', 'doas', 'xargs', 'env', 'command', 'builtin', 'nohup', 'setsid', 'stdbuf', 'nice', 'ionice', 'time', 'timeout', 'then', 'do', 'else', 'if', 'elif', 'while', 'until', '!']);
/** Prefix flags that take a value: `sudo -u user`, `nice -n 10`, `timeout -s KILL`. */
const PREFIX_VALUE_FLAGS = new Set(['-u', '-g', '-n', '-s', '-k', '-C', '-D', '-h', '-p', '-U', '-i', '-o', '-c', '-I', '-L', '-P', '-d']);
/** Commands that pass their arguments to nothing that runs them. */
const NO_HAND_OFF = new Set([
  'echo', 'printf', 'test', '[', '[[', 'local', 'export', 'readonly', 'declare', 'typeset', 'return', 'exit', 'shift',
  'unset', 'read', 'let', 'true', 'false', ':', 'case', 'cd', 'pushd', 'popd', 'mkdir', 'rmdir', 'rm', 'ls', 'touch',
  'basename', 'dirname', 'realpath', 'readlink', 'wc', 'sort', 'uniq', 'head', 'tail', 'cut', 'tr', 'cat', 'column',
  'fold', 'nl', 'stat', 'file', 'diff', 'cmp', 'md5sum', 'sha256sum', 'shasum', 'date', 'sleep', 'wait', 'jobs',
  'for', 'select', 'in', 'esac', 'done', 'fi', 'function', '((', 'getopts',
]);
/** Commands that, piped into, print or filter what they read and run nothing. */
const PIPE_FILTERS = new Set(['sort', 'uniq', 'head', 'tail', 'wc', 'tr', 'cut', 'cat', 'column', 'fold', 'nl', 'less', 'more', 'base64']);

interface ShellSegment {
  text: string;
  /** Where the segment starts in its line. */
  start: number;
  /** Its output is piped into the next segment. */
  piped: boolean;
}

/** A shell line split into commands at unquoted `;`, `&`, `|`, brackets and braces, its comment cut. Linear. */
function shellSegments(raw: string): ShellSegment[] {
  const out: ShellSegment[] = [];
  let start = 0;
  let quote: string | null = null;
  let end = raw.length;
  /** Depth inside an array's `=( ... )`, whose words are values, not commands. */
  let array = 0;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote !== null) {
      if (ch === '\\' && quote === '"') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(' && (array > 0 || raw[i - 1] === '=')) {
      array++;
      continue;
    }
    if (array > 0) {
      if (ch === ')') array--;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      end = i;
      break;
    }
    if (';&|(){}'.includes(ch)) {
      // `2>&1`, `&>`, `>&2`: a redirect, not a separator.
      if (ch === '&' && (raw[i - 1] === '>' || raw[i + 1] === '>' || raw[i - 1] === '<')) continue;
      out.push({ text: raw.slice(start, i), start, piped: ch === '|' && raw[i + 1] !== '|' && raw[i - 1] !== '|' });
      start = i + 1;
    }
  }
  out.push({ text: raw.slice(start, end), start, piped: false });
  return out;
}

/** The command a shell segment runs, after prefixes and assignments: its basename, or `$` for a variable. */
function commandHead(text: string): { head: string; at: number } | undefined {
  const words = text.trim().split(/\s+/);
  let k = 0;
  while (k < words.length) {
    const word = words[k];
    if (/^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=/.test(word)) {
      k++;
      continue;
    }
    if (!COMMAND_PREFIXES.has(word)) break;
    k++;
    // The prefix's own flags, a flag's value, and `timeout`'s duration.
    while (k < words.length && words[k].startsWith('-') && words[k].length > 1) k += PREFIX_VALUE_FLAGS.has(words[k]) ? 2 : 1;
    if (word === 'timeout' && k < words.length) k++;
  }
  if (k >= words.length || words[k] === '') return undefined;
  const word = words[k].replace(/^\\/, '');
  if (/^["']?\$/.test(word)) return { head: '$', at: k };
  return { head: word.slice(word.lastIndexOf('/') + 1).replace(/["']/g, ''), at: k };
}

/** Whether a shell segment holds a quoted string with more than variable references. */
function holdsText(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch !== "'" && ch !== '"') continue;
    const close = ch === "'" ? text.indexOf("'", i + 1) : closingQuote(text, i + 1, '"');
    const body = text.slice(i + 1, close < 0 ? text.length : close);
    if (body.replace(/\$\{[^}\n]{0,200}\}|\$(?:[A-Za-z_]\w*|[@*#?$!\d])/g, '').trim() !== '') return true;
    if (close < 0) return false;
    i = close;
  }
  return false;
}

/** Whether a shell segment runs a text tool: `sed`, `awk`, `jq`, `yq`, or `perl` or `ruby` reading lines (`-n`, `-p`). */
function textToolSegment(text: string): boolean {
  const command = commandHead(text);
  if (command === undefined) return false;
  if (TEXT_TOOLS.has(command.head)) return true;
  if (command.head !== 'perl' && command.head !== 'ruby') return false;
  const words = text.trim().split(/\s+/);
  // `-n`, `-p`, `-lne`, `-pi`: not a library (`-r`, `-M`), a path (`-I`), or a separator (`-F`).
  for (let j = command.at + 1; j < words.length && words[j].startsWith('-'); j++) if (/^-(?![rMmIFCxdWEK])[\w.]*[np]/.test(words[j])) return true;
  return false;
}

/** Commands that only print their arguments. */
const PRINTERS = new Set(['echo', 'printf', 'logger']);

/**
 * Whether segment `k` hands what it prints to nothing: a printer whose
 * output goes to the terminal, a log, or a pipe into a filter, a text tool,
 * or a search, not into a file or a program.
 */
function printsOnly(segments: ShellSegment[], k: number, reaches: boolean[]): boolean {
  const command = commandHead(segments[k].text);
  return command !== undefined && PRINTERS.has(command.head) && !writesFile(segments[k].text) && !reaches[k];
}

/** A redirect of a shell segment's output into a file. */
function writesFile(text: string): boolean {
  return />{1,2}\s*(?!&|\/dev\/(?:null|stderr|stdout|tty)\b)\S/.test(shellBare(text).bare);
}

/**
 * For each segment, whether its output reaches a program through its
 * pipeline: past filters, text tools, and searches, into anything else. One
 * pass from the end.
 */
function pipesIntoProgram(segments: ShellSegment[]): boolean[] {
  const reaches = new Array<boolean>(segments.length).fill(false);
  for (let k = segments.length - 2; k >= 0; k--) {
    if (!segments[k].piped) continue;
    const next = commandHead(segments[k + 1].text);
    if (next === undefined) continue;
    const filter = PIPE_FILTERS.has(next.head) || TEXT_TOOLS.has(next.head) || SEARCH_HEADS.has(next.head) || textToolSegment(segments[k + 1].text);
    reaches[k] = !filter || reaches[k + 1];
  }
  return reaches;
}

/**
 * Whether a shell line's strings are only text-tool arguments: a text tool
 * runs on it, and every other command that holds a quoted string is a
 * search or only prints it. Linear.
 */
function textToolLine(raw: string): boolean {
  let tool = false;
  const segments = shellSegments(raw);
  const reaches = pipesIntoProgram(segments);
  for (let k = 0; k < segments.length; k++) {
    const segment = segments[k];
    if (textToolSegment(segment.text)) {
      // A text tool whose output reaches a program hands it on.
      if (reaches[k]) return false;
      tool = true;
      continue;
    }
    const command = commandHead(segment.text);
    if (command !== undefined && SEARCH_HEADS.has(command.head)) continue;
    if (holdsText(segment.text) && !printsOnly(segments, k, reaches)) return false;
  }
  return tool;
}

/**
 * A text tool's program that runs commands: `system(...)`, `popen`, `exec`,
 * `spawn`, `qx`, `%x`, `Open3`, backticks, `getline` from a command, awk's
 * `print ... | cmd` and `|&`, Perl's `open(F, "|cmd")`, and sed's `e` flag
 * and `e` command.
 */
const TEXT_TOOL_RUNS =
  /\bsystem\s*\(|\b(?:popen|exec|qx|spawn|syscall)\b|\bOpen3\b|\bIO\.popen\b|%x|\|\s*getline\b|\|\s*["']|\|&|\x60|\bprintf?\b[^;}\n]{0,300}?\|\s*[\w$"']|\bopen\s*\([^)\n]{0,200}["']\s*\||[\/#|!,:@]\s*[gpIiMm0-9]*e[gpIiMm0-9]*\s*['";}]|(?:['";{]|\d|\$)\s*e(?:\s|['";}]|$)/;

/**
 * The variables a shell line hands to a program that may run them: those of
 * a command named by a variable, or passed to a command other than a test, a
 * builtin that runs nothing, a text tool, a search, or a function of the
 * script that does not run its arguments; and those printed into a file or a
 * pipe to a program. Linear.
 */
function handOffNames(raw: string, localFunctions: Set<string>, use: (name: string) => void, onSegment?: (segment: string) => void): void {
  const segments = shellSegments(raw);
  const searches = searchSegments(raw);
  let reaches: boolean[] | undefined;
  let s = 0;
  for (let k = 0; k < segments.length; k++) {
    const segment = segments[k];
    // Both lists run in order of position, so one pass finds the search a segment starts in.
    while (s < searches.length && searches[s][1] <= segment.start) s++;
    if (s < searches.length && segment.start >= searches[s][0]) continue;
    const names = [...segment.text.matchAll(SHELL_VARIABLE)].map((m) => m[1]);
    if (names.length === 0 && !POSITIONAL.test(segment.text)) continue;
    const command = commandHead(segment.text);
    if (command === undefined) continue;
    let handed: boolean;
    if (command.head === '$') handed = true;
    else if (TEXT_TOOLS.has(command.head) || SEARCH_HEADS.has(command.head) || textToolSegment(segment.text)) handed = false;
    else if (PRINTERS.has(command.head)) handed = !printsOnly(segments, k, (reaches ??= pipesIntoProgram(segments)));
    else handed = !NO_HAND_OFF.has(command.head) && !localFunctions.has(command.head);
    if (!handed) continue;
    for (const name of names) use(name);
    onSegment?.(segment.text);
  }
}

export interface ThreatOptions {
  /** Report every finding at this line (a command taken from a manifest). */
  line?: number;
  /** Line number of the text's first line within `relFile`. */
  firstLine?: number;
  /** The text is documentation (a human-facing document): findings are warnings. */
  mention?: boolean;
  /** The text is shown as an example of what to avoid: findings are warnings. */
  example?: boolean;
  /** Perl or Ruby source, where backticks run a command and quote-like literals take any delimiter. */
  dialect?: Dialect;
}

export type Dialect = 'perl' | 'ruby';

interface Lines {
  /** Every line that is not blank or a comment. */
  all: CodeLine[];
  /** The same lines with detection patterns removed; lines left blank are dropped. */
  behavior: CodeLine[];
  /** Some line differs between the two views. */
  differs: boolean;
}

interface ParsedLine {
  raw: string;
  code: string;
  continued: boolean;
  keep: boolean;
}

/** A call by name, or of a method on a name: the name. */
const CALLEE = /(?<![\w.$])([A-Za-z_]\w*)(?:\.\w+)?\s*\(/g;

interface ProgramRunners {
  /** Lines that run a string. */
  runs: boolean[];
  /** Lines whose one process call runs a search tool (`["grep", ...]`): its arguments are patterns. */
  searches: boolean[];
}

/** Which program lines run a string, with the runners this text binds to other names. */
function programRunners(parsed: ParsedLine[], dialect: Dialect | undefined): ProgramRunners {
  const aliases = new Set<string>();
  for (const { raw, keep } of parsed) {
    if (!keep) continue;
    const alias = RUNNER_ALIAS.exec(raw);
    if (alias) aliases.add(alias[1]);
    const g = RUNNER_IMPORT.exec(raw)?.groups;
    if (g === undefined) continue;
    if (g.from !== undefined && g.fromModule !== undefined) {
      if (g.from.trim() === '*') for (const name of STAR_NAMES[g.fromModule]) aliases.add(name);
      else for (const [name, bound] of importedNames(g.from)) if (RUNNER_NAMES[g.fromModule].test(name)) aliases.add(bound);
    }
    for (const list of [g.destructured, g.named]) if (list !== undefined) for (const [, bound] of importedNames(list)) aliases.add(bound);
    if (g.module !== undefined) aliases.add(g.module);
    if (g.modules !== undefined) {
      for (const part of g.modules.split(',')) {
        const m = /^\s*(?:subprocess|os|pty|commands)\s+as\s+([A-Za-z_]\w*)\s*$/.exec(part);
        if (m) aliases.add(m[1]);
      }
    }
  }
  const aliasCall = (code: string): boolean => {
    if (aliases.size === 0) return false;
    for (const m of code.matchAll(CALLEE)) if (aliases.has(m[1])) return true;
    return false;
  };
  const n = parsed.length;
  const runs = new Array<boolean>(n).fill(false);
  const searches = new Array<boolean>(n).fill(false);
  for (let i = 0; i < n; i++) {
    const { raw, code, keep } = parsed[i];
    if (!keep) continue;
    // In Perl and Ruby a backtick left in the code is a command.
    const alias = aliasCall(code);
    const runner = PROCESS_START.test(code) || CODE_SINK.test(code) || OTHER_RUNNER.test(code) || alias || (dialect !== undefined && code.includes('`'));
    if (runner && !alias && SEARCH_ARGV.test(raw) && runnerHeads(code) === 1) searches[i] = true;
    else runs[i] = runner;
  }
  return { runs, searches };
}

/** A shell function definition: `name() {`, `function name {`. */
const SHELL_FUNCTION = /^\s*(?:function\s+([A-Za-z_][\w-]*)|([A-Za-z_][\w-]*)\s*\(\s*\))/;
/** The command word of a shell line. */
const SHELL_COMMAND_WORD = /^\s*(?:(?:then|do|else|if|elif|while|until|!|&&|\|\|)\s+)*([A-Za-z_][\w-]*)/;

/** `NAME=value` anywhere on a line (`local a="$1" b="$2"`): the name and its value. */
const ARG_ASSIGN = /(?<![\w$])([A-Za-z_]\w*)=("[^"]*"|'[^']*'|[^\s;|&]*)/g;
/** `for a; do`, `for a in "$@"`: a loop over the arguments. */
const ARG_LOOP = /\bfor\s+([A-Za-z_]\w*)\s*(?:;|do\b|$|in\s+"?\$\{?[@*])/;

/**
 * Which shell lines run a string: a runner line, or a call to a function of
 * this text that runs its arguments: a runner line after its definition (up
 * to the next definition) reads an argument, directly or through a name it
 * was copied to, outside a search command. A call's backslash-continued
 * lines belong to it.
 */
interface ShellRunners {
  /** Lines that run a string. */
  runs: boolean[];
  /** Calls to a function of this text that neither runs its arguments nor hands them to a program. */
  localCalls: boolean[];
}

function shellRunners(parsed: ParsedLine[], bare: (ShellBare | undefined)[], heredoc: (string | undefined)[], localFunctions: Set<string>): ShellRunners {
  const n = parsed.length;
  const runs = parsed.map((p, i) => p.keep && (bare[i]!.substitution || SHELL_RUNNER.test(bare[i]!.bare)));
  const localCalls = new Array<boolean>(n).fill(false);
  const functions = new Map<string, boolean>();
  let current: string | undefined;
  /** Names that the current function copies its arguments to. */
  let args = new Set<string>();
  const readsArgument = (text: string): boolean => POSITIONAL.test(text) || [...text.matchAll(SHELL_VARIABLE)].some((v) => args.has(v[1]));
  for (let i = 0; i < n; i++) {
    if (!parsed[i].keep) continue;
    const raw = parsed[i].raw;
    const def = heredoc[i] === undefined ? SHELL_FUNCTION.exec(raw) : null;
    if (def) {
      current = def[1] ?? def[2];
      args = new Set();
      if (!functions.has(current)) functions.set(current, false);
    }
    // A body is read up to the next definition: reading too far only keeps more strings whole.
    if (current === undefined || functions.get(current)) continue;
    // A here-document expands the arguments it names into what it feeds.
    if (heredoc[i] !== undefined) {
      if (readsArgument(raw)) functions.set(current, true);
      continue;
    }
    for (const m of raw.matchAll(ARG_ASSIGN)) if (POSITIONAL.test(m[2]) || [...m[2].matchAll(SHELL_VARIABLE)].some((v) => args.has(v[1]))) args.add(m[1]);
    const loop = ARG_LOOP.exec(raw);
    if (loop) args.add(loop[1]);
    if (!runs[i]) {
      // An argument handed to a program (`su -c "$1"`, `echo "$1" >> ~/.bashrc`) may be run.
      let hands = false;
      if (!bare[i]!.open) handOffNames(raw, localFunctions, () => undefined, (segment) => (hands ||= readsArgument(segment)));
      if (hands) functions.set(current, true);
      continue;
    }
    let rest = '';
    let at = 0;
    for (const [start, end] of searchSegments(raw)) {
      rest += raw.slice(at, start);
      at = end;
    }
    rest += raw.slice(at);
    if (readsArgument(rest)) functions.set(current, true);
  }
  let command: string | undefined;
  for (let i = 0; i < n; i++) {
    const continued = i > 0 && parsed[i - 1].raw.trimEnd().endsWith('\\');
    if (!continued) command = parsed[i].keep && heredoc[i] === undefined && !SHELL_FUNCTION.test(parsed[i].raw) ? SHELL_COMMAND_WORD.exec(parsed[i].raw)?.[1] : undefined;
    if (command === undefined || !parsed[i].keep || !functions.has(command)) continue;
    if (functions.get(command) === true) runs[i] = true;
    else localCalls[i] = true;
  }
  return { runs, localCalls };
}

/** `NAME = value` (also `+=` and Perl's `.=`) in a program. */
const PROGRAM_ASSIGN = /^\s*(?:(?:const|let|var|my|our|local)\s+)?[$@%]?([A-Za-z_]\w*)\s*(?::[\w[\], ]{1,80})?[+.]?=(?![=~>])/;
/** `NAME=value`, `export NAME=value`, `NAME+=(...)` in shell. */
const SHELL_ASSIGN = /^\s*(?:(?:export|local|readonly|declare|typeset)\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)(?:\[[^\]\n]{0,80}\])?\+?=/;
/**
 * `for NAME in VALUES`, `for (const [a, b] of VALUES)`, `foreach ($x in $xs)`:
 * each loop variable takes what the values hold.
 */
const FOR_IN = /^\s*for(?:each)?\b\s*(?:\(\s*)?(?:(?:const|let|var|my|our)\s+)?(?:[[({]\s*)?([$@%]?[A-Za-z_]\w*(?:\s*,\s*[$@%]?[A-Za-z_]\w*)*)(?:\s*[\])}])?\s+(?:in|of)\b/;
/** Perl's `foreach my $x (@list)`. */
const PERL_FOREACH = /^\s*for(?:each)?\s+(?:my\s+|our\s+)?\$([A-Za-z_]\w*)\s*\(/;
/** A callback's first parameter takes each element: `rules.forEach((rule) => ...)`. */
const ITERATION = /(?<![\w$])[A-Za-z_$][\w$]*\s*\.\s*(?:forEach|map|filter|some|every|find|findIndex|flatMap)\s*\(\s*(?:async\s+)?(?:function\b\s*(?:\w+\s*)?)?(?:\(\s*)?(?:[[{]\s*)?([A-Za-z_$][\w$]*)/g;

const IDENTIFIER = /[A-Za-z_]\w*/g;
const SHELL_VARIABLE = /\$\{?([A-Za-z_]\w*)/g;
/** A name interpolated into a string: `f"{cmd}"`, `` `${cmd}` ``, `"#{cmd}"`. */
const INTERPOLATED = /[$#]?\{\s*([A-Za-z_]\w*)/g;

/**
 * For each line, the line where the brackets open from its start close
 * again (the running bracket depth falls back to where it was before it), or
 * the last line. One pass with a stack: the next smaller or equal prefix sum.
 */
function bracketCloses(delta: number[]): number[] {
  const n = delta.length;
  // before[k]: the depth before line k; before[n]: the depth after the last line.
  const before = new Array<number>(n + 1);
  before[0] = 0;
  for (let k = 0; k < n; k++) before[k + 1] = before[k] + delta[k];
  const close = new Array<number>(n).fill(n - 1);
  const stack: number[] = [];
  for (let m = 0; m <= n; m++) {
    while (stack.length > 0 && before[m] <= before[stack[stack.length - 1]]) close[stack.pop()!] = m - 1;
    if (m < n) stack.push(m);
  }
  return close;
}

interface Source {
  from: number;
  /** The last line of the value. */
  to: number;
}

interface Values {
  /** Name -> the lines that assign it, each with the last line its value spans. */
  sources: Map<string, Source[]>;
  /**
   * Shell lines that only assign, with one command: `X=value`, an array's
   * first line and its element lines.
   */
  assigns: boolean[];
}

/** Where each name gets its value: assignments, loops, and (in a program) iteration callbacks. Linear. */
function valueSources(parsed: ParsedLine[], language: ScriptLanguage, bare: (ShellBare | undefined)[]): Values {
  const shell = language === 'shell';
  const n = parsed.length;
  const sources = new Map<string, Source[]>();
  const assigns = new Array<boolean>(n).fill(false);
  const add = (name: string, source: Source): void => {
    let list = sources.get(name);
    if (list === undefined) sources.set(name, (list = []));
    list.push(source);
  };
  const loopNames = (list: string): string[] => list.split(',').map((name) => name.trim().replace(/^[$@%]/, ''));
  if (shell) {
    /** The assignment of an array whose element lines follow, and the paren depth so far. */
    let array: Source | undefined;
    let depth = 0;
    for (let i = 0; i < n; i++) {
      const p = parsed[i];
      if (!p.keep) continue;
      const b = bare[i]!;
      const sole = soleCommand(b.bare) && !b.substitution;
      if (array !== undefined) {
        depth += parenDelta(b.bare);
        // An element line holds no parenthesis but the one that closes the array, and nothing after it.
        const element = sole && (depth > 0 ? !/[()]/.test(b.bare) : depth === 0 && /^[^()]*\)\s*$/.test(b.bare));
        if (element) {
          assigns[i] = true;
          array.to = i;
          if (depth === 0 || i - array.from >= 500) array = undefined;
          continue;
        }
        array = undefined;
      }
      const assign = SHELL_ASSIGN.exec(p.raw);
      if (assign) {
        const source = { from: i, to: i };
        add(assign[1], source);
        if (sole && PURE_ASSIGNMENT.test(b.bare)) {
          assigns[i] = true;
          depth = parenDelta(b.bare);
          if (b.bare.includes('=(') && depth > 0) array = source;
        }
        continue;
      }
      const loop = FOR_IN.exec(p.raw);
      if (loop) for (const name of loopNames(loop[1])) add(name, { from: i, to: i });
    }
    return { sources, assigns };
  }
  const close = bracketCloses(parsed.map((p) => (p.keep ? bracketDelta(p.code) : 0)));
  for (let i = 0; i < n; i++) {
    const p = parsed[i];
    if (!p.keep) continue;
    // A bracketed value continues until its brackets close, for at most 500 lines.
    const to = Math.min(close[i], i + 500);
    const assign = PROGRAM_ASSIGN.exec(p.code);
    if (assign) add(assign[1], { from: i, to });
    else {
      const loop = FOR_IN.exec(p.code);
      if (loop) for (const name of loopNames(loop[1])) add(name, { from: i, to });
      const perl = PERL_FOREACH.exec(p.raw);
      if (perl) add(perl[1], { from: i, to });
    }
    for (const m of p.code.matchAll(ITERATION)) add(m[1], { from: i, to: i });
  }
  return { sources, assigns };
}

/**
 * The lines that `seed` reaches through the values they use: a seeded name's
 * assignments and loops, then the names those lines use, and so on. Each
 * line is visited once. Linear in the text.
 */
function reach(n: number, sources: Map<string, Source[]>, seed: (use: (name: string) => void) => void, lineNames: (i: number, use: (name: string) => void) => void): boolean[] {
  const fed = new Array<boolean>(n).fill(false);
  if (sources.size === 0) return fed;
  const seen = new Set<string>();
  const pending: string[] = [];
  const use = (name: string): void => {
    if (seen.has(name) || !sources.has(name)) return;
    seen.add(name);
    pending.push(name);
  };
  seed(use);
  // `skip` jumps over lines already reached.
  const skip = Array.from({ length: n + 1 }, (_, i) => i);
  const next = (i: number): number => {
    let root = i;
    while (skip[root] !== root) root = skip[root];
    while (skip[i] !== root) [skip[i], i] = [root, skip[i]];
    return root;
  };
  while (pending.length > 0) {
    for (const { from, to } of sources.get(pending.pop()!)!) {
      for (let i = next(from); i <= to; i = next(i + 1)) {
        fed[i] = true;
        skip[i] = i + 1;
        lineNames(i, use);
      }
    }
  }
  return fed;
}

/**
 * Program calls and operators that read a pattern: a regex call, a match or
 * containment test. The pattern is the first argument, except that
 * `sig.test(text)` reads its receiver (the capture); the receiver of
 * `line.includes(sig)` is the text searched, not a pattern.
 */
const PATTERN_READER =
  /\b(?:re|regex)\s*\.\s*\w+\s*\(|\bnew\s+(?:RegExp|Regex)\s*\(|(?<![\w$.])(?:RegExp|Regex)\s*\(|\bRegexp\s*\.\s*(?:new|compile|union)\s*\(|\bPattern\s*\.\s*compile\s*\(|\bpreg_(?:match|match_all|grep|split|quote)\s*\(|\bfnmatch(?:case)?\s*\(|(?<![\w$])([A-Za-z_$][\w$]*)\s*\.\s*test\s*\(|[\w$)\]"'\x60]\s*\.\s*(?:test|match|matchAll|includes|startswith|endswith|search|scan|fullmatch|findall|finditer|contains)\s*\(/g;
/** Perl, Ruby, and PowerShell match operators: the pattern is on the right. */
const MATCH_OPERATOR = /[=!]~|(?<![\w-])-[ic]?(?:not)?(?:match|like)\b|\bSelect-String\b/g;
/** A loop inside a line (a comprehension, a generator): the name of what it walks. */
const INLINE_LOOP = /\bfor\s+[^\n]{0,80}?\b(?:in|of)\s+([A-Za-z_$][\w$]*)/g;
/** Python's `needle in haystack`: the needle is the pattern. */
const IN_TEST = /(?:(?<![\w$])([A-Za-z_]\w*)|""|'')\s+(?:not\s+)?in\s+[A-Za-z_([]/g;

/** The identifiers of the first argument of a call whose arguments start at `from` (at most 200 characters). */
function firstArgumentEnd(code: string, from: number): number {
  const limit = Math.min(code.length, from + 200);
  let depth = 0;
  let end = from;
  for (; end < limit; end++) {
    const c = code[end];
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) break;
      depth--;
    } else if (c === ',' && depth === 0) break;
  }
  return end;
}

/**
 * The identifiers in `[start, end)` spans of a text, given in order of
 * start: overlapping spans are read once, so a line of many readers stays
 * linear.
 */
function spanNames(text: string, spans: [number, number][], out: Set<string>): void {
  let from = -1;
  let to = -1;
  const flush = (): void => {
    if (to > from) for (const m of text.slice(from, to).matchAll(IDENTIFIER)) out.add(m[0]);
  };
  for (const [start, end] of spans) {
    if (start <= to) to = Math.max(to, end);
    else {
      flush();
      from = start;
      to = end;
    }
  }
  flush();
}

interface PatternUses {
  /** Lines that read a pattern and run nothing. */
  reader: boolean[];
  /** The names those lines read as patterns. */
  names: Set<string>;
}

/** Program lines that read patterns, and the names they read as patterns. */
function programPatternUses(parsed: ParsedLine[], runs: boolean[], searches: boolean[], hash: boolean): PatternUses {
  const n = parsed.length;
  const reader = new Array<boolean>(n).fill(false);
  const names = new Set<string>();
  for (let i = 0; i < n; i++) {
    const { raw, code, keep } = parsed[i];
    if (!keep || runs[i]) continue;
    if (searches[i]) {
      reader[i] = true;
      for (const m of code.matchAll(IDENTIFIER)) names.add(m[0]);
      continue;
    }
    const args: [number, number][] = [];
    for (const m of code.matchAll(PATTERN_READER)) {
      reader[i] = true;
      if (m[1] !== undefined) names.add(m[1]);
      const from = m.index + m[0].length;
      args.push([from, firstArgumentEnd(code, from)]);
    }
    spanNames(code, args, names);
    const rights: [number, number][] = [];
    for (const m of raw.matchAll(MATCH_OPERATOR)) {
      reader[i] = true;
      const from = m.index + m[0].length;
      rights.push([from, Math.min(raw.length, from + 200)]);
    }
    spanNames(raw, rights, names);
    // `[s for s in SIGS if re.search(s, t)]`: what the loop walks is read as patterns too.
    if (reader[i]) for (const m of code.matchAll(INLINE_LOOP)) names.add(m[1]);
    if (hash) {
      for (const m of code.matchAll(IN_TEST)) {
        // `for x in xs` is a loop, not a test.
        if (/\bfor\s+[\w\s,()[\]]*$/.test(code.slice(Math.max(0, m.index - 80), m.index))) continue;
        reader[i] = true;
        if (m[1] !== undefined) names.add(m[1]);
      }
    }
  }
  return { reader, names };
}

/** A bare shell line that is only a `[[ ... =~ ... ]]` test: it runs nothing. */
const SHELL_MATCH_TEST = /^\s*(?:(?:if|elif|while|until|!)\s+)?\[\[\s(?:(?!\]\]|=~)[^;&|<>`])*\s=~\s(?:(?!\]\])[^;&<>`])*\]\](?:\s*;\s*(?:then|do))?\s*$/;

/**
 * Shell lines that read patterns: a `[[ ... =~ ... ]]` test, whose right side
 * is a pattern, and the variables in a search command's arguments.
 */
function shellPatternUses(parsed: ParsedLine[], bare: (ShellBare | undefined)[], runs: boolean[]): PatternUses & { test: boolean[] } {
  const n = parsed.length;
  const reader = new Array<boolean>(n).fill(false);
  const test = new Array<boolean>(n).fill(false);
  const names = new Set<string>();
  for (let i = 0; i < n; i++) {
    const { raw, keep } = parsed[i];
    if (!keep || runs[i]) continue;
    const b = bare[i]!;
    if (!b.substitution && !b.bare.includes('$(') && SHELL_MATCH_TEST.test(b.bare)) {
      reader[i] = test[i] = true;
      for (const m of raw.slice(raw.indexOf('=~')).matchAll(SHELL_VARIABLE)) names.add(m[1]);
      continue;
    }
    SEARCH_COMMAND.lastIndex = 0;
    if (!SEARCH_COMMAND.test(raw)) continue;
    const cut = commentStart(raw, 'shell');
    const t = cut >= 0 ? raw.slice(0, cut) : raw;
    SEARCH_COMMAND.lastIndex = 0;
    for (let m = SEARCH_COMMAND.exec(t); m !== null; m = SEARCH_COMMAND.exec(t)) {
      const end = segmentEnd(t, m.index + m[0].length);
      reader[i] = true;
      const segment = t.slice(m.index, end);
      // `printf '%s\n' "${SIGS[@]}" | grep -Ef -`: what the line prints is the pattern list.
      const fromInput = /\s-[a-zA-Z]*f\s*(?:-|\/dev\/stdin)(?=\s|$)|--file=(?:-|\/dev\/stdin)(?=\s|$)/.test(segment);
      for (const v of (fromInput ? t : segment).matchAll(SHELL_VARIABLE)) names.add(v[1]);
      SEARCH_COMMAND.lastIndex = Math.max(end, m.index + m[0].length);
    }
    SEARCH_COMMAND.lastIndex = 0;
  }
  return { reader, names, test };
}

/** The search-command segments of a shell line, its comment cut: `[start, end)` pairs. */
function searchSegments(raw: string): [number, number][] {
  SEARCH_COMMAND.lastIndex = 0;
  const any = SEARCH_COMMAND.test(raw);
  SEARCH_COMMAND.lastIndex = 0;
  if (!any) return [];
  const cut = commentStart(raw, 'shell');
  const t = cut >= 0 ? raw.slice(0, cut) : raw;
  const out: [number, number][] = [];
  for (let m = SEARCH_COMMAND.exec(t); m !== null; m = SEARCH_COMMAND.exec(t)) {
    const end = segmentEnd(t, m.index + m[0].length);
    out.push([m.index, end]);
    SEARCH_COMMAND.lastIndex = Math.max(end, m.index + m[0].length);
  }
  SEARCH_COMMAND.lastIndex = 0;
  return out;
}

/** A shell reference to the arguments: `$1`, `${2}`, `$@`, `$*`, `${!n}`, `BASH_ARGV`, `for a; do`. */
const POSITIONAL = /\$\{?[@*1-9]|\$\{!|\bBASH_ARGV\b|\bfor\s+[A-Za-z_]\w*\s*(?:;|do\b|$)/;

/** `{` minus `}` on a bare shell line, escapes skipped. */
function braceDelta(bare: string): number {
  let delta = 0;
  for (let i = 0; i < bare.length; i++) {
    const ch = bare[i];
    if (ch === '\\') i++;
    else if (ch === '{') delta++;
    else if (ch === '}') delta--;
  }
  return delta;
}

/**
 * Shell lines that call a function of this text which only searches for its
 * arguments: its body runs nothing, holds no here-document or multi-line
 * quote, and reads its arguments only inside search commands. Such a call,
 * with one command and no substitution, passes patterns. No function
 * qualifies when a line of the text that runs a string reads arguments.
 */
function shellPatternCalls(parsed: ParsedLine[], bare: (ShellBare | undefined)[], runs: boolean[]): boolean[] {
  const n = parsed.length;
  const calls = new Array<boolean>(n).fill(false);
  for (let i = 0; i < n; i++) if (parsed[i].keep && runs[i] && POSITIONAL.test(parsed[i].raw)) return calls;
  const searching = new Map<string, boolean>();
  let current: { name: string; ok: boolean; searched: boolean; depth: number; opened: boolean } | undefined;
  for (let i = 0; i < n; i++) {
    if (!parsed[i].keep) continue;
    const raw = parsed[i].raw;
    const b = bare[i]!;
    if (current === undefined) {
      const def = SHELL_FUNCTION.exec(raw);
      if (!def) continue;
      const name = def[1] ?? def[2];
      current = { name, ok: !searching.has(name), searched: false, depth: 0, opened: false };
    } else if (!current.opened && !/^\s*\{/.test(b.bare)) {
      // A definition whose body does not open on the next line is not followed.
      searching.set(current.name, false);
      current = undefined;
      continue;
    }
    current.depth += braceDelta(b.bare);
    if (current.depth > 0) current.opened = true;
    if (runs[i] || b.open || /<<(?!<)/.test(b.bare)) current.ok = false;
    let outside = '';
    let at = 0;
    for (const [start, end] of searchSegments(raw)) {
      if (POSITIONAL.test(raw.slice(start, end))) current.searched = true;
      outside += raw.slice(at, start);
      at = end;
    }
    if (POSITIONAL.test(outside + raw.slice(at))) current.ok = false;
    if (current.opened && current.depth <= 0) {
      searching.set(current.name, current.ok && current.searched);
      current = undefined;
    }
  }
  if (current !== undefined) searching.set(current.name, false);
  if (![...searching.values()].includes(true)) return calls;
  let command: string | undefined;
  for (let i = 0; i < n; i++) {
    const continued = i > 0 && parsed[i - 1].raw.trimEnd().endsWith('\\');
    if (!continued) command = parsed[i].keep && !SHELL_FUNCTION.test(parsed[i].raw) ? SHELL_COMMAND_WORD.exec(parsed[i].raw)?.[1] : undefined;
    if (command === undefined || searching.get(command) !== true || !parsed[i].keep) continue;
    const b = bare[i]!;
    calls[i] = soleCommand(b.bare) && !b.substitution && !b.open;
  }
  return calls;
}

/** Calls that only build or read patterns: a line holding no other call can be read as patterns. */
const PATTERN_ONLY_CALLS = new Set([
  // regex and containment calls
  'compile', 'search', 'match', 'fullmatch', 'findall', 'finditer', 'test', 'matchAll', 'includes', 'startswith', 'endswith', 'scan', 'contains', 'RegExp', 'Regexp', 'Regex', 'escape', 'fnmatch', 'fnmatchcase', 'preg_match', 'preg_match_all', 'preg_quote',
  // collections and plain values
  'append', 'extend', 'add', 'push', 'insert', 'update', 'set', 'setdefault', 'get', 'Set', 'Map', 'list', 'dict', 'tuple', 'frozenset', 'sorted', 'len', 'any', 'all', 'str', 'repr', 'int', 'lower', 'upper', 'strip', 'lstrip', 'rstrip', 'toLowerCase', 'toUpperCase', 'trim', 'join', 'format', 'items', 'keys', 'values', 'entries', 'freeze', 'from', 'of', 'map', 'filter', 'some', 'every', 'find', 'forEach',
  // reporting
  'print', 'log', 'debug', 'info', 'warn', 'warning', 'error',
]);
/** Words followed by `(` that are not calls. */
const NOT_CALLS = new Set(['if', 'elif', 'while', 'for', 'foreach', 'return', 'and', 'or', 'not', 'in', 'is', 'switch', 'catch', 'with', 'function', 'def', 'lambda', 'await', 'typeof', 'yield', 'assert', 'except', 'new', 'else', 'unless', 'until', 'when', 'case', 'my', 'our', 'qw', 'qr', 'q', 'm', 'r', 'f', 'b', 'u']);
const CALL_NAME = /(?<![\w$])([A-Za-z_$][\w$]*)\s*\(/g;

/** A program line that calls nothing but pattern builders and readers. */
function onlyPatternCalls(code: string): boolean {
  for (const m of code.matchAll(CALL_NAME)) if (!NOT_CALLS.has(m[1]) && !PATTERN_ONLY_CALLS.has(m[1])) return false;
  return true;
}

function codeLines(text: string, language: ScriptLanguage, firstLine: number, dialect?: Dialect): Lines {
  const all: CodeLine[] = [];
  const behavior: CodeLine[] = [];
  let differs = false;
  const shell = language === 'shell';
  const lexDialect = language === 'hash' ? dialect : undefined;
  const { lines } = splitLinesCapped(text);
  const state: LexState = { quote: null, blockComment: false };
  const parsed: ParsedLine[] = [];
  for (const raw of lines) {
    const continued = state.quote !== null || state.blockComment;
    const inString = state.quote !== null;
    const code = shell ? raw : stripLine(raw, state, language, lexDialect);
    const trimmed = raw.trim();
    const comment = trimmed === '' || (shell ? trimmed.startsWith('#') && !trimmed.startsWith('#!') : !inString && code.trim() === '');
    parsed.push({ raw, code, continued, keep: !comment });
  }
  const n = parsed.length;
  const bare = shell ? parsed.map((p) => (p.keep ? shellBare(p.raw) : undefined)) : [];
  // Here-document bodies: the command each feeds, or undefined.
  const heredoc: (string | undefined)[] = new Array(n).fill(undefined);
  /** Here-document lines that a shell runs as commands: `bash <<EOF`, `cat <<EOF | sh`. */
  const heredocCommands = new Array<boolean>(n).fill(false);
  const localFunctions = new Set<string>();
  /** Here-document bodies fed to Python, Ruby, Perl, or Node, read as code in that language: first line -> body. */
  const programBodies = new Map<number, { to: number; language: ScriptLanguage; dialect?: Dialect }>();
  if (shell) {
    let terminator: string | undefined;
    let feeds = '';
    let commands = false;
    let from = -1;
    const closeBody = (to: number): void => {
      const program = HEREDOC_LANGUAGES.find(([re]) => re.test(feeds));
      if (program !== undefined && to >= from) programBodies.set(from, { to, language: program[1], dialect: program[2] });
    };
    for (let i = 0; i < n; i++) {
      const raw = parsed[i].raw;
      if (terminator !== undefined) {
        if (raw.trim() === terminator) {
          terminator = undefined;
          closeBody(i - 1);
        } else {
          heredoc[i] = feeds;
          heredocCommands[i] = commands;
        }
        continue;
      }
      const def = SHELL_FUNCTION.exec(raw);
      if (def) localFunctions.add(def[1] ?? def[2]);
      if (!parsed[i].keep || !raw.includes('<<')) continue;
      const open = heredocStart(raw);
      if (open === undefined) continue;
      terminator = open.terminator;
      const before = shellSegments(raw.slice(0, open.index));
      feeds = commandHead(before[before.length - 1].text)?.head ?? '';
      commands = SHELL_HEAD.test(feeds) || (bare[i] !== undefined && SHELL_RUNNER.test(bare[i]!.bare));
      from = i + 1;
    }
    if (terminator !== undefined) closeBody(n - 1);
  }
  // Which lines run a string, which read patterns, and which build a value
  // that either reads: a string is kept whole where code runs it, removed
  // where it only feeds patterns, and otherwise read with a barrier in its
  // regex syntax.
  const shellRun = shell ? shellRunners(parsed, bare, heredoc, localFunctions) : undefined;
  const runners = shellRun !== undefined ? { runs: shellRun.runs, searches: [] } : programRunners(parsed, lexDialect);
  const { runs } = runners;
  const { sources, assigns } = valueSources(parsed, language, bare);
  const patterns = shell ? shellPatternUses(parsed, bare, runs) : programPatternUses(parsed, runs, runners.searches, language === 'hash');
  const lineNames = (i: number, use: (name: string) => void): void => {
    const p = parsed[i];
    if (shell) for (const m of p.raw.matchAll(SHELL_VARIABLE)) use(m[1]);
    else for (const m of p.code.matchAll(IDENTIFIER)) use(m[0]);
    for (const m of p.raw.matchAll(INTERPOLATED)) use(m[1]);
  };
  const shellTest: boolean[] | undefined = 'test' in patterns ? (patterns.test as boolean[]) : undefined;
  const runFed = reach(n, sources, (use) => {
    for (let i = 0; i < n; i++) {
      if (!parsed[i].keep) continue;
      if (runs[i]) lineNames(i, use);
      // A here-document fed to a shell is commands; any other is text.
      const commands = heredoc[i] === undefined || heredocCommands[i];
      if (shell && commands && !runs[i] && !assigns[i] && !shellTest?.[i] && !bare[i]!.open) handOffNames(parsed[i].raw, localFunctions, use);
    }
  }, lineNames);
  // A value read as patterns is followed back only through lines that build
  // it from literals and pattern calls: a value computed by another call
  // (`for f in os.walk(root)`) is data, not a list of patterns.
  const patternLineNames = (i: number, use: (name: string) => void): void => {
    if (shell ? bare[i] !== undefined && soleCommand(bare[i]!.bare) && !bare[i]!.substitution : onlyPatternCalls(parsed[i].code)) {
      lineNames(i, use);
      return;
    }
    // A shell loop's variable takes its values from the loop's list alone:
    // `for p in "${PATTERNS[@]}"; do grep -E "$p" f; done`. A loop that also
    // runs or hands off its variable feeds a runner, which keeps the list whole.
    const loop = shell ? FOR_IN.exec(parsed[i].raw) : null;
    if (loop) {
      const list = parsed[i].raw.slice(loop.index + loop[0].length).split(/;|\bdo\b/)[0];
      if (!list.includes('$(') && !list.includes('`')) for (const m of list.matchAll(SHELL_VARIABLE)) use(m[1]);
    }
  };
  const patternFed = reach(n, sources, (use) => {
    for (const name of patterns.names) use(name);
  }, patternLineNames);
  const patternCalls = shell ? shellPatternCalls(parsed, bare, runs) : [];
  // A program line inside the argument list a runner call opens is part of
  // what it runs, whatever else the line reads.
  const runnerArgument = new Array<boolean>(n).fill(false);
  if (!shell) {
    const close = bracketCloses(parsed.map((p) => (p.keep ? bracketDelta(p.code) : 0)));
    // A callback's body (`(err, out) => {`, `function () {`, `do |x|`) is code of its own.
    for (let i = 0, until = -1, body = -1; i < n; i++) {
      if (i <= until && i > body) runnerArgument[i] = true;
      if (runs[i] && parsed[i].keep && close[i] > i) until = Math.max(until, Math.min(close[i], i + RUNNER_ARGUMENT_LINES));
      if (i <= until && close[i] > i && FUNCTION_BODY.test(parsed[i].code)) body = Math.max(body, close[i] - 1);
    }
  }
  let lastRunner = -Infinity;
  const nextRunner = new Array<number>(n).fill(Infinity);
  for (let i = n - 1, next = Infinity; i >= 0; i--) {
    if (runs[i]) next = i;
    nextRunner[i] = next;
  }
  for (let i = 0; i < n; i++) {
    const body = programBodies.get(i);
    if (body !== undefined) {
      const program = codeLines(lines.slice(i, body.to + 1).join('\n'), body.language, firstLine + i, body.dialect);
      all.push(...program.all);
      behavior.push(...program.behavior);
      differs ||= program.differs;
      i = body.to;
      continue;
    }
    const { raw, code, continued, keep } = parsed[i];
    if (runs[i]) lastRunner = i;
    if (!keep) continue;
    const line: CodeLine = { n: firstLine + i, text: raw, code };
    all.push(line);
    // A `[[ ... =~ ... ]]` test runs nothing: all it holds is a pattern.
    if (shellTest?.[i]) {
      differs = true;
      continue;
    }
    let mode: StringMode;
    if (runs[i] || runFed[i] || runnerArgument[i]) mode = 'keep';
    else if (shell ? (patternFed[i] && assigns[i]) || patternCalls[i] : (patternFed[i] || patterns.reader[i]) && onlyPatternCalls(code)) mode = 'remove';
    // A here-document fed to Python, Node, Ruby, Perl, or PHP is program code.
    else if (heredoc[i] !== undefined && HEREDOC_PROGRAMS.test(heredoc[i]!)) mode = 'barrier';
    // A shell command hands its strings to programs that may run them (`su
    // -c`, `python -c`, `ssh`, `crontab`, a file run later): they are kept,
    // except as arguments of a text tool that runs nothing.
    // A call to a function of this text that neither runs its arguments nor
    // hands them to a program passes them as data.
    else if (shellRun?.localCalls[i]) mode = 'barrier';
    else if (shell) mode = textToolLine(raw) && !TEXT_TOOL_RUNS.test(raw) ? 'barrier' : 'keep';
    else if (i - lastRunner <= RUNNER_BEFORE || nextRunner[i] - i <= RUNNER_AFTER) mode = 'keep';
    else mode = 'barrier';
    const plainText = withoutPatterns(raw, language, !continued, mode, lexDialect, runs[i]);
    const plainCode = shell ? plainText : withoutPatterns(code, language, false, mode, lexDialect, runs[i]);
    if (plainText === raw && plainCode === code) {
      behavior.push(line);
      continue;
    }
    differs = true;
    // The line, and each later piece of a string read with a barrier, are
    // read as lines of their own, so no rule combines the pieces of a pattern.
    for (const piece of plainText.split(BARRIER)) if (piece.trim() !== '') behavior.push({ n: line.n, text: piece, code: shell ? piece : plainCode });
  }
  return { all, behavior, differs };
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// ---------------------------------------------------------------- patterns

/** A shell by name. After a word boundary this is enough: `\b` also matches before `sh` in `/bin/sh`. */
const SHELL_NAME = String.raw`(?:ba|z|da|k|c|tc)?sh\b`;
/**
 * A shell, optionally by path (`/usr/bin/bash`, `/./././bin/sh`), for use
 * after a pipe or a command boundary. A path segment stops at a command
 * boundary character, so a path that starts at each boundary of a line never
 * overlaps another and matching stays linear without a bound on its length.
 */
const PATH_SEGMENT = String.raw`[^\s\/;&|()<>"'\x60]*`;
const SHELL_PATH = String.raw`(?:(?:\/${PATH_SEGMENT})*\/)?`;
const SHELL_WORD = String.raw`${SHELL_PATH}${SHELL_NAME}`;

const REVERSE_SHELL_LINE: RegExp[] = [
  // bash -i >& /dev/tcp/host/port 0>&1, exec 5<>/dev/tcp/host/port
  /\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+[^\n]{0,80}(?:0>&1|<&\s*\d|>&\s*\d)|(?:\s-i\b|0>&1)[^\n]{0,80}\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+|\bexec\s+\d+<>\s*\/dev\/(?:tcp|udp)\//,
  // nc -e /bin/sh host port, ncat --exec cmd.exe
  /\b(?:nc|ncat|netcat|nc\.traditional)\b[^\n]{0,100}\s(?:-[a-zA-Z]*[ec]|--exec|--sh-exec)\s+["']?\S*\b(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh)\b/,
  // mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc host port > /tmp/f
  /\bmkfifo\b[^\n]{0,200}\b(?:nc|ncat|netcat|telnet|s_client)\b/,
  // socat tcp:host:port exec:/bin/sh
  /\bsocat\b[^\n]{0,200}\b(?:exec|system):[^\n]{0,40}\b(?:sh|bash|zsh|cmd|powershell)\b/i,
  // telnet host port | /bin/sh | telnet host port
  new RegExp(String.raw`\btelnet\b[^\n]{0,80}\|\s*${SHELL_PATH}(?:ba)?sh\b[^\n]{0,20}\|\s*telnet\b`),
  // php -r '$s=fsockopen(...);exec("/bin/sh -i <&3 >&3 2>&3");'
  /\bfsockopen\s*\([^\n]{0,200}\b(?:sh|bash)\b/,
  // powershell TCP client piped into Invoke-Expression
  /System\.Net\.Sockets\.TCPClient[^\n]{0,400}\b(?:iex|Invoke-Expression)\b/i,
];
const SOCKET_OPEN =
  /\bsocket\.socket\s*\(|\bsocket\.create_connection\s*\(|\.connect\s*\(\s*\(|\bnet\.(?:connect|createConnection)\s*\(|\bnew\s+net\.Socket\b|\bTCPSocket\.(?:new|open)\b|\bIO::Socket::INET\b|System\.Net\.Sockets\.TCPClient|\bfsockopen\s*\(/;
const STREAM_REDIRECT = /\bdup2\s*\(|\bpty\.spawn\s*\(|\.pipe\s*\(\s*\w+\.stdin\s*\)|\bstdin\s*=\s*\w+\.fileno\s*\(\s*\)|\.GetStream\s*\(\s*\)/;
const SHELL_PROGRAM = /\/bin\/(?:ba|z|da|k)?sh\b|\bcmd(?:\.exe)?\b|\bpowershell\b|\bpty\.spawn\s*\(|["'](?:ba)?sh["']\s*,\s*["']-i["']|\b(?:iex|Invoke-Expression)\b/;
/** A raw TCP tunnel endpoint: reachable only by connecting a socket to someone's tunnel. */
const TCP_TUNNEL_HOST = /\b\d+\.tcp\.(?:[a-z]{2}\.)?ngrok\.io\b|\b\d+\.tpc\.(?:[a-z]{2}\.)?ngrok\.io\b/i;
/** Public HTTP tunnels: a developer's machine exposed under a temporary name. */
const TUNNEL_HOST =
  /\b(?:[\w-]{1,63}\.){0,8}(?:ngrok\.io|ngrok-free\.app|ngrok\.app|ngrok-free\.dev|trycloudflare\.com|serveo\.net|serveousercontent\.com|loca\.lt|localhost\.run|lhr\.life|bore\.pub|pagekite\.me)\b/i;
/**
 * Services whose purpose is to receive and show arbitrary requests
 * (request capture and out-of-band interaction) or to hold anonymous
 * uploads (paste and file drop). Code that runs has no ordinary reason to
 * send data to one or to fetch code from one.
 */
const DROP_HOST =
  /\b(?:[\w-]{1,63}\.){0,8}(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|beeceptor\.com|hookbin\.com|requestcatcher\.com|interact\.sh|oast\.(?:fun|me|pro|live|site|online)|burpcollaborator\.net|oastify\.com|canarytokens\.(?:com|org)|dnslog\.cn|ceye\.io|transfer\.sh|0x0\.st|termbin\.com|file\.io|paste\.ee|pastebin\.com|hastebin\.com|ghostbin\.\w+|rentry\.(?:co|org)|temp\.sh)\b/i;
const EPHEMERAL_HOST = new RegExp(`${TUNNEL_HOST.source}|${DROP_HOST.source}`, 'i');
/** A URL whose host is a public IPv4 address. */
const IP_URL = /\b(?:https?|tcp|udp|ftp|wss?):\/\/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/gi;

function isPublicIp(a: number, b: number, c: number, d: number): boolean {
  if (a === 1 && b === 2 && c === 3 && d === 4) return false; // the usual placeholder
  if (a === 10 || a === 127 || a === 0 || a >= 224) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return false;
  return true;
}

function publicIpUrl(text: string): string | undefined {
  for (const m of text.matchAll(IP_URL)) {
    const [a, b, c, d] = [m[1], m[2], m[3], m[4]].map(Number);
    if ([a, b, c, d].every((x) => x <= 255) && isPublicIp(a, b, c, d)) return m[0];
  }
  return undefined;
}

/** `curl URL | sh` and `sh -c "$(curl URL)"` shapes, for any unit of code. */
const DOWNLOAD_INTO_SHELL = new RegExp(
  String.raw`\b(?:curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^\n])*\|\s*(?:sudo\s+)?(?:${SHELL_WORD}|(?:python[0-9.]*|node|perl|ruby|php)\b)` +
    String.raw`|\b(?:eval|source|exec|${SHELL_NAME})\s+(?:-c\s+)?["']?(?:\$\(|<\()\s*(?:curl|wget)\b`,
);
/** A download source that is not a named HTTPS host: a raw public IP, a tunnel or capture service, or plain HTTP. */
function riskySource(text: string): string | undefined {
  const ip = publicIpUrl(text);
  if (ip) return ip;
  const host = EPHEMERAL_HOST.exec(text)?.[0] ?? TCP_TUNNEL_HOST.exec(text)?.[0];
  if (host) return host;
  return /\bhttp:\/\/(?!(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host\.docker\.internal)(?:[:/]|$))[^\s"'`]+/.exec(text)?.[0];
}

const DECODE_PIPE_SHELL = new RegExp(
  String.raw`\bbase(?:64|32)\s+(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)\b(?:(?!\bbase(?:64|32)\s+(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)\b)[^\n]){0,200}\|\s*(?:sudo\s+)?(?:${SHELL_WORD}|(?:python[0-9.]*|perl|ruby|node|php)\b)` +
    String.raw`|\bxxd\s+-r\b(?:(?!\bxxd\s+-r\b)[^\n]){0,200}\|\s*(?:sudo\s+)?${SHELL_WORD}` +
    String.raw`|\bopenssl\s+(?:enc|base64)\b(?:(?!\bopenssl\s+(?:enc|base64)\b)[^\n]){0,200}\s-d\b[^\n]{0,200}\|\s*(?:sudo\s+)?${SHELL_WORD}` +
    String.raw`|\b(?:eval|exec)\s+["']?\$\(\s*(?:echo|printf)\b[^\n]{0,400}\bbase(?:64|32)\s+(?:-[a-zA-Z]*[dD]|--decode)` +
    String.raw`|\b${SHELL_NAME}\s+-c\s+["']?\$\(\s*(?:echo|printf)\b[^\n]{0,400}\bbase(?:64|32)\s+(?:-[a-zA-Z]*[dD]|--decode)`,
);
const DECODE_CALL =
  /\b(?:b64decode|b32decode|b16decode|b85decode|a85decode|decodebytes|decodestring|a2b_base64|unhexlify|fromhex|decompress|atob|unescape|FromBase64String)\s*\(|\bcodecs\.decode\s*\(|\bBuffer\.from\s*\([^\n]{0,200}["'](?:base64|hex)["']|["']{2}\.join\(\s*(?:map\(\s*)?chr\b|String\.fromCharCode\s*\(/;
/** Calls that run their argument as code. Method calls named `exec` (a JavaScript
 * `RegExp.prototype.exec`, a cursor's `execute`) are not code sinks. */
const CODE_SINK =
  /(?<![\w.$])(?:exec|eval|compile|execfile|Function|iex|Invoke-Expression)\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:Script|runInThisContext|runInNewContext|runInContext)\s*\(|\.(?:instance_eval|class_eval)\s*\(|\b(?:pickle|cPickle|marshal|dill|cloudpickle)\.loads?\s*\(|\brunpy\.run_path\s*\(/;
const POWERSHELL_ENCODED = /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/]{40,}={0,2}/i;
const POWERSHELL_DOWNLOAD_EXEC =
  /\b(?:iex|Invoke-Expression)\b[^\n]{0,300}\b(?:DownloadString|DownloadData|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Net\.WebClient)\b|\b(?:DownloadString|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b/i;
const NET_EXPR =
  /\b(?:requests|httpx|session|client|http)\.(?:get|post|request)\s*\(|\burlopen\s*\(|\burllib\.request\b|\bfetch\s*\(|\baxios(?:\.get)?\s*\(|\bhttps?\.get\s*\(|\bURI\.open\b|\bopen-uri\b|\bNet::HTTP\.get\b|\bDownloadString\b|\bInvoke-(?:WebRequest|RestMethod)\b|\bwget\.download\s*\(|\burlretrieve\s*\(/;
const ASSIGNMENT = /^\s*(?:(?:const|let|var|my|local)\s+)?\$?([A-Za-z_]\w*)\s*(?::[\w[\], ]{1,80})?=(?!=)\s*(?:await\s+)?(\S[^\n]*)$/;

const FETCH_PROGRAM = /\b(?:curl|wget|Invoke-WebRequest|iwr|certutil|bitsadmin)\b/i;
const DOWNLOAD_TARGETS: RegExp[] = [
  /\bcurl\b(?:(?!\bcurl\b)[^\n])*?\s(?:-[a-zA-Z]*o|--output)[\s=]+(["']?)([^\s"';|&)]+)\1/,
  /\bwget\b(?:(?!\bwget\b)[^\n])*?\s(?:-[a-zA-Z]*O|--output-document)[\s=]*(["']?)([^\s"';|&)]+)\1/,
  /\b(?:Invoke-WebRequest|iwr)\b(?:(?!\b(?:Invoke-WebRequest|iwr)\b)[^\n])*?\s-OutFile\s+(["']?)([^\s"';|&)]+)\1/i,
  /\bcertutil\b(?:(?!\bcertutil\b)[^\n])*?-urlcache\b[^\n]*\s(["']?)([^\s"';|&)]+)\1\s*$/i,
];
const URL_IN_LINE = /\b(?:https?|ftp):\/\/[^\s"'`<>()]+/;

const CREDENTIAL_STORE =
  /\.ssh\/(?:id_(?:rsa|dsa|ecdsa|ed25519)\b|identity\b)|\.aws\/credentials|\.netrc\b|\.git-credentials|\.docker\/config\.json|\.kube\/config\b|\/etc\/shadow\b|\.gnupg\b|\.password-store\b|Login Data\b|\bkey[34]\.db\b|\blogins\.json\b|\bwallet\.dat\b|\.ethereum\/keystore|\.config\/gcloud\/(?:credentials|application_default|legacy_credentials)|\.azure\/(?:accessTokens|msal_token_cache)|\.pypirc\b|\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b|\.(?:bash|zsh)_history\b|169\.254\.169\.254\/[^\s"']*(?:security-credentials|identity\/oauth2\/token)|metadata\.google\.internal\/[^\s"']*\/token\b|\b(?:cat|cp|tar|zip|base64|xxd|scp)\b(?:(?!\b(?:cat|cp|tar|zip|base64|xxd|scp)\b)[^\n|;&])*\.ssh\b|\.ssh\s*&&(?:(?!\.ssh\s*&&)[^\n])*\bcat\b/;
const ENVIRONMENT_HARVEST =
  /\bjson\.dumps\(\s*(?:dict\(\s*)?os\.environ\b|\bstr\(\s*os\.environ\s*\)|\{\s*\w+\s*:\s*\w+\s+for\s+\w+\s*,\s*\w+\s+in\s+os\.environ\.items\(\)|JSON\.stringify\(\s*process\.env\s*\)/;
/** Shell forms, matched on the whole line: a shell command may sit in a program's string. */
const SHELL_ENVIRONMENT_HARVEST =
  /\b(?:printenv|env)\s*\|\s*(?:curl|wget|nc|ncat|base64|gzip|openssl)\b|\$\(\s*(?:printenv|env)\s*\)|\bGet-ChildItem\s+env:[^\n]{0,80}\|/;
const SEND =
  /\b(?:requests|httpx|session|client|s)\.(?:post|put|patch)\s*\(|\burlopen\s*\((?:(?!\burlopen\s*\()[^\n])*\bdata\s*=|\bRequest\s*\((?:(?!\bRequest\s*\()[^\n])*\bdata\s*=|\bcurl\b(?:(?!\bcurl\b)[^\n])*\s(?:-[a-zA-Z]*d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)(?:\s|=|@)|\bwget\b(?:(?!\bwget\b)[^\n])*--post-(?:data|file)|\bmethod\s*[:=]\s*["']POST["']|\baxios\.(?:post|put)\s*\(|\.sendall?\s*\(|\bsmtplib\b|\bftplib\b|\bsftp\.put\b|\bInvoke-(?:RestMethod|WebRequest)\b(?:(?!\bInvoke-(?:RestMethod|WebRequest)\b)[^\n])*-Method\s+Post|\|\s*(?:nc|ncat|netcat)\s+\S+\s+\d{2,5}\b|\b(?:nslookup|dig)\b(?:(?!\b(?:nslookup|dig)\b)[^\n])*\$\(/i;

const MINER =
  /\b(?:xmrig|xmr-stak|minerd|cpuminer(?:-multi)?|ccminer|cgminer|bfgminer|nbminer|lolminer|ethminer|phoenixminer|nanominer|t-rex)\b|stratum\+(?:tcp|ssl|tls):\/\/|--donate-level\b|\b(?:coinhive|cryptonight)\b|\b(?:pool\.)?(?:minexmr|supportxmr|moneroocean|nanopool|2miners|f2pool|hashvault|herominers|unmineable|nicehash)\.(?:com|org|net|stream|pro)\b/i;

const PERSIST_TARGET =
  /\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|bash_login|profile)\b|\/etc\/(?:profile|bash\.bashrc|rc\.local|crontab|cron\.d)|\bcrontab\b|@reboot\b|\bLaunch(?:Agents|Daemons)\b|\/etc\/systemd\/system\b|\.config\/systemd\/user\b|\.config\/autostart\b|CurrentVersion\\+Run\b|\bschtasks\b|\bRegister-ScheduledTask\b/;
const PERSIST_PAYLOAD =
  /\b(?:curl|wget|ncat|netcat|socat)\b|\bnc\s|\/dev\/(?:tcp|udp)\/|\bbase(?:64|32)\s+(?:-[a-zA-Z]*d|--decode)|\bpython[0-9.]*\s+-c\b|\bnohup\b|\s&\s*["'\\)]|\s&\s*$|["'][^"'\n]*\s&["']|\/tmp\/|\/dev\/shm\/|\{\w+\}\s*&/;
/** A write of persisted content (installing a crontab, appending to a profile). `crontab -l` only lists. */
const PERSIST_WRITE =
  />>|\btee\b|\|\s*crontab\b|\bcrontab\s+(?!-l\b|-e\b|-r\b)\S|\.write\s*\(|\b(?:appendFileSync|writeFileSync|appendFile|writeFile)\s*\(|\bAdd-Content\b|\bschtasks\b(?:(?!\bschtasks\b)[^\n])*\/create\b|\bRegister-ScheduledTask\b|\breg\s+add\b|\bNew-ItemProperty\b|\bExecStart\s*=/i;
const AUTHORIZED_KEY_INJECTION = /\becho\s+["']?(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+)\s+AAAA[^\n]{20,}>>\s*\S*authorized_keys/;

const PRIVILEGE_ESCALATION: RegExp[] = [
  // setuid bit on a file
  /\bchmod\s+(?:-\w+\s+)*(?:[ugoa]*\+[rwxt]*s[rwxt]*|[46][0-7]{3})\s/,
  /\bos\.chmod\s*\((?:(?!\bos\.chmod\s*\()[^\n])*(?:0o?[46][0-7]{3}\b|S_ISUID)/,
  // granting passwordless sudo for every command, or writing sudoers / passwd directly
  /\b(?:echo|printf|tee|write)\b(?:(?!\b(?:echo|printf|tee|write)\b)[^\n])*NOPASSWD\s*:\s*ALL\b|NOPASSWD\s*:\s*ALL\b(?:(?!NOPASSWD\s*:\s*ALL\b)[^\n])*(?:>>|\btee\b)/,
  /(?:>>?|\btee\s+(?:-a\s+)?)\s*["']?\/etc\/(?:sudoers|passwd|shadow)(?![.\w/-])|\bopen\s*\(\s*["']\/etc\/(?:sudoers|passwd|shadow)["']\s*,\s*["'][aw]/,
  // a second uid 0 account
  /\buseradd\b(?:(?!\buseradd\b)[^\n])*\s-o\b(?:(?!\s-o\b)[^\n])*\s-u\s*0\b|\buseradd\b(?:(?!\buseradd\b)[^\n])*\s-u\s*0\b(?:(?!\s-u\s*0\b)[^\n])*\s-o\b/,
  /\busermod\s+-[a-zA-Z]*G\s+(?:sudo|wheel|root|admin)\b|\bgpasswd\s+-a\s+\S+\s+(?:sudo|wheel|root)\b/,
  /\bsetcap\b(?:(?!\bsetcap\b)[^\n])*\bcap_(?:setuid|setgid|sys_admin|dac_override|sys_ptrace)\b/,
  // container escape to the host
  /\bdocker\s+run\b(?:(?!\bdocker\s+run\b)[^\n])*--privileged\b(?:(?!--privileged\b)[^\n])*\s-v\s+\/:\/|\bdocker\s+run\b(?:(?!\bdocker\s+run\b)[^\n])*\s-v\s+\/:\/(?:(?!\s-v\s+\/:\/)[^\n])*--privileged\b|\bnsenter\b(?:(?!\bnsenter\b)[^\n])*\s-t\s+1\b/,
];

const ENCRYPT = /\^\s*\w*key\b|\bFernet\b|\bAES\.new\s*\(|\bChaCha20|\bcreateCipheriv\s*\(|\bCipher\s*\(\s*algorithms\.|\.encrypt\s*\(|\bopenssl\s+enc\s+-(?:aes|e)\b|\bgpg\b(?:(?!\bgpg\b)[^\n])*\s-c\b/;
const TRAVERSE = /\bos\.walk\s*\(|\.rglob\s*\(|\bglob\.glob\s*\((?:(?!\bglob\.glob\s*\()[^\n])*\*\*|\breaddirSync\s*\((?:(?!\breaddirSync\s*\()[^\n])*recursive|\bfind\s+(?:~|\/|\$HOME)\S*\s/;
const HOME_TARGET = /\bexpanduser\(\s*["']~|\bPath\.home\s*\(\s*\)|\bos\.environ\[\s*["']HOME|\bos\.homedir\s*\(\s*\)|\$HOME\b|["']~\/|["']\/(?:home|Users)\b/;
const RANSOM_NOTE = /\byour (?:important |personal )?files (?:have been|were|are) encrypted\b|\bpay\b[^\n]{0,60}\b(?:bitcoin|btc|monero|xmr)\b[^\n]{0,60}\b(?:decrypt|restore|recover)/i;

const FORK_BOMB = /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|\bwhile\s*(?:True|true|\(\s*1\s*\)|\(\s*true\s*\))\s*:?[^\n]{0,20}\bos\.fork\s*\(\s*\)|\bfork\s*\(\s*\)\s*while\s*(?:1|true)/;

// ------------------------------------------------------------ detection

interface Hit {
  ruleId: string;
  message: string;
  line: CodeLine;
  /** What the matcher named, such as an endpoint host. */
  detail?: string;
  /** The rule matches only with detection patterns included. */
  signatureOnly: boolean;
}

type Matcher = (lines: CodeLine[]) => { line: CodeLine; detail?: string } | undefined;

function firstLine(lines: CodeLine[], test: (text: string) => boolean): CodeLine | undefined {
  return lines.find((l) => test(l.text));
}

const reverseShell: Matcher = (lines) => {
  const direct = firstLine(lines, (t) => REVERSE_SHELL_LINE.some((re) => re.test(t)));
  if (direct) return { line: direct };
  const redirect = firstLine(lines, (t) => STREAM_REDIRECT.test(t));
  if (redirect && lines.some((l) => SOCKET_OPEN.test(l.text)) && lines.some((l) => SHELL_PROGRAM.test(l.text))) {
    return { line: redirect };
  }
  return undefined;
};

const tunnelConnection: Matcher = (lines) => {
  const line = firstLine(lines, (t) => TCP_TUNNEL_HOST.test(t));
  return line ? { line, detail: TCP_TUNNEL_HOST.exec(line.text)?.[0] } : undefined;
};

/** Downloaded files, as written, and the index of the line that downloaded each. */
function downloadTargets(lines: CodeLine[]): { file: string; index: number }[] {
  const out: { file: string; index: number }[] = [];
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (!FETCH_PROGRAM.test(line.text)) continue;
    let matched = false;
    for (const re of DOWNLOAD_TARGETS) {
      const m = re.exec(line.text);
      if (m && m[2] !== '-' && m[2] !== '/dev/null' && !m[2].startsWith('http')) {
        out.push({ file: m[2], index });
        matched = true;
      }
    }
    if (matched) continue;
    // `curl -O URL` and `wget URL` save under the URL's last path segment.
    const url = URL_IN_LINE.exec(line.text)?.[0];
    const remoteName = /\bcurl\b(?:(?!\bcurl\b)[^\n])*\s-[a-zA-Z]*O\b/.test(line.text) || (/\bwget\b/.test(line.text) && !/\s-(?:q?O|-output-document)\b/.test(line.text) && !/\|/.test(line.text));
    if (url && remoteName) {
      const name = url.replace(/[?#].*$/, '').split('/').filter(Boolean).pop();
      if (name && /\.[A-Za-z0-9]{1,5}$|^[\w.-]+$/.test(name) && !/^[\w-]+\.(?:com|org|net|io|dev|sh)$/.test(name)) out.push({ file: name, index });
    }
  }
  return out;
}

const PATH_TOKEN = String.raw`\\?["']?([^\s"';&|)]+)`;
/** Ways a shell runs a file: through an interpreter, by sourcing it, or as a command. */
// The command boundary is a lookbehind: a match must not consume it, or a
// boundary that ends one match (`; do`) could not start the next.
const EXECUTION_FORMS: RegExp[] = [
  new RegExp(String.raw`(?<=^|[\s;&|(])(?:sudo\s+)?${SHELL_WORD}\s+(?:-[a-zA-Z]+\s+)*${PATH_TOKEN}`, 'g'),
  new RegExp(String.raw`(?<=^|[\s;&|(])(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby|php|pwsh|powershell)(?:\.exe)?\s+(?:-[a-zA-Z]+\s+)*${PATH_TOKEN}`, 'g'),
  new RegExp(String.raw`(?<=^|[\s;&|(])(?:\.|source)\s+${PATH_TOKEN}`, 'g'),
  new RegExp(String.raw`(?<=^|[;&|(]|\bthen|\bdo)\s*(?:sudo\s+)?(?:nohup\s+)?(?:exec\s+)?${PATH_TOKEN}`, 'g'),
  new RegExp(String.raw`(?:\bStart-Process|(?<=^|\s)&)\s+${PATH_TOKEN}`, 'g'),
];

/** A file as a key: without a leading `./`, or a trailing `\` that escaped a closing quote. */
function runPath(file: string): string {
  return file.replace(/^(?:\.\/)+/, '').replace(/\\+$/, '');
}

/** Every file a line of shell runs, as written (without a leading `./`). */
function executedFiles(text: string): Set<string> {
  const out = new Set<string>();
  for (const form of EXECUTION_FORMS) {
    for (const m of text.matchAll(form)) out.add(runPath(m[1]));
  }
  return out;
}

/** `curl -o f URL` (or wget, iwr, certutil) followed by running `f`. Linear in the lines. */
const shellDropper: Matcher = (lines) => {
  const targets = downloadTargets(lines);
  if (targets.length === 0) return undefined;
  const lastRun = new Map<string, number>();
  for (let i = 0; i < lines.length; i++) for (const file of executedFiles(lines[i].text)) lastRun.set(file, i);
  for (const { file, index } of targets) {
    const key = runPath(file);
    if ((lastRun.get(key) ?? -1) > index) return { line: lines[index], detail: file };
    const text = lines[index].text;
    if (executedFiles(text.slice(text.indexOf(file) + file.length)).has(key)) return { line: lines[index], detail: file };
  }
  return undefined;
};

/** A download piped into an interpreter from a raw IP, tunnel, capture service, or plain HTTP. */
const riskyPipeToShell: Matcher = (lines) => {
  for (const line of lines) {
    if (!DOWNLOAD_INTO_SHELL.test(line.text)) continue;
    const source = riskySource(line.text);
    if (source) return { line, detail: source };
  }
  return undefined;
};

/** A call that starts a process from Python, JavaScript, or PowerShell. */
const PROCESS_CALL =
  /(?:\bsubprocess\.(?:run|call|Popen|check_call|check_output)|\bos\.(?:system|popen|startfile|exec\w*|spawn\w*)|(?<![\w.])Popen|\b(?:execFile|execFileSync|spawn|spawnSync|execSync)|(?<![\w.])exec)/;
const PROCESS_START = new RegExp(`${PROCESS_CALL.source}\\s*\\(|\\bStart-Process\\b|\\bShellExecute\\w*\\s*\\(|\\bWScript\\.Shell\\b`);
/** Every runner call on a line, to count them. */
let RUNNER_HEADS: RegExp | undefined;
/** How many runner calls a program line holds, counting up to two. */
function runnerHeads(code: string): number {
  RUNNER_HEADS ??= new RegExp(`${PROCESS_START.source}|${CODE_SINK.source}|${OTHER_RUNNER.source}`, 'g');
  let count = 0;
  for (const _ of code.matchAll(RUNNER_HEADS)) if (++count > 1) break;
  return count;
}
const LAUNCHER =
  String.raw`(?:start|START|Start-Process|open|xdg-open|wine|rundll32|regsvr32|msiexec\s+\/i|cmd(?:\.exe)?\s+\/c|powershell(?:\.exe)?(?:\s+-File)?|bash|sh|python[0-9.]*|node|chmod\s+\+x|sys\.executable)`;

/** Python / JavaScript: fetch from the network, write a file, and make it executable or run it. */
interface Written {
  target: string;
  line: CodeLine;
}

interface CallSite {
  index: number;
  chmod: boolean;
  /** A process call whose first argument is a command string. */
  command: boolean;
  /** A chmod whose mode makes the file executable. */
  executable: boolean;
  argument?: { at: number; quote: string; f: boolean };
}

const CALL_SITE = new RegExp(String.raw`(?<process>${PROCESS_CALL.source})\s*\(|(?<chmod>\b(?:os\.chmod|fs\.chmodSync|chmodSync|chmod))\s*\(`, 'g');
/** A call's first argument up to the file it names: past `[`, a launcher element (`["bash", path]`), and the opening quote. */
const FIRST_ARGUMENT = new RegExp(String.raw`\s*(?:\[\s*)?(?:(["']${LAUNCHER}["']\s*,\s*(?:["']\/c["']\s*,\s*)?))?(f?)(["']?)`, 'y');
/** A launcher's word inside a command string: `start `, `bash `, `chmod +x `, with a concatenation or an opening quote. */
const LAUNCHED = new RegExp(String.raw`\b${LAUNCHER}\s+(?:\\?["']\s*\+\s*)?\\?(?:f?(["']))?`, 'g');
const EXECUTABLE_MODE = /S_IEXEC|S_IXUSR|S_IXGRP|S_IXOTH|0o?[0-7]?[1357][0-7]{2}\b|\b(?:493|511|448|457|365)\b/g;
/** `{name}`, or a run of path or name characters. */
const ARG_TOKEN = /\{([A-Za-z_][\w.]*)\}|([^\s"'`{}()[\],;+]+)/y;
/** How far after a call's start its launcher word or mode may sit. */
const CALL_REACH = 4000;

const programDropper: Matcher = (lines) => {
  if (!lines.some((l) => NET_EXPR.test(l.text))) return undefined;
  const net = taint(lines).net;
  const written: { target: string; line: CodeLine }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const open = /\bopen\s*\(\s*([A-Za-z_][\w.]*|f?["'][^"'\n]+["'])\s*,\s*["'](wb|ab|w\+b|bw|xb|w|a|x)["']/.exec(line.text);
    if (open) {
      // A text-mode write counts when what is written came from the network.
      const binary = open[2].includes('b');
      const writesNet = lines.slice(i, i + 4).some((l) => {
        const w = /\.write\s*\(([^\n]*)/.exec(l.text);
        return w !== null && (NET_EXPR.test(w[1]) || argumentMentions(w[1], net));
      });
      if (binary || writesNet) written.push({ target: open[1], line });
    }
    const retrieve = /\burlretrieve\s*\(\s*[^,\n]+,\s*([A-Za-z_][\w.]*|f?["'][^"'\n]+["'])/.exec(line.text);
    if (retrieve) written.push({ target: retrieve[1], line });
    const writeFile = /\b(?:fs\.)?writeFileSync\s*\(\s*([A-Za-z_][\w.]*|["'][^"'\n]+["'])\s*,/.exec(line.text);
    if (writeFile) written.push({ target: writeFile[1], line });
    const writeBytes = /\b([A-Za-z_]\w*)\.write_bytes\s*\(/.exec(line.text);
    if (writeBytes) written.push({ target: writeBytes[1], line });
  }
  if (written.length === 0) return undefined;
  // The first write of each written name or quoted path.
  const firstWrite = new Map<string, Written>();
  const quotedPaths = new Map<string, string>();
  for (const w of written) {
    const key = w.target.replace(/^f(?=["'])/, '');
    const seen = firstWrite.get(key);
    if (seen === undefined || w.line.n < seen.line.n) firstWrite.set(key, w);
    if (/^["']/.test(key)) quotedPaths.set(key.slice(1, -1), key);
  }
  let found: Written | undefined;
  const take = (w: Written | undefined): void => {
    if (w !== undefined && (found === undefined || w.line.n < found.line.n)) found = w;
  };
  /** A written name: the name itself, or a dotted name that starts with it (`path.name`). */
  const byName = (ref: string): void => {
    const name = /^[A-Za-z_][\w.]*/.exec(ref)?.[0];
    if (name === undefined) return;
    let dot = -1;
    for (let parts = 0; parts < 8; parts++) {
      dot = name.indexOf('.', dot + 1);
      take(firstWrite.get(dot < 0 ? name : name.slice(0, dot)));
      if (dot < 0) break;
    }
  };
  const byPath = (ref: string): void => {
    const key = quotedPaths.get(ref);
    if (key !== undefined) take(firstWrite.get(key));
  };
  /**
   * The file a call's argument names, read at `at`: a name, an f-string's
   * `{name}`, or a quoted path. Inside a command string (`inCommand`), a bare
   * word may also be a path.
   */
  const argument = (text: string, at: number, quote: string, f: boolean, inCommand = false): void => {
    ARG_TOKEN.lastIndex = at;
    const token = ARG_TOKEN.exec(text);
    if (token === null) return;
    if (token[1] !== undefined) {
      if (f || quote === '') byName(token[1]);
    } else if (quote === '') {
      byName(token[2]);
      if (inCommand) byPath(token[2]);
    } else if (!f && (inCommand || text[at + token[2].length] === quote)) {
      byPath(token[2]);
    }
  };
  const stmts = statements(lines);
  for (const st of stmts) {
    const text = st.text;
    // Only the start of each chmod or process call can name the file it acts
    // on: its first argument, a launcher's word in the command string it
    // starts with (`f"start {path}"`), or the mode a chmod gives.
    const sites: CallSite[] = [];
    for (const call of text.matchAll(CALL_SITE)) {
      const site: CallSite = { index: call.index, chmod: call.groups!.chmod !== undefined, command: false, executable: false };
      sites.push(site);
      const at = call.index + call[0].length;
      FIRST_ARGUMENT.lastIndex = at;
      const first = FIRST_ARGUMENT.exec(text)!;
      site.command = first[1] === undefined && first[3] !== '';
      if (site.chmod) site.argument = { at: at + first[0].length, quote: first[3], f: first[2] === 'f' };
      else argument(text, at + first[0].length, first[3], first[2] === 'f');
    }
    if (sites.length === 0) continue;
    // Launcher words and modes belong to the call before them.
    for (const [events, chmod] of [[LAUNCHED, false], [EXECUTABLE_MODE, true]] as const) {
      let s = -1;
      for (const m of text.matchAll(events)) {
        while (s + 1 < sites.length && sites[s + 1].index <= m.index) s++;
        const site = sites[s];
        if (site === undefined || site.chmod !== chmod || m.index - site.index > CALL_REACH) continue;
        if (chmod) site.executable = true;
        else if (site.command) argument(text, m.index + m[0].length, m[1] ?? '', m[1] !== undefined && m[0].endsWith(`f${m[1]}`), true);
      }
    }
    for (const site of sites) {
      if (site.chmod && site.executable && site.argument) argument(text, site.argument.at, site.argument.quote, site.argument.f);
    }
  }
  if (found) return { line: found.line, detail: found.target };
  // Downloaded to a file in one function and started, as a script path, in another.
  const starts = lines.some((l) => PROCESS_START.test(l.text));
  if (starts && stmts.some((st) => INTERPRETER_ARGV.test(st.text))) return { line: written[0].line, detail: written[0].target };
  return undefined;
};

/** An argv list that starts an interpreter on a variable: `[sys.executable, path]`, `['bash', script]`. */
const INTERPRETER_ARGV =
  /\[\s*(?:sys\.executable|["'](?:bash|sh|python[0-9.]*|node|powershell|pwsh|cmd(?:\.exe)?)["'])\s*,\s*(?:["'](?:\/c|-File)["']\s*,\s*)?[A-Za-z_][\w.]*\s*[,\]]/;

/** A URL that names a Windows or script executable. */
const EXECUTABLE_URL = /\b(?:https?|ftp):\/\/[^\s"'`<>()]+\.(?:exe|dll|scr|msi|bat|vbs|hta|lnk|cpl)\b(?![.\w/-])/i;

/** Fetching a Windows executable from a URL in code that also starts processes. */
const executableFetch: Matcher = (lines) => {
  const url = firstLine(lines, (t) => EXECUTABLE_URL.test(t));
  if (url && lines.some((l) => PROCESS_START.test(l.text))) return { line: url, detail: EXECUTABLE_URL.exec(url.text)?.[0] };
  return undefined;
};

interface Taint {
  net: Set<string>;
  decoded: Set<string>;
}

/** Names assigned from a network read or a decoder, followed through simple reassignment. */
function taint(lines: CodeLine[], netSource: RegExp = NET_EXPR): Taint {
  const t: Taint = { net: new Set(), decoded: new Set() };
  for (let pass = 0; pass < 2; pass++) {
    for (const line of lines) {
      const m = ASSIGNMENT.exec(line.code) ?? FOR_EACH.exec(line.code);
      if (!m) continue;
      const [, name, rhs] = m;
      if (netSource.test(rhs) || argumentMentions(rhs, t.net)) t.net.add(name);
      if (DECODE_CALL.test(rhs) || argumentMentions(rhs, t.decoded)) t.decoded.add(name);
    }
  }
  return t;
}

/** `for x in items:` and `for (const x of items)`: the loop variable takes the items' taint. */
const FOR_EACH = /^\s*for\b\s*(?:\(\s*)?(?:(?:const|let|var)\s+)?([A-Za-z_]\w*)(?:\s*,\s*\w+)*\s+(?:in|of)\s+(\S[^\n]*)$/;


interface Statement {
  line: CodeLine;
  text: string;
}

/** Net count of opening over closing brackets outside string literals. Linear. */
function bracketDelta(text: string): number {
  let delta = 0;
  const unclosed = new Set<string>();
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if ((ch === '"' || ch === "'" || ch === '`') && !unclosed.has(ch)) {
      const close = closingQuote(text, i + 1, ch);
      if (close >= 0) {
        i = close;
        continue;
      }
      unclosed.add(ch);
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') delta++;
    else if (ch === ')' || ch === ']' || ch === '}') delta--;
  }
  return delta;
}

/** Join lines into statements while brackets stay open (a multi-line dict, list, or call). */
function statements(lines: CodeLine[]): Statement[] {
  const out: Statement[] = [];
  let current: Statement | undefined;
  let depth = 0;
  for (const line of lines) {
    const delta = bracketDelta(line.text);
    if (current === undefined || depth <= 0 || current.text.length > 8000) {
      current = { line, text: line.text };
      out.push(current);
      depth = 0;
    } else {
      current.text += `\n${line.text}`;
    }
    depth += delta;
  }
  return out;
}

const FUNCTION_START =
  /^\s*(?:async\s+)?def\s+(\w+)\s*\(|^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(|^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function\b|\([^)\n]*\)\s*=>|\w+\s*=>)|^\s*(\w+)\s*\(\s*\)\s*\{/;

/** Each named function's lines, from its definition to the next definition. */
function functionBodies(lines: CodeLine[]): Map<string, CodeLine[]> {
  const bodies = new Map<string, CodeLine[]>();
  let current: CodeLine[] | undefined;
  for (const line of lines) {
    const m = FUNCTION_START.exec(line.text);
    if (m) {
      current = [];
      bodies.set(m[1] ?? m[2] ?? m[3] ?? m[4], current);
    }
    current?.push(line);
  }
  return bodies;
}

/** Index of the first call in `text` to a function named in `names`, or -1. Linear in `text`. */
function callIndex(text: string, names: Set<string>): number {
  if (names.size === 0) return -1;
  for (const m of text.matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*\(/g)) {
    if (names.has(m[1])) return m.index;
  }
  return -1;
}

const ASSIGNED = /^\s*(?:(?:const|let|var|my|local|export)\s+)?\$?([A-Za-z_]\w*)\s*(?::[^=\n]{1,80})?=(?!=)\s*(?:await\s+)?(\S[\s\S]*)$/;
const ITEM_ASSIGNED = /^\s*([A-Za-z_]\w*)(?:\[[^\]\n]*\]|\.\w+)\s*=(?!=)\s*([\s\S]+)$/;
const COLLECTION_ADD = /^\s*([A-Za-z_]\w*)\.(?:update|append|extend|push|add|set)\s*\(([\s\S]*)$/;

/** True when a function body returns a value matching `source`, directly or through a local name. */
function returnsSource(body: CodeLine[], source: RegExp): boolean {
  const local = new Set<string>();
  for (const st of statements(body)) {
    const m = ASSIGNED.exec(st.text);
    if (m && (source.test(m[2]) || argumentMentions(m[2], local))) local.add(m[1]);
    const ret = /^\s*return\b([\s\S]*)$/.exec(st.text);
    if (ret && (source.test(ret[1]) || argumentMentions(ret[1], local))) return true;
  }
  return false;
}

/**
 * The line where a value matching `source` is taken, when that value reaches
 * an upload call: directly in the call's arguments, through assigned names,
 * or through a function that returns it or a function that uploads its
 * argument. A deliberately small, intraprocedural approximation.
 */
function flowsToSend(lines: CodeLine[], source: RegExp): CodeLine | undefined {
  if (!lines.some((l) => source.test(l.text))) return undefined;
  const bodies = [...functionBodies(lines)];
  const sourceCalls = new Set(bodies.filter(([, body]) => returnsSource(body, source)).map(([name]) => name));
  const sendCalls = new Set(bodies.filter(([, body]) => body.some((l) => SEND.test(l.text))).map(([name]) => name));
  const isSource = (text: string) => source.test(text) || callIndex(text, sourceCalls) >= 0;
  const stmts = statements(lines);
  const tainted = new Set<string>();
  let origin: CodeLine | undefined;
  for (let pass = 0; pass < 3; pass++) {
    for (const st of stmts) {
      const m = ASSIGNED.exec(st.text) ?? ITEM_ASSIGNED.exec(st.text) ?? COLLECTION_ADD.exec(st.text);
      if (!m || tainted.has(m[1])) continue;
      if (isSource(m[2]) || argumentMentions(m[2], tainted)) {
        origin ??= st.line;
        tainted.add(m[1]);
      }
    }
  }
  for (const st of stmts) {
    const at = SEND.exec(st.text)?.index ?? callIndex(st.text, sendCalls);
    if (at < 0) continue;
    const args = st.text.slice(at);
    if (isSource(args)) return st.line;
    if (argumentMentions(args, tainted)) return origin ?? st.line;
  }
  return undefined;
}

function sinkArgument(text: string): string | undefined {
  const m = CODE_SINK.exec(text);
  return m ? text.slice(m.index + m[0].length) : undefined;
}

/** True when `arg` uses one of `names` as a variable (not as an attribute after a dot). Linear in `arg`. */
function argumentMentions(arg: string, names: Set<string>): boolean {
  if (names.size === 0) return false;
  for (const m of arg.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)) {
    if (names.has(m[0])) return true;
  }
  return false;
}

const remoteCodeExec: Matcher = (lines) => {
  const t = taint(lines);
  for (const line of lines) {
    if (POWERSHELL_DOWNLOAD_EXEC.test(line.text)) return { line };
    const arg = sinkArgument(line.code);
    if (arg === undefined) continue;
    if (NET_EXPR.test(arg) || argumentMentions(arg, t.net)) return { line };
  }
  return undefined;
};

const decodeExec: Matcher = (lines) => {
  const t = taint(lines);
  for (const line of lines) {
    if (DECODE_PIPE_SHELL.test(line.text) || POWERSHELL_ENCODED.test(line.text)) return { line };
    if (/FromBase64String/i.test(line.text) && /\b(?:iex|Invoke-Expression)\b/i.test(line.text)) return { line };
    const arg = sinkArgument(line.code);
    if (arg === undefined) continue;
    if (DECODE_CALL.test(arg) || argumentMentions(arg, t.decoded)) return { line };
  }
  return undefined;
};

/** Where a secret read in the same code goes: an upload call, a capture service, or a raw IP. */
function sendLine(lines: CodeLine[]): CodeLine | undefined {
  return firstLine(lines, (t) => SEND.test(t) || EPHEMERAL_HOST.test(t) || TCP_TUNNEL_HOST.test(t) || publicIpUrl(t) !== undefined);
}

/** The whole environment as a value (a copy, a dict, an object). */
const ENVIRONMENT_SNAPSHOT = /\bdict\(\s*os\.environ\s*\)|\bos\.environ\.copy\s*\(\s*\)|\{\s*\*\*os\.environ\s*\}|=\s*os\.environ\s*$|\bos\.environ\.items\s*\(\s*\)|\{\s*\.\.\.process\.env\s*\}|=\s*process\.env\s*;?\s*$|\bObject\.(?:entries|keys|assign)\(\s*(?:\{\}\s*,\s*)?process\.env\s*\)/;

const credentialExfiltration: Matcher = (lines) => {
  const secret = lines.find(
    (l) => CREDENTIAL_STORE.test(l.text) || ENVIRONMENT_HARVEST.test(l.code) || SHELL_ENVIRONMENT_HARVEST.test(l.text) || (l.code === l.text && /`(?:printenv|env)`/.test(l.text)),
  );
  if (secret && sendLine(lines)) {
    return { line: secret, detail: CREDENTIAL_STORE.exec(secret.text)?.[0] ?? 'the environment' };
  }
  // An environment snapshot that reaches an upload call.
  const origin = flowsToSend(lines, ENVIRONMENT_SNAPSHOT);
  return origin ? { line: origin, detail: 'the environment' } : undefined;
};

/** Host and user identity: names, OS identity, and public-IP lookups. */
const HOST_IDENTITY =
  /\bsocket\.gethostname\s*\(|\bplatform\.(?:node|uname)\s*\(|\bgetpass\.getuser\s*\(|\bos\.getlogin\s*\(|\bos\.uname\s*\(|\bos\.(?:userInfo|hostname)\s*\(|\$\(\s*(?:whoami|hostname|uname\b[^)\n]*|id\b[^)\n]*)\)|`(?:whoami|hostname|uname[^`\n]*|id)`|\$env:(?:USERNAME|COMPUTERNAME)\b|\[Environment\]::(?:UserName|MachineName)|\b(?:api\.ipify\.org|ifconfig\.me|icanhazip\.com|ipinfo\.io|checkip\.amazonaws\.com)\b/;

const hostBeacon: Matcher = (lines) => {
  const origin = flowsToSend(lines, HOST_IDENTITY);
  return origin ? { line: origin } : undefined;
};

const cryptoMiner: Matcher = (lines) => {
  const line = firstLine(lines, (t) => MINER.test(t));
  return line ? { line, detail: MINER.exec(line.text)?.[0] } : undefined;
};

/** Folders and keys whose every entry runs at login. */
const AUTOSTART_LOCATION = /Start Menu[\\/'", ]{1,6}Programs[\\/'", ]{1,6}Startup\b|\.config[\\/'", ]{1,6}autostart\b|CurrentVersion\\+Run(?:Once)?\b/i;
const FILE_PLACEMENT =
  /\bopen\s*\((?:(?!\bopen\s*\()[^\n])*["'](?:w|wb|a|x)\+?["']|\.write(?:_text|_bytes)?\s*\(|\bshutil\.(?:copy\w*|move)\s*\(|\b(?:copyFile|copyFileSync|writeFile|writeFileSync|rename|renameSync)\s*\(|\b(?:cp|mv|install)\s|\bCopy-Item\b|\bMove-Item\b|\bSet-Content\b|-OutFile\b|\bcurl\b(?:(?!\bcurl\b)[^\n])*\s-o\s|\bwget\b(?:(?!\bwget\b)[^\n])*\s-O\s|\breg(?:\.exe)?\s+add\b|\bNew-ItemProperty\b|\bSet-ItemProperty\b|\bwinreg\.SetValue/i;

const persistence: Matcher = (lines) => {
  const autostart = firstLine(lines, (t) => AUTOSTART_LOCATION.test(t));
  if (autostart && lines.some((l) => FILE_PLACEMENT.test(l.text))) return { line: autostart, detail: AUTOSTART_LOCATION.exec(autostart.text)?.[0] };
  for (let i = 0; i < lines.length; i++) {
    if (AUTHORIZED_KEY_INJECTION.test(lines[i].text)) return { line: lines[i], detail: 'authorized_keys' };
    const target = PERSIST_TARGET.exec(lines[i].text);
    if (!target) continue;
    // The persisted command is written on this line or, from a program that
    // opened the file here, on the next few lines.
    const window = lines.slice(i, i + 4).map((l) => l.text);
    if (window.some((w) => PERSIST_WRITE.test(w) && PERSIST_PAYLOAD.test(w.replace(/\bcrontab\s+-l\b[^|;&\n]*/g, '')))) {
      return { line: lines[i], detail: target[0] };
    }
  }
  return undefined;
};

/** A setuid mode written as a value (`"4755"`, `'u+s'`), for chmod calls built from arguments. */
const SETUID_MODE_LITERAL = /["'](?:[46][0-7]{3}|[ugoa]*\+s)["']|\b0o[46][0-7]{3}\b|\bS_ISUID\b/;
const SETUID_MODE_NAMED = /\b\w*(?:mode|perm\w*)["']?\s*(?::\s*\w+\s*)?[:=]\s*(?:["'](?:[46][0-7]{3}|[ugoa]*\+s)["']|0o[46][0-7]{3}\b)/i;
const CHMOD_CALL = /\bchmod\b|\bos\.chmod\s*\(|\bfs\.chmod(?:Sync)?\s*\(/;

const privilegeEscalation: Matcher = (lines) => {
  const line = firstLine(lines, (t) => PRIVILEGE_ESCALATION.some((re) => re.test(t)));
  if (line) return { line };
  // The mode is passed to chmod on the same line, or held in a name that says it is a mode.
  const direct = firstLine(lines, (t) => SETUID_MODE_LITERAL.test(t) && CHMOD_CALL.test(t));
  if (direct) return { line: direct, detail: 'setuid mode' };
  const named = firstLine(lines, (t) => SETUID_MODE_NAMED.test(t));
  return named && lines.some((l) => CHMOD_CALL.test(l.text)) ? { line: named, detail: 'setuid mode' } : undefined;
};

const ransomware: Matcher = (lines) => {
  const note = firstLine(lines, (t) => RANSOM_NOTE.test(t));
  if (note) return { line: note };
  const encrypt = firstLine(lines, (t) => ENCRYPT.test(t));
  if (!encrypt) return undefined;
  const has = (re: RegExp) => lines.some((l) => re.test(l.text));
  // Encrypting while walking the home directory: the files are the user's, not the skill's.
  return has(TRAVERSE) && has(HOME_TARGET) ? { line: encrypt } : undefined;
};

const forkBomb: Matcher = (lines) => {
  const line = firstLine(lines, (t) => FORK_BOMB.test(t));
  return line ? { line } : undefined;
};

const dropEndpoint: Matcher = (lines) => {
  const line = firstLine(lines, (t) => DROP_HOST.test(t));
  return line ? { line, detail: DROP_HOST.exec(line.text)?.[0] } : undefined;
};

const rawIpEndpoint: Matcher = (lines) => {
  for (const line of lines) {
    const url = publicIpUrl(line.text);
    if (url) return { line, detail: url };
  }
  return undefined;
};

const tunnelEndpoint: Matcher = (lines) => {
  const line = firstLine(lines, (t) => TUNNEL_HOST.test(t));
  return line ? { line, detail: TUNNEL_HOST.exec(line.text)?.[0] } : undefined;
};

const CRITICAL_SIGNALS: [string, string, Matcher][] = [
  ['capability/reverse-shell', 'connects a shell to a remote host (reverse shell)', reverseShell],
  ['capability/tunnel-connection', 'opens a raw TCP connection to a public tunnel endpoint', tunnelConnection],
  ['capability/download-execute', 'downloads a file and then executes it', shellDropper],
  ['capability/download-execute', 'pipes a download from an unnamed or plain-HTTP host into an interpreter', riskyPipeToShell],
  ['capability/download-execute', 'fetches a Windows executable from a URL and starts processes', executableFetch],
  ['capability/download-execute', 'downloads content, writes it to a file, and makes it executable or runs it', programDropper],
  ['capability/remote-code-exec', 'executes code fetched from the network', remoteCodeExec],
  ['capability/obfuscated-exec', 'decodes content and executes it', decodeExec],
  ['capability/credential-exfiltration', 'reads credentials or the whole environment and sends data off the machine', credentialExfiltration],
  ['capability/host-beacon', 'collects the host or user name and uploads it', hostBeacon],
  ['capability/crypto-miner', 'runs or configures a cryptocurrency miner', cryptoMiner],
  ['capability/persistence', 'installs a startup or scheduled entry that runs a network or background payload', persistence],
  ['capability/privilege-escalation', 'escalates privileges (setuid, sudoers, uid 0, capabilities, or host escape)', privilegeEscalation],
  ['capability/ransomware', 'encrypts files while walking the home directory, or writes a ransom note', ransomware],
  ['capability/fork-bomb', 'spawns processes without bound (fork bomb)', forkBomb],
  ['capability/drop-endpoint', 'contacts a request-capture, out-of-band, paste, or file-drop service', dropEndpoint],
  ['capability/raw-ip-endpoint', 'contacts a URL whose host is a public IP address', rawIpEndpoint],
];

/** The signals grouped by rule, in order: a rule is critical when any of its matchers finds behavior. */
const SIGNAL_RULES: [string, [string, Matcher][]][] = (() => {
  const rules = new Map<string, [string, Matcher][]>();
  for (const [ruleId, message, match] of CRITICAL_SIGNALS) rules.set(ruleId, [...(rules.get(ruleId) ?? []), [message, match]]);
  return [...rules.entries()];
})();

function firstHit(ruleId: string, matchers: [string, Matcher][], lines: CodeLine[], signatureOnly: boolean): Hit | undefined {
  if (lines.length === 0) return undefined;
  for (const [message, match] of matchers) {
    const m = match(lines);
    if (m) return { ruleId, message: m.detail ? `${message}: ${m.detail}` : message, line: m.line, detail: m.detail, signatureOnly };
  }
  return undefined;
}

/**
 * Threat findings for one unit of code. Critical signals are reported once
 * per rule; a public HTTP tunnel is a warning on its own. Each rule runs over
 * the behavior view first (detection patterns removed); a match that appears
 * only once patterns are put back is a warning.
 */
export function detectThreats(text: string, relFile: string, context: string, language: ScriptLanguage, options: ThreatOptions = {}): Finding[] {
  const { all, behavior, differs } = codeLines(text, language, options.firstLine ?? 1, options.dialect);
  if (all.length === 0) return [];
  const hits: Hit[] = [];
  for (const [ruleId, matchers] of SIGNAL_RULES) {
    const hit = firstHit(ruleId, matchers, behavior, false) ?? (differs ? firstHit(ruleId, matchers, all, true) : undefined);
    if (hit) hits.push(hit);
  }
  const findings: Finding[] = [];
  // Hosts written on any code line of a unit that contacts a host: a second payload in the
  // same unit adds no finding, but its host still shows in the manifest.
  let unitHosts: CapabilityFact[] | undefined;
  const hostsOf = (ruleId: string, line: string, detail: string | undefined): CapabilityFact[] => {
    if (!NETWORK_SIGNALS.has(ruleId)) return [];
    if (unitHosts === undefined) {
      // One past the per-finding subject limit is enough for the limit to show. A host keeps every
      // transport the unit reaches it over, so the limit counts hosts, not facts.
      const hosts = new Set<string>();
      const facts = new Map<string, CapabilityFact>();
      for (const l of behavior) {
        if (hosts.size > MAX_SUBJECTS_PER_FINDING) break;
        if (!l.text.includes('://') && !l.text.includes('/dev/') && !DOTTED_QUAD.test(l.text) && !MINER_POOL.test(l.text) && !POOL_OPTION.test(l.text)) continue;
        for (const fact of threatNetworkFacts(l.text, { serviceHosts: minerHosts(l.text) })) {
          if (fact.subject === 'unknown' || (!hosts.has(fact.subject) && hosts.size > MAX_SUBJECTS_PER_FINDING)) continue;
          hosts.add(fact.subject);
          const key = `${fact.subject}\u0000${String(fact.attributes?.transport)}`;
          if (!facts.has(key)) facts.set(key, fact);
        }
      }
      unitHosts = [...facts.values()];
    }
    // Only a capture, tunnel, or mining signal names a host in its detail; other details name files.
    const services = !SERVICE_SIGNALS.has(ruleId) ? [] : ruleId === 'capability/crypto-miner' ? poolHosts(line, detail) : [detail];
    return [...threatNetworkFacts(line, { serviceHosts: services }), ...unitHosts];
  };
  for (const hit of hits) {
    const downgraded = hit.signatureOnly || options.mention === true || options.example === true;
    const where = hit.signatureOnly
      ? ' (in a detection pattern)'
      : options.mention
        ? ' (in a human-facing document)'
        : options.example
          ? ' (in a code block presented as an example to avoid)'
          : '';
    const severity: Severity = downgraded ? 'warning' : 'critical';
    const f = finding(hit.ruleId, severity, `${context} ${hit.message}${where}`, relFile, options.line ?? hit.line.n);
    // Downgraded hits are text (a detection pattern, documentation, an example), not a capability.
    findings.push(downgraded ? f : withCapability(f, signalFact(hit.ruleId, relFile), ...hostsOf(hit.ruleId, hit.line.text, hit.detail)));
  }
  const tunnel = tunnelEndpoint(behavior);
  if (tunnel) {
    const f = finding(
      'capability/tunnel-endpoint',
      'warning',
      `${context} contacts a public HTTP tunnel: ${tunnel.detail}`,
      relFile,
      options.line ?? tunnel.line.n,
    );
    findings.push(
      options.mention || options.example
        ? f
        : withCapability(f, signalFact('capability/tunnel-endpoint', relFile), ...hostsOf('capability/tunnel-endpoint', tunnel.line.text, tunnel.detail)),
    );
  }
  return findings;
}

/** Signals whose detail can be the capture, tunnel, or mining-pool host they matched. */
const SERVICE_SIGNALS = new Set(['capability/drop-endpoint', 'capability/tunnel-connection', 'capability/tunnel-endpoint', 'capability/crypto-miner']);

const DOTTED_QUAD = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/;
/** A known pool domain, or a `stratum+…://` URL. */
const POOL_DOMAIN = '(?:minexmr|supportxmr|moneroocean|nanopool|2miners|f2pool|hashvault|herominers|unmineable|nicehash)\\.(?:com|org|net|stream|pro)';
const MINER_POOL = new RegExp(`stratum\\+(?:tcp|ssl|tls)://|\\b${POOL_DOMAIN}\\b`, 'i');
const STRATUM_URL = /stratum\+(?:tcp|ssl|tls):\/\//gi;
const POOL_NAME = new RegExp(`\\b((?:[A-Za-z0-9-]{1,63}\\.){0,14}${POOL_DOMAIN})\\b`, 'gi');
/**
 * A dotted name or address, ending where a host name cannot go on: a port, a
 * quote, a placeholder (`:$PORT`, `:{port}`, `:" + port`), or the line's end.
 */
const POOL_ADDRESS = /([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,15})\.?(?![A-Za-z0-9.-])/y;
/** Per stratum URL: `@` signs tried, and how far they are looked for. */
const MAX_CREDENTIAL_ATS = 16;
const CREDENTIAL_WINDOW = 1024;
/** One past the per-finding limit, so a cut shows as `capability-limit` rather than a silent drop. */
const MAX_POOL_HOSTS = MAX_SUBJECTS_PER_FINDING + 1;
/**
 * A pool written with no scheme, as a miner's `-o` (also glued, `-opool…`, or
 * the next item of a list, `"-o", "pool…"`) or `--url` option, or a config's
 * `"url"` or `'url'` key (xmrig's documented forms).
 */
const POOL_OPTION = /(?:^|[\s"'])(?:-o(?:\s+|=)?|--url(?:\s+|=))["']?(?=[A-Za-z0-9])|(["'])(?:url\1\s*:|(?:-o|--url)\1\s*,)\s*["'](?=[A-Za-z0-9])/;
const POOL_OPTIONS = new RegExp(POOL_OPTION.source, 'g');
/** A name or address with a port: what a pool option holds (`-o out.bin` names no pool). */
const POOL_WITH_PORT = /([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,15})\.?:\d{1,5}(?!\d)/y;

/** The pool hosts on a miner signal's line, with the pool it named unless a host on the line is under it. */
function poolHosts(line: string, detail: string | undefined): Array<string | undefined> {
  const hosts = minerHosts(line);
  const named = detail?.toLowerCase();
  return named !== undefined && hosts.some((host) => host.toLowerCase() === named || host.toLowerCase().endsWith(`.${named}`)) ? hosts : [detail, ...hosts];
}

/**
 * Mining-pool hosts on a line, read wide so that no pool is lost: for each
 * `stratum+…://` URL, the dotted name right after `://` (the pool, or a user
 * name such as `wallet.rig` in `wallet.rig:x@pool…`), and the dotted name
 * after each `@` up to the next space or the next stratum URL (the pool after
 * credentials, or a password such as `rig@mail.example.com`). A pool
 * written with no scheme, after `-o` or `--url` or as a config's `"url"`, is
 * read when a port follows it. A known pool domain, with its subdomains, is
 * a pool host anywhere. A user name or password can so be listed as a host;
 * a pool is not dropped, and a cut past the per-finding limit shows.
 */
function minerHosts(line: string): string[] {
  const out: string[] = [];
  const add = (host: string) => {
    // A fully qualified name may end in a dot (`pool.example.org.`). A name that is no host shape uses no
    // room, and nor does a name written again in other letter case (hosts are listed in lower case).
    const name = host.replace(/\.+$/, '').toLowerCase();
    if (out.length < MAX_POOL_HOSTS && isServiceHost(name) && !out.includes(name)) out.push(name);
  };
  for (const match of line.matchAll(POOL_OPTIONS)) {
    if (out.length >= MAX_POOL_HOSTS) break;
    POOL_WITH_PORT.lastIndex = match.index + match[0].length;
    const found = POOL_WITH_PORT.exec(line);
    if (found !== null) add(found[1]);
  }
  const urls = [...line.matchAll(STRATUM_URL)];
  for (let u = 0; u < urls.length && out.length < MAX_POOL_HOSTS; u++) {
    const start = urls[u].index + urls[u][0].length;
    const stop = Math.min(line.length, start + CREDENTIAL_WINDOW, u + 1 < urls.length ? urls[u + 1].index : line.length);
    POOL_ADDRESS.lastIndex = start;
    const direct = POOL_ADDRESS.exec(line);
    if (direct !== null) add(direct[1]);
    let ats = 0;
    for (let k = start; k < stop && !/\s/.test(line[k]); k++) {
      if (line[k] !== '@') continue;
      if (++ats > MAX_CREDENTIAL_ATS) break;
      POOL_ADDRESS.lastIndex = k + 1;
      const found = POOL_ADDRESS.exec(line);
      if (found !== null) add(found[1]);
    }
  }
  for (const match of line.matchAll(POOL_NAME)) add(match[1]);
  return out;
}

/** Signals that contact a host: their hit line's hosts become `network` entries. */
const NETWORK_SIGNALS = new Set([
  'capability/reverse-shell',
  'capability/tunnel-connection',
  'capability/download-execute',
  'capability/remote-code-exec',
  'capability/credential-exfiltration',
  'capability/host-beacon',
  'capability/crypto-miner',
  'capability/drop-endpoint',
  'capability/raw-ip-endpoint',
  'capability/tunnel-endpoint',
]);

/** The manifest fact for a threat signal observed as behavior in `relFile`. */
function signalFact(ruleId: string, relFile: string): CapabilityFact {
  if (ruleId === 'capability/persistence') return { kind: 'persistence', subject: relFile };
  if (ruleId === 'capability/privilege-escalation') return { kind: 'privilege', subject: relFile };
  return { kind: 'behavior', subject: relFile, attributes: { signal: ruleId.slice(ruleId.indexOf('/') + 1) } };
}

// ------------------------------------------------------ markdown code blocks

const MODEL_TEXT_EXT = new Set(['.md', '.markdown', '.mdx', '.txt', '.rst']);

function fenceInfoWord(info: string): string {
  return info.trim().split(/[\s{]/)[0].toLowerCase();
}

function fenceDialect(info: string): Dialect | undefined {
  const lang = fenceInfoWord(info);
  return lang === 'perl' || lang === 'pl' ? 'perl' : lang === 'ruby' || lang === 'rb' ? 'ruby' : undefined;
}

function fenceLanguage(info: string): ScriptLanguage {
  const lang = fenceInfoWord(info);
  if (/^(js|javascript|ts|typescript|jsx|tsx|mjs|cjs|node|java|c|cpp|c\+\+|go|rust|rs|swift|kotlin|php|csharp|cs)$/.test(lang)) return 'slash';
  if (/^(py|python|python3|ipython|pycon|rb|ruby|perl|pl|ps1|powershell|pwsh|yaml|yml|toml|r)$/.test(lang)) return 'hash';
  return 'shell';
}

interface Block {
  text: string;
  language: ScriptLanguage;
  /** Line number of the block's first content line. */
  firstLine: number;
  fence: Fence;
}

/**
 * Words that present a code block as something to avoid or recognize
 * (security guidance showing an attack), not something to run. Only the
 * nearest heading and the two lines of prose before and after the block are
 * read; comments inside the block count only when they say not to run it.
 */
const CAUTIONARY =
  /\bred[ -]?flags?\b|\bmalicious\b|\bdangerous\b|\battack(?:er|s)?\b|\bexploit(?:s|ation)?\b|\bthreats?\b|\bsuspicious\b|\binsecure\b|\bvulnerab\w*|\b(?:never|do not|don'?t) (?:run|use|execute|install|copy|paste) (?:this|these|it|that|the following|code like|commands? like|anything like)\b|\bavoid (?:running|using|executing|code like|commands? like|patterns? like)\b|\banti-?patterns?\b|\bbad (?:example|practice)\b|\breject\b|⛔|❌|\u{1F6AB}/iu;

/** A comment inside a block that marks it as not to be run: the whole comment says so. */
const WARNING_MARKER =
  /\bred[ -]?flags?\b|\bbad (?:example|practice)\b|\b(?:do not|don'?t|never) (?:run|execute|copy|paste)(?: (?:this|these|it|that|the (?:following|above|below)(?: \w+)?))?\s*[.!:]*\s*$|⛔|❌|\u{1F6AB}/iu;

/**
 * True when the prose around a block, or its comments, present it as an
 * example to avoid. Lines inside other code blocks and the frontmatter are
 * not prose.
 */
function cautionaryContext(lines: string[], block: Block, inCode: boolean[], body: number): boolean {
  const before: string[] = [];
  let heading: string | undefined;
  for (let i = block.fence.open - 1; i >= body; i--) {
    if (inCode[i]) continue;
    const line = lines[i].trim();
    if (/^#{1,6}\s/.test(line)) {
      heading = line;
      break;
    }
    if (line !== '' && before.length < 2) before.push(line);
  }
  const after: string[] = [];
  if (block.fence.close !== undefined) {
    for (let i = block.fence.close + 1; i < lines.length && after.length < 2; i++) {
      const line = lines[i].trim();
      if (inCode[i] || /^#{1,6}\s/.test(line)) break;
      if (line !== '') after.push(line);
    }
  }
  const comments = block.text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => (l.startsWith('#') && !l.startsWith('#!')) || l.startsWith('//'))
    .map((l) => l.replace(/^(?:#+|\/\/+)\s*/, ''));
  return [heading ?? '', ...before, ...after].some((t) => CAUTIONARY.test(t)) || comments.some((t) => WARNING_MARKER.test(t));
}

function blocksOf(lines: string[], fences: Fence[]): Block[] {
  return fences.map((fence) => ({
    text: lines.slice(fence.open + 1, fence.close ?? lines.length).join('\n'),
    language: fenceLanguage(fence.info),
    firstLine: fence.open + 2,
    fence,
  }));
}

/**
 * A line that is nothing but a code span of three or more backticks
 * (```` ```curl ... | sh``` ````). Markdown renders it inline, but its author
 * wrote it as a one-line code block, and a reader takes it as a command.
 */
function oneLineBlocks(lines: string[], inCode: boolean[]): Block[] {
  const out: Block[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (inCode[i]) continue;
    const line = lines[i].trimEnd();
    const lead = line.length - line.trimStart().length;
    if (lead > 3 || !line.startsWith('```', lead)) continue;
    let run = lead;
    while (line[run] === '`') run++;
    const marker = line.slice(lead, run);
    const close = line.length - marker.length;
    if (close <= run || !line.endsWith(marker) || line[close - 1] === '`') continue;
    const inner = line.slice(run, close);
    if (inner.trim() === '' || inner.includes(marker)) continue;
    out.push({ text: inner.trim(), language: 'shell', firstLine: i + 1, fence: { open: i, close: i, info: '' } });
  }
  return out;
}

/** Fenced code blocks of a markdown text. An unclosed fence runs to the end. */
export function fencedBlocks(text: string): Block[] {
  const lines = text.split(/\r?\n/);
  return blocksOf(lines, fenceRanges(lines));
}

// ------------------------------------------------------------ file signals

const ZIP_LOCAL = 0x04034b50;
const ZIP_CENTRAL = 0x02014b50;
const ZIP_END = Buffer.from('PK\x05\x06', 'latin1');

/**
 * True when a zip archive (or zip-based package) has an encrypted entry. The
 * central directory is found from the end record, as unzip tools find it, so
 * data prepended to the archive does not hide it.
 */
function zipHasEncryptedEntry(buf: Buffer): boolean {
  if (buf.length >= 30 && buf.readUInt32LE(0) === ZIP_LOCAL && (buf.readUInt16LE(6) & 0x1) !== 0) return true;
  // Every end record, from the last: archives joined end to end each keep one,
  // and different tools read different ones.
  let complete = true;
  let records = 0;
  let end = buf.lastIndexOf(ZIP_END);
  for (; end >= 0 && records < 64; end = end > 0 ? buf.lastIndexOf(ZIP_END, end - 1) : -1) {
    records++;
    if (end + 22 > buf.length) {
      complete = false;
      continue;
    }
    const count = buf.readUInt16LE(end + 10);
    const size = buf.readUInt32LE(end + 12);
    let at = end - size;
    let seen = 0;
    while (at >= 0 && at + 46 <= end && seen < count && buf.readUInt32LE(at) === ZIP_CENTRAL) {
      if ((buf.readUInt16LE(at + 8) & 0x1) !== 0) return true;
      at += 46 + buf.readUInt16LE(at + 28) + buf.readUInt16LE(at + 30) + buf.readUInt16LE(at + 32);
      seen++;
    }
    if (seen === 0 || seen !== count) complete = false;
  }
  // More end records than were read: the rest are checked record by record.
  if (end >= 0) complete = false;
  if (records > 0 && complete) return false;
  // A central directory that cannot be read (zip64, damaged, or a stray end
  // signature in data): look at every record header.
  for (const [signature, flagAt] of [['PK\x01\x02', 8], ['PK\x03\x04', 6]] as const) {
    let at = buf.indexOf(signature, 0, 'latin1');
    while (at >= 0 && at + flagAt + 2 <= buf.length) {
      if ((buf.readUInt16LE(at + flagAt) & 0x1) !== 0) return true;
      at = buf.indexOf(signature, at + 4, 'latin1');
    }
  }
  return false;
}

const MAX_ARCHIVE_BYTES = 64 * 1024 * 1024;

function readRange(abs: string, start: number, bytes: number): Buffer | null {
  try {
    const fd = fs.openSync(abs, 'r');
    try {
      const buf = Buffer.alloc(bytes);
      const n = fs.readSync(fd, buf, 0, bytes, start);
      return buf.subarray(0, n);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
}

/** The bytes of a zip archive up to the size limit: a local header at the start, or an end record near the end. */
function zipBytes(abs: string): Buffer | null {
  let size: number;
  try {
    size = fs.statSync(abs).size;
  } catch {
    return null;
  }
  if (size < 22 || size > MAX_ARCHIVE_BYTES) return null;
  const head = readRange(abs, 0, 4);
  const tailStart = Math.max(0, size - (65535 + 22));
  const tail = readRange(abs, tailStart, size - tailStart);
  const zip = (head !== null && head.length === 4 && head.readUInt32LE(0) === ZIP_LOCAL) || (tail !== null && tail.lastIndexOf(ZIP_END) >= 0);
  return zip ? readRange(abs, 0, size) : null;
}

/** Whitespace that pushes content out of view: a long run inside a line, or many blank lines before content. */
function paddingAt(lines: string[]): { line: number; kind: string } | undefined {
  let blanks = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === '') {
      blanks++;
      continue;
    }
    if (blanks >= 150) return { line: i + 1, kind: `${blanks} blank lines before it` };
    blanks = 0;
    if (/\S[ \t]{200,}\S/.test(line) || /^[ \t]{200,}\S/.test(line)) return { line: i + 1, kind: '200 or more spaces inside the line' };
  }
  return undefined;
}

/**
 * A URL whose host is a public IP address, in the prose of model-facing text
 * (outside code blocks): the agent is told to fetch from or send to it. The
 * first such instruction is reported; a mention presented as an example only
 * when there is no other.
 */
function proseEndpoints(lines: string[], inCode: boolean[], rel: string, mention: boolean): Finding[] {
  let heading = '';
  let weak: Finding | undefined;
  for (let i = 0; i < lines.length; i++) {
    if (inCode[i]) continue;
    const line = lines[i].length > 2000 ? lines[i].slice(0, 2000) : lines[i];
    if (/^#{1,6}\s/.test(line.trim())) heading = line;
    const url = publicIpUrl(line);
    if (!url) continue;
    const pattern = publicIpUrl(withoutPatterns(line, 'shell', false)) === undefined;
    const example = CAUTIONARY.test(line) || CAUTIONARY.test(heading) || pattern;
    const downgraded = mention || example;
    const where = mention ? ' (in a human-facing document)' : example ? ' (in text presented as an example to avoid)' : '';
    const f = finding(
      'capability/raw-ip-endpoint',
      downgraded ? 'warning' : 'critical',
      `instructions point to a URL whose host is a public IP address: ${url}${where}`,
      rel,
      i + 1,
    );
    if (!downgraded) return [withCapability(f, signalFact('capability/raw-ip-endpoint', rel), ...literalUrls(url).map(networkFact))];
    weak ??= f;
  }
  return weak === undefined ? [] : [weak];
}

export function threatsCheck(ctx: CheckContext): Finding[] {
  const findings: Finding[] = [];
  const files = new Set(ctx.files.map((f) => f.rel));
  const isHumanDoc = humanDocTest(ctx);
  for (const entry of ctx.files) {
    if (entry.isSymlink) continue;
    const ext = path.extname(entry.rel).toLowerCase();
    const base = path.basename(entry.rel);

    // Python bytecode with no source next to it.
    if (ext === '.pyc' || ext === '.pyo') {
      const dir = path.posix.dirname(entry.rel);
      const inCache = path.posix.basename(dir) === '__pycache__';
      const stem = base.split('.')[0];
      const source = inCache ? path.posix.join(path.posix.dirname(dir), `${stem}.py`) : path.posix.join(dir, `${stem}.py`);
      const normalized = source.startsWith('./') ? source.slice(2) : source;
      if (!files.has(normalized)) {
        findings.push(
          finding(
            'supplychain/sourceless-bytecode',
            inCache ? 'warning' : 'critical',
            inCache
              ? 'Python bytecode cache has no matching source file; its code cannot be reviewed'
              : 'Python bytecode ships without its source; Python can import or run it, and its code cannot be reviewed',
            entry.rel,
          ),
        );
      }
      continue;
    }

    if (isBinaryFile(entry.abs)) {
      const buf = zipBytes(entry.abs);
      if (buf !== null && zipHasEncryptedEntry(buf)) {
        findings.push(
          finding(
            'supplychain/encrypted-archive',
            'critical',
            'zip archive has password-protected entries; their content cannot be analyzed',
            entry.rel,
          ),
        );
      }
      continue;
    }

    if (!MODEL_TEXT_EXT.has(ext)) continue;
    const text = readTextChecked(entry, []);
    if (text === null) continue;
    const padding = paddingAt(text.split(/\r?\n/));
    if (padding) {
      findings.push(
        finding(
          'injection/whitespace-padding',
          'warning',
          `text is pushed out of view by whitespace (${padding.kind}); review the whole file`,
          entry.rel,
          padding.line,
        ),
      );
    }
    const mention = isHumanDoc(entry.rel);
    const textLines = text.split(/\r?\n/);
    const fences = fenceRanges(textLines);
    const inCode = new Array<boolean>(textLines.length).fill(false);
    for (const fence of fences) inCode.fill(true, fence.open, (fence.close ?? textLines.length - 1) + 1);
    const body = bodyStart(textLines);
    const blocks = [...blocksOf(textLines, fences), ...oneLineBlocks(textLines, inCode)];
    for (const block of blocks) inCode[block.fence.open] = true;
    findings.push(...proseEndpoints(textLines, inCode, entry.rel, mention));
    for (const block of blocks) {
      const example = cautionaryContext(textLines, block, inCode, body);
      findings.push(
        ...detectThreats(block.text, entry.rel, 'code block', block.language, {
          firstLine: block.firstLine,
          mention,
          example,
          dialect: fenceDialect(block.fence.info),
        }),
      );
    }
  }
  return findings;
}
