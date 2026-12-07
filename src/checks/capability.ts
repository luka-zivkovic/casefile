/**
 * Capability audit: declared skill tool access and bundled scripts scanned
 * for network calls, pipe-to-shell, secret env reads, out-of-tree writes,
 * destructive deletes, and eval/exec of downloaded content. The same line
 * rules run over every command the surfaces check extracts from manifests.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { lineNetworkFacts, MAX_SUBJECTS_PER_FINDING, toolNames, withCapability, type CapabilityFact } from '../capabilities.js';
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
/**
 * Ruby and Perl `system "…"`, `exec "…"`, or Ruby `spawn "…"` without
 * parentheses (`Kernel.system`, `CORE::system`, a block, a condition, a
 * method argument, a string that is evaluated). Read only in Ruby and Perl.
 * On a download's own line any such call counts; on the lines around it only
 * one written as code (see `rubyPerlCodeCall`), so prose in a string or a
 * comment, such as `"operating system '%s'"`, is no call.
 */
const RUBY_PERL_CALL = /\b(?:system|exec|spawn)\s+\\?["'`]/g;
const RUBY_PERL_WORD = /\b(?:system|exec|spawn)\s+\\?["'`]/;
/**
 * Interpolation that can run code inside a string, a heredoc's included.
 * Ruby: `#{…}`. Perl: `@{…}` or `${…}` around more than a plain name
 * (`@{[ `…` ]}`, `${ \ … }`, `@{ Foo->list(…) }`; not `${HOME}`, nor
 * shell's `${VAR:-x}`, `${VAR?}`, or `${#a}`), `$#{…}`, and a subscript
 * that holds more than a name, a number, or a variable (`$x[ `…` ]`,
 * `$h{ … }`, `$main::h{ … }`; not `$ENV{HOME}`, `$ARGV[0]`, or
 * `$self->{bin}`). A `#` line that holds one may be a heredoc line that
 * runs it (`# built by #{`curl …`}`), so it is read, not skipped as a
 * comment.
 */
const INTERPOLATION: Record<Dialect, RegExp> = {
  ruby: /#\{/,
  perl: /[@$]\{(?!\s*[#!]|\s*\^?\w+(?:\s*\}|:?[-=+?](?!>)|[#%/,^]))|\$#\{|[$@](?:\w|::)+(?:->)?(?:\[(?!\s*['"]?-?[$\w]*['"]?\s*\])|\{(?!\s*['"]?-?[$\w]*['"]?\s*\}))/,
};
/** Where interpolation opens inside a string: Ruby `#{`, Perl `@{` or `${`. */
function opensInterpolation(line: string, k: number, dialect: Dialect): boolean {
  if (line[k + 1] !== '{') return false;
  return dialect === 'ruby' ? line[k] === '#' : line[k] === '@' || line[k] === '$';
}
/**
 * Which characters of a line are code: outside every quoted string, or
 * inside interpolation that is still open in one (`"#{system(<<~SH)}"`).
 */
function codeMask(line: string, around: Int32Array, dialect: Dialect): Uint8Array {
  const code = new Uint8Array(line.length);
  let depth = 0;
  for (let k = 0; k < line.length; k++) {
    if (depth > 0) {
      code[k] = 1;
      if (line[k] === '{') depth++;
      else if (line[k] === '}') depth--;
    } else if (around[k] === -1) {
      code[k] = 1;
    } else if (opensInterpolation(line, k, dialect)) {
      depth = 1;
      k++;
    }
  }
  return code;
}
/** `eval`, `instance_eval`, `class_eval`, `module_eval`. */
const EVAL_WORD = /\b(?:\w+_)?eval\b/g;
/**
 * What follows an eval word that evaluates code, which may run anything, the
 * download's command included. Group 1 is a `q`, `qq`, or `%` literal and
 * group 2 a quoted string, both read further in `rubyPerlCodeCall`.
 * Everything else counts but a block (`instance_eval do`,
 * `instance_eval(&block)`, Perl `eval {`), shell's `eval $(…)`, and prose: a
 * word followed by another word (`eval the printed exports`) or ending a
 * sentence (`eval them.`).
 */
const EVAL_ARGUMENT =
  /\s*(?:\((?!\s*&)|<<|`|%x)|\s*(%[qQ]?[^\w\s]|qq?\s*[^\w\s])|\s*\\?(["'])|\s+(?!(?:do|then|end|begin|if|unless|and|or|not|while|until|rescue)\b)(?![A-Za-z_]\w{0,63}(?:[ \t]+(?!(?:if|unless|rescue|and|or|while|until)\b)[A-Za-z]|\.(?:\s|$)))(?:[@A-Za-z_]|\$(?![(\s]))/y;
/**
 * Code in or after an evaluated string: interpolation, a variable,
 * backticks, or a call. A string with none (`eval "use JSON::PP; 1"`) runs
 * only itself, and shell text (`eval "$(pyenv init -)"`) is none.
 */
const CODE_IN_STRING = /#\{|[$@][{\w]|`|\b(?:system|exec|spawn|popen\w*|qx|eval)\b/g;
/** What may follow a constant evaluated string when nothing is joined to it: an end, a condition, or a redirection. */
const STRING_ALONE = /\s*(?:$|[);}\],#?]|(?:or|and|if|unless|then)\b|&&|\|\||\/\/|\d*>)/y;
/**
 * A call on a line around the download: outside every quoted string, on a
 * line that is not a whole-line comment (one that holds interpolation runs
 * it, so it is read). A `#` later on the line may open a comment or sit in a
 * regular expression (`/ #/`), so it hides nothing. A call is `system "…"`,
 * `exec "…"`, `spawn "…"`, or an eval of code: anything but a block, prose,
 * or a constant string with nothing joined to it.
 */
function rubyPerlCodeCall(line: string, dialect: Dialect): boolean {
  const evaluates = line.includes('eval');
  if (!evaluates && !RUBY_PERL_WORD.test(line)) return false;
  if (line.trimStart().startsWith('#') && !INTERPOLATION[dialect].test(line)) return false;
  const { around, endOf } = quotedStrings(line);
  for (const match of line.matchAll(RUBY_PERL_CALL)) if (around[match.index] === -1) return true;
  if (!evaluates) return false;
  // Where code last appears on the line, so that each evaluated string costs one comparison.
  let lastCode = -1;
  for (const match of line.matchAll(CODE_IN_STRING)) lastCode = match.index;
  for (const match of line.matchAll(EVAL_WORD)) {
    if (around[match.index] !== -1) continue;
    EVAL_ARGUMENT.lastIndex = match.index + match[0].length;
    const argument = EVAL_ARGUMENT.exec(line);
    if (argument === null) continue;
    // A `q`, `qq`, or `%` literal counts with code in or after it.
    if (argument[1] !== undefined) {
      if (lastCode >= argument.index + argument[0].length - argument[1].length) return true;
      continue;
    }
    if (argument[2] === undefined) return true;
    const quote = argument.index + argument[0].length - 1;
    const end = endOf.get(quote);
    // An unclosed string, code in or after it, or more joined to it (`"sys" + "tem cmd"`) counts.
    if (end === undefined || lastCode >= quote) return true;
    STRING_ALONE.lastIndex = end;
    if (!STRING_ALONE.test(line)) return true;
  }
  return false;
}

/**
 * Lines of Ruby or Perl heredoc bodies that a call runs as shell. The heredoc
 * is opened after a call word on its line (`system <<~SH`,
 * `system("sh", "-c", <<SH)`, `Kernel.send(:system, <<~SH)`, `%x(#{<<~SH})`,
 * `IO.popen("sh", "w") { |io| io.puts <<~SH }`), with backticks, or inside
 * backticks (`` `#{<<~SH}` ``). Read only where that adds a finding: every line is
 * searched for openers, also inside other heredocs and text and inside
 * interpolation; a body starts both right after its line and after an
 * earlier heredoc's terminator on that line, so a misread opener hides none;
 * a terminator must stand as Ruby and Perl require (alone on its line,
 * indented only after `<<~` or `<<-`; an empty name ends at an empty line),
 * and a run heredoc with no terminator after it runs to the end of the file.
 */
const HEREDOC_OPEN_RUBY = /<<([~-]?)(?:"([^"\n]{0,64})"|'([^'\n]{0,64})'|`([^`\n]{0,64})`|\\?([\p{L}_][\p{L}\p{N}_]{0,63}))/gu;
/** Perl also allows a space before a quoted name (`<< "EOF"`). */
const HEREDOC_OPEN_PERL = /<<([~-]?)(?:\s*"([^"\n]{0,64})"|\s*'([^'\n]{0,64})'|\s*`([^`\n]{0,64})`|\\?([\p{L}_][\p{L}\p{N}_]{0,63}))/gu;
/**
 * A call word: `system`, `exec`, `spawn`, `popen` (`popen3` included),
 * `capture2`, `capture3`, `qx`, `%x`. A symbol counts only where it names
 * the call (`send(:system, …)`, `method(:exec)`, `send(*[:system, …])`),
 * so `role: :system` and `receive(:system)` do not; a key or keyword argument (`system:`,
 * `system =>`, Perl `{system}`) and an assignment (`system =`) never do.
 */
const CALL_WORD =
  /(?=\b(?:system|exec|spawn|popen\w*|capture[23]e?|qx)\b(?!\s*(?::(?!:)|=(?![=~])|\})))(?:(?<!(?<!:):)|(?<=\b(?:public_send|__send__|send|public_method|method)\s*(?:\(\s*)?(?:\*\s*\[\s*)?:))\w|%x(?=[^\w\s])/g;
interface HeredocOpener {
  index: number;
  indented: boolean;
  name: string;
  backticks: boolean;
}
function rubyPerlRunHeredocs(lines: readonly string[], dialect: Dialect): Uint8Array {
  const pattern = dialect === 'perl' ? HEREDOC_OPEN_PERL : HEREDOC_OPEN_RUBY;
  // Every opener, and the names they need, so that only those lines are indexed as terminators.
  const openers = new Map<number, HeredocOpener[]>();
  const names = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].includes('<<')) continue;
    const found: HeredocOpener[] = [];
    for (const match of lines[i].matchAll(pattern)) {
      const name = match[2] ?? match[3] ?? match[4] ?? match[5];
      found.push({ index: match.index, indented: match[1] !== '', name, backticks: match[4] !== undefined });
      names.add(name);
    }
    if (found.length > 0) openers.set(i, found);
  }
  if (openers.size === 0) return new Uint8Array(lines.length);
  // Where each name stands alone on a line: at its start (`exact`), or after indentation (`indented`, which `<<~` and `<<-` allow).
  const exact = new Map<string, number[]>();
  const indented = new Map<string, number[]>();
  const record = (map: Map<string, number[]>, name: string, i: number): void => {
    const at = map.get(name);
    if (at === undefined) map.set(name, [i]);
    else at.push(i);
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (names.has(line)) record(exact, line, i);
    const name = line.replace(/^[ \t]+/, '');
    if (names.has(name)) record(indented, name, i);
  }
  const terminatorAfter = (opener: HeredocOpener, i: number): number => {
    const at = (opener.indented ? indented : exact).get(opener.name);
    if (at === undefined) return -1;
    let lo = 0;
    let hi = at.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (at[mid] <= i) lo = mid + 1;
      else hi = mid;
    }
    return lo < at.length ? at[lo] : -1;
  };
  // Run ranges as differences, so that overlapping ranges cost one pass.
  const delta = new Int32Array(lines.length + 1);
  const markRun = (start: number, end: number): void => {
    delta[start + 1]++;
    // No terminator: the body runs to the end of the file (fail wide).
    if (end !== -1) delta[end]--;
  };
  for (const [i, found] of openers) {
    const line = lines[i];
    const { around } = quotedStrings(line);
    const code = codeMask(line, around, dialect);
    // The first call written as code tells whether one stands before an opener.
    let firstCall = -1;
    for (const match of line.matchAll(CALL_WORD)) {
      if (code[match.index] === 1) {
        firstCall = match.index;
        break;
      }
    }
    let from = i;
    for (const opener of found) {
      const quote = around[opener.index];
      // `<<` inside a string opens nothing (`puts "use <<EOF"`), unless it is in interpolation (`"#{<<~SH}"`).
      if (code[opener.index] !== 1) continue;
      const runs = opener.backticks || (firstCall !== -1 && firstCall < opener.index) || (quote !== -1 && line[quote] === '`');
      const end = terminatorAfter(opener, from);
      if (runs) {
        markRun(from, end);
        // Where an earlier opener on the line was misread, the body starts right after the line.
        if (from !== i) markRun(i, terminatorAfter(opener, i));
      }
      // A later heredoc on the line starts after this one's terminator; with none, this opener is no heredoc.
      if (end !== -1) from = end;
    }
  }
  const run = new Uint8Array(lines.length);
  let depth = 0;
  for (let i = 0; i < lines.length; i++) {
    depth += delta[i];
    if (depth > 0) run[i] = 1;
  }
  return run;
}

/** Ruby and Perl backticks run their contents as a shell command. */
const BACKTICK_COMMAND = /`[^`]*\b(?:curl|wget)\b[^`]*`/;
/** Lines before and after a match where the call that runs it may sit (a command built on one line, run on the next). */
const EXEC_WINDOW_BEFORE = 2;
const EXEC_WINDOW_AFTER = 3;

const SHELL_DOWNLOAD_RULES = new Set(['capability/pipe-to-shell', 'capability/eval-download']);
/** The network-call rule's pattern, to find every call on a line. */
const NETWORK_CALL = new RegExp(LINE_RULES.find((rule) => rule.ruleId === 'capability/network-call')!.pattern!.source, 'g');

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
  return [...names].slice(0, MAX_SUBJECTS_PER_FINDING + 1);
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

/** The quoted strings of a line: for each position, the start of the string around it (-1 outside one). */
interface QuotedStrings {
  around: Int32Array;
  /** For each string's opening quote, the index after its closing quote. */
  endOf: Map<number, number>;
}

const QUOTES = ['"', "'", '`'];

/**
 * Read a line's quoted strings in one pass, left to right: a `"`, `'`, or
 * backtick opens a string only outside another, a backslash escapes the next
 * character (inside a string and out), and an apostrophe inside a backtick
 * string does not move where the strings are. A quote that never closes
 * (`/'/`, `don't` in a comment, Ruby's `?'`) opens no string: from it on, that
 * quote is read as a plain character, so at most three passes are made.
 */
function quotedStrings(line: string): QuotedStrings {
  const around = new Int32Array(line.length).fill(-1);
  const endOf = new Map<number, number>();
  const stray = new Set<string>();
  let from = 0;
  for (;;) {
    let open = -1;
    for (let k = from; k < line.length; k++) {
      const ch = line[k];
      if (open === -1) {
        if (ch === '\\') k++;
        else if (QUOTES.includes(ch) && !stray.has(ch)) {
          open = k;
          around[k] = k;
        }
        continue;
      }
      around[k] = open;
      if (ch === '\\') {
        if (k + 1 < line.length) around[k + 1] = open;
        k++;
      } else if (ch === line[open]) {
        endOf.set(open, k + 1);
        open = -1;
      }
    }
    if (open === -1) break;
    // No closing quote: read this quote as a character and go on from it.
    stray.add(line[open]);
    around.fill(-1, open);
    from = open + 1;
  }
  return { around, endOf };
}

/** Where a download that reads as text sits on its line: its quoted strings, and where network calls start. */
interface TextLine {
  strings: QuotedStrings;
  /** Sorted starts of every network-call match, `curl` and `wget` included. */
  calls: number[];
}

function textLine(line: string): TextLine {
  const calls: number[] = [];
  for (const match of line.matchAll(NETWORK_CALL)) calls.push(match.index);
  return { strings: quotedStrings(line), calls };
}

/**
 * The download's own word in a match: its last `curl` or `wget`, or the
 * match start (`eval(fetch(…))`). Case matters, as in the line rules: a
 * `Curl` identifier is not a download.
 */
const DOWNLOAD_WORD = /\b(?:curl|wget)\b/g;
function downloadAnchor(line: string, start: number, end: number): number {
  let anchor = start;
  DOWNLOAD_WORD.lastIndex = start;
  for (let m = DOWNLOAD_WORD.exec(line); m !== null && m.index < end; m = DOWNLOAD_WORD.exec(line)) anchor = m.index;
  return anchor;
}

/** The first other network call at or after `from` and before `to`, or `to` (a binary search: `calls` is sorted). */
function nextCall(calls: readonly number[], from: number, to: number): number {
  let low = 0;
  let high = calls.length;
  while (low < high) {
    const mid = (low + high) >> 1;
    if (calls[mid] < from) low = mid + 1;
    else high = mid;
  }
  return low < calls.length && calls[low] < to ? calls[low] : to;
}

/** Every span on the line where `rule` matches, for a line whose downloads read as text. */
function downloadSpans(rule: LineRule, line: string, text: TextLine): Array<[number, number]> {
  if (rule.pattern === undefined) return [[0, line.length]];
  const flags = rule.pattern.flags.includes('g') ? rule.pattern.flags : `${rule.pattern.flags}g`;
  return [...line.matchAll(new RegExp(rule.pattern.source, flags))].map((match) => textSpan(line, text, match.index, match.index + match[0].length));
}

/**
 * The text a download that reads as text occupies. It starts at the
 * download's own word (`curl` in `source x; eval "$(curl …)"`), not at an
 * earlier `eval`, `source`, or `exec`, and runs over the match and the
 * arguments after it, up to a `;`, `|`, `&`, `)`, a quote, or 200 characters
 * (`curl URL | sh -s -- --mirror URL2`, `bash <(curl -s URL)`). The quoted
 * string around that word is the span instead when that string holds no other
 * network call. Either way it never reaches another network call (another
 * `curl` or `wget` included), so a quote read wrongly can add a host from
 * text, but cannot hide a call.
 */
function textSpan(line: string, text: TextLine, start: number, end: number): [number, number] {
  const anchor = downloadAnchor(line, start, end);
  const open = text.strings.around[anchor];
  // A download inside a string ends with that string, however far its match runs (`"… curl URL", x || node`).
  const close = open === -1 ? line.length : text.strings.endOf.get(open) ?? line.length;
  if (open !== -1 && nextCall(text.calls, open, anchor) === anchor && nextCall(text.calls, anchor + 1, close) === close) return [open, close];
  const last = Math.min(end, close);
  let stop = nextCall(text.calls, anchor + 1, last);
  if (stop === last && last === end) {
    const limit = nextCall(text.calls, end, Math.min(close, end + 200));
    while (stop < limit && !/[;|&)"'`]/.test(line[stop])) stop++;
  }
  return [anchor, stop];
}

/** The line with each span replaced by spaces, so what is left keeps its positions. Linear in the line and the spans. */
function blankSpans(line: string, spans: ReadonlyArray<[number, number]>): string {
  const depth = new Int32Array(line.length + 1);
  for (const [start, end] of spans) {
    depth[start]++;
    depth[end]--;
  }
  let out = '';
  let covered = 0;
  for (let k = 0; k < line.length; k++) {
    covered += depth[k];
    out += covered > 0 ? ' ' : line[k];
  }
  return out;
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
  // The finding each rule reported in this text, one per rule, or null when that match read
  // as text: later lines that match the same rule add their facts to it, and a later match
  // that is not text still gets a finding of its own.
  const reported = new Map<string, Finding | null>();
  const { lines, truncatedLines } = splitLinesCapped(text);
  if (truncatedLines.length > 0) findings.push(truncationFinding(relFile, truncatedLines));
  const dialect = language === 'shell' ? undefined : scriptDialect(relFile, text);
  const runHeredoc = dialect === undefined ? undefined : rubyPerlRunHeredocs(lines, dialect);
  // Whether each line holds a Ruby or Perl call written as code, read once per line.
  const rubyCalls = new Map<number, boolean>();
  const rubyCodeCallAt = (k: number): boolean => {
    let found = rubyCalls.get(k);
    if (found === undefined) rubyCalls.set(k, (found = dialect !== undefined && rubyPerlCodeCall(lines[k], dialect)));
    return found;
  };
  for (let i = 0; i < lines.length; i++) {
    const current = lines[i];
    // In Ruby and Perl a `#` line that holds interpolation may be a heredoc line that runs it.
    if (isCommentLine(current.trim(), language) && !(dialect !== undefined && INTERPOLATION[dialect].test(current))) continue;
    // A pipe-to-shell / eval-download match on THIS line subsumes the generic
    // network-call rule for THIS line only (other lines still report freely).
    let networkSubsumedHere = false;
    // Downloads on this line that read as text: their spans add no host to the line's plain network call.
    let textHere = false;
    const textSpans: Array<[number, number]> = [];
    let text: TextLine | undefined;
    for (const rule of LINE_RULES) {
      if (rule.ruleId === 'capability/network-call' && networkSubsumedHere) continue;
      // On a line whose download reads as text, the plain network call is looked for outside that text.
      const subject = rule.ruleId === 'capability/network-call' && textHere ? blankSpans(current, textSpans) : current;
      if (!(rule.matcher ? rule.matcher(subject) : rule.pattern!.test(subject))) continue;
      const textOnly =
        language !== 'shell' &&
        SHELL_DOWNLOAD_RULES.has(rule.ruleId) &&
        !(runHeredoc !== undefined && (BACKTICK_COMMAND.test(current) || RUBY_PERL_WORD.test(current) || runHeredoc[i] === 1)) &&
        !lines
          .slice(Math.max(0, i - EXEC_WINDOW_BEFORE), i + EXEC_WINDOW_AFTER + 1)
          .some((l, j) => EXEC_SINK.test(l) || rubyCodeCallAt(Math.max(0, i - EXEC_WINDOW_BEFORE) + j));
      if (textOnly) {
        textHere = true;
        text ??= textLine(current);
        textSpans.push(...downloadSpans(rule, current, text));
      }
      const earlier = reported.get(rule.ruleId);
      if (earlier === undefined || (earlier === null && !textOnly)) {
        // Only the line that reports the download hides the plain network-call finding; a download
        // that reads as text hides only the call in its own text (looked for outside it above).
        if (SHELL_DOWNLOAD_RULES.has(rule.ruleId) && !textOnly) networkSubsumedHere = true;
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
      // A download that reads as text adds no facts here. The line's plain network call adds the
      // hosts outside that text, if a call is still there; other matches (a secret read) still add theirs.
      if (!target || textOnly) continue;
      withCapability(target, ...lineFacts(rule.ruleId, subject, relFile));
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
export interface DeclaredTools {
  /** Whether the key is declared at all. */
  present: boolean;
  /** The grant text to read, when the declaration names tools. */
  tools?: string;
  /** The line of a declaration in YAML Casefile does not read, or with items that are not tool names. */
  unreadable?: number;
}

function sameToolNames(a: string, b: string): boolean {
  return toolNames(a).join('\n') === toolNames(b).join('\n');
}

/**
 * The tool grant under `key`, read both with the tolerant parser
 * (`frontmatter`, or `undefined` when it could not read the frontmatter) and
 * with the YAML subset reader. Where the two disagree on the tool names, the
 * YAML reading wins (`tools: Read,` continued by `  Bash` on the next line is
 * one plain scalar); where they agree, the tolerant text is kept so messages
 * stay as they were. A form the subset reader does not follow, or a list
 * with items that are not strings, is reported as unreadable; for such a
 * list the tolerant reading is kept, since it keeps every item's text. A
 * null or empty grant reads as absent.
 */
export function declaredTools(text: string, frontmatter: Record<string, string> | undefined, key: string): DeclaredTools {
  const tolerant = frontmatter !== undefined && Object.prototype.hasOwnProperty.call(frontmatter, key) ? frontmatter[key] : undefined;
  const declared = frontmatterValue(text, key);
  if (declared === undefined) return tolerant === undefined ? { present: false } : { present: true, tools: tolerant || undefined };
  if ('unreadable' in declared) return { present: true, tools: tolerant || undefined, unreadable: declared.line };
  const value = declared.value;
  // ASSUMPTION: a null or empty grant (`tools:`, `tools: ~`, `tools: null`, `tools: ""`) reads as one that
  // is not there, as an omitted field does (an agent then inherits every tool), not as a tool named `null`.
  if (value === null || declared.isNull || (typeof value === 'string' && value.trim() === '')) return { present: false };
  let yaml: string | undefined;
  let odd = false;
  if (typeof value === 'string') yaml = value;
  else if (typeof value === 'number' || typeof value === 'boolean') yaml = String(value);
  else if (Array.isArray(value)) {
    odd = value.some((item) => typeof item !== 'string');
    // An empty list grants no tool, as the tolerant parser's `[]` does.
    yaml = value.length === 0 ? '[]' : value.flatMap(itemNames).join(', ');
  } else if (value !== null) odd = true;
  // A list with items that are not strings is reported; its tolerant reading, which keeps those
  // items' text (`- [Bash]`), is kept when there is one, so no tool drops out of the grant.
  // An empty tolerant reading (the value sits on the lines below the key) defers to the YAML reading.
  const keepTolerant = yaml === undefined || (tolerant !== undefined && tolerant.trim() !== '' && (odd || sameToolNames(tolerant, yaml)));
  const tools = keepTolerant ? tolerant : yaml;
  const out: DeclaredTools = { present: true };
  if (tools !== undefined && tools.trim() !== '') out.tools = tools;
  if (odd) out.unreadable = declared.line;
  return out;
}

/** The names in a grant list item: a name, or the names in a nested list (`- [Bash]`); a mapping or number holds none. */
function itemNames(item: unknown): string[] {
  if (typeof item === 'string') return [item];
  if (Array.isArray(item)) return item.flatMap(itemNames);
  return [];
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
    let fm: Record<string, string> | undefined;
    try {
      ({ frontmatter: fm } = parseFrontmatter(text));
    } catch {
      // The tolerant parser splits lines on LF only; the subset reader still reads the grant.
      fm = undefined;
    }
    const declared = declaredTools(text, fm, 'allowed-tools');
    if (declared.unreadable !== undefined) findings.push(unreadableToolsFinding('skill', 'allowed-tools', relSkill, declared.unreadable));
    const tools = declared.tools;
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
