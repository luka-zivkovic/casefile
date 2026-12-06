/**
 * A small reader for the YAML that frontmatter hook and server declarations
 * use: block mappings and sequences by indentation, plain and quoted
 * scalars, block scalars (`|`, `>`), and flow sequences and mappings on one
 * line. Anchors, aliases, tags, complex keys, multi-line plain or quoted
 * scalars, and tab indentation are not read: `parseYamlSubset` returns
 * `undefined` for them, and the caller reports a coverage gap instead of
 * guessing. Scalars stay strings; nothing is evaluated.
 */

class Unsupported extends Error {}

interface Line {
  indent: number;
  /** The line without indentation or a trailing comment. */
  text: string;
  raw: string;
  /** Blank or comment-only. */
  skip: boolean;
}

/** Cut a trailing comment: a `#` at the start or after whitespace, outside quotes. Linear. */
function stripComment(raw: string): string {
  let quote: string | null = null;
  /** The last character before `i` that is not whitespace. */
  let last = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote !== null) {
      if (quote === '"' && ch === '\\') i++;
      // In single quotes, `''` is an escaped quote, not the end of the scalar.
      else if (quote === "'" && ch === "'" && raw[i + 1] === "'") i++;
      else if (ch === quote) {
        quote = null;
        last = ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      // A quote opens a scalar only at its start; inside a plain scalar it is a character.
      if (last === '' || ':-[{,'.includes(last)) quote = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i);
    }
    if (!/\s/.test(ch)) last = ch;
  }
  return raw;
}

/** YAML line breaks: CR LF, LF, or a lone CR. */
const LINE_BREAK = /\r\n|\r|\n/;

/** Index of the quote that closes a quoted scalar opened at `from`, or -1. Linear. */
function quoteEnd(text: string, from: number): number {
  const quote = text[from];
  for (let i = from + 1; i < text.length; i++) {
    if (quote === '"' && text[i] === '\\') i++;
    else if (text[i] === quote) {
      if (quote === "'" && text[i + 1] === "'") i++;
      else return i;
    }
  }
  return -1;
}

/**
 * A mapping key and its value text: a quoted key, or a plain key up to the
 * first `:`, which must be followed by whitespace or end the line. Linear.
 */
function keyOf(text: string): [string, string] | undefined {
  let colon: number;
  let key: string;
  const first = text[0];
  if (first === '"' || first === "'") {
    const close = quoteEnd(text, 0);
    if (close < 0) return undefined;
    colon = close + 1;
    while (colon < text.length && /\s/.test(text[colon])) colon++;
    if (text[colon] !== ':') return undefined;
    key = unquote(text.slice(0, close + 1));
  } else {
    if (first === undefined || /[\s#[\]{},&*!|>%@`?:]/.test(first)) return undefined;
    if (first === '-' && (text.length < 2 || /[\s:]/.test(text[1]))) return undefined;
    colon = text.indexOf(':');
    if (colon < 0) return undefined;
    key = text.slice(0, colon).trimEnd();
  }
  const value = text.slice(colon + 1);
  if (value !== '' && !/^\s/.test(value)) return undefined;
  return [key, value.trim()];
}

function isItem(text: string): boolean {
  return text === '-' || text.startsWith('- ');
}

function unquote(text: string): string {
  if (text.startsWith('"')) return doubleQuoted(text);
  if (text.startsWith("'")) return singleQuoted(text);
  return text;
}

const ESCAPES = new Map<string, string>([
  ['0', '\0'],
  ['a', '\x07'],
  ['b', '\b'],
  ['t', '\t'],
  ['\t', '\t'],
  ['n', '\n'],
  ['v', '\v'],
  ['f', '\f'],
  ['r', '\r'],
  ['e', '\x1b'],
  [' ', ' '],
  ['"', '"'],
  ['/', '/'],
  ['\\', '\\'],
  ['N', '\x85'],
  ['_', '\xa0'],
  ['L', '\u2028'],
  ['P', '\u2029'],
]);
const HEX_DIGITS = new Map([
  ['x', 2],
  ['u', 4],
  ['U', 8],
]);

/** A double-quoted scalar that closes at the end of `text`, with YAML escapes resolved. */
function doubleQuoted(text: string): string {
  let out = '';
  for (let i = 1; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      if (i !== text.length - 1) throw new Unsupported();
      return out;
    }
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    const escape = text[++i];
    const simple = escape === undefined ? undefined : ESCAPES.get(escape);
    if (simple !== undefined) {
      out += simple;
      continue;
    }
    const width = escape === undefined ? undefined : HEX_DIGITS.get(escape);
    const digits = width === undefined ? '' : text.slice(i + 1, i + 1 + width);
    if (width === undefined || !new RegExp(`^[0-9a-fA-F]{${width}}$`).test(digits)) throw new Unsupported();
    const code = parseInt(digits, 16);
    if (code > 0x10ffff) throw new Unsupported();
    out += String.fromCodePoint(code);
    i += width;
  }
  throw new Unsupported(); // never closed on this line
}

/** A single-quoted scalar that closes at the end of `text` (`''` is a quote). */
function singleQuoted(text: string): string {
  let out = '';
  for (let i = 1; i < text.length; i++) {
    if (text[i] !== "'") {
      out += text[i];
    } else if (text[i + 1] === "'") {
      out += "'";
      i++;
    } else {
      if (i !== text.length - 1) throw new Unsupported();
      return out;
    }
  }
  throw new Unsupported();
}

/** One-line flow collections: `[a, "b", {c: d}]`. */
/** Deeper nesting than this is not read (and cannot exhaust the stack). */
const MAX_DEPTH = 64;

class Flow {
  private i = 0;
  private depth = 0;
  constructor(private readonly text: string) {}

  parse(): unknown {
    const value = this.value('');
    this.space();
    if (this.i !== this.text.length) throw new Unsupported();
    return value;
  }

  private space(): void {
    while (this.i < this.text.length && /\s/.test(this.text[this.i])) this.i++;
  }

  private value(stops: string): unknown {
    if (++this.depth > MAX_DEPTH) throw new Unsupported();
    try {
      return this.item(stops);
    } finally {
      this.depth--;
    }
  }

  private item(stops: string): unknown {
    this.space();
    const ch = this.text[this.i];
    if (ch === '[') {
      this.i++;
      const out: unknown[] = [];
      this.space();
      if (this.text[this.i] === ']') {
        this.i++;
        return out;
      }
      for (;;) {
        out.push(this.value(',]'));
        this.space();
        const next = this.text[this.i++];
        if (next === ']') return out;
        if (next !== ',') throw new Unsupported();
      }
    }
    if (ch === '{') {
      this.i++;
      const out: Record<string, unknown> = {};
      this.space();
      if (this.text[this.i] === '}') {
        this.i++;
        return out;
      }
      for (;;) {
        const key = this.value(':,}');
        this.space();
        if (this.text[this.i] !== ':') throw new Unsupported();
        this.i++;
        out[String(key)] = this.value(',}');
        this.space();
        const next = this.text[this.i++];
        if (next === '}') return out;
        if (next !== ',') throw new Unsupported();
      }
    }
    if (ch === '"' || ch === "'") {
      let j = this.i + 1;
      for (; j < this.text.length; j++) {
        if (ch === '"' && this.text[j] === '\\') j++;
        else if (this.text[j] === ch) {
          if (ch === "'" && this.text[j + 1] === "'") j++;
          else break;
        }
      }
      if (j >= this.text.length) throw new Unsupported();
      const quoted = this.text.slice(this.i, j + 1);
      this.i = j + 1;
      return unquote(quoted);
    }
    if (ch === undefined || '&*!|>%@`?'.includes(ch)) throw new Unsupported();
    const start = this.i;
    while (this.i < this.text.length) {
      const c = this.text[this.i];
      // In flow context `:` ends a key only when followed by space or a flow indicator.
      if (c === ':' && stops.includes(':') && /[\s,\]}]|$/.test(this.text[this.i + 1] ?? '')) break;
      if (c !== ':' && stops.includes(c)) break;
      if (c === '[' || c === '{') throw new Unsupported();
      this.i++;
    }
    return this.text.slice(start, this.i).trim();
  }
}

function scalar(text: string): unknown {
  const ch = text[0];
  if (ch === '[' || ch === '{') return new Flow(text).parse();
  if (ch === '"' || ch === "'") return unquote(text);
  if ('&*!%@`?'.includes(ch)) throw new Unsupported();
  return text;
}

class Reader {
  private readonly lines: Line[];
  private i = 0;
  private depth = 0;

  constructor(text: string) {
    this.lines = text.split(LINE_BREAK).map((raw) => {
      const lead = /^[ \t]*/.exec(raw)![0];
      const text = stripComment(raw).trim();
      if (lead.includes('\t') && text !== '') throw new Unsupported();
      return { indent: lead.length, text, raw, skip: text === '' };
    });
  }

  document(): unknown {
    const first = this.peek();
    if (first === undefined) return null;
    const value = this.node(first.indent);
    if (this.peek() !== undefined) throw new Unsupported();
    return value;
  }

  private peek(): Line | undefined {
    while (this.i < this.lines.length && this.lines[this.i].skip) this.i++;
    return this.lines[this.i];
  }

  private node(indent: number): unknown {
    if (++this.depth > MAX_DEPTH) throw new Unsupported();
    try {
      return this.block(indent);
    } finally {
      this.depth--;
    }
  }

  private block(indent: number): unknown {
    const line = this.peek();
    if (line === undefined || line.indent < indent) return null;
    if (isItem(line.text)) return this.sequence(line.indent);
    if (keyOf(line.text) !== undefined) return this.mapping(line.indent);
    this.i++;
    const value = scalar(line.text);
    const next = this.peek();
    if (next !== undefined && next.indent > line.indent) throw new Unsupported(); // a multi-line plain scalar
    return value;
  }

  private sequence(indent: number): unknown[] {
    const out: unknown[] = [];
    for (let line = this.peek(); line !== undefined && line.indent === indent && isItem(line.text); line = this.peek()) {
      const afterDash = line.text.slice(1);
      const rest = afterDash.trim();
      if (rest === '') {
        this.i++;
        const next = this.peek();
        out.push(next !== undefined && next.indent > indent ? this.node(next.indent) : null);
        continue;
      }
      // `- key: value` or `- - x` starts a node whose lines sit at the item's content column.
      const column = indent + 1 + (afterDash.length - afterDash.trimStart().length);
      if (keyOf(rest) !== undefined || isItem(rest)) {
        this.lines[this.i] = { indent: column, text: rest, raw: line.raw, skip: false };
        out.push(this.node(column));
        continue;
      }
      this.i++;
      out.push(scalar(rest));
      const next = this.peek();
      if (next !== undefined && next.indent > indent) throw new Unsupported();
    }
    return out;
  }

  private mapping(indent: number): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (let line = this.peek(); line !== undefined && line.indent >= indent; line = this.peek()) {
      if (line.indent > indent) throw new Unsupported();
      const kv = keyOf(line.text);
      if (kv === undefined) break;
      const [key, value] = kv;
      this.i++;
      if (value === '') {
        const next = this.peek();
        const nested = next !== undefined && (next.indent > indent || (next.indent === indent && isItem(next.text)));
        out[key] = nested ? this.node(next.indent) : null;
      } else if (/^[|>][+-]?[1-9]?$/.test(value)) {
        out[key] = this.blockScalar(indent, value[0] === '>');
      } else {
        out[key] = scalar(value);
        const next = this.peek();
        if (next !== undefined && next.indent > indent) throw new Unsupported(); // a multi-line plain scalar
      }
    }
    return out;
  }

  /** Lines more indented than the key, kept verbatim (a `#` in a script is content). */
  private blockScalar(indent: number, folded: boolean): string {
    const body: string[] = [];
    let column: number | undefined;
    while (this.i < this.lines.length) {
      const line = this.lines[this.i];
      if (line.raw.trim() !== '' && line.indent <= indent) break;
      if (line.raw.trim() !== '') column ??= line.indent;
      body.push(line.raw);
      this.i++;
    }
    const lines = body.map((l) => l.slice(column ?? 0));
    while (lines.length > 0 && lines[lines.length - 1].trim() === '') lines.pop();
    return folded ? lines.join(' ') : lines.join('\n');
  }
}

export function parseYamlSubset(text: string): unknown {
  try {
    return new Reader(text).document();
  } catch (error) {
    if (error instanceof Unsupported || error instanceof RangeError) return undefined;
    throw error;
  }
}

/**
 * The value of a top-level frontmatter key, read with the subset above, or
 * `undefined` when the key is absent. The key may be quoted, with escapes.
 * Returns `{ unreadable: true }` when the key is present but its YAML is
 * outside the subset, when it is declared more than once, or when the
 * frontmatter has a top-level line that could declare it in a form this
 * reader does not follow (a complex key, a merge key, a flow mapping, an
 * anchor, alias, or tag).
 */
const OPAQUE_LINE = /^(?:\?(?:\s|$)|[{[!%]|[&*]\S|<<\s*:)/;

/** Whether the text opens with a frontmatter block (`---` lines, with any YAML line breaks, a lone CR included). */
export function hasFrontmatter(text: string): boolean {
  const lines = text.split(LINE_BREAK);
  return lines.length > 1 && lines[0].trim() === '---' && lines.slice(1).some((line) => line.trim() === '---');
}

export function frontmatterValue(
  text: string,
  key: string,
): { value: unknown; line: number; isNull: boolean } | { unreadable: true; line: number } | undefined {
  const lines = text.split(LINE_BREAK);
  if (lines.length === 0 || lines[0].trim() !== '---') return undefined;
  let end = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].trim() === '---') {
      end = i;
      break;
    }
  }
  if (end < 0) return undefined;
  const content = (i: number) => lines[i].trim() !== '' && !lines[i].trimStart().startsWith('#');
  let top = -1;
  for (let i = 1; i < end && top < 0; i++) if (content(i)) top = lines[i].length - lines[i].trimStart().length;
  if (top < 0) return undefined;
  let start = -1;
  let opaque = -1;
  /** The quote of a top-level quoted value that continues onto later lines, and its line. */
  let open: string | null = null;
  let openAt = -1;
  for (let i = 1; i < end; i++) {
    if (open !== null) {
      // Inside a quoted value: skip to the line that closes it. A skipped
      // line that reads as the key itself means this reader may have lost
      // its place: report a gap rather than skip a declaration.
      const close = quoteEnd(open + lines[i], 0);
      if (close >= 0) open = null;
      else if (lines[i].length - lines[i].trimStart().length === top && keyOf(stripComment(lines[i]).trim())?.[0] === key) return { unreadable: true, line: i + 1 };
      continue;
    }
    if (!content(i) || lines[i].length - lines[i].trimStart().length !== top) continue;
    const line = stripComment(lines[i]).trim();
    if (isItem(line)) continue;
    let entry: [string, string] | undefined;
    try {
      entry = keyOf(line);
    } catch (error) {
      if (!(error instanceof Unsupported)) throw error;
    }
    const value = entry?.[1] ?? '';
    if ((value.startsWith('"') || value.startsWith("'")) && quoteEnd(value, 0) < 0) {
      open = value[0];
      openAt = i;
    }
    const found = entry?.[0];
    // A construct this reader does not follow: a complex key, a flow
    // collection, an anchor, an alias, a tag, a directive, or a merge key.
    // Any other line that is not a key is one Claude Code's reader rejects too.
    if (found === undefined || found === '<<' || OPAQUE_LINE.test(line)) {
      if (found === undefined && !OPAQUE_LINE.test(line)) continue;
      if (opaque < 0) opaque = i;
      continue;
    }
    if (found !== key) continue;
    if (start >= 0) return { unreadable: true, line: i + 1 };
    start = i;
  }
  // A quoted value that never closes hides the rest of the frontmatter.
  if (open !== null && start < 0) return { unreadable: true, line: openAt + 1 };
  if (start < 0) return opaque >= 0 ? { unreadable: true, line: opaque + 1 } : undefined;
  let stop = start + 1;
  while (stop < end && (!content(stop) || lines[stop].length - lines[stop].trimStart().length > top || /^-(?:\s|$)/.test(lines[stop].trimStart()))) stop++;
  const parsed = parseYamlSubset(lines.slice(start, stop).join('\n'));
  if (parsed === undefined || typeof parsed !== 'object' || parsed === null || Array.isArray(parsed) || !(key in parsed)) return { unreadable: true, line: start + 1 };
  // This reader keeps a plain `null` or `~` as text; `isNull` says whether YAML reads the value as null:
  // nothing after the key, or one plain null word, on the key's line or below it, with comments cut.
  const written = [keyOf(stripComment(lines[start]).trim())?.[1] ?? '', ...lines.slice(start + 1, stop).map((l) => stripComment(l).trim())]
    .filter((part) => part !== '')
    .join(' ');
  return { value: (parsed as Record<string, unknown>)[key], line: start + 1, isNull: written === '' || /^(?:null|Null|NULL|~)$/.test(written) };
}
