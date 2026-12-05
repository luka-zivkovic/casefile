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

/** Cut a trailing comment: a `#` at the start or after whitespace, outside quotes. */
function stripComment(raw: string): string {
  let quote: string | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote !== null) {
      if (quote === '"' && ch === '\\') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      // A quote opens a scalar only at its start; inside a plain scalar it is a character.
      const before = raw.slice(0, i).trimEnd();
      if (before === '' || /[:\-[{,]$/.test(before)) quote = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i);
    }
  }
  return raw;
}

const KEY = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#[\]{},&*!|>%@`?:-][^:]*?|-[^\s:][^:]*?)\s*:(?:\s+(.*))?$/;

function keyOf(text: string): [string, string] | undefined {
  const m = KEY.exec(text);
  if (!m) return undefined;
  return [unquote(m[1]), (m[2] ?? '').trim()];
}

function isItem(text: string): boolean {
  return text === '-' || text.startsWith('- ');
}

function unquote(text: string): string {
  if (text.startsWith('"')) return doubleQuoted(text);
  if (text.startsWith("'")) return text.slice(1, -1).replace(/''/g, "'");
  return text;
}

function doubleQuoted(text: string): string {
  if (text.length < 2 || !text.endsWith('"')) throw new Unsupported();
  try {
    return JSON.parse(text) as string;
  } catch {
    // YAML escapes JSON lacks (\x41, \e, \0, ...): keep the text with backslashes resolved literally.
    return text.slice(1, -1).replace(/\\(.)/g, '$1');
  }
}

/** One-line flow collections: `[a, "b", {c: d}]`. */
class Flow {
  private i = 0;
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
  if (ch === '"' || ch === "'") {
    if (text.length < 2 || text[text.length - 1] !== ch) throw new Unsupported();
    return unquote(text);
  }
  if ('&*!%@`?'.includes(ch)) throw new Unsupported();
  return text;
}

class Reader {
  private readonly lines: Line[];
  private i = 0;

  constructor(text: string) {
    this.lines = text.split(/\r?\n/).map((raw) => {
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
    if (error instanceof Unsupported) return undefined;
    throw error;
  }
}

/**
 * The value of a top-level frontmatter key, read with the subset above, or
 * `undefined` when the key is absent. Returns `{ unreadable: true }` when the
 * key is present but its YAML is outside the subset.
 */
export function frontmatterValue(text: string, key: string): { value: unknown; line: number } | { unreadable: true; line: number } | undefined {
  const lines = text.split(/\r?\n/);
  if (lines.length === 0 || lines[0].trim() !== '---') return undefined;
  let end = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].trim() === '---') {
      end = i;
      break;
    }
  }
  if (end < 0) return undefined;
  const start = lines.findIndex((l, i) => i > 0 && i < end && new RegExp(`^${key}\\s*:`).test(l));
  if (start < 0) return undefined;
  let stop = start + 1;
  while (stop < end && (lines[stop].trim() === '' || /^\s/.test(lines[stop]) || /^-(?:\s|$)/.test(lines[stop]) || /^#/.test(lines[stop]))) stop++;
  const parsed = parseYamlSubset(lines.slice(start, stop).join('\n'));
  if (parsed === undefined || typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return { unreadable: true, line: start + 1 };
  return { value: (parsed as Record<string, unknown>)[key], line: start + 1 };
}
