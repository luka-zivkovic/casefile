/**
 * Capability manifest (ADR-0004): a deterministic inventory of what an
 * artifact can do, built only from the static evidence the checks already
 * produce. Checks attach a structured fact to a finding when they emit it;
 * this module groups the facts into entries, each backed by the findings that
 * support it. Nothing here adds a detection rule, executes, or fetches.
 *
 * The manifest records what static analysis observed. It is not a complete
 * permission list: hosts built at run time, obfuscated code, and unsupported
 * languages can hide a capability, which is why content that was not analyzed
 * stays visible as `opaque-content`.
 */
import type { Finding } from './types.js';

export const CAPABILITY_KINDS = [
  'hook',
  'server',
  'shell',
  'runtime-fetch',
  'network',
  'secret-read',
  'write-outside',
  'persistence',
  'privilege',
  'behavior',
  'opaque-content',
] as const;

export type CapabilityKind = (typeof CAPABILITY_KINDS)[number];

/** What a check observed, attached to the finding that reports it. */
export interface CapabilityFact {
  kind: CapabilityKind;
  subject: string;
  attributes?: Record<string, string | string[]>;
}

/** Points at a finding (active or suppressed) that supports an entry. */
export interface CapabilityEvidence {
  ruleId: string;
  file: string;
  line?: number;
}

export interface CapabilityEntry {
  kind: CapabilityKind;
  subject: string;
  /** Attribute name → sorted, distinct values. */
  attributes: Record<string, string[]>;
  /** Sorted, distinct; never empty. */
  evidence: CapabilityEvidence[];
}

/**
 * Attributes compared by a fixed order, from narrower to wider access. An
 * entry widens when the widest value it holds moves up the order.
 */
export const ORDERED_ATTRIBUTES: Readonly<Record<string, readonly string[]>> = {
  /** Hook matcher: limited to named tools or sources, or every event. */
  matcher: ['specific', 'all'],
  /** Runtime fetch reference: immutable, or free to change. */
  pin: ['pinned', 'unpinned'],
  /** Server launch: no code fetched at run time, a pinned fetch, an unpinned one. */
  fetch: ['none', 'pinned', 'unpinned'],
  /** Network use: loopback only, TLS, scheme not visible, plaintext. */
  transport: ['local', 'encrypted', 'unknown', 'plaintext'],
  /** Tool grant: scoped tools, unscoped shell or wildcard, or every tool inherited. */
  breadth: ['scoped', 'unscoped', 'inherited'],
};

/** Attributes that identify a version or a program: any change is reported as changed. */
export const VALUE_ATTRIBUTES: ReadonlySet<string> = new Set(['program', 'source', 'version']);

/**
 * Every other attribute is a set: a new value widens the entry (a new host,
 * tool, action, or behavior signal), a lost value narrows it.
 */
export function attributeKind(name: string): 'ordered' | 'value' | 'set' {
  if (Object.prototype.hasOwnProperty.call(ORDERED_ATTRIBUTES, name)) return 'ordered';
  if (VALUE_ATTRIBUTES.has(name)) return 'value';
  return 'set';
}

/**
 * Findings that mean some content was not analyzed. Each becomes an
 * `opaque-content` entry for its file, so a manifest never reads as complete
 * where the scan was not.
 */
export const OPAQUE_RULES: Readonly<Record<string, string>> = {
  'supplychain/binary-file': 'binary',
  'supplychain/sourceless-bytecode': 'bytecode',
  'supplychain/encrypted-archive': 'encrypted-archive',
  'supplychain/encoded-blob': 'encoded-blob',
  'supplychain/symlink-escape': 'symlink-outside',
  'scan/component-outside': 'component-outside',
  'scan/config-invalid': 'config-invalid',
  'scan/file-too-large': 'file-too-large',
  'scan/line-truncated': 'line-truncated',
  'scan/manifest-unparseable': 'manifest-unparseable',
  'scan/marketplace-source-missing': 'marketplace-source-missing',
  'scan/marketplace-source-outside': 'marketplace-source-outside',
  'scan/marketplace-source-remote': 'marketplace-source-remote',
  'scan/marketplace-source-unrecognized': 'marketplace-source-unrecognized',
  'scan/symlink-not-analyzed': 'symlink-not-analyzed',
  'scan/invalid-utf8': 'invalid-utf8',
  'scan/identity-incomplete': 'identity-incomplete',
  'scan/unreadable-directory': 'unreadable-directory',
  'scan/unreadable-file': 'unreadable-file',
};

/**
 * Most distinct subjects one finding contributes. A file can name thousands
 * of hosts or variables; past this limit the file is listed as
 * `opaque-content` with reason `capability-limit` instead, so the manifest
 * stays bounded and the cut is visible.
 */
export const MAX_SUBJECTS_PER_FINDING = 64;

interface FactState {
  facts: CapabilityFact[];
  /** Kind + subject + attributes of each kept fact. */
  keys: Set<string>;
  /** Kind + subject seen so far. */
  subjects: Set<string>;
  limited: boolean;
}

const FACTS = new WeakMap<Finding, FactState>();

/**
 * Attach observed capabilities to a finding the caller is about to report.
 * Repeated facts are kept once, so a finding that collects a fact from every
 * line of a large file stays small.
 */
export function withCapability<T extends Finding>(finding: T, ...facts: CapabilityFact[]): T {
  if (facts.length === 0) return finding;
  let state = FACTS.get(finding);
  if (state === undefined) {
    state = { facts: [], keys: new Set(), subjects: new Set(), limited: false };
    FACTS.set(finding, state);
  }
  for (const fact of facts) {
    const subject = `${fact.kind}\0${fact.subject}`;
    if (!state.subjects.has(subject)) {
      if (state.subjects.size >= MAX_SUBJECTS_PER_FINDING) {
        if (!state.limited) {
          state.limited = true;
          state.facts.push({ kind: 'opaque-content', subject: finding.file, attributes: { reason: 'capability-limit' } });
        }
        continue;
      }
      state.subjects.add(subject);
    }
    const key = `${subject}\0${JSON.stringify(fact.attributes ?? {})}`;
    if (state.keys.has(key)) continue;
    state.keys.add(key);
    state.facts.push(fact);
  }
  return finding;
}

export function capabilityFacts(finding: Finding): readonly CapabilityFact[] {
  return FACTS.get(finding)?.facts ?? [];
}

/** Longest subject or attribute value kept; artifact text can be arbitrarily long. */
const MAX_TEXT = 160;
/** Most values one attribute keeps (a grant listing hundreds of tools stays bounded). */
const MAX_VALUES = 64;
/** Added to an attribute that had more values than it keeps, so the cut is visible. */
export const MORE_VALUES = '…more';

function compareText(a: string, b: string): number {
  return a === b ? 0 : a < b ? -1 : 1;
}

function clip(text: string): string {
  return text.length > MAX_TEXT ? text.slice(0, MAX_TEXT) + '…' : text;
}

function compareEvidence(a: CapabilityEvidence, b: CapabilityEvidence): number {
  return compareText(a.file, b.file) || (a.line ?? 0) - (b.line ?? 0) || compareText(a.ruleId, b.ruleId);
}

const KIND_RANK = new Map<string, number>(CAPABILITY_KINDS.map((kind, i) => [kind, i]));

export function compareEntries(a: { kind: string; subject: string }, b: { kind: string; subject: string }): number {
  return (KIND_RANK.get(a.kind) ?? 99) - (KIND_RANK.get(b.kind) ?? 99) || compareText(a.subject, b.subject);
}

function entryKey(kind: string, subject: string): string {
  return `${kind}\0${subject}`;
}

/** Canonical form: sorted entries, sorted attribute names and values, sorted distinct evidence. */
export function canonicalManifest(entries: readonly CapabilityEntry[]): CapabilityEntry[] {
  return entries
    .map((entry) => {
      const attributes: Record<string, string[]> = {};
      for (const name of Object.keys(entry.attributes).sort(compareText)) {
        attributes[name] = [...new Set(entry.attributes[name])].sort(compareText);
      }
      const seen = new Set<string>();
      const evidence: CapabilityEvidence[] = [];
      for (const item of [...entry.evidence].sort(compareEvidence)) {
        const key = `${item.file}\0${item.line ?? ''}\0${item.ruleId}`;
        if (seen.has(key)) continue;
        seen.add(key);
        evidence.push(item.line === undefined ? { ruleId: item.ruleId, file: item.file } : { ruleId: item.ruleId, file: item.file, line: item.line });
      }
      return { kind: entry.kind, subject: entry.subject, attributes, evidence };
    })
    .sort(compareEntries);
}

/**
 * Group the facts of `findings` into manifest entries. `clean` makes artifact
 * text safe and path-independent (control characters and the absolute root
 * removed); it is applied to every subject, value, and evidence path.
 */
export function buildManifest(findings: readonly Finding[], clean: (text: string) => string): CapabilityEntry[] {
  const entries = new Map<string, { kind: CapabilityKind; subject: string; attributes: Map<string, Set<string>>; evidence: CapabilityEvidence[] }>();
  const add = (fact: CapabilityFact, evidence: CapabilityEvidence) => {
    const subject = clip(clean(fact.subject)) || 'unknown';
    const key = entryKey(fact.kind, subject);
    let entry = entries.get(key);
    if (entry === undefined) {
      entry = { kind: fact.kind, subject, attributes: new Map(), evidence: [] };
      entries.set(key, entry);
    }
    entry.evidence.push(evidence);
    for (const [name, raw] of Object.entries(fact.attributes ?? {})) {
      const values = entry.attributes.get(name) ?? new Set<string>();
      entry.attributes.set(name, values);
      for (const value of typeof raw === 'string' ? [raw] : raw) {
        const cleaned = clip(clean(value));
        if (cleaned === '' || values.has(cleaned)) continue;
        values.add(values.size < MAX_VALUES ? cleaned : MORE_VALUES);
      }
    }
  };
  for (const finding of findings) {
    const evidence: CapabilityEvidence = { ruleId: finding.ruleId, file: clean(finding.file) };
    if (finding.line !== undefined) evidence.line = finding.line;
    for (const fact of capabilityFacts(finding)) add(fact, evidence);
    const reason = OPAQUE_RULES[finding.ruleId];
    if (reason !== undefined) add({ kind: 'opaque-content', subject: finding.file, attributes: { reason } }, evidence);
  }
  return canonicalManifest(
    [...entries.values()].map((entry) => ({
      kind: entry.kind,
      subject: entry.subject,
      attributes: Object.fromEntries([...entry.attributes].map(([name, values]) => [name, [...values]])),
      evidence: entry.evidence,
    })),
  );
}

// ------------------------------------------------------------ helpers for checks

const LOOPBACK = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\]|0\.0\.0\.0)$/i;
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export interface UrlTarget {
  host: string;
  transport: 'local' | 'encrypted' | 'plaintext' | 'unknown';
  address: 'ip' | 'name';
}

/** Host and transport of a literal URL. A URL that does not parse has host `unknown`. */
export function urlTarget(url: string): UrlTarget {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { host: 'unknown', transport: 'unknown', address: 'name' };
  }
  const hostname = parsed.hostname.toLowerCase();
  const host = parsed.host.toLowerCase() || 'unknown';
  const address = IPV4.test(hostname) || hostname.startsWith('[') ? 'ip' : 'name';
  if (LOOPBACK.test(hostname)) return { host, transport: 'local', address };
  const scheme = parsed.protocol.toLowerCase();
  if (scheme === 'https:' || scheme === 'wss:' || scheme === 'ftps:' || scheme === 'ssh:') return { host, transport: 'encrypted', address };
  if (scheme === 'http:' || scheme === 'ws:' || scheme === 'ftp:') return { host, transport: 'plaintext', address };
  return { host, transport: 'unknown', address };
}

/** A `network` fact for a literal URL. */
export function networkFact(url: string): CapabilityFact {
  const target = urlTarget(url);
  if (target.host === 'unknown') return UNKNOWN_NETWORK;
  return { kind: 'network', subject: target.host, attributes: { transport: target.transport, address: target.address } };
}

/** A `network` fact for a call whose destination is not a literal in the text. */
export const UNKNOWN_NETWORK: CapabilityFact = { kind: 'network', subject: 'unknown', attributes: { transport: 'unknown' } };

/** Literal URLs on a line, bounded so a long line stays linear. */
export function literalUrls(line: string): string[] {
  const out: string[] = [];
  // `$` ends a URL too: in shell and templates it starts a variable, so the rest is not literal.
  for (const match of line.matchAll(/\b(?:https?|wss?|ftps?):\/\/[^\s"'`<>()[\]{}\\|$]{1,300}/gi)) {
    out.push(match[0].replace(/[.,;:!?]+$/, ''));
    if (out.length >= 16) break;
  }
  return out;
}

/** Network facts for one line of code: one per literal URL, or `unknown` when it has none. */
export function lineNetworkFacts(line: string): CapabilityFact[] {
  const urls = literalUrls(line);
  return urls.length === 0 ? [UNKNOWN_NETWORK] : urls.map(networkFact);
}

/** Hook matcher breadth: a missing, empty, or match-everything matcher fires on every event. */
export function matcherBreadth(matcher: string | undefined): 'specific' | 'all' {
  if (matcher === undefined) return 'all';
  return /^\s*(?:\*|\.\*|\.\+|\^\.\*\$?)?\s*$/.test(matcher) ? 'all' : 'specific';
}

/**
 * Tool names in a grant such as `Bash(git status:*), Read, Write` or
 * `[Read, Grep]`: separated by commas or spaces outside parentheses.
 */
export function toolNames(tools: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let current = '';
  const flush = () => {
    const name = current.trim().replace(/^["'[]+|["'\]]+$/g, '').trim();
    if (name !== '') out.push(name);
    current = '';
  };
  for (const ch of tools) {
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    if (depth === 0 && (ch === ',' || /\s/.test(ch))) flush();
    else current += ch;
  }
  flush();
  return out;
}

// ------------------------------------------------------------ drift

export type AttributeDirection = 'widened' | 'narrowed' | 'changed';

export interface CapabilityAttributeChange {
  attribute: string;
  expected: string[];
  actual: string[];
  direction: AttributeDirection;
}

export interface CapabilityChange {
  kind: CapabilityKind;
  subject: string;
  changes: CapabilityAttributeChange[];
}

export interface CapabilityDrift {
  /** A kind and subject that the lock did not have. */
  added: CapabilityEntry[];
  /** A kind and subject that no longer appears. */
  removed: CapabilityEntry[];
  /** Same kind and subject; at least one attribute moved toward more access. */
  widened: CapabilityChange[];
  /** Same kind and subject; a version, program, or source changed and nothing widened. */
  changed: CapabilityChange[];
  /** Same kind and subject; attributes only moved toward less access. */
  narrowed: CapabilityChange[];
}

function maxRank(name: string, values: readonly string[]): number {
  const order = ORDERED_ATTRIBUTES[name];
  let rank = -1;
  for (const value of values) rank = Math.max(rank, order.indexOf(value));
  return rank;
}

function attributeChange(name: string, expected: readonly string[], actual: readonly string[]): CapabilityAttributeChange | undefined {
  const before = [...expected].sort(compareText);
  const after = [...actual].sort(compareText);
  let direction: AttributeDirection | undefined;
  switch (attributeKind(name)) {
    case 'ordered': {
      const a = maxRank(name, before);
      const b = maxRank(name, after);
      direction = b > a ? 'widened' : b < a ? 'narrowed' : undefined;
      break;
    }
    case 'value':
      direction = before.join('\0') === after.join('\0') ? undefined : 'changed';
      break;
    case 'set': {
      const old = new Set(before);
      const now = new Set(after);
      if (after.some((value) => !old.has(value))) direction = 'widened';
      else if (before.some((value) => !now.has(value))) direction = 'narrowed';
      break;
    }
  }
  return direction === undefined ? undefined : { attribute: name, expected: before, actual: after, direction };
}

/** Compare two manifests by kind and subject. Evidence locations are not compared: byte drift covers them. */
export function classifyCapabilityDrift(expected: readonly CapabilityEntry[], actual: readonly CapabilityEntry[]): CapabilityDrift {
  const before = new Map(expected.map((entry) => [entryKey(entry.kind, entry.subject), entry]));
  const after = new Map(actual.map((entry) => [entryKey(entry.kind, entry.subject), entry]));
  const drift: CapabilityDrift = { added: [], removed: [], widened: [], changed: [], narrowed: [] };
  for (const [key, entry] of after) if (!before.has(key)) drift.added.push(entry);
  for (const [key, entry] of before) {
    const current = after.get(key);
    if (current === undefined) {
      drift.removed.push(entry);
      continue;
    }
    const names = [...new Set([...Object.keys(entry.attributes), ...Object.keys(current.attributes)])].sort(compareText);
    const changes: CapabilityAttributeChange[] = [];
    for (const name of names) {
      const change = attributeChange(name, entry.attributes[name] ?? [], current.attributes[name] ?? []);
      if (change !== undefined) changes.push(change);
    }
    if (changes.length === 0) continue;
    const item: CapabilityChange = { kind: entry.kind, subject: entry.subject, changes };
    if (changes.some((c) => c.direction === 'widened')) drift.widened.push(item);
    else if (changes.some((c) => c.direction === 'changed')) drift.changed.push(item);
    else drift.narrowed.push(item);
  }
  drift.added.sort(compareEntries);
  drift.removed.sort(compareEntries);
  drift.widened.sort(compareEntries);
  drift.changed.sort(compareEntries);
  drift.narrowed.sort(compareEntries);
  return drift;
}

export function capabilityDriftEmpty(drift: CapabilityDrift): boolean {
  return (
    drift.added.length === 0 &&
    drift.removed.length === 0 &&
    drift.widened.length === 0 &&
    drift.changed.length === 0 &&
    drift.narrowed.length === 0
  );
}

// ------------------------------------------------------------ rendering

export function describeAttributes(attributes: Record<string, string[]>): string {
  const parts = Object.keys(attributes)
    .sort(compareText)
    .filter((name) => attributes[name].length > 0)
    .map((name) => `${name}: ${attributes[name].join(', ')}`);
  return parts.length === 0 ? '' : ` (${parts.join('; ')})`;
}

export function describeEntry(entry: { kind: string; subject: string; attributes: Record<string, string[]> }): string {
  return `${entry.kind} ${entry.subject}${describeAttributes(entry.attributes)}`;
}

export function describeChange(change: CapabilityChange): string {
  const parts = change.changes.map(
    (c) => `${c.attribute} ${c.expected.length === 0 ? '(none)' : c.expected.join(', ')} → ${c.actual.length === 0 ? '(none)' : c.actual.join(', ')}`,
  );
  return `${change.kind} ${change.subject}: ${parts.join('; ')}`;
}

/** Entries listed in the text summary before it points to the JSON report. */
const SUMMARY_LIMIT = 40;

/** Short text summary: counts by kind, then the entries, opaque content last. */
export function renderCapabilitySummary(entries: readonly CapabilityEntry[]): string[] {
  const lines: string[] = [];
  if (entries.length === 0) {
    lines.push('**Capabilities observed by static analysis: none.** This does not prove the artifact has none.');
    return lines;
  }
  const counts = CAPABILITY_KINDS.map((kind) => [kind, entries.filter((e) => e.kind === kind).length] as const).filter(([, n]) => n > 0);
  lines.push(
    `**Capabilities observed by static analysis** (not a complete permission list): ${counts.map(([kind, n]) => `${n} ${kind}`).join(', ')}`,
  );
  lines.push('');
  const shown = entries.slice(0, SUMMARY_LIMIT);
  for (const entry of shown) lines.push(`- ${describeEntry(entry)}`);
  if (entries.length > shown.length) lines.push(`- … ${entries.length - shown.length} more in the JSON report (\`capabilities\`)`);
  return lines;
}
