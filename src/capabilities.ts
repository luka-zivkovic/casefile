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
import { createHash } from 'node:crypto';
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

/**
 * Attributes that identify a version, a program, or the command text that
 * runs: any change is reported as changed.
 */
export const VALUE_ATTRIBUTES: ReadonlySet<string> = new Set(['command', 'pattern', 'program', 'source', 'version']);

/**
 * Attributes holding a count: the number of findings that support the entry,
 * for kinds whose subject is a file or an event (a second hook on the same
 * event, a second payload in the same file). A higher count widens the entry.
 */
export const COUNT_ATTRIBUTES: ReadonlySet<string> = new Set(['occurrences']);

/** Kinds that carry an `occurrences` count. */
export const COUNTED_KINDS: ReadonlySet<string> = new Set(['hook', 'persistence', 'privilege', 'behavior']);

/** The attributes each kind may hold; a lock entry with any other attribute is invalid. */
export const KIND_ATTRIBUTES: Readonly<Record<CapabilityKind, ReadonlySet<string>>> = {
  hook: new Set(['action', 'command', 'host', 'matcher', 'occurrences', 'pattern']),
  server: new Set(['command', 'fetch', 'host', 'launch', 'program', 'transport']),
  shell: new Set(['action', 'breadth', 'command', 'mode', 'tools']),
  'runtime-fetch': new Set(['pin', 'source', 'version']),
  network: new Set(['address', 'transport']),
  'secret-read': new Set(),
  'write-outside': new Set(),
  persistence: new Set(['occurrences']),
  privilege: new Set(['occurrences']),
  behavior: new Set(['occurrences', 'signal']),
  'opaque-content': new Set(['reason']),
};

/**
 * Every other attribute is a set: a new value widens the entry (a new host,
 * tool, action, or behavior signal), a lost value narrows it.
 */
export function attributeKind(name: string): 'ordered' | 'value' | 'count' | 'set' {
  if (Object.prototype.hasOwnProperty.call(ORDERED_ATTRIBUTES, name)) return 'ordered';
  if (VALUE_ATTRIBUTES.has(name)) return 'value';
  if (COUNT_ATTRIBUTES.has(name)) return 'count';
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
/** Longest text a manifest holds: MAX_TEXT, then `…#` and a 12-digit digest. */
export const MAX_STORED_TEXT = MAX_TEXT + 14;
/** Most values one attribute keeps (a grant listing hundreds of tools stays bounded). */
const MAX_VALUES = 64;
/** Added to an attribute that had more values than it keeps, so the cut is visible. */
export const MORE_VALUES = '…more';
/**
 * Most evidence pointers one entry lists (the first in canonical order). A
 * host named in every file of a large artifact would otherwise list each file.
 */
export const MAX_EVIDENCE = 16;

function compareText(a: string, b: string): number {
  return a === b ? 0 : a < b ? -1 : 1;
}

/**
 * Cut long text to MAX_TEXT characters. The cut keeps a digest of the whole
 * text, so two texts that share a long prefix stay distinct.
 */
function clip(text: string): string {
  if (text.length <= MAX_TEXT) return text;
  return `${text.slice(0, MAX_TEXT)}…#${createHash('sha256').update(text).digest('hex').slice(0, 12)}`;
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
 * text safe (the report's own sanitizer, so evidence paths match the
 * findings); it is applied to every subject, value, and evidence path.
 * Entries of COUNTED_KINDS get `occurrences`: the number of distinct findings
 * behind them, counted before the evidence list is cut to MAX_EVIDENCE.
 */
export function buildManifest(findings: readonly Finding[], clean: (text: string) => string): CapabilityEntry[] {
  const entries = new Map<
    string,
    { kind: CapabilityKind; subject: string; attributes: Map<string, Set<string>>; evidence: CapabilityEvidence[]; findings: Set<string> }
  >();
  const add = (fact: CapabilityFact, evidence: CapabilityEvidence, occurrence: string) => {
    const subject = clip(clean(fact.subject)) || 'unknown';
    const key = entryKey(fact.kind, subject);
    let entry = entries.get(key);
    if (entry === undefined) {
      entry = { kind: fact.kind, subject, attributes: new Map(), evidence: [], findings: new Set() };
      entries.set(key, entry);
    }
    entry.evidence.push(evidence);
    entry.findings.add(occurrence);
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
    // An occurrence is a finding as the report keeps it (rule, severity, file, line, message), told
    // apart by what the fact records: two hooks whose finding messages match still differ in command.
    const findingKey = `${finding.ruleId}\0${finding.severity}\0${evidence.file}\0${finding.line ?? ''}\0${clean(finding.message)}`;
    for (const fact of capabilityFacts(finding)) add(fact, evidence, `${findingKey}\0${JSON.stringify(fact.attributes ?? {})}`);
    const reason = OPAQUE_RULES[finding.ruleId];
    if (reason !== undefined) add({ kind: 'opaque-content', subject: finding.file, attributes: { reason } }, evidence, findingKey);
  }
  return canonicalManifest(
    [...entries.values()].map((entry) => {
      const evidence = canonicalManifest([{ kind: entry.kind, subject: entry.subject, attributes: {}, evidence: entry.evidence }])[0].evidence;
      // An attribute whose every value cleaned to nothing (`tools: []`, an empty command) is left out.
      const attributes: Record<string, string[]> = Object.fromEntries(
        [...entry.attributes].filter(([, values]) => values.size > 0).map(([name, values]) => [name, [...values]]),
      );
      if (COUNTED_KINDS.has(entry.kind)) attributes['occurrences'] = [String(entry.findings.size)];
      return { kind: entry.kind, subject: entry.subject, attributes, evidence: evidence.slice(0, MAX_EVIDENCE) };
    }),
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
const TARGETS = new Map<string, UrlTarget>();
const MAX_CACHED_TARGETS = 4096;
/** Schemes whose host the URL parser reads after any run of slashes, and ends at `/`, `\\`, `?`, or `#`. */
const SPECIAL_NETWORK_SCHEME = /^(?:https?|wss?|ftp)$/i;
/**
 * Where a URL goes. For `http`, `https`, `ws`, `wss`, and `ftp` only the
 * scheme and authority decide that, so the result is kept per scheme and
 * authority: a line of many URLs to one place, or of many that cannot be
 * parsed, is parsed once. The text is first cleaned as the URL parser cleans
 * it (leading and trailing C0 controls and spaces cut, tabs and newlines
 * removed), so the key names what the parser would read. Any other URL is
 * parsed whole.
 */
export function urlTarget(url: string): UrlTarget {
  const clean = url.replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '').replace(/[\t\n\r]/g, '');
  const slashes = clean.indexOf('://');
  if (slashes === -1 || !SPECIAL_NETWORK_SCHEME.test(clean.slice(0, slashes))) return parseUrlTarget(clean);
  // The parser skips extra slashes and backslashes (`http:///host/` goes to `host`).
  const rest = clean.slice(slashes + 3).replace(/^[/\\]+/, '');
  const cut = rest.search(/[/?#\\]/);
  const authority = cut === -1 ? rest : rest.slice(0, cut);
  // An authority that ends in a control or space is read whole, as the parser reads it then.
  if (/[\u0000-\u0020]$/.test(authority)) return parseUrlTarget(clean);
  const key = clean.slice(0, slashes + 3) + authority;
  let target = TARGETS.get(key);
  if (target === undefined) {
    if (TARGETS.size >= MAX_CACHED_TARGETS) TARGETS.clear();
    TARGETS.set(key, (target = parseUrlTarget(key)));
  }
  return target;
}

function parseUrlTarget(url: string): UrlTarget {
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

const URL_SCHEME = /\b(?:https?|wss?|ftps?):\/\//gi;
/**
 * What ends a URL. `$` ends it too: in shell and templates it starts a
 * variable, so the rest is not literal. An IPv6 host is written in brackets
 * (`http://[::ffff:203.0.113.9]/`), the only place a bracket may stand.
 */
const URL_STOP = /[\s"'`<>()[\]{}\\|$]/;
const URL_IPV6_HOST = /\[[0-9A-Fa-f:.]{2,45}\]/y;
const MAX_URL_BODY = 300;
/** Literal URLs on a line, bounded so a long line stays linear. */
export function literalUrls(line: string): string[] {
  const out: string[] = [];
  // The limit counts hosts, not URLs, so one host written many times cannot push another out.
  const hosts = new Set<string>();
  // Every scheme starts a URL, also one inside another URL's query (`…/fetch?u=https://…`). Only a
  // URL's host matters here, so it ends where the next scheme starts: each character is read once.
  const starts = [...line.matchAll(URL_SCHEME)];
  for (let u = 0; u < starts.length; u++) {
    const from = starts[u].index + starts[u][0].length;
    const next = u + 1 < starts.length ? starts[u + 1].index : line.length;
    let end = from;
    URL_IPV6_HOST.lastIndex = from;
    if (URL_IPV6_HOST.exec(line) !== null) end = URL_IPV6_HOST.lastIndex;
    while (end < next && end - from < MAX_URL_BODY && !URL_STOP.test(line[end])) end++;
    if (end === from) continue;
    const url = line.slice(starts[u].index, end).replace(/[.,;:!?]+$/, '');
    const host = urlTarget(url).host;
    if (!hosts.has(host)) {
      if (hosts.size > MAX_SUBJECTS_PER_FINDING) break;
      hosts.add(host);
    }
    out.push(url);
  }
  return out;
}

/** Network facts for one line of code: one per literal URL, or `unknown` when it has none. */
export function lineNetworkFacts(line: string): CapabilityFact[] {
  const facts = literalUrls(line).map(networkFact);
  // A host written with no scheme (`curl 203.0.113.9:8080/x`) is still a host when it is an address.
  const hosts = new Set(facts.map((fact) => fact.subject));
  for (const address of bareIpv4s(line)) {
    if (hosts.has(address) || hosts.size > MAX_SUBJECTS_PER_FINDING) continue;
    hosts.add(address);
    facts.push(addressFact(address));
  }
  return facts.length === 0 ? [UNKNOWN_NETWORK] : facts;
}

const DEV_SOCKET = /\/dev\/(?:tcp|udp)\/([A-Za-z0-9.-]{1,253})\//g;
/**
 * A bare IPv4 address that is not a version. Where the text around it is
 * ambiguous the address is kept: a host lost hides more than a version
 * listed. Left out: an address right after a word character (but not a
 * one-letter flag glued to it, `-x45.9.148.21:8080`), `.`, `/`, `-`, `^`,
 * `~`, or `!`; inside an IPv6 address with a group after `::`
 * (`::ffff:10.1.2.3`, not `--connect-to ::45.9.148.21:`); after an
 * operator (`==`, `>=`, `~=`, `!=`) or a name and `<` (`pkg<2.0.0.0`); after
 * `v` as a whole word, or `ver` or `version` as a whole name part, in an
 * assignment, key, or tag (`APP_VER=`, `?v=`,
 * `NODE_VERSION="`, `"version": "`, `<version>`; not `C2_V=`, `C2_SERVER = "`,
 * `DIVERSION=`, or `resolver:`); after the word `version`, not a variable (`version
 * "1.2.3.4"`, `MyTool Version 1.2.3.4`; not `$VERSION 1.2.3.4`); and after a
 * flag that names a version (`--version`, `--node-version`,
 * `-RequiredVersion`; not `--c2-conversion`). After a user or package name
 * (`root@…`, also `npm i pkg@1.2.3.4`: a four-part version is not an npm
 * version), a flag such as `-v`, a protocol or port (`TCP4:`, `8080:`), or
 * any tag it is a host.
 * Separators are bounded so every position is checked in constant time.
 */
const BARE_IPV4 =
  /(?<![.\/^~!-]|(?<!(?:^|\s)-)\w|::(?:[\da-f]{1,4}:){1,5}|(?:[\da-f]{1,4}:){6}|[=<>~!]=|\w<|(?<!\w)v[=:]["']?|(?<![a-z])ver[_"']{0,3}\s{0,3}[=:>]\s{0,3}["']?|(?<![a-z])version[_"']{0,3}\s{0,3}[=:>]\s{0,3}["']?|(?<![\w$%{])version\s{1,3}["']?|-(?:required|minimum|maximum)?version\s{1,3}["']?)(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])/gi;
/** Distinct addresses read from one line: one past the per-finding limit, so a cut shows as `capability-limit`. */
const MAX_LINE_ADDRESSES = MAX_SUBJECTS_PER_FINDING + 1;

/**
 * The bare IPv4 addresses on a line that are not versions or ranges, every
 * octet at most 255, each once. A prefix length after an address, ending
 * where a word would (`/8`, `/24"`, not `/31.sh` or `/24x`), makes it a range
 * only when the address is the range's start (`10.0.0.0/8`,
 * `192.168.1.0/24`); otherwise it is a host and a path (`45.9.148.21/1`), as
 * with `/32`.
 */
function bareIpv4s(line: string): string[] {
  const out = new Set<string>();
  for (const match of line.matchAll(BARE_IPV4)) {
    if (out.size === MAX_LINE_ADDRESSES) break;
    const octets = match[1].split('.').map(Number);
    if (!octets.every((octet) => octet <= 255)) continue;
    const after = match.index + match[1].length;
    const prefix = /^\/(\d{1,2})(?![\w.\/-])/.exec(line.slice(after, after + 4));
    if (prefix !== null && Number(prefix[1]) < 32) {
      const value = octets.reduce((sum, octet) => sum * 256 + octet, 0);
      if (value % 2 ** (32 - Number(prefix[1])) === 0) continue;
    }
    out.add(match[1]);
  }
  return [...out];
}

function addressFact(address: string): CapabilityFact {
  return { kind: 'network', subject: address, attributes: { transport: LOOPBACK.test(address) ? 'local' : 'unknown', address: 'ip' } };
}

/**
 * Network facts for a line of a unit that a threat signal matched: literal
 * URLs, a `/dev/tcp/<host>/` socket, and a bare IPv4 address (not a
 * version). `serviceHosts` are hosts the signal itself named, such as a
 * capture, tunnel, or mining-pool service. A line that names no host gives
 * `unknown`.
 */
/**
 * Whether a capture, tunnel, or pool name is a host: an IPv4 address, or a
 * dotted name of up to 16 labels whose last label is letters or an IDN
 * (`xn--…`).
 */
export function isServiceHost(name: string): boolean {
  if (IPV4.test(name)) return name.split('.').every((octet) => Number(octet) <= 255);
  return /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}\.){1,15}(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$/.test(name);
}

export function threatNetworkFacts(line: string, options: { serviceHosts?: readonly (string | undefined)[] } = {}): CapabilityFact[] {
  const facts: CapabilityFact[] = [];
  // Hosts listed, and the transports each was listed with: a host may be reached over several.
  const hosts = new Map<string, Set<string>>();
  // One past the per-finding limit, so a cut shows as `capability-limit` rather than a silent drop.
  const full = () => hosts.size > MAX_SUBJECTS_PER_FINDING;
  const push = (fact: CapabilityFact) => {
    const transport = String(fact.attributes?.transport);
    let seen = hosts.get(fact.subject);
    if (seen === undefined) {
      if (full()) return;
      hosts.set(fact.subject, (seen = new Set()));
    }
    if (seen.has(transport)) return;
    seen.add(transport);
    facts.push(fact);
  };
  const hostFact = (host: string, transport: UrlTarget['transport']): CapabilityFact => {
    const name = host.toLowerCase();
    const address = IPV4.test(name) ? 'ip' : 'name';
    return { kind: 'network', subject: name, attributes: { transport: LOOPBACK.test(name) ? 'local' : transport, address } };
  };
  const urlFacts = literalUrls(line).map(networkFact).filter((fact) => fact !== UNKNOWN_NETWORK);
  const sockets = new Set([...line.matchAll(DEV_SOCKET)].map((match) => match[1].toLowerCase()));
  // The services a signal named come first, so a long line cannot push them out. A URL or socket for
  // the same host on the line gives it its transports; with neither, its transport is unknown.
  for (const service of options.serviceHosts ?? []) {
    if (service === undefined || service.includes('://')) continue;
    const name = service.trim().toLowerCase();
    if (!isServiceHost(name) || hosts.has(name)) continue;
    const viaUrl = urlFacts.filter((fact) => fact.subject === name);
    for (const fact of viaUrl) push(fact);
    if (sockets.has(name)) push(hostFact(name, 'plaintext'));
    if (viaUrl.length === 0 && !sockets.has(name)) push(hostFact(name, 'unknown'));
  }
  for (const fact of urlFacts) push(fact);
  for (const host of sockets) push(hostFact(host, 'plaintext'));
  for (const address of bareIpv4s(line)) if (!hosts.has(address)) push(hostFact(address, 'unknown'));
  return facts.length === 0 ? [UNKNOWN_NETWORK] : facts;
}

/**
 * Events with no matcher support: Claude Code ignores a `matcher` on them and
 * the hook fires on every occurrence (CURRENT per Claude Code's hooks
 * reference, read 2026-12-06).
 */
export const UNMATCHED_EVENTS: ReadonlySet<string> = new Set([
  'UserPromptSubmit',
  'PostToolBatch',
  'Stop',
  'TeammateIdle',
  'TaskCreated',
  'TaskCompleted',
  'WorktreeCreate',
  'WorktreeRemove',
  'MessageDisplay',
  'CwdChanged',
]);

/**
 * Hook matcher breadth: a missing, empty, or match-everything matcher, or any
 * matcher on an event that ignores it, fires on every event.
 */
export function matcherBreadth(matcher: string | undefined, event?: string): 'specific' | 'all' {
  if (matcher === undefined || (event !== undefined && UNMATCHED_EVENTS.has(event))) return 'all';
  return matchesEveryName(matcher) ? 'all' : 'specific';
}

/** Hook attributes for where a hook fires: its breadth and, when the event reads it, the matcher text. */
export function matcherAttributes(matcher: string | undefined, event: string): Record<string, string> {
  const breadth = matcherBreadth(matcher, event);
  return matcher === undefined || matcher === '' || UNMATCHED_EVENTS.has(event) ? { matcher: breadth } : { matcher: breadth, pattern: matcher };
}

const WORD_CHAR = /[A-Za-z0-9_]/;

/**
 * Whether a matcher, read as a JavaScript regular expression tested against
 * a tool or source name (ASSUMPTION: Claude Code's documented matcher
 * semantics, not anchored), can match every name. An expression that does
 * not compile counts as every name. Otherwise it is specific only when each
 * top-level alternative needs at least one literal word character outside a
 * group, class, or escape, so `Bash|.*`, `*`, `(Bash)?`, `.{1}`, and `^.*$`
 * all count as every name. Compiling does not run the expression; the reader
 * pairs brackets in one pass and reads each character once more, so it is
 * linear in the length.
 */
function matchesEveryName(matcher: string): boolean {
  try {
    new RegExp(matcher);
  } catch {
    return true;
  }
  const n = matcher.length;
  // For each index, the next `>` at or after it (-1 for none): group names end there. Without a
  // named group, `\k` is a plain `k` (JavaScript without the `u` flag), so no `\k<…>` spans to it.
  const nextGt = new Int32Array(n + 1).fill(-1);
  if (hasNamedGroup(matcher)) {
    for (let i = n - 1; i >= 0; i--) nextGt[i] = matcher[i] === '>' ? i : nextGt[i + 1];
  }
  // For a `(` or `[`, the index of its closing bracket.
  const close = new Int32Array(n);
  const open: number[] = [];
  for (let i = 0; i < n; i++) {
    const ch = matcher[i];
    if (ch === '\\') {
      i += escapeLength(matcher, i, nextGt) - 1;
    } else if (ch === '[') {
      // JavaScript classes: `[]` matches nothing and `[^]` matches anything; the first `]` closes.
      let j = i + 1;
      if (matcher[j] === '^') j++;
      while (j < n && matcher[j] !== ']') j += matcher[j] === '\\' ? 2 : 1;
      if (j >= n) return true;
      close[i] = j;
      i = j;
    } else if (ch === '(') {
      open.push(i);
    } else if (ch === ')') {
      if (open.length === 0) return true;
      close[open.pop()!] = i;
    }
  }
  if (open.length > 0) return true;
  // Ranges [start, end) whose top-level alternatives are checked.
  const pending: Array<[number, number]> = [[0, n]];
  while (pending.length > 0) {
    const [start, end] = pending.pop()!;
    let from = start;
    for (let i = start; i <= end; i++) {
      if (i < end && matcher[i] !== '|') {
        if (matcher[i] === '\\') i += escapeLength(matcher, i, nextGt) - 1;
        else if (matcher[i] === '(' || matcher[i] === '[') i = close[i];
        continue;
      }
      // One alternative: [from, i).
      let a = from;
      let b = i;
      from = i + 1;
      while (a < b && matcher[a] === '^') a++;
      while (b > a && matcher[b - 1] === '$' && matcher[b - 2] !== '\\') b--;
      if (a === b) return true;
      if (matcher[a] === '(' && close[a] === b - 1) {
        if (matcher[a + 1] === '?') {
          // `(?:…)` and `(?<name>…)` hold an expression; a lookaround matches no text of its own.
          if (matcher[a + 2] === ':') pending.push([a + 3, b - 1]);
          else if (matcher[a + 2] === '<' && matcher[a + 3] !== '=' && matcher[a + 3] !== '!') {
            const gt = nextGt[a + 3];
            if (gt === -1 || gt >= b - 1) return true;
            pending.push([gt + 1, b - 1]);
          } else return true;
        } else {
          pending.push([a + 1, b - 1]);
        }
        continue;
      }
      if (!needsLiteral(matcher, a, b, close, nextGt)) return true;
    }
  }
  return false;
}

/**
 * Whether the pattern opens a named group: a `(?<` that is not a lookbehind,
 * outside a character class and not escaped (`\(?<` and `[(?<]` are text).
 */
function hasNamedGroup(matcher: string): boolean {
  const n = matcher.length;
  for (let i = 0; i < n; i++) {
    const ch = matcher[i];
    if (ch === '\\') i++;
    else if (ch === '[') {
      // As in matchesEveryName: the first `]` after the class's start closes it.
      let j = i + 1;
      if (matcher[j] === '^') j++;
      while (j < n && matcher[j] !== ']') j += matcher[j] === '\\' ? 2 : 1;
      i = j;
    } else if (ch === '(' && matcher[i + 1] === '?' && matcher[i + 2] === '<' && matcher[i + 3] !== '=' && matcher[i + 3] !== '!') {
      return true;
    }
  }
  return false;
}

/** Characters an escape sequence at `i` spans; the sequence never counts as a literal. */
function escapeLength(matcher: string, i: number, nextGt: Int32Array): number {
  const next = matcher[i + 1];
  if (next === undefined) return 1;
  if (next === 'k' && matcher[i + 2] === '<') {
    // `\k<name>` spans to the next `>`, looked up in the precomputed table so the reader stays linear.
    const gt = i + 3 <= matcher.length ? nextGt[i + 3] : -1;
    return gt === -1 ? 2 : gt - i + 1;
  }
  if (next === 'x' && /^[0-9A-Fa-f]{2}$/.test(matcher.slice(i + 2, i + 4))) return 4;
  if (next === 'u' && /^[0-9A-Fa-f]{4}$/.test(matcher.slice(i + 2, i + 6))) return 6;
  if (next === 'c' && /^[A-Za-z]$/.test(matcher[i + 2] ?? '')) return 3;
  if (next === '0') {
    // A legacy octal escape: `\0` and up to two more octal digits (`\011` is a tab).
    let j = i + 2;
    while (j < matcher.length && j < i + 4 && matcher[j] >= '0' && matcher[j] <= '7') j++;
    return j - i;
  }
  if (next >= '1' && next <= '9') {
    let j = i + 2;
    while (j < matcher.length && j < i + 12 && matcher[j] >= '0' && matcher[j] <= '9') j++;
    return j - i;
  }
  return 2;
}

/**
 * The `{n}`, `{n,}`, or `{n,m}` quantifier at `i` before `end`: its length and
 * whether its minimum is zero. Digits are read without a limit, so a long
 * `{000…0}` is still read as optional; each brace's digits are read at most
 * twice, so the reader stays linear.
 */
function quantifierAt(matcher: string, i: number, end: number): { length: number; optional: boolean } | undefined {
  if (matcher[i] !== '{') return undefined;
  let j = i + 1;
  let optional = true;
  while (j < end && matcher[j] >= '0' && matcher[j] <= '9') {
    if (matcher[j] !== '0') optional = false;
    j++;
  }
  if (j === i + 1) return undefined;
  if (matcher[j] === ',') {
    j++;
    while (j < end && matcher[j] >= '0' && matcher[j] <= '9') j++;
  }
  if (j >= end || matcher[j] !== '}') return undefined;
  return { length: j - i + 1, optional };
}

/** Whether [a, b) needs a literal word character outside any group, class, escape, or quantifier. */
function needsLiteral(matcher: string, a: number, b: number, close: Int32Array, nextGt: Int32Array): boolean {
  for (let i = a; i < b; i++) {
    const ch = matcher[i];
    if (ch === '\\') {
      i += escapeLength(matcher, i, nextGt) - 1;
      continue;
    }
    if (ch === '(' || ch === '[') {
      i = close[i];
      continue;
    }
    if (ch === '{') {
      // A quantifier's digits are not literals; a brace that is not a quantifier is a literal `{`.
      const q = quantifierAt(matcher, i, b);
      if (q) i += q.length - 1;
      continue;
    }
    if (!WORD_CHAR.test(ch)) continue;
    const next = matcher[i + 1];
    if (next === '?' || next === '*') continue;
    if (next === '{' && quantifierAt(matcher, i + 1, b)?.optional) continue;
    return true;
  }
  return false;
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
    case 'count': {
      const a = Number(before[0] ?? 0);
      const b = Number(after[0] ?? 0);
      direction = b > a ? 'widened' : b < a ? 'narrowed' : undefined;
      break;
    }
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
