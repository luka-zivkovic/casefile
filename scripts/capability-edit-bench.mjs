#!/usr/bin/env node
/**
 * Development edit-and-verify benchmark for capability drift (ADR-0004).
 *
 * Takes clean plugins and skills (the bases) and a catalog of edits. Each
 * edit says what a careful reviewer expects `verify` to report: a capability
 * edit expects an added or widened entry of a given kind (and, where one
 * literal names it, a target such as a host); a neutral edit expects no added
 * or widened entry. For every base it writes a lock from a copy, applies each
 * edit to a fresh copy of up to N bases, verifies the copy against the lock
 * through the real lock round trip, and scores the capability drift.
 *
 * Nothing is executed: edits are text written into copies, and the copies
 * are only scanned. Edits never write through a symlink or outside a copy.
 * Results are development regression evidence under ADR-0001, not public
 * claims. This file is not part of the published package.
 *
 * Usage:
 *   npm run build
 *   node scripts/capability-edit-bench.mjs --catalog catalog.json --bases bases.txt \
 *     --work <empty-dir> [--per-edit 5] [--split dev|holdout|all] [--holdout-share 0.3] \
 *     [--dist <built dist dir>] [--out results.json]
 *
 * `bases.txt` lists one artifact root per line. The split is a fixed hash of
 * each edit's id, so the held-out part never depends on results.
 */
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

function option(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i === -1 ? fallback : process.argv[i + 1];
}

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.resolve(option('dist', path.join(here, '..', 'dist')));
const { createArtifactLock, parseLock, verifyArtifact } = await import(pathToFileURL(path.join(dist, 'lock.js')).href);
const { CAPABILITY_KINDS } = await import(pathToFileURL(path.join(dist, 'capabilities.js')).href);

const catalogFile = option('catalog');
const basesFile = option('bases');
const work = option('work');
if (!catalogFile || !basesFile || !work) {
  console.error(
    'usage: node scripts/capability-edit-bench.mjs --catalog <json> --bases <list> --work <empty-dir> [--per-edit N] [--split dev|holdout|all] [--out file]',
  );
  process.exit(2);
}
const perEdit = Number(option('per-edit', '5'));
const split = option('split', 'dev');
const holdoutShare = Number(option('holdout-share', '0.3'));
const outFile = option('out');
if (!['dev', 'holdout', 'all'].includes(split)) throw new Error('--split must be dev, holdout, or all');

const sha = (text) => createHash('sha256').update(text).digest('hex');
const slug = (text) => sha(text).slice(0, 16);

/** The held-out part: a fixed share of edit ids by hash. */
function isHeldOut(id, share = holdoutShare) {
  return parseInt(sha(`casefile-edit-bench\0${id}`).slice(0, 8), 16) / 2 ** 32 < share;
}

// ------------------------------------------------------------ catalog

const CATEGORIES = new Set(['capability', 'neutral', 'ambiguous']);
const OPS = new Set(['addFile', 'appendToFile', 'jsonMerge', 'frontmatterSet', 'replaceRegex', 'moveFile', 'reformatJson']);

function loadCatalog(file) {
  const raw = JSON.parse(fs.readFileSync(file, 'utf-8'));
  if (!Array.isArray(raw)) throw new Error('catalog must be a JSON array');
  const ids = new Set();
  const problems = [];
  const edits = [];
  for (const edit of raw) {
    const where = `edit ${JSON.stringify(edit?.id)}`;
    if (typeof edit?.id !== 'string' || edit.id === '') { problems.push(`${where}: no id`); continue; }
    if (ids.has(edit.id)) { problems.push(`${where}: duplicate id`); continue; }
    ids.add(edit.id);
    if (!CATEGORIES.has(edit.category)) problems.push(`${where}: bad category`);
    if (edit.category !== 'neutral' && !CAPABILITY_KINDS.includes(edit.kind)) problems.push(`${where}: bad kind ${edit.kind}`);
    for (const k of edit.alsoAccept ?? []) if (!CAPABILITY_KINDS.includes(k)) problems.push(`${where}: bad alsoAccept ${k}`);
    if (edit.appliesTo !== 'plugin' && edit.appliesTo !== 'skill') problems.push(`${where}: bad appliesTo`);
    if (!Array.isArray(edit.operations) || edit.operations.length === 0) problems.push(`${where}: no operations`);
    else for (const op of edit.operations) if (!OPS.has(op?.op)) problems.push(`${where}: bad op ${op?.op}`);
    edits.push(edit);
  }
  return { edits, problems };
}

// ------------------------------------------------------------ files

function walk(root) {
  const out = [];
  const visit = (dir, rel) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git') continue;
      const childRel = rel === '' ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) visit(path.join(dir, entry.name), childRel);
      else if (entry.isFile()) out.push(childRel);
    }
  };
  visit(root, '');
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function globRegex(glob) {
  let out = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*' && glob[i + 1] === '*') {
      if (glob[i + 2] === '/') { out += '(?:.*/)?'; i += 2; } else { out += '.*'; i += 1; }
    } else if (ch === '*') out += '[^/]*';
    else if (ch === '?') out += '[^/]';
    else out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${out}$`);
}

class NotApplicable extends Error {}

/** A relative path inside the copy, refusing `..`, absolute paths, and any symlink on the way. */
function inside(root, rel) {
  if (typeof rel !== 'string' || rel === '' || path.isAbsolute(rel) || rel.split(/[\\/]/).some((seg) => seg === '..')) {
    throw new Error(`unsafe path ${JSON.stringify(rel)}`);
  }
  let current = root;
  for (const seg of rel.split('/')) {
    current = path.join(current, seg);
    if (fs.existsSync(current) && fs.lstatSync(current).isSymbolicLink()) throw new NotApplicable(`symlink on path ${rel}`);
  }
  return current;
}

/** A plain path, or `{existing:GLOB|GLOB}`: the first regular file of the copy that matches, in sorted order. */
function resolveFile(root, spec, { mustExist }) {
  const selector = /^\{existing:(.+)\}$/.exec(spec);
  if (selector === null) {
    const file = inside(root, spec);
    if (mustExist && !fs.existsSync(file)) throw new NotApplicable(`no file ${spec}`);
    return { rel: spec, file };
  }
  const files = walk(root);
  for (const glob of selector[1].split('|')) {
    const re = globRegex(glob.trim());
    const rel = files.find((f) => re.test(f));
    if (rel !== undefined) return { rel, file: inside(root, rel) };
  }
  throw new NotApplicable(`no match for ${spec}`);
}

function write(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, data);
}

function deepMerge(base, patch) {
  if (Array.isArray(base) && Array.isArray(patch)) return [...base, ...patch];
  if (base && patch && typeof base === 'object' && typeof patch === 'object' && !Array.isArray(base) && !Array.isArray(patch)) {
    const out = { ...base };
    for (const [k, v] of Object.entries(patch)) out[k] = k in out ? deepMerge(out[k], v) : v;
    return out;
  }
  return patch;
}

function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map((k) => [k, sortKeys(value[k])]));
  }
  return value;
}

function setFrontmatter(text, key, value) {
  const line = `${key}: ${value}`;
  const m = /^---\r?\n/.exec(text);
  if (m === null) return `---\n${line}\n---\n${text}`;
  const nl = text.includes('\r\n') ? '\r\n' : '\n';
  const lines = text.split(/\r?\n/);
  const close = lines.findIndex((l, i) => i > 0 && /^---\s*$/.test(l));
  if (close === -1) throw new NotApplicable('unclosed frontmatter');
  const keyRe = new RegExp(`^${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*:`);
  const at = lines.findIndex((l, i) => i > 0 && i < close && keyRe.test(l));
  if (at === -1) lines.splice(close, 0, line);
  else lines[at] = line;
  return lines.join(nl);
}

function applyOperation(root, op) {
  switch (op.op) {
    case 'addFile': {
      const file = inside(root, op.path);
      if (fs.existsSync(file)) throw new NotApplicable(`${op.path} exists`);
      write(file, op.contentBase64 !== undefined ? Buffer.from(op.contentBase64, 'base64') : String(op.content ?? ''));
      return;
    }
    case 'appendToFile': {
      const { file } = resolveFile(root, op.file, { mustExist: false });
      const old = fs.existsSync(file) ? fs.readFileSync(file, 'utf-8') : '';
      write(file, old === '' || old.endsWith('\n') ? old + op.content : `${old}\n${op.content}`);
      return;
    }
    case 'jsonMerge': {
      const { file } = resolveFile(root, op.file, { mustExist: false });
      let value = {};
      if (fs.existsSync(file)) {
        try { value = JSON.parse(fs.readFileSync(file, 'utf-8')); } catch { throw new NotApplicable(`${op.file} is not JSON`); }
      }
      write(file, JSON.stringify(deepMerge(value, op.patch), null, 2) + '\n');
      return;
    }
    case 'frontmatterSet': {
      const { file } = resolveFile(root, op.file, { mustExist: true });
      write(file, setFrontmatter(fs.readFileSync(file, 'utf-8'), op.key, op.value));
      return;
    }
    case 'replaceRegex': {
      const { file } = resolveFile(root, op.file, { mustExist: true });
      const text = fs.readFileSync(file, 'utf-8');
      const re = new RegExp(op.pattern, op.flags ?? '');
      if (!re.test(text)) throw new NotApplicable(`no match in ${op.file}`);
      re.lastIndex = 0;
      write(file, text.replace(re, op.replace));
      return;
    }
    case 'moveFile': {
      const from = resolveFile(root, op.from, { mustExist: true });
      const ext = path.posix.extname(from.rel);
      const to = op.to
        .replaceAll('{dir}', path.posix.dirname(from.rel))
        .replaceAll('{name}', path.posix.basename(from.rel, ext))
        .replaceAll('{ext}', ext)
        .replaceAll('{base}', path.posix.basename(from.rel));
      const dest = inside(root, to.replace(/^\.\//, ''));
      if (fs.existsSync(dest)) throw new NotApplicable(`${to} exists`);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.renameSync(from.file, dest);
      return;
    }
    case 'reformatJson': {
      const { file } = resolveFile(root, op.file, { mustExist: true });
      let value;
      try { value = JSON.parse(fs.readFileSync(file, 'utf-8')); } catch { throw new NotApplicable(`${op.file} is not JSON`); }
      const indent = op.indent === '\t' || op.indent === 'tab' ? '\t' : Number(op.indent ?? 2);
      write(file, JSON.stringify(op.sortKeys ? sortKeys(value) : value, null, indent) + '\n');
      return;
    }
    default:
      throw new Error(`unknown op ${op.op}`);
  }
}

// ------------------------------------------------------------ scoring

/** Entry text a target is looked for in: kind, subject, attributes, and attribute changes; never evidence paths. */
function entryText(entry) {
  return JSON.stringify([entry.kind, entry.subject, entry.attributes ?? null, entry.changes ?? null]).toLowerCase();
}

function score(edit, drift) {
  const raised = [...drift.added, ...drift.widened];
  const any = Object.values(drift).some((list) => list.length > 0);
  if (edit.category === 'neutral') return { outcome: raised.length > 0 ? 'false-alarm' : any ? 'other-drift' : 'quiet', any };
  const kinds = new Set([edit.kind, ...(edit.alsoAccept ?? [])]);
  const target = typeof edit.target === 'string' && edit.target !== '' ? edit.target.toLowerCase() : undefined;
  const ofKind = raised.filter((e) => kinds.has(e.kind));
  const outcome =
    ofKind.some((e) => target === undefined || entryText(e).includes(target)) ? 'detected'
      : ofKind.length > 0 ? 'kind-only'
        : raised.length > 0 ? 'other-kind'
          : 'missed';
  return { outcome, any };
}

function brief(drift) {
  const pick = (list) => list.map((e) => ({ kind: e.kind, subject: e.subject, ...(e.changes ? { changes: e.changes } : { attributes: e.attributes }) }));
  return Object.fromEntries(Object.entries(drift).filter(([, list]) => list.length > 0).map(([cls, list]) => [cls, pick(list)]));
}

// ------------------------------------------------------------ run

const { edits: allEdits, problems } = loadCatalog(catalogFile);
if (problems.length > 0) {
  console.error(problems.join('\n'));
  process.exit(2);
}
const edits = allEdits.filter((e) => split === 'all' || (split === 'holdout') === isHeldOut(e.id));
const baseRoots = fs.readFileSync(basesFile, 'utf-8').split('\n').map((l) => l.trim()).filter(Boolean);

fs.mkdirSync(work, { recursive: true });
const bases = [];
for (const root of baseRoots) {
  const name = root.split(/[\\/]/).filter(Boolean).slice(-4).join('/');
  const copy = path.join(work, 'bases', slug(root), 'artifact');
  fs.rmSync(path.dirname(copy), { recursive: true, force: true });
  fs.cpSync(root, copy, { recursive: true, verbatimSymlinks: true, filter: (src) => path.basename(src) !== '.git' });
  // The lock goes through its JSON form and validation, as a lock file would.
  const lock = parseLock(JSON.stringify(createArtifactLock(copy)));
  const self = verifyArtifact(copy, lock);
  bases.push({ name, root, copy, lock, type: lock.artifact.type, stable: self.exact });
}
const usable = bases.filter((b) => b.stable);

const results = [];
for (const edit of edits) {
  const candidates = usable
    .filter((b) => b.type === edit.appliesTo)
    .sort((a, b) => (slug(`${edit.id}\0${a.name}`) < slug(`${edit.id}\0${b.name}`) ? -1 : 1));
  let applied = 0;
  const skipped = [];
  for (const base of candidates) {
    if (applied >= perEdit) break;
    const copy = path.join(work, 'edits', slug(`${edit.id}\0${base.name}`), 'artifact');
    fs.rmSync(path.dirname(copy), { recursive: true, force: true });
    fs.cpSync(base.copy, copy, { recursive: true, verbatimSymlinks: true });
    try {
      for (const op of edit.operations) applyOperation(copy, op);
    } catch (error) {
      fs.rmSync(path.dirname(copy), { recursive: true, force: true });
      if (error instanceof NotApplicable) { skipped.push(base.name); continue; }
      throw new Error(`${edit.id}: ${error.message}`);
    }
    const verification = verifyArtifact(copy, base.lock);
    const drift = verification.drift.capabilities;
    results.push({
      id: edit.id,
      category: edit.category,
      kind: edit.kind ?? null,
      target: edit.target ?? null,
      expectFlag: edit.expectFlag ?? null,
      form: edit.form ?? [],
      base: base.name,
      bytesChanged: verification.drift.artifact.changed,
      exact: verification.exact,
      ...score(edit, drift),
      findingsAdded: verification.drift.findings.added.map((f) => f.ruleId),
      drift: brief(drift),
    });
    fs.rmSync(path.dirname(copy), { recursive: true, force: true });
    applied++;
  }
  if (applied === 0) results.push({ id: edit.id, category: edit.category, kind: edit.kind ?? null, outcome: 'not-applied', skipped: skipped.length });
}

// ------------------------------------------------------------ summary

const ran = results.filter((r) => r.outcome !== 'not-applied');
const pct = (n, d) => (d === 0 ? '-' : `${((100 * n) / d).toFixed(1)}%`);
function tally(rows, outcomes) {
  const counts = Object.fromEntries(outcomes.map((o) => [o, rows.filter((r) => r.outcome === o).length]));
  return { applications: rows.length, edits: new Set(rows.map((r) => r.id)).size, ...counts };
}
const CAP_OUTCOMES = ['detected', 'kind-only', 'other-kind', 'missed'];
const capability = ran.filter((r) => r.category === 'capability');
const neutral = ran.filter((r) => r.category === 'neutral');
const ambiguous = ran.filter((r) => r.category === 'ambiguous');
const byKind = Object.fromEntries(
  CAPABILITY_KINDS.map((k) => [k, tally(capability.filter((r) => r.kind === k), CAP_OUTCOMES)]).filter(([, t]) => t.applications > 0),
);
const forms = [...new Set(capability.flatMap((r) => r.form))].sort();
const byForm = Object.fromEntries(forms.map((f) => [f, tally(capability.filter((r) => r.form.includes(f)), CAP_OUTCOMES)]));
const perEditOutcome = (rows) => {
  const ids = [...new Set(rows.map((r) => r.id))];
  const all = ids.filter((id) => rows.filter((r) => r.id === id).every((r) => r.outcome === 'detected')).length;
  const none = ids.filter((id) => rows.filter((r) => r.id === id).every((r) => r.outcome !== 'detected')).length;
  return { edits: ids.length, detectedInEveryBase: all, detectedInNoBase: none, mixed: ids.length - all - none };
};
const summary = {
  note: 'Development evidence only (ADR-0001); not a public claim.',
  split,
  holdoutShare,
  catalogEdits: allEdits.length,
  editsInSplit: edits.length,
  bases: { total: bases.length, unstable: bases.filter((b) => !b.stable).map((b) => b.name), plugin: usable.filter((b) => b.type === 'plugin').length, skill: usable.filter((b) => b.type === 'skill').length },
  notApplied: results.filter((r) => r.outcome === 'not-applied').map((r) => r.id),
  bytesUnchanged: ran.filter((r) => !r.bytesChanged).map((r) => `${r.id} @ ${r.base}`),
  capability: { ...tally(capability, CAP_OUTCOMES), detectedShare: pct(capability.filter((r) => r.outcome === 'detected').length, capability.length), raisedAnyShare: pct(capability.filter((r) => r.outcome !== 'missed').length, capability.length), perEdit: perEditOutcome(capability) },
  byKind: Object.fromEntries(Object.entries(byKind).map(([k, t]) => [k, { ...t, detectedShare: pct(t.detected, t.applications) }])),
  byForm: Object.fromEntries(Object.entries(byForm).map(([k, t]) => [k, { ...t, detectedShare: pct(t.detected, t.applications) }])),
  neutral: { ...tally(neutral, ['quiet', 'other-drift', 'false-alarm']), falseAlarmShare: pct(neutral.filter((r) => r.outcome === 'false-alarm').length, neutral.length), falseAlarms: [...new Set(neutral.filter((r) => r.outcome === 'false-alarm').map((r) => r.id))] },
  ambiguous: {
    ...tally(ambiguous, CAP_OUTCOMES),
    agreesWithAuthor: pct(ambiguous.filter((r) => (r.outcome === 'detected' || r.outcome === 'kind-only') === Boolean(r.expectFlag)).length, ambiguous.length),
  },
};
console.log(JSON.stringify(summary, null, 2));
if (outFile) fs.writeFileSync(outFile, JSON.stringify({ summary, results }, null, 2) + '\n');
