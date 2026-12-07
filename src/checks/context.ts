import * as fs from 'node:fs';
import * as path from 'node:path';
import { decodeUtf8Fatal, MAX_SCAN_FILE_BYTES } from '../io.js';
import type { ArtifactType, Finding, MarketplaceRef, PluginRef, Severity, SkillRef } from '../types.js';
import type { WalkEntry } from '../walk.js';

export interface CheckContext {
  /** Absolute artifact root. */
  root: string;
  type: ArtifactType;
  skills: SkillRef[];
  plugins: PluginRef[];
  /** All files under the artifact root (symlinks not followed). */
  files: WalkEntry[];
  /** The root marketplace manifest, when the artifact has one. */
  marketplace?: MarketplaceRef;
}

export type Check = (ctx: CheckContext) => Finding[];

export function relTo(root: string, abs: string): string {
  const rel = path.relative(root, abs);
  return rel === '' ? '.' : rel.split(path.sep).join('/');
}

export function finding(
  ruleId: string,
  severity: Severity,
  message: string,
  file: string,
  line?: number,
): Finding {
  const f: Finding = { ruleId, severity, message, file };
  if (line !== undefined) f.line = line;
  return f;
}

/**
 * Global per-line length cap for regex-based line checks. Lines longer than
 * this are truncated before any pattern runs against them, so no rule regex
 * can be weaponized into a ReDoS with a pathological long line.
 */
export const MAX_LINE_LENGTH = 2000;

export { MAX_SCAN_FILE_BYTES } from '../io.js';

export interface CappedLines {
  lines: string[];
  /** 1-indexed line numbers that were truncated to MAX_LINE_LENGTH. */
  truncatedLines: number[];
}

/** Split text into lines, truncating overlong lines for regex safety. */
export function splitLinesCapped(text: string): CappedLines {
  const lines = text.split(/\r?\n/);
  const truncatedLines: number[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].length > MAX_LINE_LENGTH) {
      lines[i] = lines[i].slice(0, MAX_LINE_LENGTH);
      truncatedLines.push(i + 1);
    }
  }
  return { lines, truncatedLines };
}

/**
 * Standard truncation finding. Message is deterministic so identical findings
 * emitted by multiple checks for the same file dedupe in the report.
 */
export function truncationFinding(rel: string, truncatedLines: number[]): Finding {
  return finding(
    'scan/line-truncated',
    'info',
    `${truncatedLines.length} line(s) longer than ${MAX_LINE_LENGTH} chars were truncated for line-based checks`,
    rel,
    truncatedLines[0],
  );
}

/**
 * Read a file for content checks, skipping (and reporting) unreadable or
 * oversized files instead of aborting the scan. Returns null when skipped.
 */
export function readTextChecked(entry: { abs: string; rel: string }, findings: Finding[]): string | null {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(entry.abs);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'UNKNOWN';
    findings.push(
      finding('scan/unreadable-file', 'info', `file could not be read and was skipped (${code})`, entry.rel),
    );
    return null;
  }
  if (stat.isSymbolicLink()) {
    findings.push(
      finding(
        'scan/symlink-not-analyzed',
        'info',
        'symlink target content was not analyzed; only the link target text is covered by artifact identity',
        entry.rel,
      ),
    );
    return null;
  }
  if (stat.size > MAX_SCAN_FILE_BYTES) {
    findings.push(
      finding(
        'scan/file-too-large',
        'info',
        `file is ${stat.size} bytes (limit ${MAX_SCAN_FILE_BYTES}); content checks skipped; readable bytes remain covered by artifact identity`,
        entry.rel,
      ),
    );
    return null;
  }
  try {
    return decodeUtf8Fatal(fs.readFileSync(entry.abs), entry.rel);
  } catch (err) {
    if ((err as Error).message === `${entry.rel} is not valid UTF-8`) {
      findings.push(finding('scan/invalid-utf8', 'info', 'file is not valid UTF-8 and content checks were skipped', entry.rel));
      return null;
    }
    const code = (err as NodeJS.ErrnoException).code ?? 'UNKNOWN';
    findings.push(
      finding('scan/unreadable-file', 'info', `file could not be read and was skipped (${code})`, entry.rel),
    );
    return null;
  }
}

/** Human-facing project documents by file name: Claude Code does not load them as instructions. */
export const HUMAN_DOC_NAME = /^(readme|changelog|changes|history|news|contributing|license|licence|security|code_of_conduct|authors|notice)(\.[a-z]+)?$/i;

/**
 * A test for human-facing documents (a README, changelog, license, ...) that
 * no skill points the agent to. A document whose path inside a skill appears
 * in that skill's SKILL.md is model-facing, whatever its name.
 */
export function humanDocTest(ctx: CheckContext): (rel: string) => boolean {
  const skills: { prefix: string; text: string }[] = [];
  for (const skill of ctx.skills) {
    const rel = relTo(ctx.root, path.join(skill.dir, 'SKILL.md'));
    const text = readTextChecked({ abs: path.join(skill.dir, 'SKILL.md'), rel }, []);
    if (text === null) continue;
    const dir = relTo(ctx.root, skill.dir);
    skills.push({ prefix: dir === '.' ? '' : `${dir}/`, text });
  }
  return (rel) => {
    if (!HUMAN_DOC_NAME.test(path.posix.basename(rel))) return false;
    return !skills.some((s) => rel.startsWith(s.prefix) && s.text.includes(rel.slice(s.prefix.length)));
  };
}

export interface Fence {
  /** Index of the opening fence line. */
  open: number;
  /** Index of the closing fence line; undefined when the fence is never closed. */
  close: number | undefined;
  /** The info string after the opening fence. */
  info: string;
}

/**
 * Fenced code blocks by line index, as CommonMark reads them: a fence closes
 * on a line of the same character, at least as long, with no info string.
 */
export function fenceRanges(lines: string[]): Fence[] {
  const out: Fence[] = [];
  let open: { index: number; marker: string; info: string } | null = null;
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s{0,3}(`{3,}|~{3,})(.*)$/.exec(lines[i]);
    if (!m) continue;
    if (open === null) {
      if (m[1][0] === '`' && m[2].includes('`')) continue; // an inline code span, not a fence
      open = { index: i, marker: m[1], info: m[2] };
    } else if (m[1][0] === open.marker[0] && m[1].length >= open.marker.length && m[2].trim() === '') {
      out.push({ open: open.index, close: i, info: open.info });
      open = null;
    }
  }
  if (open !== null) out.push({ open: open.index, close: undefined, info: open.info });
  return out;
}

/** Index of the first line after YAML frontmatter, or 0 when there is none. */
export function bodyStart(lines: string[]): number {
  if (lines.length === 0 || lines[0].trim() !== '---') return 0;
  for (let i = 1; i < lines.length; i++) if (lines[i].trim() === '---') return i + 1;
  return 0;
}
