import { createHash } from 'node:crypto';
import { buildManifest, canonicalManifest, renderCapabilitySummary } from './capabilities.js';
import type { Artifact, Finding, Report, ReportPolicy, Severity } from './types.js';

export const TOOL_NAME = 'casefile';
export const TOOL_VERSION = '0.2.1';
export const REPORT_VERSION = 1 as const;

const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, warning: 1, info: 2 };

/** ANSI/VT escape sequences (CSI like `ESC[31m` plus two-char `ESC X` forms). */
const ANSI_ESCAPES = /\u001B\[[0-9;?]*[ -\/]*[@-~]|\u001B[@-_]/g;
/** C0 control chars and DEL: removed from message text (newlines and tabs first collapse to a space). */
const CONTROL_CHARS = /[\u0000-\u001F\u007F]/g;
/**
 * C1 controls (U+009B is a one-byte CSI on some terminals), bidirectional
 * marks, overrides, and isolates that can reorder how a line displays, and
 * invisible format characters (zero-width spaces and joiners, word joiners,
 * the byte-order mark, interlinear annotation): shown as a visible
 * `<U+XXXX>` marker, so two names that differ only by one stay distinct.
 */
const MARKED_CHARS = /[\u0080-\u009F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\uFFF9-\uFFFB]/g;
/** Every character MARKED_CHARS marks, plus C0 controls, DEL, and the line and paragraph separators. */
const ALL_MARKED_CHARS = /[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\uFFF9-\uFFFB]/g;

function marker(ch: string): string {
  return `<U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}>`;
}

function compareText(a: string, b: string): number {
  return a === b ? 0 : a < b ? -1 : 1;
}

/**
 * Sanitize untrusted text (finding messages quote artifact content verbatim)
 * so it cannot forge report lines or emit terminal escape sequences:
 * newlines/tabs collapse to a single space, ANSI escapes and other C0 control
 * characters are stripped, and C1 controls, bidi controls, and invisible
 * format characters become a visible `<U+XXXX>` marker.
 */
export function sanitizeText(text: string): string {
  return text
    .replace(ANSI_ESCAPES, '')
    .replace(/[\r\n\t\u2028\u2029]+/g, ' ')
    .replace(CONTROL_CHARS, '')
    .replace(MARKED_CHARS, marker);
}

/**
 * Mark untrusted names and commands without removing anything: every control,
 * bidi, and invisible format character becomes a `<U+XXXX>` marker. Used for
 * finding paths and capability manifest text, where removing a character
 * could merge two names into one, or turn a file name into `..` or an
 * absolute path. The result is unchanged by `sanitizeText`.
 */
export function markControls(text: string): string {
  return text.replace(ALL_MARKED_CHARS, marker);
}

function sanitizeFinding(f: Finding): Finding {
  return { ...f, message: sanitizeText(f.message), file: markControls(f.file) };
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      compareText(a.file, b.file) ||
      compareText(a.ruleId, b.ruleId) ||
      (a.line ?? 0) - (b.line ?? 0) ||
      compareText(a.message, b.message),
  );
}

/** Drop exact duplicates (several checks may emit the same hygiene finding). */
function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = `${f.ruleId}\0${f.severity}\0${f.file}\0${f.line ?? ''}\0${f.message}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function withoutAbsoluteRoot(text: string, root: string): string {
  const roots = new Set([root, root.split('\\').join('/'), root.split('/').join('\\')]);
  let canonical = text;
  for (const candidate of roots) {
    if (candidate !== '') canonical = canonical.split(candidate).join('<artifact-root>');
  }
  return canonical;
}

export function canonicalizeFinding(f: Finding, artifactRoot: string): Finding {
  const base: Finding = {
    ruleId: f.ruleId,
    severity: f.severity,
    message: withoutAbsoluteRoot(f.message, artifactRoot),
    file: withoutAbsoluteRoot(f.file, artifactRoot),
  };
  if (f.line !== undefined) base.line = f.line;
  return base;
}

/**
 * Stable report statement for future lockfiles and signatures. Presentation
 * metadata (`scannedAt`, absolute `artifact.path`) is deliberately excluded;
 * all paths that remain are finding paths relative to the artifact root.
 */
export function canonicalReportContent(report: Omit<Report, 'identity'> | Report): string {
  const canonical = {
    schema: 'casefile-report-identity/v1',
    reportVersion: report.reportVersion,
    tool: { name: report.tool.name, version: report.tool.version },
    artifact: { type: report.artifact.type, contentHash: report.artifact.contentHash },
    policy:
      report.policy.contentHash === undefined
        ? { source: report.policy.source, strict: report.policy.strict }
        : { source: report.policy.source, strict: report.policy.strict, contentHash: report.policy.contentHash },
    capabilities: canonicalManifest(report.capabilities),
    findings: report.findings.map((f) => canonicalizeFinding(f, report.artifact.path)),
    suppressed: report.suppressed.map((f) => canonicalizeFinding(f, report.artifact.path)),
    summary: {
      critical: report.summary.critical,
      warning: report.summary.warning,
      info: report.summary.info,
      total: report.summary.total,
      suppressed: report.summary.suppressed,
      filesScanned: report.summary.filesScanned,
    },
  };
  return JSON.stringify(canonical);
}

export function buildReport(
  artifact: Artifact,
  findings: Finding[],
  filesScanned: number,
  suppressed: Finding[] = [],
  policy: ReportPolicy = { source: 'none', strict: false },
): Report {
  // Built from the findings as the checks emitted them: their capability facts are attached to those objects.
  // Subjects and evidence come from artifact-relative text; marked as finding paths are, so evidence matches them.
  const capabilities = buildManifest([...findings, ...suppressed], markControls);
  const sorted = sortFindings(dedupe(findings.map(sanitizeFinding)));
  const sortedSuppressed = sortFindings(dedupe(suppressed.map(sanitizeFinding)));
  const count = (s: Severity) => sorted.filter((f) => f.severity === s).length;
  const reportWithoutIdentity: Omit<Report, 'identity'> = {
    reportVersion: REPORT_VERSION,
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    scannedAt: new Date().toISOString(),
    artifact,
    policy,
    capabilities,
    findings: sorted,
    suppressed: sortedSuppressed,
    summary: {
      critical: count('critical'),
      warning: count('warning'),
      info: count('info'),
      total: sorted.length,
      suppressed: sortedSuppressed.length,
      filesScanned,
    },
  };
  const digest = createHash('sha256').update(canonicalReportContent(reportWithoutIdentity)).digest('hex');
  return { ...reportWithoutIdentity, identity: { algorithm: 'sha256', digest } };
}

const BADGE: Record<Severity, string> = {
  critical: 'CRITICAL',
  warning: 'WARNING ',
  info: 'INFO    ',
};

function findingLine(f: Finding): string {
  const loc = f.line !== undefined ? `${f.file}:${f.line}` : f.file;
  return `- [${BADGE[f.severity].trim()}] ${f.ruleId} — ${sanitizeText(f.message)} (${loc})`;
}

/** Human-readable rendering (used for both terminal output and --out markdown). */
export function renderMarkdown(report: Report): string {
  const { artifact, summary } = report;
  const lines: string[] = [];
  lines.push(`# casefile report — ${artifact.path}`);
  lines.push('');
  lines.push(`- Artifact type: ${artifact.type}`);
  lines.push(`- Content hash: sha256:${artifact.contentHash}`);
  lines.push(`- Report identity: sha256:${report.identity.digest}`);
  lines.push(
    report.policy.contentHash === undefined
      ? `- Scan policy: ${report.policy.source}, strict=${report.policy.strict}`
      : `- Scan policy: ${report.policy.source}, strict=${report.policy.strict} (sha256:${report.policy.contentHash})`,
  );
  lines.push(`- Scanned at: ${report.scannedAt} (casefile v${report.tool.version}, report v${report.reportVersion})`);
  lines.push(`- Files scanned: ${summary.filesScanned}`);
  lines.push('');
  lines.push(...renderCapabilitySummary(report.capabilities));
  lines.push('');
  lines.push(
    `**${summary.total} finding(s): ${summary.critical} critical, ${summary.warning} warning, ${summary.info} info**`,
  );
  if (report.findings.length > 0) {
    lines.push('');
    for (const f of report.findings) lines.push(findingLine(f));
  } else {
    lines.push('');
    lines.push('No findings. This is a static scan only: it cannot prove behavioral safety.');
  }
  if (report.suppressed.length > 0) {
    lines.push('');
    lines.push(
      `**${report.suppressed.length} suppressed finding(s)** (matched by trusted policy; excluded from exit-code evaluation):`,
    );
    for (const f of report.suppressed) lines.push(`  ${findingLine(f)}`);
  }
  lines.push('');
  lines.push(
    '_Static analysis only: absence of findings is not proof of behavioral safety._',
  );
  return lines.join('\n');
}
