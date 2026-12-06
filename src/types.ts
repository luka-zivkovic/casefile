import type { CapabilityEntry } from './capabilities.js';

export type Severity = 'critical' | 'warning' | 'info';

export interface Finding {
  ruleId: string;
  severity: Severity;
  message: string;
  /** Path relative to the scanned artifact root. */
  file: string;
  line?: number;
}

export type ArtifactType = 'skill' | 'plugin' | 'marketplace';

export interface Artifact {
  type: ArtifactType;
  /** Absolute path of the artifact root. */
  path: string;
  /** sha256 over canonical typed path/digest tuples for every artifact entry. */
  contentHash: string;
}

export interface ReportSummary {
  critical: number;
  warning: number;
  info: number;
  total: number;
  /** Findings suppressed via trusted operator policy (not counted above). */
  suppressed: number;
  filesScanned: number;
}

export interface ReportPolicy {
  /** No suppressions, explicit operator policy, or explicit legacy opt-in. */
  source: 'none' | 'explicit' | 'artifact-legacy';
  /** Fail closed when any content analysis is incomplete. */
  strict: boolean;
  /** SHA-256 of the exact trusted policy bytes, when policy was loaded. */
  contentHash?: string;
}

export interface ReportIdentity {
  algorithm: 'sha256';
  /** Digest of canonical report content, excluding time and absolute paths. */
  digest: string;
}

export interface Report {
  reportVersion: 1;
  tool: { name: string; version: string };
  scannedAt: string;
  artifact: Artifact;
  policy: ReportPolicy;
  /** What static analysis observed the artifact can do (ADR-0004), each entry
   * backed by findings in `findings` or `suppressed`. Not a complete
   * permission list; content that was not analyzed appears as `opaque-content`. */
  capabilities: CapabilityEntry[];
  findings: Finding[];
  /** Findings matched by a trusted suppression-policy rule: still listed,
   * but excluded from the summary counts and exit-code evaluation. */
  suppressed: Finding[];
  summary: ReportSummary;
  /** Stable identity suitable for future locking/signing. */
  identity: ReportIdentity;
}

/** A skill directory discovered inside an artifact. */
export interface SkillRef {
  /** Absolute path to the skill directory (contains SKILL.md). */
  dir: string;
  /** Plugin name if the skill belongs to a plugin, else undefined. */
  plugin?: string;
}

/** Where a marketplace entry's plugin bytes come from, as discovery resolved it. */
export type MarketplaceSourceResolution =
  /** A directory inside the artifact; it is walked, hashed, and analyzed. */
  | { kind: 'local'; dir: string }
  /** A relative path that does not name a walked directory inside the artifact. */
  | { kind: 'missing'; path: string; reason?: string }
  /** A path that resolves outside the analyzed artifact (outside the root, or in the root `.git`). */
  | { kind: 'outside'; path: string; reason?: string }
  /** Bytes fetched from elsewhere (git, url, npm, ...); not part of the artifact. */
  | { kind: 'remote'; source: Record<string, unknown> }
  /** A command that Claude Code runs to locate the plugin. */
  | { kind: 'command'; command: string }
  | { kind: 'unrecognized' };

/** One `plugins[]` entry of a marketplace manifest. */
export interface MarketplaceEntryRef {
  /** Zero-based index in the manifest's `plugins` array. */
  index: number;
  /** Entry name when it is a non-empty string. */
  name?: string;
  /** The raw entry object, or an empty object when the entry is not one. */
  value: Record<string, unknown>;
  source: MarketplaceSourceResolution;
}

/** A plugin directory discovered inside an artifact. */
export interface PluginRef {
  /** Absolute path to the plugin directory. It usually contains
   * .claude-plugin/plugin.json; a marketplace-sourced plugin may not. */
  dir: string;
  /** Marketplace entry that declared this directory, when there is one. */
  entry?: MarketplaceEntryRef;
}

/** The marketplace manifest at the artifact root. */
export interface MarketplaceRef {
  /** Manifest path relative to the artifact root. */
  file: string;
  entries: MarketplaceEntryRef[];
  /** Set when the manifest exists but its plugin list could not be read. */
  error?: string;
}
