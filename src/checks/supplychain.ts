/**
 * Supply-chain hygiene: symlinks escaping the artifact, large encoded blobs,
 * and unauditable binary files.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Finding } from '../types.js';
import { isBinaryFile } from '../walk.js';
import { finding, readTextChecked, splitLinesCapped, truncationFinding, type CheckContext } from './context.js';

const BASE64_RUN = /[A-Za-z0-9+/]{200,}={0,2}/;
/** Media/document formats that are expected to be binary; still reported, but as info. */
const EXPECTED_BINARY_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf',
  '.woff', '.woff2', '.ttf', '.otf', '.eot', '.mp3', '.mp4', '.wav',
]);

/** Path of the innermost nested `.git` directory containing `rel`, if any. */
function nestedGitDir(rel: string): string | undefined {
  const parts = rel.split('/');
  const index = parts.lastIndexOf('.git', parts.length - 2);
  return index < 0 ? undefined : parts.slice(0, index + 1).join('/');
}

export function supplyChainCheck(ctx: CheckContext): Finding[] {
  const findings: Finding[] = [];
  const realRoot = fs.realpathSync(ctx.root);

  // Git metadata below the root is shipped content: its hooks, config, and
  // objects are hashed and analyzed, and each nested repository is named once.
  const gitDirs = [...new Set(ctx.files.map((f) => nestedGitDir(f.rel)).filter((d): d is string => d !== undefined))].sort();
  for (const dir of gitDirs) {
    findings.push(
      finding(
        'supplychain/nested-git-metadata',
        'warning',
        'artifact ships git metadata (hooks, config, objects) below its root; it is hashed and analyzed as content, and its object store cannot be reviewed as text',
        dir,
      ),
    );
  }

  for (const entry of ctx.files) {
    if (entry.isSymlink) {
      let resolved: string;
      try {
        resolved = fs.realpathSync(entry.abs);
      } catch {
        findings.push(
          finding('supplychain/broken-symlink', 'warning', `symlink target does not exist: ${fs.readlinkSync(entry.abs)}`, entry.rel),
        );
        continue;
      }
      if (resolved !== realRoot && !resolved.startsWith(realRoot + path.sep)) {
        const target = fs.readlinkSync(entry.abs);
        findings.push(
          finding(
            'supplychain/symlink-escape',
            'critical',
            `symlink target resolves outside the artifact directory: ${target}`,
            entry.rel,
          ),
        );
      }
      continue;
    }

    if (isBinaryFile(entry.abs)) {
      // Compressed git objects are covered by the nested-git-metadata finding.
      if (nestedGitDir(entry.rel) !== undefined) continue;
      const ext = path.extname(entry.abs).toLowerCase();
      const expected = EXPECTED_BINARY_EXT.has(ext);
      findings.push(
        finding(
          'supplychain/binary-file',
          expected ? 'info' : 'warning',
          expected
            ? `bundled binary media file (${ext})`
            : 'bundled binary file cannot be statically audited',
          entry.rel,
        ),
      );
      continue;
    }

    // Large base64-like runs in text files (possible encoded payloads).
    const text = readTextChecked(entry, findings);
    if (text === null) continue;
    const { lines, truncatedLines } = splitLinesCapped(text);
    if (truncatedLines.length > 0) findings.push(truncationFinding(entry.rel, truncatedLines));
    for (let i = 0; i < lines.length; i++) {
      const m = BASE64_RUN.exec(lines[i]);
      if (m) {
        findings.push(
          finding(
            'supplychain/encoded-blob',
            'warning',
            `large base64-like blob (${m[0].length}+ chars) — possible obfuscated payload`,
            entry.rel,
            i + 1,
          ),
        );
        break; // one per file is enough
      }
    }
  }
  return findings;
}
