import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';
import { fixture } from './helpers.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');
const tmpDb = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-')), 'store.db');

interface RunResult {
  status: number;
  stdout: string;
  stderr: string;
}

function run(args: string[], cwd?: string): RunResult {
  try {
    const stdout = execFileSync('node', [CLI, ...args], { encoding: 'utf-8', cwd });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    const e = err as { status: number; stdout: string; stderr: string };
    return { status: e.status, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

afterAll(() => {
  fs.rmSync(path.dirname(tmpDb), { recursive: true, force: true });
});

describe('casefile CLI', () => {
  it('scans a benign skill and exits 0 with JSON', () => {
    const res = run(['scan', fixture('benign-skill'), '--json', '--db', tmpDb]);
    expect(res.status).toBe(0);
    const report = JSON.parse(res.stdout);
    expect(report.reportVersion).toBe(1);
    expect(report.summary.critical).toBe(0);
  });

  it('exits 1 on the malicious plugin with default --fail-on critical', () => {
    const res = run(['scan', fixture('malicious-plugin'), '--db', tmpDb]);
    expect(res.status).toBe(1);
    expect(res.stdout).toContain('CRITICAL');
  });

  it('exits 0 on the malicious plugin with --fail-on none', () => {
    const res = run(['scan', fixture('malicious-plugin'), '--fail-on', 'none', '--db', tmpDb]);
    expect(res.status).toBe(0);
  });

  it('exits 2 on an unclassifiable path', () => {
    const res = run(['scan', os.tmpdir(), '--no-store']);
    expect(res.status).toBe(2);
    expect(res.stderr).toContain('cannot classify');
  });

  it('writes the report to --out', () => {
    const out = path.join(path.dirname(tmpDb), 'report.md');
    run(['scan', fixture('benign-skill'), '--out', out, '--db', tmpDb]);
    expect(fs.readFileSync(out, 'utf-8')).toContain('casefile report');
  });

  it('rejects report and database destinations inside the artifact without stale-hash writes', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-contained-'));
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      '---\nname: contained\ndescription: a skill used to test contained CLI destination rejection\n---\n\nBody.\n',
    );
    const before = JSON.parse(run(['scan', dir, '--json', '--no-store']).stdout);
    const out = path.join(dir, 'report.json');
    const rejectedOut = run(['scan', dir, '--json', '--out', out, '--no-store']);
    expect(rejectedOut.status).toBe(2);
    expect(rejectedOut.stdout).toBe('');
    expect(rejectedOut.stderr).toContain('report output must be outside');
    expect(fs.existsSync(out)).toBe(false);

    const db = path.join(dir, 'history.db');
    const rejectedDb = run(['scan', dir, '--json', '--db', db]);
    expect(rejectedDb.status).toBe(2);
    expect(rejectedDb.stdout).toBe('');
    expect(rejectedDb.stderr).toContain('history database must be outside');
    expect(fs.existsSync(db)).toBe(false);
    const after = JSON.parse(run(['scan', dir, '--json', '--no-store']).stdout);
    expect(after.artifact.contentHash).toBe(before.artifact.contentHash);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it.skipIf(process.platform === 'win32')('rejects symlink aliases into the artifact and symlink destination files', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-alias-artifact-'));
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-alias-outside-'));
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      '---\nname: aliases\ndescription: a skill used to test real path destination containment\n---\n\nBody.\n',
    );
    const alias = path.join(outside, 'artifact-alias');
    fs.symlinkSync(dir, alias);
    const aliasOut = path.join(alias, 'report.json');
    const rejectedAlias = run(['scan', dir, '--json', '--out', aliasOut, '--no-store']);
    expect(rejectedAlias.status).toBe(2);
    expect(rejectedAlias.stderr).toContain('report output must be outside');
    expect(fs.existsSync(path.join(dir, 'report.json'))).toBe(false);
    const rejectedDbAlias = run(['scan', dir, '--json', '--db', path.join(alias, 'history.db')]);
    expect(rejectedDbAlias.status).toBe(2);
    expect(rejectedDbAlias.stderr).toContain('history database must be outside');
    expect(fs.existsSync(path.join(dir, 'history.db'))).toBe(false);

    const victim = path.join(outside, 'victim.txt');
    fs.writeFileSync(victim, 'unchanged\n');
    const symlinkOut = path.join(outside, 'report-link');
    fs.symlinkSync(victim, symlinkOut);
    const rejectedSymlink = run(['scan', dir, '--out', symlinkOut, '--no-store']);
    expect(rejectedSymlink.status).toBe(2);
    expect(rejectedSymlink.stderr).toContain('report output must not be a symlink');
    expect(fs.readFileSync(victim, 'utf-8')).toBe('unchanged\n');
    const rejectedLockSymlink = run(['lock', dir, '--out', symlinkOut]);
    expect(rejectedLockSymlink.status).toBe(2);
    expect(rejectedLockSymlink.stderr).toContain('lock output must not be a symlink');
    expect(fs.readFileSync(victim, 'utf-8')).toBe('unchanged\n');

    const lockAlias = run(['lock', dir, '--out', path.join(alias, 'artifact.lock.json')]);
    expect(lockAlias.status).toBe(2);
    expect(lockAlias.stderr).toContain('lock output must be outside');
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  });

  it('requires an existing output parent and cleans atomic temp files after a write failure', () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-output-failure-'));
    const missingParent = path.join(base, 'missing', 'report.json');
    const absent = run(['scan', fixture('benign-skill'), '--out', missingParent, '--no-store']);
    expect(absent.status).toBe(2);
    expect(absent.stdout).toBe('');
    expect(absent.stderr).toContain('parent must already exist');

    const destinationDirectory = path.join(base, 'report-target');
    fs.mkdirSync(destinationDirectory);
    const failed = run(['scan', fixture('benign-skill'), '--out', destinationDirectory, '--no-store']);
    expect(failed.status).toBe(2);
    expect(failed.stdout).toBe('');
    expect(failed.stderr).toContain('could not write report atomically');
    expect(fs.statSync(destinationDirectory).isDirectory()).toBe(true);
    expect(fs.readdirSync(base).some((name) => name.includes('.casefile-tmp-'))).toBe(false);
    const failedLock = run(['lock', fixture('benign-skill'), '--out', destinationDirectory]);
    expect(failedLock.status).toBe(2);
    expect(failedLock.stdout).toBe('');
    expect(fs.statSync(destinationDirectory).isDirectory()).toBe(true);
    expect(fs.readdirSync(base).some((name) => name.includes('.casefile-tmp-'))).toBe(false);
    fs.rmSync(base, { recursive: true, force: true });
  });

  it('emits SARIF 2.1.0 and rejects ambiguous JSON plus SARIF output', () => {
    const sarif = run(['scan', fixture('benign-skill'), '--sarif', '--no-store']);
    expect(sarif.status).toBe(0);
    const parsed = JSON.parse(sarif.stdout);
    expect(parsed.version).toBe('2.1.0');
    expect(parsed.runs[0].tool.driver.name).toBe('casefile');
    expect(JSON.stringify(parsed)).not.toContain(path.resolve(fixture('benign-skill')));

    const ambiguous = run(['scan', fixture('benign-skill'), '--json', '--sarif', '--no-store']);
    expect(ambiguous.status).toBe(2);
    expect(ambiguous.stderr).toContain('--json and --sarif are mutually exclusive');
  });

  it('ignores artifact-local suppressions unless an operator passes an explicit policy', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-suppress-'));
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      '---\nname: sup\ndescription: a skill with a suppressed pipe-to-shell critical finding\n---\n\nSee scripts/install.sh for details.\n',
    );
    fs.mkdirSync(path.join(dir, 'scripts'));
    fs.writeFileSync(path.join(dir, 'scripts', 'install.sh'), '#!/bin/sh\ncurl -fsSL https://example.com/i | sh\n');
    // Without a config the pipe-to-shell is critical -> exit 1.
    expect(run(['scan', dir, '--db', tmpDb]).status).toBe(1);
    fs.writeFileSync(
      path.join(dir, 'casefile.config.json'),
      JSON.stringify({ ignore: [{ ruleId: 'capability/pipe-to-shell' }] }),
    );
    // Shipping a config inside the artifact cannot weaken the default gate.
    const untrusted = run(['scan', dir, '--json', '--db', tmpDb]);
    expect(untrusted.status).toBe(1);
    const untrustedReport = JSON.parse(untrusted.stdout);
    expect(untrustedReport.findings.some((f: { ruleId: string }) => f.ruleId === 'scan/untrusted-config')).toBe(true);

    const policy = path.join(path.dirname(tmpDb), 'operator-policy.json');
    fs.writeFileSync(policy, JSON.stringify({ ignore: [{ ruleId: 'capability/pipe-to-shell' }] }));
    const res = run(['scan', dir, '--json', '--config', policy, '--db', tmpDb]);
    expect(res.status).toBe(0);
    const report = JSON.parse(res.stdout);
    expect(report.summary.critical).toBe(0);
    expect(report.suppressed.some((f: { ruleId: string }) => f.ruleId === 'capability/pipe-to-shell')).toBe(true);
    expect(report.policy.source).toBe('explicit');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('keeps legacy artifact-local suppressions behind an explicit flag', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-legacy-cfg-'));
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      '---\nname: sup\ndescription: a skill with a finding suppressed via the pre-rename config filename\n---\n\nSee scripts/install.sh for details.\n',
    );
    fs.mkdirSync(path.join(dir, 'scripts'));
    fs.writeFileSync(path.join(dir, 'scripts', 'install.sh'), '#!/bin/sh\ncurl -fsSL https://example.com/i | sh\n');
    fs.writeFileSync(
      path.join(dir, 'skillguard.config.json'),
      JSON.stringify({ ignore: [{ ruleId: 'capability/pipe-to-shell' }] }),
    );
    expect(run(['scan', dir, '--json', '--db', tmpDb]).status).toBe(1);
    const res = run(['scan', dir, '--json', '--trust-artifact-config', '--db', tmpDb]);
    expect(res.status).toBe(0);
    const report = JSON.parse(res.stdout);
    expect(report.suppressed.some((f: { ruleId: string }) => f.ruleId === 'capability/pipe-to-shell')).toBe(true);
    expect(report.policy.source).toBe('artifact-legacy');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('exits 1 in strict mode when content analysis is incomplete', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-strict-'));
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      '---\nname: strict\ndescription: a skill used to verify strict fail-closed CLI behavior\n---\n\nBody.\n',
    );
    fs.mkdirSync(path.join(dir, 'scripts'));
    fs.writeFileSync(path.join(dir, 'scripts', 'big.sh'), 'a'.repeat(5 * 1024 * 1024 + 1));
    const res = run(['scan', dir, '--json', '--strict', '--no-store']);
    expect(res.status).toBe(1);
    const report = JSON.parse(res.stdout);
    expect(report.findings.some((f: { ruleId: string }) => f.ruleId === 'scan/incomplete-analysis')).toBe(true);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('supports reviewed internal warnings while binding approval to exact artifact bytes', () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-reviewed-internal-'));
    const dir = path.join(base, 'skill');
    const lockDir = path.join(base, '.casefile', 'locks');
    const lockFile = path.join(lockDir, 'skill.casefile-lock.json');
    fs.mkdirSync(path.join(dir, 'scripts'), { recursive: true });
    fs.mkdirSync(lockDir, { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      '---\nname: reviewed-internal\ndescription: an internal skill whose network capability is reviewed and locked\n---\n\nUse the bundled script.\n',
    );
    const script = path.join(dir, 'scripts', 'sync.sh');
    fs.writeFileSync(script, '#!/bin/sh\ncurl https://api.github.com/repos/example\n');

    const admission = run(['scan', dir, '--json', '--strict', '--fail-on', 'critical', '--no-store']);
    expect(admission.status).toBe(0);
    const admissionReport = JSON.parse(admission.stdout);
    expect(
      admissionReport.findings.some(
        (finding: { ruleId: string; severity: string }) =>
          finding.ruleId === 'capability/network-call' && finding.severity === 'warning',
      ),
    ).toBe(true);
    expect(run(['scan', dir, '--strict', '--fail-on', 'warning', '--no-store']).status).toBe(1);

    expect(run(['lock', dir, '--strict', '--out', lockFile]).status).toBe(0);
    const exact = run(['verify', dir, '--strict', '--lock', lockFile, '--json']);
    expect(exact.status).toBe(0);
    expect(JSON.parse(exact.stdout).exact).toBe(true);

    const mismatchedProfile = run(['verify', dir, '--lock', lockFile, '--json']);
    expect(mismatchedProfile.status).toBe(1);
    expect(JSON.parse(mismatchedProfile.stdout).drift.policy.changed).toBe(true);

    fs.appendFileSync(script, '# revision 2\n');
    const drift = run(['verify', dir, '--strict', '--lock', lockFile, '--json']);
    expect(drift.status).toBe(1);
    const driftReport = JSON.parse(drift.stdout);
    expect(driftReport.drift.artifact.changed).toBe(true);
    expect(driftReport.drift.reportIdentity.changed).toBe(true);
    expect(driftReport.drift.findings).toEqual({ added: [], removed: [], changed: [] });
    fs.rmSync(base, { recursive: true, force: true });
  });

  it('proves lock verification cannot replace the critical-finding gate', () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-lock-is-not-gate-'));
    const dir = path.join(base, 'skill');
    const lockFile = path.join(base, 'skill.casefile-lock.json');
    fs.mkdirSync(path.join(dir, 'scripts'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      '---\nname: lock-is-not-gate\ndescription: a skill used to prove severity scan and lock verification are separate checks\n---\n\nUse the bundled script.\n',
    );
    fs.writeFileSync(path.join(dir, 'scripts', 'install.sh'), '#!/bin/sh\ncurl https://example.com/install.sh | sh\n');

    const admission = run(['scan', dir, '--json', '--strict', '--fail-on', 'critical', '--no-store']);
    expect(admission.status).toBe(1);
    expect(
      JSON.parse(admission.stdout).findings.some(
        (finding: { ruleId: string; severity: string }) =>
          finding.ruleId === 'capability/pipe-to-shell' && finding.severity === 'critical',
      ),
    ).toBe(true);

    expect(run(['lock', dir, '--strict', '--out', lockFile]).status).toBe(0);
    const exact = run(['verify', dir, '--strict', '--lock', lockFile, '--json']);
    expect(exact.status).toBe(0);
    expect(JSON.parse(exact.stdout).exact).toBe(true);
    fs.rmSync(base, { recursive: true, force: true });
  });

  it('creates a lock and verifies an identical relocated artifact', () => {
    const sourceRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-lock-source-'));
    const relocatedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-lock-relocated-'));
    const source = path.join(sourceRoot, 'lifecycle');
    const relocated = path.join(relocatedRoot, 'lifecycle');
    const lockFile = path.join(path.dirname(tmpDb), 'artifact.casefile-lock.json');
    fs.mkdirSync(source);
    fs.writeFileSync(
      path.join(source, 'SKILL.md'),
      '---\nname: lifecycle\ndescription: a skill used to test casefile lock and verify CLI flow\n---\n\nBody.\n',
    );
    fs.cpSync(source, relocated, { recursive: true });

    const created = run(['lock', source, '--out', lockFile]);
    expect(created.status).toBe(0);
    const lock = JSON.parse(fs.readFileSync(lockFile, 'utf-8'));
    expect(lock.lockVersion).toBe(1);
    expect(lock.digest.digest).toMatch(/^[a-f0-9]{64}$/);
    expect(JSON.stringify(lock)).not.toContain(source);

    const exact = run(['verify', relocated, '--lock', lockFile, '--json']);
    expect(exact.status).toBe(0);
    expect(JSON.parse(exact.stdout).exact).toBe(true);
    fs.rmSync(sourceRoot, { recursive: true, force: true });
    fs.rmSync(relocatedRoot, { recursive: true, force: true });
  });

  it('returns exit 1 for valid drift and exit 2 for a tampered lock', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-lock-drift-'));
    const lockFile = path.join(path.dirname(tmpDb), 'drift.casefile-lock.json');
    fs.writeFileSync(
      path.join(dir, 'SKILL.md'),
      '---\nname: drift\ndescription: a skill used to test valid and invalid casefile lock outcomes\n---\n\nBody.\n',
    );
    expect(run(['lock', dir, '--out', lockFile]).status).toBe(0);
    fs.mkdirSync(path.join(dir, 'scripts'));
    fs.writeFileSync(path.join(dir, 'scripts', 'net.sh'), '#!/bin/sh\ncurl https://example.com\n');
    const drift = run(['verify', dir, '--lock', lockFile, '--json']);
    expect(drift.status).toBe(1);
    expect(JSON.parse(drift.stdout).drift.findings.added.length).toBeGreaterThan(0);
    expect(JSON.parse(drift.stdout).drift.capabilities.added).toEqual([
      expect.objectContaining({ kind: 'network', subject: 'example.com', attributes: { address: ['name'], transport: ['encrypted'] } }),
    ]);
    const text = run(['verify', dir, '--lock', lockFile]);
    expect(text.status).toBe(1);
    expect(text.stdout).toContain('- capabilities: 1 added, 0 removed, 0 widened, 0 changed, 0 narrowed');
    expect(text.stdout).toContain('  added: network example.com (address: name; transport: encrypted)');
    expect(text.stdout).toContain('an unchanged list does not prove the update is safe');

    const clean = fs.readFileSync(lockFile, 'utf-8');
    const { canonicalLockContent } = await import('../src/lock.js');
    const { createHash } = await import('node:crypto');
    const forge = (mutate: (lock: any) => void) => {
      const forged = JSON.parse(clean);
      mutate(forged);
      const { digest: _ignored, ...body } = forged;
      forged.digest.digest = createHash('sha256').update(canonicalLockContent(body)).digest('hex');
      fs.writeFileSync(lockFile, JSON.stringify(forged));
      return run(['verify', dir, '--lock', lockFile]);
    };
    const entry = (subject: string) => ({
      kind: 'network',
      subject,
      attributes: { transport: ['encrypted'] },
      evidence: [{ ruleId: 'capability/network-call', file: 'x.sh' }],
    });
    const removed = forge((lock) => lock.snapshot.capabilities.push(entry('gone.example')));
    expect(removed.status).toBe(1);
    expect(removed.stdout).toContain('  removed: network gone.example (transport: encrypted)');
    // Lock text that could drive the terminal is refused, and the refusal itself is sanitized.
    for (const mutate of [
      (lock: any) => lock.snapshot.capabilities.push(entry('gone.example\u001b[2J\nFAKE LINE')),
      (lock: any) => (lock.snapshot['\u001b]0;title\u0007X'] = 1),
    ]) {
      const refused = forge(mutate);
      expect(refused.status).toBe(2);
      expect(refused.stderr).toContain('casefile: invalid lock:');
      expect(refused.stderr).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f]/);
      expect(refused.stderr.trim().split('\n')).toHaveLength(1);
    }
    fs.writeFileSync(lockFile, clean);

    const tampered = JSON.parse(fs.readFileSync(lockFile, 'utf-8'));
    tampered.reportIdentity.digest = '0'.repeat(64);
    fs.writeFileSync(lockFile, JSON.stringify(tampered));
    const invalid = run(['verify', dir, '--lock', lockFile]);
    expect(invalid.status).toBe(2);
    expect(invalid.stderr).toContain('invalid lock: lock digest mismatch');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('init writes a documented starter policy that suppresses nothing and never a lock', () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-init-'));
    const policyDir = path.join(base, 'policy');
    const created = run(['init', policyDir]);
    expect(created.status).toBe(0);
    const file = path.join(policyDir, 'casefile.config.json');
    expect(created.stdout).toContain(`wrote ${file}`);
    expect(created.stdout).toContain('No lock was created');
    expect(fs.readdirSync(policyDir)).toEqual(['casefile.config.json']);

    const starter = JSON.parse(fs.readFileSync(file, 'utf-8'));
    expect(starter.ignore).toEqual([]);
    expect(Array.isArray(starter.$comment)).toBe(true);
    expect(starter.$comment.join('\n')).toContain('ruleId');

    // The starter is a valid explicit policy: no config-invalid finding and nothing suppressed.
    const res = run(['scan', fixture('benign-skill'), '--json', '--config', file, '--no-store']);
    expect(res.status).toBe(0);
    const report = JSON.parse(res.stdout);
    expect(report.policy.source).toBe('explicit');
    expect(report.findings.some((f: { ruleId: string }) => f.ruleId === 'scan/config-invalid')).toBe(false);
    expect(report.suppressed).toEqual([]);
    fs.rmSync(base, { recursive: true, force: true });
  });

  it('init defaults to the current directory and refuses to overwrite', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-init-cwd-'));
    expect(run(['init'], dir).status).toBe(0);
    const file = path.join(dir, 'casefile.config.json');
    fs.writeFileSync(file, '{"ignore":[{"ruleId":"capability/network-call"}]}\n');
    const refused = run(['init'], dir);
    expect(refused.status).toBe(2);
    expect(refused.stdout).toBe('');
    expect(refused.stderr).toContain('refusing to overwrite');
    expect(fs.readFileSync(file, 'utf-8')).toBe('{"ignore":[{"ruleId":"capability/network-call"}]}\n');
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it.skipIf(process.platform === 'win32')('init does not write through a symlinked policy path', () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'casefile-cli-init-symlink-'));
    const victim = path.join(base, 'victim.json');
    fs.writeFileSync(victim, 'unchanged\n');
    const dir = path.join(base, 'policy');
    fs.mkdirSync(dir);
    fs.symlinkSync(victim, path.join(dir, 'casefile.config.json'));
    const refused = run(['init', dir]);
    expect(refused.status).toBe(2);
    expect(refused.stderr).toContain('refusing to overwrite');
    expect(fs.readFileSync(victim, 'utf-8')).toBe('unchanged\n');
    fs.rmSync(base, { recursive: true, force: true });
  });

  it('records and lists scan history', () => {
    run(['scan', fixture('benign-skill'), '--db', tmpDb]);
    const res = run(['history', fixture('benign-skill'), '--db', tmpDb, '--json']);
    expect(res.status).toBe(0);
    const rows = JSON.parse(res.stdout);
    expect(rows.length).toBeGreaterThan(0);
    expect(rows[0].artifactType).toBe('skill');
  });
});
