<div align="center">

# Casefile

### Reviewed admission for agent skills: scan without executing, lock what you approved, verify it has not drifted.

Deterministic, no-execution trust intake for Claude Code skills, plugins, and marketplaces.

<p>
  <a href="https://www.npmjs.com/package/casefile"><img alt="npm version" src="https://img.shields.io/npm/v/casefile?style=flat-square&color=4f46e5"></a>
  <a href="https://github.com/luka-zivkovic/casefile/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/luka-zivkovic/casefile/ci.yml?branch=main&style=flat-square&label=CI"></a>
  <a href="https://github.com/luka-zivkovic/casefile/blob/main/LICENSE"><img alt="MIT license" src="https://img.shields.io/npm/l/casefile?style=flat-square"></a>
  <img alt="Node 20 or newer" src="https://img.shields.io/node/v/casefile?style=flat-square">
</p>

[Install with your coding agent](#install-with-your-coding-agent) · [Quick start](#quick-start) · [How it works](#how-it-works) · [CI](#use-it-in-ci) · [CLI reference](#cli-reference) · [Security](#security-model) · [Documentation](#documentation)

</div>

Casefile reads the bytes of an agent capability and **never runs them**. From those bytes and an operator-owned policy it produces a **reproducible artifact identity and findings** you can review, lets you **lock the exact approved state**, and later **verifies drift** in bytes, policy, findings, report identity, or tool version. It emits **SARIF 2.1.0** and deterministic JSON for CI. Findings are review signals, not verdicts: they describe observable static evidence, not author intent, and a clean scan is not proof of safety.

> [!IMPORTANT]
> Casefile never executes the artifact it scans. It uses static analysis to raise useful review signals and block obvious risks. It cannot prove that an artifact is behaviorally safe.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/assets/workflow-mobile.svg">
    <img src="docs/assets/workflow.svg" width="100%" alt="Casefile scans without executing the artifact, supports human review, locks the reviewed state, and verifies later evidence drift.">
  </picture>
</p>

## At a glance

| | |
|---|---|
| **Executes scanned code** | **Never.** Hooks, scripts, imports, installers, and commands in the artifact are read, not run |
| **Reproducible** | Same readable bytes, policy, and coverage evidence produce the same content hash, findings, and report identity regardless of path or time |
| **Capability manifest** | Every report lists what static analysis observed the artifact can do (hooks, servers, tool grants, runtime fetches, hosts, secret reads, writes outside the artifact, behavior signals) and the content it could not analyze, each entry backed by findings |
| **Lock and verify** | `lock` records the approved state; `verify` classifies later drift in artifact bytes, policy, individual findings, report identity, tool/report version, and capabilities (added, widened, changed, removed, narrowed) |
| **Explicit gaps** | Unreadable, invalid UTF-8, oversized, or skipped files, unparseable configuration, and marketplace sources that were not analyzed are reported as findings; `--strict` fails closed |
| **Operator-owned policy** | Suppressions come from a policy you pass with `--config`, never from the artifact by default; the artifact cannot weaken its own scan |
| **Produces** | Human-readable reports, deterministic JSON, SARIF 2.1.0, and a composite GitHub Action |
| **Scans** | Skills, plugins, and marketplace roots |
| **Finds** | Hooks, MCP and LSP servers, and other commands that run automatically; behavior such as reverse shells, download-and-execute, and credential exfiltration; secret access, network calls, injection patterns, unsafe filesystem behavior, supply-chain issues, and structural problems |
| **Runtime** | Node.js 20 or newer |

### Casefile is not

Drawn from the [product charter](./PRODUCT.md), so the boundary is visible before you adopt it:

- **not a judge of LLM output quality**, and not a decision about whether a prompt, model, or application change should ship;
- **not proof that untrusted code is behaviorally safe** after execution, because it never executes anything;
- **not a runtime proxy**, MCP interceptor, or serving-path guardrail;
- **not a skill authoring, optimization, or automatic remediation tool**;
- **not a claim that zero findings means safe.** Static analysis can miss dynamic or deliberately concealed behavior.

## Install with your coding agent

The repository is also a Claude Code plugin marketplace. From a Claude Code session, add it and install the `casefile` plugin:

```text
/plugin marketplace add luka-zivkovic/casefile
/plugin install casefile@casefile
```

The plugin ships one skill, `inspect-skill`, which teaches the agent to run `npx casefile@latest scan` on a directory before you install it, read the report, keep every finding tied to a file and line, explain findings as review signals rather than verdicts, and offer `lock`/`verify` for drift on a reviewed artifact. It asks before installing anything and never executes the artifact.

Using Codex or another agent? Paste this prompt instead:

> Read https://github.com/luka-zivkovic/casefile README and run `npx casefile@latest scan` on `<path>` before I install it.

Casefile already gates a real marketplace: the [Overclock](https://github.com/luka-zivkovic/overclock) plugin marketplace runs it over its own plugins as a CI gate ([`.github/workflows/casefile.yml`](https://github.com/luka-zivkovic/overclock/blob/master/.github/workflows/casefile.yml)).

## Quick start

Run the latest release directly from npm:

```bash
npx casefile@latest scan ./path/to/skill-or-plugin
```

Or install the CLI globally:

```bash
npm install --global casefile
casefile scan ./path/to/skill-or-plugin
```

Casefile classifies the artifact automatically and prints findings in severity order:

```text
# casefile report — /path/to/plugin

- Artifact type: plugin
- Content hash: sha256:…
- Report identity: sha256:…
- Files scanned: 14

**3 finding(s): 1 critical, 1 warning, 1 info**

- [CRITICAL] capability/eval-download — downloaded content is executed
- [WARNING] capability/network-call — script appears to make a network call
- [INFO] capability/allowed-tools — skill declares allowed tools
```

The default gate exits with code `1` when a critical finding is present. Tighten it for CI with `--fail-on warning`.

## How it works

### 1. Scan before installation

```bash
casefile scan ./plugin --strict --fail-on warning
```

`--strict` fails closed when Casefile cannot completely analyze a file—for example, because it is unreadable, invalid UTF-8, oversized for content analysis, or otherwise skipped—or when a configuration file cannot be parsed or a marketplace entry's source cannot be analyzed.

### 2. Review machine-readable evidence

```bash
casefile scan ./plugin \
  --json \
  --out ./evidence/report.json \
  --no-store
```

For GitHub code scanning and other security tooling, emit SARIF instead:

```bash
casefile scan ./plugin \
  --sarif \
  --out ./evidence/report.sarif \
  --no-store
```

### 3. Lock an approved state

After the scan passes your policy and you have reviewed its findings, record
the accepted state. `lock` performs its own scan but does not replace the
severity gate or human review.

```bash
casefile lock ./plugin \
  --out ../plugin.casefile-lock.json \
  --strict
```

Keep the lock outside the scanned artifact. Every readable artifact byte except the root `.git` directory contributes to the artifact identity, so placing the lock inside would make it self-referential.

### 4. Detect drift later

```bash
casefile verify ./plugin \
  --lock ../plugin.casefile-lock.json \
  --strict
```

Verification distinguishes changes to artifact bytes, policy, tool/report versions, report identity, and individual findings. Locks are path-independent, so the same reviewed bytes produce the same evidence at another location.

It also compares the capability manifest recorded in the lock with the current one, so a reviewer can see what an update can do now that it could not before:

```text
casefile verify: drift detected
...
- capabilities: 2 added, 0 removed, 3 widened, 0 changed, 0 narrowed
  added: server mcp "extra" @ .mcp.json (host: 198.51.100.7; launch: url; transport: plaintext)
  added: network 198.51.100.7 (address: ip; transport: plaintext)
  widened: hook PreToolUse @ hooks/hooks.json: matcher specific → all; pattern Bash → (none)
  widened: server mcp "fetcher" @ .mcp.json: command npx -y some-mcp@1.2.3 → npx -y some-mcp@latest; fetch pinned → unpinned
  widened: runtime-fetch npx some-mcp: pin pinned → unpinned; version @1.2.3 → @latest
```

Any byte change still fails `verify` with exit code 1; the capability classes are evidence attached to that failure (`drift.capabilities` in `--json`), so CI can route a content-only update to a quick re-lock and a widened one to a security owner. An unchanged manifest does not prove an update is safe: the manifest only holds what static analysis observed. A lock whose manifest is not in the canonical form Casefile writes (sorted, nothing repeated), names an attribute that its kind does not use, holds a subject or value longer than Casefile writes, or holds control characters is invalid (exit code 2), and error messages are sanitized like report text.

### The capability manifest

`report.capabilities` (and the lock's `snapshot.capabilities`) lists entries of these kinds, each with a subject, compared attributes, and `evidence` pointers (`ruleId`, `file`, `line`) to the active or suppressed findings that support it:

| Kind | Subject | Attributes |
|---|---|---|
| `hook` | event and declaring file, plus the plugin for inline hooks in a marketplace | `matcher` (`specific` < `all`), `pattern` (the matcher text), `action` (`command`, `url`), `command`, `host`, `occurrences` |
| `server` | MCP or LSP server name and declaring file, plus the plugin for inline servers in a marketplace | `launch`, `program`, `command`, `fetch` (`none` < `pinned` < `unpinned`), `host`, `transport` |
| `shell` | tool grant, `!` steps, settings command, install script, permission mode | `breadth` (`scoped` < `unscoped` < `inherited`), `tools`, `mode`, `action`, `command` |
| `runtime-fetch` | launcher and package, image, or marketplace plugin | `pin` (`pinned` < `unpinned`), `version`, `source` |
| `network` | literal host (from a URL, an IPv6 host in brackets and a URL inside another URL's query included, or a bare IPv4 address on a download or network-call line, a server's arguments, or a behavior signal that contacts a host: on any code line of its unit, a URL host, `/dev/tcp/<host>/`, a bare IPv4 address, or a mining-pool host (read wide: the dotted name after `stratum+tcp://` and after each `@` in its credentials, so a dotted user name or a password can be listed beside the pool; a name with a port after a miner's `-o` (also glued, `-opool…`, or the next item of a list, `"-o", "pool…"`) or `--url` or a config's `"url":` or `'url':`, written with no scheme; or a known pool domain and its subdomains); on its line, the capture or tunnel service it named, listed first so a long line cannot push it out, with every transport the line reaches it over through a URL or `/dev/tcp/` socket), or `unknown` when the host is not written literally. A bare address is kept wherever the text around it is ambiguous; it is left out where it is a version (after `==`, `>=` or another operator, a name and `<` such as `pkg<2.0.0.0`, `^`, `~`, `v=` as a whole word or `VER=`, `version` with no letter before it, ending a name in an assignment, key, or tag such as `NODE_VERSION=` or `<version>` (a camelCase `appVersion =` or `DIVERSION=` is no marker), the word `version` but not a variable such as `$VERSION`, or a flag that names a version such as `--version`, `--node-version`, or `-RequiredVersion`), part of an IPv6 address (with a hex group after `::`), or the start of a range (`10.0.0.0/8`; `45.9.148.21/1` is a host and a path). After a user (`root@…`, also `pkg@1.2.3.4` after `npm`: a four-part version is no npm version), a flag (also glued, as in `-x45.9.148.21`), a protocol or port (`TCP4:`, `8080:`), a name such as `C2_SERVER =`, `C2_V=`, or `DIVERSION=`, or any tag it is a host. | `transport` (`local` < `encrypted` < `unknown` < `plaintext`), `address` |
| `secret-read` | variable name | |
| `write-outside` | `home directory` or `absolute path` | |
| `persistence`, `privilege` | file | `occurrences` |
| `behavior` | file | `signal` (reverse shell, download-and-execute, and the other behavior rules), `occurrences` |
| `opaque-content` | file | `reason` (binary, bytecode, encrypted archive, encoded blob, each incomplete-analysis rule, `capability-limit`) |

How attributes compare:

- An attribute with an order widens when its widest value moves up the order. A hook `matcher` is `all` when it is missing or empty, when any of its alternatives can match every name (`*`, `.*`, `Bash|.*`, an optional group such as `(Bash)?`, `.{1}`, `x{0}`, a match that needs no literal name character outside an escape), or when it does not compile as a JavaScript regular expression. A matcher on an event that ignores matchers (`UserPromptSubmit`, `Stop`, and the others Claude Code's hooks reference lists without matcher support) is `all`. Only the matcher of a hook group, an entry directly under the event, is read; a matcher key inside an action is not, even when the action has a `hooks` list of its own.
- `occurrences` counts what stands behind a hook, behavior, persistence, or privilege entry: each finding, and each hook with a command of its own, counts once (two hooks whose finding messages read the same still count twice). It widens when it grows, so a second hook on the same event, or a second payload in the same file, is not hidden behind an entry that already exists.
- `version`, `program`, `source`, `command` (the command text that runs), and `pattern` (the matcher text, so a hook that moves from `Read` to `Bash` shows) are reported as changed.
- Any other attribute widens when it gains a value and narrows when it loses one.

Entries follow findings. A match Casefile reads as text adds no entry: a behavior signal in a detection pattern, documentation, or an example to avoid, and a download string with no exec call nearby (with the hosts that text names, for every such download on the line: the quoted string around it when that string holds no other network call, read left to right, where a quote that never closes and a quote after a backslash open no string; otherwise the download and its arguments up to `;`, `|`, `&`, `)`, or a quote. A text span starts at the download's own lower-case `curl` or `wget`, not at an earlier `eval`, `source`, or `exec`, ends at the latest where the quoted string it starts in closes, and never covers another network call, another `curl` or `wget` included, so a separate call or secret read on that line still adds its host or variable). A download that reads as text does not stand in for a later one that runs: that one is reported in full. A line-rule match inside a search pattern or a list of regular expressions still has its finding, so it still adds its host or variable: a scanner that lists the hosts it looks for lists them here too.

Bounds keep the manifest small. One finding contributes at most 64 subjects; past that its file is listed as `opaque-content` with reason `capability-limit`. An attribute keeps at most 64 values plus a `…more` marker. Text longer than 160 characters is cut and ends with `…#` and the first 12 hex digits of its SHA-256, so two long names stay distinct. An entry lists at most 16 evidence pointers, the first in canonical order.

Subjects name files, so renaming a file reads as one entry removed and another added.

## Supported artifacts

Pass a directory to `casefile scan <path>`. Casefile determines its type from the files it contains:

| Path contains | Classified as | Scan scope |
|---|---|---|
| `SKILL.md` | Skill | The skill and its bundled resources |
| `.claude-plugin/plugin.json` | Plugin | The plugin, its discovered skills, and skill paths listed in `plugin.json` |
| `.claude-plugin/marketplace.json` or `plugins/*/` | Marketplace | Every plugin under `plugins/` and every marketplace entry with a local source |

Everything below the artifact root except the root `.git` directory contributes to identity when readable, including generated and vendored directories and nested git metadata. Eligible text files are also content-analyzed. Symlinks are recorded but never followed for content analysis. A symlink at a path Claude Code loads on its own (a hook, server, or settings file, or a component file or directory), and a plugin source or component reached through a symlink, is a `scan/symlink-not-analyzed` finding, which fails `--strict`. The name of the root folder does not affect findings or identity.

A marketplace entry whose source is remote (a git URL, GitHub repository, or package), a command, missing, outside the marketplace root (including inside the root `.git` directory), or unrecognized is not fetched or analyzed. Each one is reported as a `scan/marketplace-source-*` finding, which fails `--strict`. To cover such a plugin, check out its pinned source and scan that path.

## What Casefile checks

Every finding contains a rule ID, severity, message, relative file, and optional line number.

| Rule family | Examples |
|---|---|
| `structural/*` | Invalid frontmatter, manifests, versions, names, or routing metadata |
| `resources/*` | Missing references, path traversal, escaping symlinks, oversized skill bodies |
| `quality/*` | Missing guardrails, unused bundled resources, weak routing descriptions |
| `capability/*` | Hooks declared in any location, MCP and LSP servers, settings commands and permission bypasses, `!` shell steps, tool grants and agents that inherit every tool, network calls, secret reads, out-of-tree writes, destructive commands, and behavior in code that runs (reverse shells, download-and-execute, execution of fetched or decoded code, credential exfiltration, host beacons, miners, persistence, privilege escalation, ransomware patterns, capture and paste endpoints, raw-IP URLs) |
| `supplychain/*` | Escaping symlinks, encoded payloads, unauditable binary files, password-protected archives, Python bytecode without source, nested git metadata, install scripts, and runtime fetches or marketplace sources without an exact version, commit, or digest |
| `injection/*` | Prompt-injection phrases, hidden imperatives, zero-width characters, bidi controls, Unicode tag characters, whitespace padding |
| `scan/*` | Incomplete hashing or analysis, invalid policy, a policy read from inside the artifact, unparseable configuration, marketplace sources not analyzed, unreadable input, truncated lines |

Commands are analyzed wherever Claude Code reads them: bundled scripts, hooks, MCP and LSP server commands, settings, `!` steps in commands and skills, `package.json` scripts, and fenced code blocks in model-facing markdown. Hooks and MCP servers declared in skill, command, and agent frontmatter count as declarations. Quoted keys, double-quoted escapes, and `''` in single-quoted values are read, lines may end with CR LF, LF, or a lone CR, and other keys' multi-line quoted values are skipped (a quote that never closes, or one whose skipped lines read as the declaration itself, is a gap); frontmatter YAML outside the supported subset (anchors, aliases, tags, directives, merge and complex keys, top-level flow collections, multi-line plain or quoted scalars inside the declaration, a key declared twice, deep nesting) is a `scan/manifest-unparseable` finding. The same reader also reads every `tools` and `allowed-tools` grant: where it and the tolerant frontmatter parser read different tool names (a quoted key with escapes, a comment, a value continued on the next line), its reading wins; a grant written in a form it does not follow (a flow list over several lines, for one, or a list with items that are not names, whose names, nested lists included, are kept) is a `scan/manifest-unparseable` finding, and an agent with such a grant is not reported as inheriting every tool. A null or empty grant (`tools:`, `tools: ~`, `tools: null`, `tools: ""`, or a null on the line below the key) reads as one that is not there, so an agent with one inherits every tool; a quoted `'null'` is a tool name, and a `null` in a comment is not read. An agent whose frontmatter only the subset reader reads (lone CR line endings) is read the same way. A line that is only a triple-backtick span is read as a one-line code block.

Severity follows where a match sits. A behavior signal is critical in code that runs. The same match is a warning when it appears only in a detection pattern, in a human-facing document such as `README.md` (unless its skill's `SKILL.md` names its path), or in a code block presented as an example to avoid. Each rule runs first on the line without its detection patterns:

- Comments, regex literals, and the arguments of a search command (`grep`, `rg`, `ag`, `ugrep`, `ack`, `semgrep`, `Select-String`, `findstr`) or a pattern call (`re.search(...)`, `.includes(...)`) are removed.
- In a program, and in shell in the arguments of a text tool that runs nothing (`sed`, `awk`, `jq`, `yq`, `perl` or `ruby` with `-n` or `-p`, on a line where every other command that holds a string is a search or only prints it, and whose output reaches no program) or of a call to a function of the script that neither runs its arguments nor hands them to a program, a string that reads as a regex is cut at its regex syntax (escapes, `.*`, groups, classes, counted repeats). The line keeps the piece before the first cut, and each later piece is read as a line of its own, so a pattern such as `curl .* \| sh` falls apart while a command with `#.*` tacked on stays whole up to the `#`. A string that is only words joined by `|` is removed. Other shell commands may hand their strings to a program that runs them (`su -c`, `python -c`, `ssh`, `crontab`, a file run later), so their strings are kept whole. A text tool whose program runs commands (`system(...)`, `print | cmd`, awk's `|&`, `open(F, "|cmd")`, sed's `e` flag and `e` command, `spawn`, `%x`) keeps them too. A here-document fed to Python, Ruby, Perl, or Node is read as code in that language.
- A string is removed whole only where it feeds a pattern reader: a value that reaches a regex call, a match or containment test (`.test`, `.includes`, `in`, `=~`, `-match`), a search command's arguments, argv (`["grep", ...]`), or input (`printf ... | grep -f -`), or a `[[ ... =~ ... ]]` test, through assignments, loops, and callbacks built only from literals and pattern calls. In shell such a line must hold only the assignment (or an array's element lines), and a loop's list (`for p in "${PATTERNS[@]}"`) is followed. A call to a function of the same script that runs nothing and reads its arguments only in search commands also passes patterns.
- A string is kept whole, however it reads, where code runs it: on a line that runs a string, on a line that builds a value such a line uses (directly or through assignments, loops, and callbacks), and, in a program, inside the argument list a runner call opens (not a callback's body) and within two lines before or three after such a line. In shell, a value is also kept whole when a command hands it on: a command named by a variable (`$c`, `sudo $c`), any command but a test, a builtin that runs nothing, a text tool, a search, or a function of the script that does not hand it on, and `echo` or `printf` into a file or into a pipe to a program. This holds even when a search also reads the value. Program runners are process calls, `eval`-like code sinks, `shell=True`, `system`, `exec`, `qx`, `%x`, `Kernel.system`, Ruby and Perl backticks, PHP's shell functions, PowerShell's `Invoke-Expression`, `execa`, `shell.exec`, `require("child_process").exec(...)`, `__import__("os").system(...)`, and `create_subprocess_shell`, also under another name (`sh = os.system`, `from subprocess import *`, `import os, subprocess as sp`, `const { exec: go } = await import("child_process")`). Shell runners are `sh -c`, `eval`, `source`, `.`, a pipe or here-string into an interpreter, a command substitution, and a call to a function of the same script that runs or hands on its arguments (directly, through a name they were copied to, or in a here-document). Quoted text such as `"a | sh"` does not by itself make a shell line run a string.

In Perl, quote-like operators with any delimiter (`qx~...~`, `m{...}`, `s|a|b|`) and `/.../` matches are strings, as are Ruby percent literals (`%x(...)`) and backticks in both, so a `#` inside them does not start a comment. These are static readings. A string that reaches a runner some other way (an object attribute, a function's return value, another file) while a pattern reader also reads it, or a program's command cut apart by regex syntax placed inside it (written to a file and run later, say), is reported as a warning, not passed silently; a command-like string with no regex syntax that nothing reads as a pattern stays critical. A shell call to a function the scanner cannot see (one from a sourced file) keeps its strings, so a pattern passed to it can be critical; a function that passes its arguments to another function of the script is read without following that call, and a JavaScript regex literal that holds a bracket can end a runner call's argument list early. In JavaScript, TypeScript, Python, Ruby, Perl, and PowerShell source, the `capability/pipe-to-shell` and `capability/eval-download` line rules are warnings unless an exec call sits within two lines before or three lines after, or the command is in backticks in a Ruby or Perl script (by its extension, or by its shebang when it has none); the behavior signals still read strings. Structural and missing-resource problems are warnings.

Untrusted text is sanitized before it appears in terminal output, so a scanned artifact or a lock cannot forge report lines, emit terminal escape sequences, or reorder how a line reads. C1 controls, bidirectional controls, invisible format characters (zero-width spaces and joiners, the byte-order mark, tag characters), and other characters Unicode draws as nothing (soft hyphens, variation selectors, fillers) are shown as a `<U+XXXX>` marker everywhere; in a finding message, one presentation selector right after a visible character (the U+FE0F of an emoji) is kept. In finding messages, escape sequences and other C0 controls are removed and line breaks become spaces; file paths and capability manifest text are never shortened, so there every control character is marked too, and a literal `<` that starts what reads as a marker is written `<U+003C>`. Two file names that differ only by such a character, or by a written marker, stay apart; SARIF names the real file; and a lock Casefile writes always reads back, while a lock whose finding text holds raw control characters does not.

## Use it in CI

### GitHub Action

The repository ships a composite Action. It runs `npx --yes casefile@<version> scan` (and `verify` when you pass a lock), never executes the scanned artifact, writes the JSON report and SARIF outside the checkout, exposes them as outputs, and appends severity counts plus the top findings with `file:line` to the job summary:

```yaml
name: Casefile

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # only required with upload-sarif: true
    steps:
      - uses: actions/checkout@v7
      - uses: luka-zivkovic/casefile@main
        with:
          path: ./plugin
          upload-sarif: true
```

By default only critical findings fail the job, the same gate as the CLI. Warnings such as a bundled script that makes a network call are expected for some skills, so they stay visible in the report and job summary without blocking; set `fail-on: warning` when you want them to gate as well.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Artifact directory to scan |
| `config` | | Operator-owned suppression policy passed as `--config` |
| `version` | `0.2.1` | Published `casefile` version run through `npx --yes casefile@<version>`; pin it |
| `fail-on` | `critical` | Severity gate: `critical`, `warning`, or `none`; warnings never block at the default |
| `strict` | `true` | Pass `--strict` so incomplete analysis fails closed |
| `sarif` | `true` | Also write SARIF 2.1.0 and expose it as the `sarif` output |
| `lock` | | Lock file; when set the Action also runs `verify` and fails on drift |
| `upload-sarif` | `false` | Upload the SARIF to GitHub code scanning; the calling job must grant `security-events: write` because an Action cannot grant permissions itself |

Outputs: `exit-code` (`0` gate passed and no drift, `1` gate failed or lock drifted, `2` operational error), `report-json` (path to the JSON report), and `sarif` (path to the SARIF file, empty when `sarif: false`). The Action needs Node.js 20 or newer on the runner; add `actions/setup-node` if your image lacks it. `@main` tracks the default branch; pin a tag or commit SHA once you depend on it.

### Hand-rolled workflow

If you prefer to call the CLI directly, this job fails on warnings, uploads SARIF, and avoids writing to the local scan-history database:

```yaml
name: Casefile

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 20
      - run: npx casefile@latest scan ./plugin --strict --fail-on warning --sarif --out casefile.sarif --no-store
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: casefile.sarif
```

If you do not use GitHub code scanning, remove the upload step and use `--json` or the default text report.

### Reviewed internal artifacts

Casefile may emit warning-level static signals for ordinary network-call patterns, secret-looking environment-variable reads, shell-hook commands, and certain writes outside an artifact. An internally maintained skill may legitimately need those capabilities. Critical composite patterns such as download-and-execute still block under this profile, and the absence of a finding does not prove that a capability is absent. Use a lock to bind the review to the exact artifact bytes and Casefile evidence.

Pin Casefile as an exact development dependency so scans and locks do not drift merely because a newer CLI was published:

```bash
npm install --save-dev --save-exact casefile@0.2.1
```

`0.2.1` is the current release when this example was written. Choose the intended release explicitly, commit both dependency manifests, and update the pin only through the upgrade procedure below.

For initial admission or an intentional update, start from a clean checkout or deterministic staging directory and run:

```bash
npx --no-install casefile scan ./skills/example \
  --strict \
  --fail-on critical \
  --no-store

mkdir -p .casefile/locks
npx --no-install casefile lock ./skills/example \
  --strict \
  --out ./.casefile/locks/example.casefile-lock.json
```

The first command must pass, and a human must review its warnings and the artifact diff before accepting the new lock. The second command records the reviewed bytes and evidence; it does **not** apply the severity gate and therefore cannot replace the first command. Run both against a stable checkout because `lock` performs its own scan. Commit the candidate lock with the artifact change, then have the designated owner review the final lock-bearing commit.

Commit the lock outside the scanned artifact, then require both checks in CI. With the Action, the `lock` input adds the `verify` step and `fail-on: critical` keeps warnings visible but non-blocking:

```yaml
      - uses: luka-zivkovic/casefile@main
        with:
          path: ./skills/example
          version: 0.2.1
          fail-on: critical
          lock: ./.casefile/locks/example.casefile-lock.json
```

The `version` input pins the published release but resolves it through npm at run time rather than through your committed `package-lock.json`. When you need lockfile integrity for the scanner itself, use the pinned-dependency workflow instead:

```yaml
name: Reviewed skill

on: [push, pull_request]

jobs:
  casefile:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 20
          cache: npm
      - run: npm ci
      - name: Reject critical findings or incomplete analysis
        run: >-
          npx --no-install casefile scan ./skills/example
          --strict --fail-on critical --no-store
      - name: Reject unreviewed evidence drift
        run: >-
          npx --no-install casefile verify ./skills/example
          --strict --lock ./.casefile/locks/example.casefile-lock.json
```

This initial profile deliberately has no `--config` or `--trust-artifact-config`: warnings remain visible but non-blocking, critical findings and strict incomplete-analysis findings block, and every artifact-byte change causes lock drift. Keep `--strict` identical on `scan`, `lock`, and `verify`.

Operational requirements:

- Protect the artifact, lock, `package.json`, `package-lock.json`, and workflow. Require designated `CODEOWNERS` approval on the final commit, dismiss stale approvals when any protected input changes, and prevent branch-protection bypass. A lock digest is a checksum, not a signature.
- Generate and commit candidate locks locally; never regenerate or commit a trusted lock automatically in CI. Review the final artifact-and-lock diff in the same change.
- Casefile hashes every readable artifact byte except the root `.git` directory, including generated and vendored files and nested git metadata. Prefer the smallest independently reviewable artifact root. If the repository root is the artifact, scan a deterministic staging directory so the lock can remain in the protected repository, or store the lock in a separately protected repository or evidence store.
- Content identity does not include POSIX file modes. Protect executable-bit changes through the same final-commit review and source-control checks.
- Upgrade Casefile in a dedicated reviewed change: update the exact dependency, run the admission scan, inspect tool/report/finding drift from `verify --json`, and intentionally regenerate the lock.
- The example gates only `./skills/example`. For several artifacts, maintain a protected inventory of artifact-to-lock pairs, repeat both checks at the highest supported artifact granularity (skill, plugin, or marketplace), and make CI fail when a newly discovered artifact is absent from that inventory. Merely repeating hardcoded commands can miss a newly added skill.

Current limitation: strict mode promotes Casefile's named analysis gaps, not every opaque or unparsed input. A configuration file that is not valid JSON is a named gap (`scan/manifest-unparseable`); for a hook file it is also reported as `capability/hook-json-invalid`. `supplychain/binary-file` is a warning for unexpected extensions and info for expected media or font extensions. Review both warning and info findings explicitly; an extension-based classification is not proof that binary content is safe.

## Operator-owned policy

Suppressions must come from a policy controlled by the operator, not from the artifact being assessed:

```json
{
  "ignore": [
    { "ruleId": "capability/network-call", "path": "scripts/" },
    { "ruleId": "supplychain/binary-file" }
  ]
}
```

```bash
casefile scan ./plugin \
  --config ./casefile-policy.json \
  --strict \
  --fail-on warning
```

`ruleId` is required. `path` is an optional relative path that matches that file or everything below it by whole path segments, so `scripts` matches `scripts/run.sh` but not `scripts-old/run.sh`. It is not a glob. Suppressed findings remain in the report as reviewed evidence but do not count toward the exit-code gate. Keys other than `ignore` (for example `$comment`) and entry keys other than `ruleId` and `path` (for example `reason`) are ignored, so a policy can carry its own documentation.

`casefile init [dir]` writes a documented starter `casefile.config.json` with an empty `ignore` list. It refuses to overwrite an existing file, and it never creates a lock: locks come only from `casefile lock` after review. Policy bytes are part of the report identity, so editing the policy is a reviewable change that `verify` reports as policy drift.

A policy passed with `--config` from inside the scanned artifact still applies, but the report adds a `scan/policy-inside-artifact` finding that the policy cannot suppress, because a change to the artifact could also change its suppressions.

Artifact-local `casefile.config.json` and legacy `skillguard.config.json` files are untrusted by default: they are hashed and reported, but they cannot weaken their own scan. `--trust-artifact-config` exists only for explicitly trusted legacy workflows.

## CLI reference

```text
casefile scan <path>
  --json                    emit deterministic JSON
  --sarif                   emit deterministic SARIF 2.1.0
  --out <file>              also write the report to a file
  --db <path>               SQLite history store
  --config <file>           operator-owned suppression policy
  --trust-artifact-config   trust legacy artifact-local policy
  --strict                  fail closed on incomplete analysis
  --fail-on <level>         critical | warning | none
  --no-store                do not record this scan in history

casefile lock <path>
  --out <file>              required; must be outside the artifact
  --config <file>           operator-owned suppression policy
  --strict                  require complete analysis

casefile verify <path>
  --lock <file>             required evidence lock
  --config <file>           current operator-owned policy
  --strict                  require complete analysis
  --json                    emit machine-readable drift

casefile history <path>
  --db <path>               SQLite history store
  --json                    emit JSON rows

casefile init [dir]
  writes a documented starter casefile.config.json into dir (default: .)
  refuses to overwrite; never creates a lock
```

Run `casefile <command> --help` for the complete command help.

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Gate passed, lock written, starter policy written, or verification matched |
| `1` | Finding gate failed or a valid lock has evidence drift |
| `2` | Invalid input, tampered lock, unsafe output path, existing file that `init` refused to overwrite, or I/O failure |

## Evidence and reproducibility

Casefile reports use a deterministic identity derived from:

- tool and report versions;
- artifact type and full content hash;
- strict mode and exact operator-policy bytes;
- the capability manifest;
- active and suppressed findings;
- summary counts.

Absolute paths and scan timestamps are deliberately excluded. Identical bytes and policy therefore produce identical evidence across runs and locations.

Report and lock destinations must resolve outside the artifact. Symlink destinations are rejected, and files are written with same-directory temporary files, `fsync`, and atomic rename.

### Reproducible regression corpus

The checked-in [`benchmark/manifest.json`](./benchmark/manifest.json) contains 31 authored regression artifacts across nine rule families: 24 malicious base/mutation variants and seven benign near-misses.

```bash
npm run benchmark --silent
```

The current gate requires complete recall for the authored malicious cases, exact expected-rule matching, complete mutation retention, and no warning/critical findings on the authored benign cases.

> [!NOTE]
> These are regression-corpus results, not a representative ecosystem benchmark or a claim of broad detection accuracy. The cases were developed alongside the scanner.

The boundary between this corpus and any future independently owned comparison is documented in [ADR-0001](docs/decisions/0001-benchmark-claims-and-corpus-separation.md) and [ADR-0002](docs/decisions/0002-neutral-benchmark-ownership.md).

## Security model

Casefile is designed to support a deliberate trust decision—not replace one.

- Static analysis can miss dynamic or deliberately concealed behavior.
- Casefile does not run hooks, scripts, imports, installers, or commands from scanned artifacts.
- A lock digest is an integrity checksum, not a signature. Store approved locks in a reviewed location if authenticity matters.
- Runtime behavioral probing and sandbox execution are intentionally outside the product boundary.
- Incomplete coverage is explicit; use `--strict` when incomplete analysis must fail closed.

Please report vulnerabilities through GitHub's private vulnerability reporting flow. See [SECURITY.md](./SECURITY.md) for supported versions and disclosure guidance.

## Documentation

| Document | Purpose |
|---|---|
| [PRODUCT.md](./PRODUCT.md) | Authoritative product boundary and trust model |
| [Glossary](./docs/glossary.md) | Shared product and evidence terminology |
| [Architecture decisions](./docs/decisions/README.md) | Accepted and proposed design and claim-boundary decisions |
| [Protocol v1](./protocol/v1/README.md) | Public neutral-benchmark adapter protocol |
| [CHANGELOG.md](./CHANGELOG.md) | Release history |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Development and contribution workflow |
| [SECURITY.md](./SECURITY.md) | Private vulnerability reporting |

## Development

```bash
git clone https://github.com/luka-zivkovic/casefile.git
cd casefile
npm ci
npm run build
npm test
npm run benchmark --silent
```

CI runs the build, the full test suite, and the authored benchmark on Node.js 20 and 22. See [CONTRIBUTING.md](./CONTRIBUTING.md) before proposing a change.

## License

[MIT](./LICENSE) © Luka Živković
