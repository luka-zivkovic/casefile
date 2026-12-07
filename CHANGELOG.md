# Changelog

All notable changes to Casefile are recorded here.

## Unreleased

- Capability manifest and capability drift (ADR-0004, accepted 2026-12-06).
  Every report has a `capabilities` list of what static analysis observed the
  artifact can do: hooks (event, matcher breadth, action, host), MCP and LSP
  servers, tool grants and permission modes, runtime fetches with their pin
  state, hosts, secret reads, writes outside the artifact, persistence,
  privilege escalation, other behavior signals, and content that was not
  analyzed. Each entry points to the findings that support it; matches that
  are only text add none. The manifest is part of report identity and of the
  lock (`snapshot.capabilities`), in the v1 formats, so locks written by
  earlier builds no longer validate. `casefile verify` adds `capabilities`
  drift (added, removed, widened, changed, narrowed) to its text and JSON
  output; exit codes do not change. The text report starts with a short
  capability summary. One finding contributes at most 64 subjects, past
  which its file is listed with reason `capability-limit`.
- The manifest does not hide an update behind an entry it already has:
  hook, behavior, persistence, and privilege entries count their findings
  (`occurrences`); hooks, servers, settings commands, install scripts, and
  `!` steps carry the `command` that runs, and servers their full program;
  inline hooks and servers in a marketplace name their plugin; hosts on the
  line a behavior signal matched, and in a server's arguments, are `network`
  entries; text cut at 160 characters keeps a digest of the whole. A hook
  matcher that can match every name (`Bash|.*`, `.{1}`, `x{0}`) or does not
  compile is `all`, and only the matcher of a hook group directly under the
  event is read. An entry lists at most 16 evidence pointers. Locks must
  hold the manifest in canonical form, with the attributes each kind uses,
  text no longer than Casefile writes, and no control characters; every
  lock Casefile writes for the fixtures and benchmark cases validates.
- Long hook matchers, tool grants, and permission rules are read in linear
  time (a padded `allowed-tools: Bash(` line took seconds before).
- Error messages are sanitized like report text. C1 controls, bidirectional
  controls, invisible format characters, and other characters drawn as
  nothing (soft hyphens, variation selectors, tag characters) are shown as a
  `<U+XXXX>` marker; a message keeps one presentation selector after a
  visible character, as in an emoji. File paths and manifest text mark every
  control character instead of removing it, and write a literal `<` that
  starts a marker as `<U+003C>`, so two file names that differ only by one,
  or by a written marker, stay apart. SARIF URIs name the real file.
  `casefile lock` checks that the lock it writes reads back, and `verify`
  refuses a lock whose finding text holds raw control characters.
- Tool grants are read with the YAML subset reader as well as the tolerant
  parser (a quoted key with escapes, a comment, a continued value); a grant
  in YAML Casefile does not read is `scan/manifest-unparseable`, not an
  inherited grant, and a list with items that are not names keeps every
  name in it, nested lists included. A null or empty grant (`tools:`,
  `tools: ~`, `tools: null`, also on the line below the key, not in a
  comment) reads as absent, so an agent with one inherits every tool; so
  does an agent with lone CR line endings and no grant.
- Hooks record their matcher text (`pattern`, reported as changed), and a
  matcher on an event that ignores matchers reads as `all`. `\k` without a
  named group (a `(?<` in a class or after `\(` is not one) and legacy
  octal escapes such as `\011` are read as JavaScript reads them. Hosts on
  any code line of a unit with a host-contacting signal, including bare
  IPv4 addresses (kept where the text around them is ambiguous: after a
  user, `pkg@1.2.3.4` after `npm` included, a flag, a protocol or port, a
  variable, or any tag; not version numbers, IPv6 parts, or the start of a
  range) and mining-pool hosts (read wide: the name after `stratum+…://`
  and after each `@` in its credentials, with subdomains, or as an
  address; a name with a port after a miner's `-o` (also glued, or the
  next item of a list) or `--url` or a config's `"url":` or `'url':`), are
  `network` entries, and so is a bare address on a download or
  network-call line. A host a signal names is listed before the line's
  other hosts, a host keeps every transport its unit reaches it over (its
  URLs and `/dev/tcp/` sockets), and the limit counts distinct hosts: a
  pool or service name that is no host shape, a pool name repeated in
  other letter case, and a URL repeated for one host take no room. An
  IPv6 URL host in brackets is read, and so is a URL inside another URL's
  query.
- A download that reads as text (no exec call nearby) no longer takes the
  place of a later download in the same file that runs: that one is
  reported at its own severity. Every download string on such a line is
  read as text, and quoted strings are read left to right; a quote that
  never closes, or one after a backslash, opens no string. A download's
  text span starts at its own lower-case `curl` or `wget`, ends at the
  latest where the string it starts in closes, and never covers another
  network call on the line, another `curl` or `wget` included.
- In Ruby and Perl files, `system "…"`, `exec "…"`, and Ruby `spawn "…"`
  without parentheses count as a call that runs a download on the same
  line wherever they stand (`Kernel.system`, a block, a condition, a
  method argument, an evaluated string), so `system "curl … | sh"` is no
  longer read as text. On the lines around a download, only such a call
  outside every string and off a whole-line comment counts, so printed
  install hints and prose such as `"operating system '%s'"` stay text. An
  `eval`, `instance_eval`, `class_eval`, or `module_eval` near a download
  also counts as a call, unless it takes a block (`instance_eval do`,
  `instance_eval(&block)`), runs shell text (`eval $(opam env)`), reads as
  prose (a word and then another word, or a word that ends a sentence:
  `eval the printed exports`, `eval them.`), or evaluates a constant
  string or `q{…}` literal with no code after it on the line and, for a
  quoted string, nothing joined to it (`eval "use JSON::PP; 1"`,
  `eval q{use JSON::PP; 1}`, shell's `eval "$(pyenv init -)" 2>/dev/null`).
  So `eval Base64.decode64(…)`, `eval sprintf(…)`, `eval "sys" + "tem cmd"`,
  `eval cmd`, and `eval @code` count. A heredoc opened on a line after
  `system`, `exec`, `spawn`, `popen` (`popen3` included), `capture2`,
  `capture3`, `qx`, or `%x` runs its body (`io.puts <<~SH` in an
  `IO.popen("sh", "w")` block included), to the end of the file when no
  terminator follows; so does one opened with backticks or inside
  backticks. Such a call or opener inside interpolation is code
  (`"#{system(<<~SH)}"`, `%x(#{<<~SH})`, Perl `system "@{[ <<EOF ]}"`). A
  symbol is such a call only where it names one (`send(:system, <<~SH)`,
  `public_method(:system)`, `send(*[:system, …])`), not as a value
  (`role: :system`, `receive(:system)`); a key or keyword argument
  (`system:`, `system =>`, Perl `{system}`) never is. Heredoc names may be
  empty or quoted with any characters, use non-ASCII letters, or follow
  Perl's `<< "EOF"` and `<<\EOF`; a terminator must stand alone on its
  line, indented only after `<<~` or `<<-`. A `#` line that holds
  interpolation the file's language runs is read, not skipped as a
  comment, and a call in it counts: Ruby `#{…}`; Perl `@{…}` or `${…}`
  around more than a name (not shell's `${VAR:-x}`), `$#{…}`, or a
  subscript that holds more than a name, number, or variable (`$x[ `…` ]`,
  not `$ENV{HOME}` or `$ARGV[0]`).
- Development harnesses, not published: `scripts/capability-edit-bench.mjs`
  applies a catalog of edits to clean plugins and skills and scores what
  `verify` reports; `scripts/capability-replay.mjs` replays marketplace
  updates. Their results are development evidence under ADR-0001.
- Capture and tunnel host patterns bound their labels as DNS does, so a
  long run of `a-a-a-…` no longer takes seconds per line.
- New `capability/agent-inherits-tools` (info): an agent with no `tools`
  field gets every tool of the session, MCP tools included.

- Launch baseline (ADR-0003): the report version restarts at 1 and the
  artifact content hash uses the `casefile-artifact-content/v1` basis, so
  every digest and lock changes. Locks from earlier builds report drift;
  `casefile verify` now names tool and report-version drift in its text
  output. The next release bumps the package, tool, plugin, and action
  versions together.

- Every auto-run surface is now analyzed or reported as a coverage gap.
  Discovery resolves every `marketplace.json` entry: local sources (any path,
  `metadata.pluginRoot`, `"./"`) are scanned, and remote, command, missing,
  outside, and unrecognized sources become `scan/marketplace-source-*`
  findings that fail `--strict`. Unpinned remote sources are flagged
  (`supplychain/unpinned-marketplace-source`).
- New surface analysis reads:
  - hooks from every declaring location (inline or by path in
    `plugin.json`, marketplace entries, settings);
  - MCP and LSP servers;
  - settings commands and permission bypasses;
  - `!` shell steps in commands and skills;
  - command and agent tool grants;
  - `package.json` scripts.

  Each command runs through the line rules and runtime-fetch pinning analysis
  (`supplychain/unpinned-runtime-fetch`). An unparseable configuration file is
  a coverage gap (`scan/manifest-unparseable`).
- Further surfaces and gaps:
  - `hooks` and `mcpServers` declared in skill, command, and agent
    frontmatter are analyzed like manifest declarations, with quoted keys
    and double-quoted escapes resolved, lines ended by CR LF, LF, or a lone
    CR, and other keys' multi-line quoted values skipped; YAML outside the
    supported subset (anchors, aliases, tags, directives, merge and complex
    keys, top-level flow collections, multi-line plain or quoted scalars
    inside the declaration, a key declared twice, deep nesting) is a
    `scan/manifest-unparseable` gap, as is another key's quoted value that
    never closes or whose lines read as the declaration; `''` inside a
    single-quoted value is a quote;
  - an agent with `permissionMode: bypassPermissions` is reported
    (`capability/settings-permission-bypass`, warning);
  - skill paths listed in `plugin.json` `skills` or a marketplace entry are
    scanned;
  - a plugin source or component reached through a symlink, or a symlink
    at an auto-run path, is a `scan/symlink-not-analyzed` gap;
  - a source or component inside the root `.git` directory is reported as
    outside the artifact, not scanned.
- Report identity and coverage fixes:
  - only the root `.git` is excluded from the walk, so nested git metadata is
    hashed, analyzed, and reported (`supplychain/nested-git-metadata`);
  - the root folder name no longer affects findings or report identity;
  - comment lines are skipped only in languages where they are comments.

  These change report identities, so existing locks report drift.
- New deterministic behavior signals for code that runs (bundled scripts,
  manifest and command shell steps, and fenced code blocks in model-facing
  markdown):
  - reverse shells and tunnel connections;
  - download-and-execute, including split downloads and Python or JavaScript
    droppers;
  - execution of fetched or decoded code;
  - credentials or an environment snapshot reaching an upload call;
  - host-identity beacons;
  - crypto miners;
  - persistence that installs a payload;
  - setuid and sudoers privilege escalation;
  - encryption across the home directory;
  - fork bombs;
  - capture and paste endpoints, and public raw-IP URLs.

  File signals cover password-protected zip archives (each central directory
  is read from its end record, so prepended data or an archive joined to
  another does not hide an entry; past 64 end records, or when a directory
  cannot be read, every record header is checked instead),
  Python bytecode without source, and whitespace padding in model-facing
  text.

  Each rule first runs on the line without its detection patterns:
  - comments, regex literals, and the arguments of search commands (`grep`,
    `rg`, `ag`, `ugrep`, `ack`, `semgrep`, `Select-String`, `findstr`) and
    pattern calls (`re.search(...)`, `.includes(...)`) are removed;
  - in a program, in shell in the arguments of a text tool that runs nothing
    (`sed`, `awk`, `jq`, `yq`, `perl -n`/`-p`) on a line whose other strings
    are only search arguments or printed, with no pipe into a program, and in a call to a function of the script that
    neither runs nor hands on its arguments, a string that reads as a regex is
    cut at its regex syntax: the line keeps the piece before the first cut and
    each later piece is read as a line of its own, so `curl .* \| sh` falls
    apart while a command with `#.*` tacked on stays whole up to the `#`.
    Other shell commands keep their strings whole, since they may hand them to
    a program that runs them (`su -c`, `python -c`, `ssh`, `crontab`, a file
    run later), as does a text tool whose program runs commands. A
    here-document fed to Python, Ruby, Perl, or Node is read as that language;
  - a string is removed whole only where it feeds a pattern reader (a regex
    call, a match or containment test, a search command's arguments, argv, or
    input, a `[[ ... =~ ... ]]` test) through values built only from literals
    and pattern calls, including a shell loop's list, or is passed to a
    function of the same script that reads its arguments only in search
    commands;
  - a string is kept whole where code runs it: on a line that runs a string,
    on a line that builds a value such a line uses, in a program inside the
    argument list a runner call opens (not a callback's body) and within two
    lines before or three after such a line, and in shell where a command
    hands the value on (a command named by a variable, `sudo $c`, `su -c
    "$c"`, `echo "$c" | at now`, `echo "$c" >> ~/.bashrc`), even when a search
    also reads it. Runners include process calls, code sinks, `shell=True`,
    `system`, `exec`, `qx`, `%x`, `Kernel.system`, Ruby and Perl backticks,
    PHP's shell functions, `Invoke-Expression`, `execa`, `shell.exec`,
    `require("child_process")` and `__import__("os")` calls,
    `create_subprocess_shell`, these under another name (including `from
    subprocess import *` and `await import("child_process")`), and in shell
    `sh -c`, `eval`, `source`, `.`, pipes and here-strings into an
    interpreter, command substitutions, and calls to a function of the same
    script that runs or hands on its arguments.

  In Perl, quote-like operators with any delimiter and `/.../` matches are
  strings, as are Ruby percent literals and backticks in both, so a `#`
  inside them does not start a comment. A match found only once detection
  patterns are put back is a warning "(in a detection pattern)". A match in
  a human-facing document (a README-like file that its skill's `SKILL.md`
  does not name), or in a code block presented as an example to avoid, is
  also a warning. A line that is only a triple-backtick span
  (```` ```cmd``` ````) is read as a one-line code block.
- Severity recalibration:
  - structural and missing-resource findings are warnings;
  - injection override phrases stay critical in plain prose, while quoted,
    fenced, documentary, and concealment-phrase matches are warnings;
  - in JavaScript, TypeScript, Python, Ruby, Perl, and PowerShell source,
    the `capability/pipe-to-shell` and `capability/eval-download` line rules
    are critical only when an exec call (`subprocess`, `os.system`, `exec`,
    `spawn`, `qx`, `%x`, `Open3`, and the like) sits within two lines before
    or three lines after, or the command is in backticks in a Ruby or Perl
    script (by its extension, or by its shebang when it has none);
    otherwise they are warnings "(as text, with no exec call nearby)". The
    behavior signals still read string contents, so a pipe-to-shell from a
    raw IP, tunnel, capture service, or plain HTTP URL, and a decode piped
    into a shell, stay critical inside a string.
- Policy `path` entries now match whole path segments (`scripts` no longer
  matches `scripts-old/`). A `--config` policy read from inside the scanned
  artifact adds an unsuppressible `scan/policy-inside-artifact` finding.
- Added ADR-0004 (Proposed): a capability manifest and capability-diff
  verification. It is not implemented.

- Renamed the sibling evaluator-evidence product Coeval to Rubrist in
  `PRODUCT.md`, `AGENTS.md`, and the vendored glossary and implementation
  batches (owner decision, 2026-09-22). Casefile's name, CLI, and outputs are
  unchanged; `launch/` drafts stay as historical material.
- The GitHub Action now defaults `fail-on` to `critical`, matching the CLI, so
  warnings such as a bundled script's network call stay visible in the report
  and job summary without failing the job; set `fail-on: warning` to gate on
  them.
- Repositioned the README to lead with reviewed admission plus lock and
  verify: no execution, reproducible identity and findings, explicit coverage
  gaps, operator-owned policy, drift verification, and SARIF for CI. Added a
  "Casefile is not" boundary list drawn from `PRODUCT.md`. Detection rules
  remain documented below the lifecycle story.
- Added `casefile init [dir]`, which writes a documented starter
  `casefile.config.json` operator policy with an empty `ignore` list. It
  refuses to overwrite an existing file and never creates a lock.
- Added a composite GitHub Action (`uses: luka-zivkovic/casefile@main`) with
  `scripts/action-run.sh`. It runs the published CLI through `npx --yes
  casefile@<version>`, writes JSON and SARIF outside the artifact, optionally
  verifies a reviewed lock and fails on drift, exposes `exit-code`,
  `report-json`, and `sarif` outputs, and appends severity counts plus top
  findings with `file:line` to the job summary. SARIF upload is opt-in and
  requires the caller to grant `security-events: write`.
- The `inspect-skill` plugin skill now points operators at `casefile init`
  for a starter policy while still refusing to write policy for the artifact.
- Added a Claude Code plugin marketplace layout (`.claude-plugin/marketplace.json`
  and `plugins/casefile`) with an `inspect-skill` skill, so a coding agent can
  install Casefile in one line and scan an artifact before installing it. The
  README documents the install commands, a paste-a-prompt alternative for other
  agents, and Overclock's CI use of Casefile as a gate.
- Added public contribution and security-reporting guidance.
- Documented a lock-first CI workflow for reviewed internal capabilities, with
  exact tool pinning and separate severity and evidence-drift checks.
- Removed legacy exploratory third-party scan reports from the product
  repository; comparative evidence belongs to the separately governed neutral
  benchmark workflow.
- Documented npm-first installation in the README.
- Corrected stale documentation: the README no longer hardcodes a test count,
  and the launch kit no longer repeats the resolved naming step or links to the
  removed exploratory scan reports; comparative evidence is pointed at the
  neutral benchmark workflow instead.

## 0.2.1 — 2026-08-24

- Corrected the published package version identity so the CLI, package and Git
  tag report the same version.

## 0.2.0 — 2026-08-24

- Added deterministic lock and verify workflows with typed drift evidence.
- Added operator-owned suppression policy and strict incomplete-analysis
  handling.
- Added deterministic SARIF output and the public neutral-benchmark adapter
  protocol.
- Expanded the authored regression corpus while retaining narrow internal
  correctness claims.

## 0.1.0 — 2026-08-11

- Initial npm release of the static skill, plugin and marketplace scanner.
