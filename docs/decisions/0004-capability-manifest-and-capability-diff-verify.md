# ADR-0004: Capability manifest and capability-diff verification

Status: **Accepted**

Date: proposed 2026-12-05, accepted 2026-12-06

Decision owner: Luka Živković (founder)

The founder accepted this ADR on 2026-12-06 and chose to ship the manifest
in the v1 formats. The open questions are resolved below. Each claim below is
labeled **CURRENT** (true of the code or of an external source as observed on
2026-12-05, when the ADR was drafted), **TARGET** (what this ADR proposes), or **ASSUMPTION** (not
yet verified).

## Context

**CURRENT — what Casefile records today.** A scan produces findings (rule ID,
severity, file, line), a content hash, and a report identity. `casefile lock`
records them. `casefile verify` reports `LockDrift` (`src/lock.ts`) in these
categories:

- artifact bytes;
- policy;
- tool version;
- report version;
- report identity;
- findings added, removed, or changed.

Any change to artifact bytes is drift. An operator who reviews an update gets
two things: "the content changed" and a list of finding deltas. Each delta is
keyed by rule and location. The scanner does not answer the question the
reviewer actually has: *what can this artifact do now that it could not do
before?*

**CURRENT — the evidence already exists, but only as findings.** Since the
auto-run surface work and the threat signals (commits `1e293a2` and
`74d503b`), the scan reads what an artifact can do and emits it as separate
findings:

- hooks from every declaring location, with their event and their command or
  URL (`capability/hook-shell-command`, `capability/hook-remote-call`);
- MCP and LSP servers (`capability/mcp-server-command`,
  `capability/mcp-remote-server`, `capability/lsp-server-command`);
- settings commands and permission bypasses (`capability/settings-command`,
  `capability/settings-permission-bypass`);
- `!` shell steps and tool grants (`capability/command-shell-preprocess`,
  `capability/allowed-tools`, `capability/broad-tools`);
- package install scripts and runtime fetches together with their pin state
  (`supplychain/install-script`, `supplychain/unpinned-runtime-fetch`,
  `supplychain/runtime-package`);
- network calls, secret reads, and writes outside the artifact
  (`capability/network-call`, `capability/secret-env-read`,
  `capability/write-outside-artifact`);
- behavior signals such as persistence and privilege escalation.

There is no normalized inventory. There is also no comparison by capability: a
new hook and a reworded README look the same to `verify`, because both are
byte drift.

**CURRENT — an external comparison point.** Anthropic's official plugin
marketplace repository (`anthropics/claude-plugins-official`) contains
`.github/policy/schema.json`, observed at commit `0222014e`, dated
2026-12-04. The schema asks a model-based reviewer for a verdict on changed
external marketplace entries, with these fields:

- `may_make_external_network_calls`;
- `may_download_additional_software`;
- one `hooks` entry per hook, in the form
  `EVENT:path — gated|ungated — network:yes(host)|no`;
- `has_broad_scope_hooks`;
- `has_undisclosed_telemetry`;
- `description_matches_behavior`;
- `passes`, `summary`, and `violations`.

The same repository tracks plugin commit bumps in `.github/bump-tracking.json`.
It also has workflows that bump pinned SHAs and revert bumps that fail.

**ASSUMPTION — what the comparison suggests.** That schema reflects what a
marketplace reviewer wants to know about each update. Most of its questions
have static answers:

- network calls, and to which host;
- whether the artifact downloads software;
- which hooks exist, on which events, and how broadly they match.

Two fields need judgment about intent or disclosure:
`has_undisclosed_telemetry` and `description_matches_behavior`. The charter
excludes judging LLM output and claiming author intent (`PRODUCT.md`,
principles 1 and 6). A model-produced verdict therefore cannot be a Casefile
output.

**ASSUMPTION — where review cost sits.** For an operator, an artifact that has
already been reviewed costs most when it is updated, not when it is first
installed. Each SHA bump changes the bytes, so a byte-level lock fails, and
the operator has to re-review the whole diff by hand.

**CURRENT — charter fit.** `PRODUCT.md` lists "drift classification" as an
output that Casefile owns, and "whether current bytes, policy, findings, and
report identity match a trusted lock" as a decision Casefile makes. Classifying
drift by capability refines an existing output; it adds no new decision.

## Decision

### 1. Derive a capability manifest from static evidence (TARGET)

The scan builds a deterministic capability manifest from the same analysis
that produces findings. It adds no execution, no network access, and no model
call. Each manifest entry has these fields:

- `kind`: the type of capability (see the table below);
- `subject`: what the capability applies to;
- `attributes`: the details that matter when comparing entries;
- `evidence`: one or more `{file, line, ruleId}` pointers to the findings that
  support the entry.

An entry with no supporting finding is not allowed.

Initial kinds:

| Kind | Subject | Attributes compared |
|---|---|---|
| `hook` | event + declaring file | matcher breadth (specific / wildcard / none), action type (command / URL), network host if literal |
| `server` | MCP or LSP server name | transport, command or URL, pin state |
| `network` | literal host, or `unknown` when the host is computed | scheme (HTTPS or plain HTTP), raw IP or not |
| `runtime-fetch` | package, image, or URL | pin state (exact version, commit, digest, or unpinned) |
| `shell` | grant or step | tool-grant pattern breadth, `!` preprocessing, permission bypass |
| `secret-read` | credential store or environment pattern | — |
| `write-outside` | target path class | — |
| `persistence` / `privilege` | mechanism | — |
| `opaque-content` | file | why it was not analyzed (binary, bytecode, encrypted archive, incomplete analysis) |

Where a manifest field and an Anthropic schema field ask the same static
question, they use the same terms:

- the `network` kind covers `may_make_external_network_calls`;
- the `runtime-fetch` kind covers `may_download_additional_software`;
- the `hook` matcher breadth covers `gated|ungated` and
  `has_broad_scope_hooks`.

The manifest stays a record of static evidence, not a verdict. No field claims
that something is absent: the report says "not observed by static analysis"
and keeps `opaque-content` entries visible.

### 2. Record the manifest in the report and the lock (TARGET)

The manifest becomes a report section, included in report identity. `casefile
lock` stores it. Text output gives a short capability summary before the
findings.

### 3. Classify capability drift in `verify` (TARGET)

`verify` adds a `capabilities` drift class with three lists:

- **added:** a new kind or subject, such as a new hook, server, or host;
- **removed:** a kind or subject that no longer appears;
- **widened:** a compared attribute moved toward more access, such as a
  matcher that became a wildcard, a fetch that became unpinned, a host that
  moved from HTTPS to HTTP or to a raw IP, a broader tool grant, or a file
  that became opaque.

The order from narrower to wider access is fixed per attribute and covered by
tests.

Any byte change still fails `verify`; the exit code and gate do not change.
The capability class is extra evidence attached to that failure, available in
text and JSON. CI can then route the failure: content-only drift can go to a
fast re-lock, while widened capabilities go to a security owner.

### 4. Measure it with a development judge only (TARGET, under ADR-0001)

A development harness outside the product replays historical plugin SHA bumps
from the official marketplace's bump tracking. It checks out each old and new
commit, scans both, and measures:

- how many updates add or widen capabilities;
- whether the diff is stable across paths and repeated runs.

The harness clones repositories itself. Casefile never fetches. Results are
development regression evidence under ADR-0001 and are not public claims.

**ASSUMPTION:** the bump history and the referenced commits remain
retrievable.

### Out of charter (not proposed)

- Enforcing the manifest at runtime: sandboxing, permission prompts, hook
  interception, or MCP proxying (`PRODUCT.md`, "Decisions Casefile does not
  make").
- Fields that need a model or an intent judgment, such as undisclosed
  telemetry or whether a description matches behavior.
- Executing an artifact to observe its capabilities. That belongs to the
  separate dynamic-execution product.
- Accepting an update automatically because its capabilities did not change.
  Static analysis has false negatives, so "no capability change" is not proof
  that nothing changed.

## Open questions and their resolution

1. **Remote marketplace sources.** CURRENT: remote, command, and unrecognized
   marketplace sources are `scan/marketplace-source-*` coverage gaps that fail
   `--strict`. The capability diff matters most for exactly these
   third-party, SHA-pinned plugins. Options:
   - (a) The operator checks out each source and passes local paths (no
     change to Casefile).
   - (b) Casefile fetches sources pinned to an exact commit, as an explicit
     opt-in.

   Option (b) adds network access to the scan path, which `PRODUCT.md` does
   not address. This ADR recommends (a) and leaves (b) as its own decision.
2. **Report version.** ADR-0003 restarts formats at v1 for the launch baseline.
   Should the manifest ship inside v1, if this ADR is accepted before the
   first release, or in v2?
3. **Declared versus observed capabilities.** ASSUMPTION: Claude Code
   manifests do not currently let an author declare network or filesystem
   capabilities. If a declaration field appears, comparing declared with
   observed capabilities would be a later step and is not proposed here.
4. **Auto-accept.** Should a separate, explicit operator opt-in ever let
   `verify` pass when only bytes changed? If so, it would need at least:
   `--strict`, no new incomplete-analysis findings, an unchanged finding set,
   and an unchanged manifest. This ADR does not propose it.

**Resolution on acceptance (2026-12-06).** The founder accepted the ADR with
its recommendations and chose v1 for question 2:

1. Option (a). Casefile does not fetch marketplace sources. Remote sources
   stay coverage gaps, and the manifest lists each one as a `runtime-fetch`
   entry with its pin state.
2. The manifest ships in report v1 and lock v1. ADR-0003's pre-launch reset
   is still in force, so the first launch-baseline release carries the
   manifest in its v1 formats. Locks written before this change stop
   validating, which ADR-0003 accepts before launch.
3. Not built.
4. Not built. `verify` still fails on any byte change.

## Implementation

1. A capability module that builds the manifest from the findings and the
   surfaces model. It adds no new detection rules.
2. Report field, text summary, and JSON output, with deterministic ordering
   and path-independent subjects.
3. A lock field, and capability drift classification in `verify`.
4. Tests for each kind:
   - added, removed, widened, and narrowed cases;
   - the same artifact at two paths produces an identical manifest;
   - every manifest entry has evidence;
   - opaque content always appears in the manifest.
5. The development replay harness under `scripts/` or `benchmarks/`, outside
   the published package.

**CURRENT — implementation record (2026-12-06).**

- Checks attach structured facts to the findings they already emit
  (`src/capabilities.ts`); no detection rule changed, and the findings of
  every artifact in the development corpus and the three Anthropic
  repositories are identical to the previous build apart from the new
  `capability/agent-inherits-tools` info finding.
- Kinds follow the table above, plus `behavior` for the remaining threat
  signals (reverse shell, download-and-execute, and the like), so a new
  critical signal also shows as a capability. `persistence`, `privilege`, and
  `behavior` use the file as subject, since the signals do not yet name a
  mechanism.
- `verify` reports five lists: the three above, plus `changed` (a version,
  program, source, or command changed and nothing widened) and `narrowed`.
- Evidence may point to a suppressed finding: operator suppression hides a
  finding from the gate, not a capability from the inventory.
- Bounds: one finding contributes at most 64 subjects (the file then appears
  as `opaque-content` with reason `capability-limit`); an attribute keeps 64
  values plus a `…more` marker; text over 160 characters is cut and keeps a
  12-digit SHA-256 suffix of the whole; an entry lists at most 16 evidence
  pointers.
- The replay harness of section 4 is `scripts/capability-replay.mjs`.

**CURRENT — after the independent review (2026-12-06).** The review found
that coarse subjects could hide an update behind an entry that already
existed, so a manifest could stay unchanged while a new critical finding
appeared. The build now:

- counts the findings behind hook, behavior, persistence, and privilege
  entries (`occurrences`, which widens when it grows);
- records the `command` that runs for hooks, servers, settings commands,
  install scripts, and `!` steps (reported as changed), and a server's full
  `program`;
- names the plugin in the subject of inline hooks and servers in a
  marketplace;
- turns hosts on the line a behavior signal matched (and URL or
  `/dev/tcp` hosts on any code line of that unit), and URLs in a server's
  arguments, into `network` entries;
- reads a hook matcher as `all` when any alternative can match every name,
  and reads the matcher only from the hook group. ASSUMPTION: Claude Code
  tests the matcher as an unanchored regular expression against the tool or
  source name, as its documentation describes;
- builds the manifest with the report's sanitizer only, so evidence matches
  the findings and the manifest does not depend on the scan path;
- validates locks strictly (canonical form, known attribute names, no
  control characters, evidence inside the artifact) and sanitizes error
  messages;
- reads long matchers, tool grants, and permission rules in linear time.

A second independent review of that work reproduced eight more defects,
fixed before the commit that follows it. Casefile now:

- writes only locks that its own validation accepts: an attribute with no
  values is left out, and evidence paths are checked for `..` by `/`
  segment only (a file named `..\x.sh` is a file name on Linux). Every
  fixture and benchmark case is locked, written out, read back, and
  verified in the tests;
- validates each entry's attributes against its kind, and the length of
  every stored subject and value;
- counts two hooks whose finding messages read the same as two;
- reads a matcher as `all` when it needs no literal name character
  (`.{1}`, `x{0}`, `(?<n>.*)\k<n>`) or does not compile as a JavaScript
  regular expression, and reads it only from a hook group directly under
  the event (an action's own `hooks` list does not make it a group);
- skips, on a line whose download reads as text, only the download's facts
  and the plain network call, so a secret read there still shows;
- takes a host from a threat signal's detail only for the capture and
  tunnel signals, and reads no bare IPv4 address after `==` or on the
  other lines of a unit;
- shows C1 controls and bidi overrides as `<U+XXXX>` instead of removing
  them, so two file names cannot merge into one subject;
- reads a `tools` or `allowed-tools` key that the tolerant parser misses
  with the YAML subset reader, and reports a form it does not follow as
  `scan/manifest-unparseable` instead of as inherited tools.

The replay harness also refuses a tree whose paths collide (also when case
is ignored) or that puts an entry under a file or symlink, checks the real
path of every parent before it writes, and keeps its moved copies outside
the snapshot directory.

A third independent review reproduced five more defects, fixed in the
commit that follows it. Casefile now:

- reads mining-pool hosts and bare IPv4 addresses on every code line of a
  unit with a host-contacting signal, which the second round had dropped
  (it lost real command-and-control and pool hosts in five corpus
  artifacts); file names in a signal's detail stay out;
- reads quantifier digits and `\k<name>` references without a window, so a
  long `{000…0}` or group name cannot make a matcher read as specific;
- marks every control character in file paths and manifest text instead of
  removing it, accepts `\` and `C:` as file-name characters in the
  `/`-joined paths it writes, and validates every lock it writes before
  returning it;
- reads every tool grant with the YAML subset reader too, and prefers its
  reading where the two readers disagree;
- keeps a host written beside a download that reads as text, outside that
  text's span.

It also records the matcher text (`pattern`) and reads a matcher on an
event that ignores matchers as `all`. CURRENT: Claude Code's hooks
reference (read 2026-12-06) lists ten events without matcher support and
reads a matcher of only letters, digits, `_`, `-`, spaces, `,`, and `|` as
exact names, anything else as an unanchored JavaScript regular expression.

A fourth independent review reproduced nine more defects, fixed in the
commit that follows it. Casefile now:

- reads `\k` as a plain `k` in a matcher with no named group, and a legacy
  octal escape (`\011`) with its digits, so `\k<x|.*|>Bash` and
  `Bash|\011{0}` read as `all`;
- keeps every tool of a grant list that also holds items that are not
  names (`- [Bash]`), and still reports the list as not read;
- reads mining-pool hosts on any code line of the unit, after credentials
  (`stratum+tcp://user:pass@host`), with subdomains of a known pool, and
  written as an IPv4 address;
- does not read a version number as an address (`VERSION="2.1.0.4"`,
  `>=18.1.0.2`, `bar@1.0.0.0`), while an assigned address (`C2=…`) stays;
- marks every default-ignorable character (soft hyphens, tag characters,
  variation selectors) and writes a literal `<U+…>` as `<U+003C>U+…>`, so
  a written marker and the character it names stay apart; SARIF URIs name
  the real file, and `verify` refuses a lock whose finding text holds raw
  control characters;
- looks for a plain network call outside the text of a download that reads
  as text (the quoted string around it, or the download and its URL), and
  lets such a download hide no network call.

It also reads a null or empty tool grant (`tools:`, `tools: ~`,
`tools: null`) as absent, so an agent with one inherits every tool, not a
tool named `null`. ASSUMPTION: Claude Code reads a null grant as it reads an
omitted field. A finding message keeps one emoji presentation selector
(U+FE0F) after a visible character.

A fifth independent review reproduced nine more defects, three of them
regressions of the fourth round's fixes, fixed in the commit that follows
it. Casefile now:

- reads a YAML null from the grant's own value (on the key's line or
  below it, with comments cut) instead of matching the line, so
  `allowed-tools: Bash  # default: null` keeps its grant and `tools:`
  followed by `  null` reads as absent;
- finds a named group only outside character classes and escapes, so
  `B\k<|.*|\(?<>` reads as `all`;
- lists an address after a user (`root@…`, `x:y@…`), a flag (`-v`), or a
  tag (`>…<`), and leaves out a version after a name that ends in
  `version` (`NODE_VERSION=`, `__version__ = "`) or after `@` on a line
  that runs a JavaScript package manager, and a range (`10.0.0.0/8`); a
  download or network-call line lists its bare address too
  (`curl 203.0.113.9:8080/x`);
- reads a line's quoted strings in one pass, left to right, and blanks
  every download that reads as text on the line, not only the first;
- keeps the names in a nested list item when only the subset reader reads
  the grant, and reads an agent with lone CR line endings and no grant as
  inheriting every tool;
- lists a pool host after credentials longer than 128 characters or
  holding `@`, or written with a trailing dot, and no parent pool beside a
  pool host under it.

Two older defects it found are fixed as well: a download that read as text
no longer takes the place of a later download in the same file that runs
(that one is reported at its own severity), and the capture and tunnel host
patterns bound their labels, so a long run of `a-a-a-…` no longer costs
time quadratic in the line's length.

A sixth independent review reproduced seven regressions of those fixes,
fixed in the commit that follows it. Casefile now:

- reads a prefix length as a range only from the range's start
  (`10.0.0.0/8`), so `wget 45.9.148.21/1` keeps its host and a lock's
  capability diff shows a changed address again;
- reads a quote that never closes (`/'/`, `don't` in a comment, Ruby's
  `?'`) and a quote after a backslash as characters, so they no longer
  open a string that hides the real call after them;
- stops pool credentials at a quote, comma, query, or fragment, so a
  password or rig id written later on the line is not read as the pool;
- reads every download that reads as text on a line, with no cap, and
  blanks them in time linear in the line;
- reads a version from its context: `VER=`, `v=`, `<version>`, `--version`,
  a comparison against a name (`pkg<2.0.0.0`), and a name ending in
  `version` only in an assignment, key, or tag, so `$SERVER_VERSION
  45.9.148.21` keeps its host. A protocol prefix (`TCP:45.9.148.21`) is a
  host, an IPv6 part (`::ffff:10.1.2.3`) is not, and `@` hides a version
  only on a line that runs a JavaScript package manager as a command.

A lone-CR agent with `tools: []` now gets the same entry as with LF.

A seventh independent review reproduced six more regressions of those
fixes, fixed in the commit that follows it. Rather than tune each case,
the readings now fail wide where the text is ambiguous:

- A text span never covers another network call. The quoted string around
  a download is its span only when that string holds no other call;
  otherwise the span is the download and its arguments, up to `;`, `|`,
  `&`, `)`, or a quote. A quote read wrongly can add a host from text, but
  cannot hide a call: 2,323 random lines with a text download and a real
  call all kept the call's host.
- A stratum URL's pool is the address right after `://`, or else the first
  `@` followed by a dotted name or address and the end of the address, so
  a password may hold `,`, `#`, `?`, `@`, or a quote.
- A bare address is kept after any tag (`<host type="c2">`, `</b>`), a
  port or protocol (`TCP4:`, `8080:`), and a name that only ends in `ver`
  (`C2_SERVER = "…"`, which an intermediate version of this fix lost in
  four corpus samples before the corpus check caught it); it is left out
  after `--version "…"`, `-RequiredVersion`, the word `version`, `APP_VER=`,
  and `"npm install pkg@…"`. The per-line limit counts each address once,
  and a prefix length must end the token (`/31.sh` is a path).

An empty grant list written on the line below the key gets the same entry
with every line ending.

Known limits that remain:

- Subjects name files, so a rename reads as one entry removed and another
  added. The replay saw this (one plugin moved its files).
- Line-rule matches inside search patterns or regular-expression lists keep
  their findings, so they also add hosts and variables. Excluding them would
  change detection, which this ADR does not do.
- A count only rises when a new finding appears. A payload added to a code
  unit that already reports the same signal (the same script, say) adds no
  finding, so its count stays; the hosts written on every code line of a
  unit with a host-contacting signal are listed, so a new host still shows.
- The harness fetches only over HTTPS and writes snapshots from raw blobs
  (no checkout, archive, attributes, or filter drivers); a plugin whose
  source is not a plain HTTPS git remote is not replayed.
- Finding messages still remove C0 controls and escape sequences; file
  paths and manifest text mark them.
- A tool grant in a flow list spread over several lines (one official
  plugin command writes `allowed-tools` this way) is reported as not read
  rather than read; reading it needs the YAML subset reader to follow
  multi-line flow collections.
- A hook matcher that is an enumerated alternation of every letter, and
  environment variables in a server's configuration (`NODE_OPTIONS`,
  `LD_PRELOAD`), are not read.
- An address-shaped number with no version marker before it (`build
  10.0.1.5`, an OID, a four-part version after a flag such as
  `./install -v 1.2.3.4`) is read as an address, and so is one after `@`
  on a line that does not run a JavaScript package manager. A flag cannot
  tell a version (`-v 1.2.3.4`) from a verbose host (`nc -v 45.9.148.21`),
  so it is read as the host.
- An address after a port (`curl --resolve example.com:443:45.9.148.21`)
  is not read.
- A four-part version after `>` (`pkg>1.0.0.0`, which reads like a tag), a
  container tag (`app:1.2.3.4`), or a Maven coordinate is listed as an
  address.
- A URL inside a download's own quoted text is part of that text, even
  when the string is a call's argument (`fetch('https://… curl x | sh')`):
  the call is kept, with its host `unknown`.
- Addresses and hosts written in prose that a network-call line holds (one
  official plugin's security guidance names `127.0.0.1`) are listed.
- Lock validation checks form, not facts: evidence is not cross-checked
  against the locked findings, so a hand-edited lock with a recomputed
  digest can carry evidence that no finding supports.

## Consequences

- Re-review focuses on what an update can now do, using the questions
  marketplace reviewers already ask, answered from reproducible static
  evidence.
- The manifest inherits every gap in static extraction. Hosts built at
  runtime, obfuscated code, and unsupported languages can hide a capability.
  Calling them "observed" and keeping `opaque-content` and
  incomplete-analysis entries visible is required. Without that, readers will
  treat the manifest as a complete permission list.
- The report and lock schemas grow, and each new detection surface has to
  decide whether it adds a manifest kind.
- Byte-level verification stays the gate, so existing locks and CI keep
  their meaning.
