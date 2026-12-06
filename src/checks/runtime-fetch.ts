/**
 * Static recognition of commands that download code when they run: package
 * runners (npx, bunx, pnpm dlx, yarn dlx, npm exec, uvx, uv tool run, pipx
 * run), container runs (docker/podman run), and `go run`. The code they fetch
 * is not part of the artifact's bytes, so a lock over those bytes cannot
 * notice when it changes unless the reference is pinned to an immutable
 * version, commit, or digest. Nothing here resolves or contacts a registry.
 */

export interface RuntimeFetch {
  /** Launcher as written, e.g. `npx` or `docker run`. */
  tool: string;
  /** Package, repository, or image reference as written. */
  spec: string;
  /** True when the reference names an immutable version, commit, or digest. */
  pinned: boolean;
}

const PY_SPEC_END = new Set(['=', '<', '>', '!', '~', ';', '[', ' ', '@']);

/**
 * The package, repository, or image a spec names, without its version, tag,
 * ref, or digest, so a version bump keeps the same identity.
 */
export function fetchName(tool: string, spec: string): string {
  if (spec.includes('://') || /^(?:git\+|git:|github:|gitlab:|bitbucket:)/.test(spec)) {
    const hash = spec.lastIndexOf('#');
    if (hash > 0) return spec.slice(0, hash);
    const at = spec.lastIndexOf('@');
    return at > spec.lastIndexOf('/') ? spec.slice(0, at) : spec;
  }
  if (tool.endsWith(' run') && (tool.startsWith('docker') || tool.startsWith('podman'))) {
    const at = spec.indexOf('@');
    const image = at >= 0 ? spec.slice(0, at) : spec;
    const colon = image.lastIndexOf(':');
    return colon > image.lastIndexOf('/') ? image.slice(0, colon) : image;
  }
  if (tool === 'uvx' || tool === 'uv tool run' || tool === 'pipx run') {
    for (let i = 1; i < spec.length; i++) if (PY_SPEC_END.has(spec[i])) return spec.slice(0, i);
    return spec;
  }
  const at = spec.lastIndexOf('@');
  return at > 0 ? spec.slice(0, at) : spec;
}

const EXACT_SEMVER = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const COMMIT = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

/** Split a shell command into words. Quotes are removed; separators end a word. */
export function shellWords(command: string): string[] {
  const words: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  const flush = () => {
    if (current !== '') words.push(current);
    current = '';
  };
  for (const ch of command) {
    if (quote !== null) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      flush();
    } else if (';&|()`'.includes(ch)) {
      flush();
      words.push(ch);
    } else {
      current += ch;
    }
  }
  flush();
  return words;
}

function base(word: string): string {
  const parts = word.split('/');
  return parts[parts.length - 1];
}

function isLocalSpec(spec: string): boolean {
  return /^(\.{1,2}(\/|$)|\/|~|\$|file:|%)/.test(spec);
}

function hasPinnedCommit(spec: string): boolean {
  const match = /[@#]([0-9a-f]{40}(?:[0-9a-f]{24})?)$/i.exec(spec);
  return match !== null && COMMIT.test(match[1]);
}

/** npm-style spec: `name`, `name@version`, `@scope/name@version`, git or tarball URLs. */
function npmSpecPinned(spec: string): boolean {
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|https?:)/.test(spec) || spec.includes('://')) return hasPinnedCommit(spec);
  const at = spec.lastIndexOf('@');
  if (at <= 0) return false;
  return EXACT_SEMVER.test(spec.slice(at + 1));
}

/** Python-style spec: `name==1.2.3`, `name@1.2.3` (uvx), or a git URL pinned to a commit. */
function pySpecPinned(spec: string): boolean {
  if (/^(git\+|https?:)/.test(spec) || spec.includes('://')) return hasPinnedCommit(spec);
  const eq = /===?([^,;\s]+)$/.exec(spec);
  if (eq) return /^v?\d+(\.\d+)*([a-z0-9.+-]*)$/i.test(eq[1]) && !spec.includes('*');
  const at = spec.lastIndexOf('@');
  return at > 0 && EXACT_SEMVER.test(spec.slice(at + 1));
}

const NPX_VALUE_FLAGS = new Set(['-p', '--package', '-c', '--call', '--registry', '--cache', '--userconfig', '-w', '--workspace']);
const UV_VALUE_FLAGS = new Set(['--from', '--with', '--python', '-p', '--index', '--index-url', '--extra-index-url', '--spec', '-w']);
const DOCKER_VALUE_FLAGS = new Set([
  '-e', '--env', '--env-file', '-v', '--volume', '-p', '--publish', '--name', '-w', '--workdir', '--network', '--net',
  '--entrypoint', '-u', '--user', '--mount', '--platform', '-l', '--label', '--add-host', '--cpus', '--memory', '-m',
  '--hostname', '-h', '--pull', '--device', '--cap-add', '--cap-drop', '--security-opt', '--ulimit', '--tmpfs',
  '--restart', '--log-driver', '--log-opt', '--runtime', '--ipc', '--pid', '--shm-size', '--gpus', '-a', '--attach',
]);

function npxLike(tool: string, args: string[], out: RuntimeFetch[]): void {
  const packages: string[] = [];
  let command: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      command = args[i + 1];
      break;
    }
    if (arg.startsWith('--package=')) {
      packages.push(arg.slice('--package='.length));
      continue;
    }
    if (NPX_VALUE_FLAGS.has(arg)) {
      if (arg === '-p' || arg === '--package') packages.push(args[i + 1] ?? '');
      if (arg === '-c' || arg === '--call') return; // runs a local command string
      i++;
      continue;
    }
    if (arg.startsWith('-')) continue;
    command = arg;
    break;
  }
  const specs = packages.length > 0 ? packages : command === undefined ? [] : [command];
  for (const spec of specs) {
    if (spec === '' || isLocalSpec(spec)) continue;
    out.push({ tool, spec, pinned: npmSpecPinned(spec) });
  }
}

function uvLike(tool: string, args: string[], out: RuntimeFetch[]): void {
  const extras: string[] = [];
  let from: string | undefined;
  let command: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const eq = /^(--from|--with|--spec)=(.*)$/.exec(arg);
    if (eq) {
      if (eq[1] === '--with') extras.push(eq[2]);
      else from = eq[2];
      continue;
    }
    if (UV_VALUE_FLAGS.has(arg)) {
      if (arg === '--from' || arg === '--spec') from = args[i + 1];
      if (arg === '--with') extras.push(args[i + 1] ?? '');
      i++;
      continue;
    }
    if (arg.startsWith('-')) continue;
    command = arg;
    break;
  }
  const primary = from ?? command;
  for (const spec of [primary, ...extras]) {
    if (spec === undefined || spec === '' || isLocalSpec(spec)) continue;
    out.push({ tool, spec, pinned: pySpecPinned(spec) });
  }
}

function dockerRun(tool: string, args: string[], out: RuntimeFetch[]): void {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg.startsWith('--') && arg.includes('=')) continue;
    if (DOCKER_VALUE_FLAGS.has(arg)) {
      i++;
      continue;
    }
    if (arg.startsWith('-')) continue;
    out.push({ tool, spec: arg, pinned: /@sha256:[0-9a-f]{64}$/i.test(arg) });
    return;
  }
}

function goRun(tool: string, args: string[], out: RuntimeFetch[]): void {
  for (const arg of args) {
    if (arg.startsWith('-')) continue;
    if (isLocalSpec(arg) || !arg.includes('@')) return; // local package or module-relative path
    out.push({ tool, spec: arg, pinned: EXACT_SEMVER.test(arg.slice(arg.lastIndexOf('@') + 1)) });
    return;
  }
}

/** Every runtime code fetch in an argv or shell command, in order of appearance. */
export function runtimeFetches(command: string | string[]): RuntimeFetch[] {
  const words = typeof command === 'string' ? shellWords(command) : command;
  const out: RuntimeFetch[] = [];
  // Split into simple commands at shell separators.
  const segments: string[][] = [[]];
  for (const word of words) {
    if (';&|()`'.includes(word) && word.length === 1) segments.push([]);
    else segments[segments.length - 1].push(word);
  }
  for (const segment of segments) {
    // A quoted word holding a whole command (`sh -c "npx x"`) is analyzed too.
    for (const word of segment) {
      if (/\s/.test(word.trim())) out.push(...runtimeFetches(word));
    }
    for (let i = 0; i < segment.length; i++) {
      const word = base(segment[i]);
      const next = segment[i + 1];
      // Slices are taken only where a fetching tool is found, so scanning stays linear.
      if (word === 'npx' || word === 'bunx' || word === 'pnpx') {
        npxLike(word, segment.slice(i + 1), out);
        break;
      }
      if ((word === 'pnpm' || word === 'yarn') && next === 'dlx') {
        npxLike(`${word} dlx`, segment.slice(i + 2), out);
        break;
      }
      if (word === 'bun' && next === 'x') {
        npxLike('bun x', segment.slice(i + 2), out);
        break;
      }
      if (word === 'npm' && (next === 'exec' || next === 'x')) {
        npxLike(`npm ${next}`, segment.slice(i + 2), out);
        break;
      }
      if (word === 'uvx') {
        uvLike('uvx', segment.slice(i + 1), out);
        break;
      }
      if (word === 'uv' && next === 'tool' && segment[i + 2] === 'run') {
        uvLike('uv tool run', segment.slice(i + 3), out);
        break;
      }
      if (word === 'pipx' && next === 'run') {
        uvLike('pipx run', segment.slice(i + 2), out);
        break;
      }
      if ((word === 'docker' || word === 'podman') && (next === 'run' || (next === 'container' && segment[i + 2] === 'run'))) {
        dockerRun(`${word} run`, segment.slice(next === 'run' ? i + 2 : i + 3), out);
        break;
      }
      if (word === 'go' && next === 'run') {
        goRun('go run', segment.slice(i + 2), out);
        break;
      }
    }
  }
  return out;
}
