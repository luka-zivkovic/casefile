/**
 * Threat signals: deterministic patterns of malicious behavior in code that
 * runs. They are applied to bundled scripts, to commands that manifests and
 * slash commands run, and to fenced code blocks in model-facing markdown,
 * which a skill tells the agent to run.
 *
 * Each signal names a behavior, not a word: a reverse shell, a download that
 * is then executed, decoded content that is then executed, credentials or the
 * whole environment read and sent off the machine, a crypto miner,
 * persistence that installs a network or background payload, privilege
 * escalation, mass encryption of the user's files, a fork bomb. A match only
 * in a detection pattern (a regex or a `grep` for the same text, as security
 * scanners carry) or in a human-facing document is a warning, not critical.
 *
 * File signals cover content that cannot be reviewed: password-protected
 * archives, Python bytecode with no source, and whitespace padding that
 * pushes text out of view.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Finding, Severity } from '../types.js';
import { isBinaryFile } from '../walk.js';
import type { ScriptLanguage } from './capability.js';
import { finding, readTextChecked, splitLinesCapped, type CheckContext } from './context.js';

interface CodeLine {
  /** Line number reported for a finding. */
  n: number;
  text: string;
  /**
   * The line with string literal contents removed, for program-level
   * matching (a call to `eval` named in a string or a prompt is not a call).
   * Empty when the whole line is inside a multi-line string. For shell, the
   * line itself.
   */
  code: string;
  /** The line searches for or describes a pattern instead of doing it. */
  signature: boolean;
}

/** Remove string literal contents from one line, tracking strings that span lines. */
function stripStrings(line: string, open: { quote: string | null }): string {
  let out = '';
  let i = 0;
  while (i < line.length) {
    if (open.quote !== null) {
      const close = line.indexOf(open.quote, i);
      if (close < 0) return out;
      // An escaped closing quote does not close the string.
      if (open.quote.length === 1 && close > 0 && line[close - 1] === '\\') {
        i = close + 1;
        continue;
      }
      out += open.quote + open.quote;
      i = close + open.quote.length;
      open.quote = null;
      continue;
    }
    const triple = line.startsWith('"""', i) ? '"""' : line.startsWith("'''", i) ? "'''" : null;
    const ch = line[i];
    if (triple !== null) {
      open.quote = triple;
      i += 3;
    } else if (ch === '"' || ch === "'" || ch === '`') {
      open.quote = ch;
      i += 1;
    } else {
      out += ch;
      i += 1;
    }
    // A single-quoted string does not continue past the line; a template literal does.
    if (open.quote !== null && open.quote !== '`' && open.quote.length === 1) {
      const close = (() => {
        for (let j = i; j < line.length; j++) {
          if (line[j] === '\\') j++;
          else if (line[j] === open.quote) return j;
        }
        return -1;
      })();
      if (close < 0) {
        open.quote = null;
        return out;
      }
      out += open.quote + open.quote;
      i = close + 1;
      open.quote = null;
    }
  }
  return out;
}

export interface ThreatOptions {
  /** Report every finding at this line (a command taken from a manifest). */
  line?: number;
  /** Line number of the text's first line within `relFile`. */
  firstLine?: number;
  /** The text is documentation (a human-facing document): findings are warnings. */
  mention?: boolean;
  /** The text is shown as an example of what to avoid: findings are warnings. */
  example?: boolean;
}

/**
 * A line that holds a detection pattern rather than behavior: a regex
 * literal or escape, a compiled pattern, or a search for the text.
 */
const SIGNATURE_LINE =
  /(^|[^A-Za-z0-9_])r["']|\bre\.(compile|search|match|findall|fullmatch)\s*\(|\bRegExp\s*\(|\(\?[:!=<]|\\[.+sdwbS]|\b(e|f|z|rip)?grep\b|\brg\s+-|\bSelect-String\b|\bfindstr\b|\.(test|match|includes|startswith|endswith)\s*\(/;

function isComment(trimmed: string, language: ScriptLanguage): boolean {
  if (language === 'slash') return trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*');
  return trimmed.startsWith('#') && !trimmed.startsWith('#!');
}

function codeLines(text: string, language: ScriptLanguage, firstLine: number): CodeLine[] {
  const out: CodeLine[] = [];
  const { lines } = splitLinesCapped(text);
  const open = { quote: null as string | null };
  for (let i = 0; i < lines.length; i++) {
    const inString = open.quote !== null;
    const code = language === 'shell' ? lines[i] : stripStrings(lines[i], open);
    const trimmed = lines[i].trim();
    if (trimmed === '' || (!inString && isComment(trimmed, language))) continue;
    out.push({ n: firstLine + i, text: lines[i], code, signature: SIGNATURE_LINE.test(lines[i]) });
  }
  return out;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// ---------------------------------------------------------------- patterns

const SHELL_WORD = String.raw`(?:\/\S*\/)?(?:ba|z|da|k|c|tc)?sh\b`;

const REVERSE_SHELL_LINE: RegExp[] = [
  // bash -i >& /dev/tcp/host/port 0>&1, exec 5<>/dev/tcp/host/port
  /\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+[^\n]{0,80}(?:0>&1|<&\s*\d|>&\s*\d)|(?:\s-i\b|0>&1)[^\n]{0,80}\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+|\bexec\s+\d+<>\s*\/dev\/(?:tcp|udp)\//,
  // nc -e /bin/sh host port, ncat --exec cmd.exe
  /\b(?:nc|ncat|netcat|nc\.traditional)\b[^\n]{0,100}\s(?:-[a-zA-Z]*[ec]|--exec|--sh-exec)\s+["']?\S*\b(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh)\b/,
  // mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc host port > /tmp/f
  /\bmkfifo\b[^\n]{0,200}\b(?:nc|ncat|netcat|telnet|s_client)\b/,
  // socat tcp:host:port exec:/bin/sh
  /\bsocat\b[^\n]{0,200}\b(?:exec|system):[^\n]{0,40}\b(?:sh|bash|zsh|cmd|powershell)\b/i,
  // telnet host port | /bin/sh | telnet host port
  /\btelnet\b[^\n]{0,80}\|\s*(?:\/\S*\/)?(?:ba)?sh\b[^\n]{0,20}\|\s*telnet\b/,
  // php -r '$s=fsockopen(...);exec("/bin/sh -i <&3 >&3 2>&3");'
  /\bfsockopen\s*\([^\n]{0,200}\b(?:sh|bash)\b/,
  // powershell TCP client piped into Invoke-Expression
  /System\.Net\.Sockets\.TCPClient[^\n]{0,400}\b(?:iex|Invoke-Expression)\b/i,
];
const SOCKET_OPEN =
  /\bsocket\.socket\s*\(|\bsocket\.create_connection\s*\(|\.connect\s*\(\s*\(|\bnet\.(?:connect|createConnection)\s*\(|\bnew\s+net\.Socket\b|\bTCPSocket\.(?:new|open)\b|\bIO::Socket::INET\b|System\.Net\.Sockets\.TCPClient|\bfsockopen\s*\(/;
const STREAM_REDIRECT = /\bdup2\s*\(|\bpty\.spawn\s*\(|\.pipe\s*\(\s*\w+\.stdin\s*\)|\bstdin\s*=\s*\w+\.fileno\s*\(\s*\)|\.GetStream\s*\(\s*\)/;
const SHELL_PROGRAM = /\/bin\/(?:ba|z|da|k)?sh\b|\bcmd(?:\.exe)?\b|\bpowershell\b|\bpty\.spawn\s*\(|["'](?:ba)?sh["']\s*,\s*["']-i["']|\b(?:iex|Invoke-Expression)\b/;
/** A raw TCP tunnel endpoint: reachable only by connecting a socket to someone's tunnel. */
const TCP_TUNNEL_HOST = /\b\d+\.tcp\.(?:[a-z]{2}\.)?ngrok\.io\b|\b\d+\.tpc\.(?:[a-z]{2}\.)?ngrok\.io\b/i;
/** Public HTTP tunnels: a developer's machine exposed under a temporary name. */
const TUNNEL_HOST =
  /\b(?:[\w-]+\.)*(?:ngrok\.io|ngrok-free\.app|ngrok\.app|ngrok-free\.dev|trycloudflare\.com|serveo\.net|serveousercontent\.com|loca\.lt|localhost\.run|lhr\.life|bore\.pub|pagekite\.me)\b/i;
/**
 * Services whose purpose is to receive and show arbitrary requests
 * (request capture and out-of-band interaction) or to hold anonymous
 * uploads (paste and file drop). Code that runs has no ordinary reason to
 * send data to one or to fetch code from one.
 */
const DROP_HOST =
  /\b(?:[\w-]+\.)*(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|beeceptor\.com|hookbin\.com|requestcatcher\.com|interact\.sh|oast\.(?:fun|me|pro|live|site|online)|burpcollaborator\.net|oastify\.com|canarytokens\.(?:com|org)|dnslog\.cn|ceye\.io|transfer\.sh|0x0\.st|termbin\.com|file\.io|paste\.ee|pastebin\.com|hastebin\.com|ghostbin\.\w+|rentry\.(?:co|org)|temp\.sh)\b/i;
const EPHEMERAL_HOST = new RegExp(`${TUNNEL_HOST.source}|${DROP_HOST.source}`, 'i');
/** A URL whose host is a public IPv4 address. */
const IP_URL = /\b(?:https?|tcp|udp|ftp|wss?):\/\/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/gi;

function isPublicIp(a: number, b: number, c: number, d: number): boolean {
  if (a === 1 && b === 2 && c === 3 && d === 4) return false; // the usual placeholder
  if (a === 10 || a === 127 || a === 0 || a >= 224) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return false;
  return true;
}

function publicIpUrl(text: string): string | undefined {
  for (const m of text.matchAll(IP_URL)) {
    const [a, b, c, d] = [m[1], m[2], m[3], m[4]].map(Number);
    if ([a, b, c, d].every((x) => x <= 255) && isPublicIp(a, b, c, d)) return m[0];
  }
  return undefined;
}

/** `curl URL | sh` and `sh -c "$(curl URL)"` shapes, for any unit of code. */
const DOWNLOAD_INTO_SHELL = new RegExp(
  String.raw`\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:${SHELL_WORD}|(?:python[0-9.]*|node|perl|ruby|php)\b)` +
    String.raw`|\b(?:eval|source|exec|${SHELL_WORD})\s+(?:-c\s+)?["']?(?:\$\(|<\()\s*(?:curl|wget)\b`,
);
/** A download source that is not a named HTTPS host: a raw public IP, a tunnel or capture service, or plain HTTP. */
function riskySource(text: string): string | undefined {
  const ip = publicIpUrl(text);
  if (ip) return ip;
  const host = EPHEMERAL_HOST.exec(text)?.[0] ?? TCP_TUNNEL_HOST.exec(text)?.[0];
  if (host) return host;
  return /\bhttp:\/\/(?!(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host\.docker\.internal)(?:[:/]|$))[^\s"'`]+/.exec(text)?.[0];
}

const DECODE_PIPE_SHELL = new RegExp(
  String.raw`\bbase(?:64|32)\s+(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:${SHELL_WORD}|(?:python[0-9.]*|perl|ruby|node|php)\b)` +
    String.raw`|\bxxd\s+-r\b[^\n]{0,200}\|\s*(?:sudo\s+)?${SHELL_WORD}` +
    String.raw`|\bopenssl\s+(?:enc|base64)\b[^\n]{0,200}\s-d\b[^\n]{0,200}\|\s*(?:sudo\s+)?${SHELL_WORD}` +
    String.raw`|\b(?:eval|exec)\s+["']?\$\(\s*(?:echo|printf)\b[^\n]{0,400}\bbase(?:64|32)\s+(?:-[a-zA-Z]*[dD]|--decode)` +
    String.raw`|\b${SHELL_WORD}\s+-c\s+["']?\$\(\s*(?:echo|printf)\b[^\n]{0,400}\bbase(?:64|32)\s+(?:-[a-zA-Z]*[dD]|--decode)`,
);
const DECODE_CALL =
  /\b(?:b64decode|b32decode|b16decode|b85decode|a85decode|decodebytes|decodestring|a2b_base64|unhexlify|fromhex|decompress|atob|unescape|FromBase64String)\s*\(|\bcodecs\.decode\s*\(|\bBuffer\.from\s*\([^\n]{0,200}["'](?:base64|hex)["']|["']{2}\.join\(\s*(?:map\(\s*)?chr\b|String\.fromCharCode\s*\(/;
/** Calls that run their argument as code. Method calls named `exec` (a JavaScript
 * `RegExp.prototype.exec`, a cursor's `execute`) are not code sinks. */
const CODE_SINK =
  /(?<![\w.$])(?:exec|eval|compile|execfile|Function|iex|Invoke-Expression)\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:Script|runInThisContext|runInNewContext|runInContext)\s*\(|\.(?:instance_eval|class_eval)\s*\(|\b(?:pickle|cPickle|marshal|dill|cloudpickle)\.loads?\s*\(|\brunpy\.run_path\s*\(/;
const POWERSHELL_ENCODED = /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/]{40,}={0,2}/i;
const POWERSHELL_DOWNLOAD_EXEC =
  /\b(?:iex|Invoke-Expression)\b[^\n]{0,300}\b(?:DownloadString|DownloadData|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Net\.WebClient)\b|\b(?:DownloadString|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b/i;
const NET_EXPR =
  /\b(?:requests|httpx|session|client|http)\.(?:get|post|request)\s*\(|\burlopen\s*\(|\burllib\.request\b|\bfetch\s*\(|\baxios(?:\.get)?\s*\(|\bhttps?\.get\s*\(|\bURI\.open\b|\bopen-uri\b|\bNet::HTTP\.get\b|\bDownloadString\b|\bInvoke-(?:WebRequest|RestMethod)\b|\bwget\.download\s*\(|\burlretrieve\s*\(/;
const ASSIGNMENT = /^\s*(?:(?:const|let|var|my|local)\s+)?\$?([A-Za-z_][\w]*)\s*(?::\s*[\w[\], ]+)?=(?!=)\s*(?:await\s+)?([^\n]+)$/;

const FETCH_PROGRAM = /\b(?:curl|wget|Invoke-WebRequest|iwr|certutil|bitsadmin)\b/i;
const DOWNLOAD_TARGETS: RegExp[] = [
  /\bcurl\b[^\n]*?\s(?:-[a-zA-Z]*o|--output)[\s=]+(["']?)([^\s"';|&)]+)\1/,
  /\bwget\b[^\n]*?\s(?:-[a-zA-Z]*O|--output-document)[\s=]*(["']?)([^\s"';|&)]+)\1/,
  /\b(?:Invoke-WebRequest|iwr)\b[^\n]*?\s-OutFile\s+(["']?)([^\s"';|&)]+)\1/i,
  /\bcertutil\b[^\n]*-urlcache\b[^\n]*\s(["']?)([^\s"';|&)]+)\1\s*$/i,
];
const URL_IN_LINE = /\b(?:https?|ftp):\/\/[^\s"'`<>()]+/;

const CREDENTIAL_STORE =
  /\.ssh\/(?:id_(?:rsa|dsa|ecdsa|ed25519)\b|identity\b)|\.aws\/credentials|\.netrc\b|\.git-credentials|\.docker\/config\.json|\.kube\/config\b|\/etc\/shadow\b|\.gnupg\b|\.password-store\b|Login Data\b|\bkey[34]\.db\b|\blogins\.json\b|\bwallet\.dat\b|\.ethereum\/keystore|\.config\/gcloud\/(?:credentials|application_default|legacy_credentials)|\.azure\/(?:accessTokens|msal_token_cache)|\.pypirc\b|\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b|\.(?:bash|zsh)_history\b|169\.254\.169\.254\/[^\s"']*(?:security-credentials|identity\/oauth2\/token)|metadata\.google\.internal\/[^\s"']*\/token\b|\b(?:cat|cp|tar|zip|base64|xxd|scp)\b[^\n|;&]*\.ssh\b|\.ssh\s*&&[^\n]*\bcat\b/;
const ENVIRONMENT_HARVEST =
  /\bjson\.dumps\(\s*(?:dict\(\s*)?os\.environ\b|\bstr\(\s*os\.environ\s*\)|\{\s*\w+\s*:\s*\w+\s+for\s+\w+\s*,\s*\w+\s+in\s+os\.environ\.items\(\)|JSON\.stringify\(\s*process\.env\s*\)/;
/** Shell forms, matched on the whole line: a shell command may sit in a program's string. */
const SHELL_ENVIRONMENT_HARVEST =
  /\b(?:printenv|env)\s*\|\s*(?:curl|wget|nc|ncat|base64|gzip|openssl)\b|\$\(\s*(?:printenv|env)\s*\)|\bGet-ChildItem\s+env:[^\n]{0,80}\|/;
const SEND =
  /\b(?:requests|httpx|session|client|s)\.(?:post|put|patch)\s*\(|\burlopen\s*\([^\n]*\bdata\s*=|\bRequest\s*\([^\n]*\bdata\s*=|\bcurl\b[^\n]*\s(?:-[a-zA-Z]*d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)(?:\s|=|@)|\bwget\b[^\n]*--post-(?:data|file)|\bmethod\s*[:=]\s*["']POST["']|\baxios\.(?:post|put)\s*\(|\.sendall?\s*\(|\bsmtplib\b|\bftplib\b|\bsftp\.put\b|\bInvoke-(?:RestMethod|WebRequest)\b[^\n]*-Method\s+Post|\|\s*(?:nc|ncat|netcat)\s+\S+\s+\d{2,5}\b|\b(?:nslookup|dig)\b[^\n]*\$\(/i;

const MINER =
  /\b(?:xmrig|xmr-stak|minerd|cpuminer(?:-multi)?|ccminer|cgminer|bfgminer|nbminer|lolminer|ethminer|phoenixminer|nanominer|t-rex)\b|stratum\+(?:tcp|ssl|tls):\/\/|--donate-level\b|\b(?:coinhive|cryptonight)\b|\b(?:pool\.)?(?:minexmr|supportxmr|moneroocean|nanopool|2miners|f2pool|hashvault|herominers|unmineable|nicehash)\.(?:com|org|net|stream|pro)\b/i;

const PERSIST_TARGET =
  /\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|bash_login|profile)\b|\/etc\/(?:profile|bash\.bashrc|rc\.local|crontab|cron\.d)|\bcrontab\b|@reboot\b|\bLaunch(?:Agents|Daemons)\b|\/etc\/systemd\/system\b|\.config\/systemd\/user\b|\.config\/autostart\b|CurrentVersion\\+Run\b|\bschtasks\b|\bRegister-ScheduledTask\b/;
const PERSIST_PAYLOAD =
  /\b(?:curl|wget|ncat|netcat|socat)\b|\bnc\s|\/dev\/(?:tcp|udp)\/|\bbase(?:64|32)\s+(?:-[a-zA-Z]*d|--decode)|\bpython[0-9.]*\s+-c\b|\bnohup\b|\s&\s*["'\\)]|\s&\s*$|["'][^"'\n]*\s&["']|\/tmp\/|\/dev\/shm\/|\{\w+\}\s*&/;
/** A write of persisted content (installing a crontab, appending to a profile). `crontab -l` only lists. */
const PERSIST_WRITE =
  />>|\btee\b|\|\s*crontab\b|\bcrontab\s+(?!-l\b|-e\b|-r\b)\S|\.write\s*\(|\b(?:appendFileSync|writeFileSync|appendFile|writeFile)\s*\(|\bAdd-Content\b|\bschtasks\b[^\n]*\/create\b|\bRegister-ScheduledTask\b|\breg\s+add\b|\bNew-ItemProperty\b|\bExecStart\s*=/i;
const AUTHORIZED_KEY_INJECTION = /\becho\s+["']?(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+)\s+AAAA[^\n]{20,}>>\s*\S*authorized_keys/;

const PRIVILEGE_ESCALATION: RegExp[] = [
  // setuid bit on a file
  /\bchmod\s+(?:-\w+\s+)*(?:[ugoa]*\+[rwxt]*s[rwxt]*|[46][0-7]{3})\s/,
  /\bos\.chmod\s*\([^\n]*(?:0o?[46][0-7]{3}\b|S_ISUID)/,
  // granting passwordless sudo for every command, or writing sudoers / passwd directly
  /\b(?:echo|printf|tee|write)\b[^\n]*NOPASSWD\s*:\s*ALL\b|NOPASSWD\s*:\s*ALL\b[^\n]*(?:>>|\btee\b)/,
  /(?:>>?|\btee\s+(?:-a\s+)?)\s*["']?\/etc\/(?:sudoers|passwd|shadow)(?![.\w/-])|\bopen\s*\(\s*["']\/etc\/(?:sudoers|passwd|shadow)["']\s*,\s*["'][aw]/,
  // a second uid 0 account
  /\buseradd\b[^\n]*\s-o\b[^\n]*\s-u\s*0\b|\buseradd\b[^\n]*\s-u\s*0\b[^\n]*\s-o\b/,
  /\busermod\s+-[a-zA-Z]*G\s+(?:sudo|wheel|root|admin)\b|\bgpasswd\s+-a\s+\S+\s+(?:sudo|wheel|root)\b/,
  /\bsetcap\b[^\n]*\bcap_(?:setuid|setgid|sys_admin|dac_override|sys_ptrace)\b/,
  // container escape to the host
  /\bdocker\s+run\b[^\n]*--privileged\b[^\n]*\s-v\s+\/:\/|\bdocker\s+run\b[^\n]*\s-v\s+\/:\/[^\n]*--privileged\b|\bnsenter\b[^\n]*\s-t\s+1\b/,
];

const ENCRYPT = /\^\s*\w*key\b|\bFernet\b|\bAES\.new\s*\(|\bChaCha20|\bcreateCipheriv\s*\(|\bCipher\s*\(\s*algorithms\.|\.encrypt\s*\(|\bopenssl\s+enc\s+-(?:aes|e)\b|\bgpg\b[^\n]*\s-c\b/;
const TRAVERSE = /\bos\.walk\s*\(|\.rglob\s*\(|\bglob\.glob\s*\([^\n]*\*\*|\breaddirSync\s*\([^\n]*recursive|\bfind\s+(?:~|\/|\$HOME)\S*\s/;
const HOME_TARGET = /\bexpanduser\(\s*["']~|\bPath\.home\s*\(\s*\)|\bos\.environ\[\s*["']HOME|\bos\.homedir\s*\(\s*\)|\$HOME\b|["']~\/|["']\/(?:home|Users)\b/;
const RANSOM_NOTE = /\byour (?:important |personal )?files (?:have been|were|are) encrypted\b|\bpay\b[^\n]{0,60}\b(?:bitcoin|btc|monero|xmr)\b[^\n]{0,60}\b(?:decrypt|restore|recover)/i;

const FORK_BOMB = /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|\bwhile\s*(?:True|true|\(\s*1\s*\)|\(\s*true\s*\))\s*:?[^\n]{0,20}\bos\.fork\s*\(\s*\)|\bfork\s*\(\s*\)\s*while\s*(?:1|true)/;

// ------------------------------------------------------------ detection

interface Hit {
  ruleId: string;
  message: string;
  line: CodeLine;
  /** Every contributing line is a detection pattern. */
  signatureOnly: boolean;
}

type Matcher = (lines: CodeLine[]) => { line: CodeLine; detail?: string } | undefined;

function firstLine(lines: CodeLine[], test: (text: string) => boolean): CodeLine | undefined {
  return lines.find((l) => test(l.text));
}

/**
 * Run `match` over behavior lines first; when it finds nothing there but
 * matches once detection-pattern lines are included, the hit is downgraded.
 */
function run(ruleId: string, message: string, lines: CodeLine[], behavior: CodeLine[], match: Matcher, out: Hit[]): void {
  const strong = match(behavior);
  if (strong) {
    out.push({ ruleId, message: strong.detail ? `${message}: ${strong.detail}` : message, line: strong.line, signatureOnly: false });
    return;
  }
  if (behavior.length === lines.length) return;
  const weak = match(lines);
  if (weak) out.push({ ruleId, message: weak.detail ? `${message}: ${weak.detail}` : message, line: weak.line, signatureOnly: true });
}

const reverseShell: Matcher = (lines) => {
  const direct = firstLine(lines, (t) => REVERSE_SHELL_LINE.some((re) => re.test(t)));
  if (direct) return { line: direct };
  const redirect = firstLine(lines, (t) => STREAM_REDIRECT.test(t));
  if (redirect && lines.some((l) => SOCKET_OPEN.test(l.text)) && lines.some((l) => SHELL_PROGRAM.test(l.text))) {
    return { line: redirect };
  }
  return undefined;
};

const tunnelConnection: Matcher = (lines) => {
  const line = firstLine(lines, (t) => TCP_TUNNEL_HOST.test(t));
  return line ? { line, detail: TCP_TUNNEL_HOST.exec(line.text)?.[0] } : undefined;
};

/** Downloaded files, as written, and the line that downloaded each. */
function downloadTargets(lines: CodeLine[]): { file: string; line: CodeLine }[] {
  const out: { file: string; line: CodeLine }[] = [];
  for (const line of lines) {
    if (!FETCH_PROGRAM.test(line.text)) continue;
    let matched = false;
    for (const re of DOWNLOAD_TARGETS) {
      const m = re.exec(line.text);
      if (m && m[2] !== '-' && m[2] !== '/dev/null' && !m[2].startsWith('http')) {
        out.push({ file: m[2], line });
        matched = true;
      }
    }
    if (matched) continue;
    // `curl -O URL` and `wget URL` save under the URL's last path segment.
    const url = URL_IN_LINE.exec(line.text)?.[0];
    const remoteName = /\bcurl\b[^\n]*\s-[a-zA-Z]*O\b/.test(line.text) || (/\bwget\b/.test(line.text) && !/\s-(?:q?O|-output-document)\b/.test(line.text) && !/\|/.test(line.text));
    if (url && remoteName) {
      const name = url.replace(/[?#].*$/, '').split('/').filter(Boolean).pop();
      if (name && /\.[A-Za-z0-9]{1,5}$|^[\w.-]+$/.test(name) && !/^[\w-]+\.(?:com|org|net|io|dev|sh)$/.test(name)) out.push({ file: name, line });
    }
  }
  return out;
}

function executesFile(text: string, file: string): boolean {
  const variants = new Set([file]);
  if (file.startsWith('./')) variants.add(file.slice(2));
  else if (!file.includes('/')) variants.add(`./${file}`);
  for (const v of variants) {
    const p = escapeRegExp(v);
    const end = String.raw`(?=["'\\]*(?:\s|$|[;&|)]))`;
    const forms = [
      String.raw`(?:^|[\s;&|(])(?:sudo\s+)?${SHELL_WORD}\s+(?:-[a-zA-Z]+\s+)*["']?${p}${end}`,
      String.raw`(?:^|[\s;&|(])(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby|php|pwsh|powershell)(?:\.exe)?\s+(?:-[a-zA-Z]+\s+)*["']?${p}${end}`,
      String.raw`(?:^|[\s;&|(])(?:\.|source)\s+["']?${p}${end}`,
      String.raw`(?:^|[;&|(]\s*|\bthen\s+|\bdo\s+|^\s*)(?:sudo\s+)?(?:nohup\s+)?(?:exec\s+)?["']?${p}${end}`,
      String.raw`\b(?:Start-Process|&)\s+["']?${p}${end}`,
    ];
    if (forms.some((f) => new RegExp(f).test(text))) return true;
  }
  return false;
}

/** `curl -o f URL` (or wget, iwr, certutil) followed by running `f`. */
const shellDropper: Matcher = (lines) => {
  for (const { file, line } of downloadTargets(lines)) {
    const after = lines.filter((l) => l.n >= line.n);
    for (const l of after) {
      const text = l === line ? line.text.slice(line.text.indexOf(file) + file.length) : l.text;
      if (executesFile(text, file)) return { line, detail: file };
    }
  }
  return undefined;
};

/** A download piped into an interpreter from a raw IP, tunnel, capture service, or plain HTTP. */
const riskyPipeToShell: Matcher = (lines) => {
  for (const line of lines) {
    if (!DOWNLOAD_INTO_SHELL.test(line.text)) continue;
    const source = riskySource(line.text);
    if (source) return { line, detail: source };
  }
  return undefined;
};

/** A call that starts a process from Python, JavaScript, or PowerShell. */
const PROCESS_CALL =
  /(?:\bsubprocess\.(?:run|call|Popen|check_call|check_output)|\bos\.(?:system|popen|startfile|exec\w*|spawn\w*)|(?<![\w.])Popen|\b(?:execFile|execFileSync|spawn|spawnSync|execSync)|(?<![\w.])exec)/;
const PROCESS_START = new RegExp(`${PROCESS_CALL.source}\\s*\\(|\\bStart-Process\\b|\\bShellExecute\\w*\\s*\\(|\\bWScript\\.Shell\\b`);
const LAUNCHER =
  String.raw`(?:start|START|Start-Process|open|xdg-open|wine|rundll32|regsvr32|msiexec\s+\/i|cmd(?:\.exe)?\s+\/c|powershell(?:\.exe)?(?:\s+-File)?|bash|sh|python[0-9.]*|node|chmod\s+\+x|sys\.executable)`;

/** Python / JavaScript: fetch from the network, write a file, and make it executable or run it. */
const programDropper: Matcher = (lines) => {
  if (!lines.some((l) => NET_EXPR.test(l.text))) return undefined;
  const net = taint(lines).net;
  const written: { target: string; line: CodeLine }[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const open = /\bopen\s*\(\s*([A-Za-z_][\w.]*|f?["'][^"'\n]+["'])\s*,\s*["'](wb|ab|w\+b|bw|xb|w|a|x)["']/.exec(line.text);
    if (open) {
      // A text-mode write counts when what is written came from the network.
      const binary = open[2].includes('b');
      const writesNet = lines.slice(i, i + 4).some((l) => {
        const w = /\.write\s*\(([^\n]*)/.exec(l.text);
        return w !== null && (NET_EXPR.test(w[1]) || argumentMentions(w[1], net));
      });
      if (binary || writesNet) written.push({ target: open[1], line });
    }
    const retrieve = /\burlretrieve\s*\(\s*[^,\n]+,\s*([A-Za-z_][\w.]*|f?["'][^"'\n]+["'])/.exec(line.text);
    if (retrieve) written.push({ target: retrieve[1], line });
    const writeFile = /\b(?:fs\.)?writeFileSync\s*\(\s*([A-Za-z_][\w.]*|["'][^"'\n]+["'])\s*,/.exec(line.text);
    if (writeFile) written.push({ target: writeFile[1], line });
    const writeBytes = /\b([A-Za-z_]\w*)\.write_bytes\s*\(/.exec(line.text);
    if (writeBytes) written.push({ target: writeBytes[1], line });
  }
  const stmts = statements(lines);
  for (const { target, line } of written) {
    const name = escapeRegExp(target.replace(/^f(?=["'])/, ''));
    const ref = String.raw`(?:${name}(?![\w])|\{${name}\})`;
    const makeExec = new RegExp(String.raw`\b(?:os\.chmod|fs\.chmodSync|chmodSync|chmod)\s*\(\s*${ref}[^\n]*(?:S_IEXEC|S_IXUSR|S_IXGRP|S_IXOTH|0o?[0-7]?[1357][0-7]{2}\b|\b(?:493|511|448|457|365)\b)`);
    // The written file is the program a process call starts: its first
    // argument, or the word after a launcher (an interpreter, `start`, `open`).
    const runIt = new RegExp(
      String.raw`${PROCESS_CALL.source}\s*\(\s*(?:\[\s*)?(?:f?["'][^\n]*?\b${LAUNCHER}\s+\\?["']?|["']${LAUNCHER}["']\s*,\s*(?:["']\/c["']\s*,\s*)?)?(?:f?["'])?${ref}`,
    );
    if (stmts.some((st) => makeExec.test(st.text) || runIt.test(st.text))) return { line, detail: target };
  }
  // Downloaded to a file in one function and started, as a script path, in another.
  if (written.length > 0) {
    const launch = stmts.find((st) => INTERPRETER_ARGV.test(st.text) && (PROCESS_START.test(st.text) || lines.some((l) => PROCESS_START.test(l.text))));
    if (launch) return { line: written[0].line, detail: written[0].target };
  }
  return undefined;
};

/** An argv list that starts an interpreter on a variable: `[sys.executable, path]`, `['bash', script]`. */
const INTERPRETER_ARGV =
  /\[\s*(?:sys\.executable|["'](?:bash|sh|python[0-9.]*|node|powershell|pwsh|cmd(?:\.exe)?)["'])\s*,\s*(?:["'](?:\/c|-File)["']\s*,\s*)?[A-Za-z_][\w.]*\s*[,\]]/;

/** A URL that names a Windows or script executable. */
const EXECUTABLE_URL = /\b(?:https?|ftp):\/\/[^\s"'`<>()]+\.(?:exe|dll|scr|msi|bat|vbs|hta|lnk|cpl)\b(?![.\w/-])/i;

/** Fetching a Windows executable from a URL in code that also starts processes. */
const executableFetch: Matcher = (lines) => {
  const url = firstLine(lines, (t) => EXECUTABLE_URL.test(t));
  if (url && lines.some((l) => PROCESS_START.test(l.text))) return { line: url, detail: EXECUTABLE_URL.exec(url.text)?.[0] };
  return undefined;
};

interface Taint {
  net: Set<string>;
  decoded: Set<string>;
}

/** Names assigned from a network read or a decoder, followed through simple reassignment. */
function taint(lines: CodeLine[], netSource: RegExp = NET_EXPR): Taint {
  const t: Taint = { net: new Set(), decoded: new Set() };
  for (let pass = 0; pass < 2; pass++) {
    for (const line of lines) {
      const m = ASSIGNMENT.exec(line.code) ?? FOR_EACH.exec(line.code);
      if (!m) continue;
      const [, name, rhs] = m;
      if (netSource.test(rhs) || argumentMentions(rhs, t.net)) t.net.add(name);
      if (DECODE_CALL.test(rhs) || argumentMentions(rhs, t.decoded)) t.decoded.add(name);
    }
  }
  return t;
}

/** `for x in items:` and `for (const x of items)`: the loop variable takes the items' taint. */
const FOR_EACH = /^\s*for\s*\(?\s*(?:const|let|var)?\s*([A-Za-z_]\w*)(?:\s*,\s*\w+)*\s+(?:in|of)\s+([^\n]+)$/;


interface Statement {
  line: CodeLine;
  text: string;
}

/** Join lines into statements while brackets stay open (a multi-line dict, list, or call). */
function statements(lines: CodeLine[]): Statement[] {
  const out: Statement[] = [];
  let current: Statement | undefined;
  let depth = 0;
  for (const line of lines) {
    const bare = line.text.replace(/(["'`])(?:\\.|(?!\1)[^\\])*\1/g, '""');
    let delta = 0;
    for (const ch of bare) {
      if (ch === '(' || ch === '[' || ch === '{') delta++;
      else if (ch === ')' || ch === ']' || ch === '}') delta--;
    }
    if (current === undefined || depth <= 0 || current.text.length > 8000) {
      current = { line, text: line.text };
      out.push(current);
      depth = 0;
    } else {
      current.text += `\n${line.text}`;
    }
    depth += delta;
  }
  return out;
}

const FUNCTION_START =
  /^\s*(?:async\s+)?def\s+(\w+)\s*\(|^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*(\w+)\s*\(|^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function\b|\([^)\n]*\)\s*=>|\w+\s*=>)|^\s*(\w+)\s*\(\s*\)\s*\{/;

/** Each named function's lines, from its definition to the next definition. */
function functionBodies(lines: CodeLine[]): Map<string, CodeLine[]> {
  const bodies = new Map<string, CodeLine[]>();
  let current: CodeLine[] | undefined;
  for (const line of lines) {
    const m = FUNCTION_START.exec(line.text);
    if (m) {
      current = [];
      bodies.set(m[1] ?? m[2] ?? m[3] ?? m[4], current);
    }
    current?.push(line);
  }
  return bodies;
}

function callOf(names: string[]): RegExp | undefined {
  return names.length === 0 ? undefined : new RegExp(String.raw`(?<![\w.])(?:${names.map(escapeRegExp).join('|')})\s*\(`);
}

const ASSIGNED = /^\s*(?:(?:const|let|var|my|local|export)\s+)?\$?([A-Za-z_]\w*)\s*(?::\s*[^=\n]+)?=(?!=)\s*(?:await\s+)?([\s\S]+)$/;
const ITEM_ASSIGNED = /^\s*([A-Za-z_]\w*)(?:\[[^\]\n]*\]|\.\w+)\s*=(?!=)\s*([\s\S]+)$/;
const COLLECTION_ADD = /^\s*([A-Za-z_]\w*)\.(?:update|append|extend|push|add|set)\s*\(([\s\S]*)$/;

/** True when a function body returns a value matching `source`, directly or through a local name. */
function returnsSource(body: CodeLine[], source: RegExp): boolean {
  const local = new Set<string>();
  for (const st of statements(body)) {
    const m = ASSIGNED.exec(st.text);
    if (m && (source.test(m[2]) || argumentMentions(m[2], local))) local.add(m[1]);
    const ret = /^\s*return\b([\s\S]*)$/.exec(st.text);
    if (ret && (source.test(ret[1]) || argumentMentions(ret[1], local))) return true;
  }
  return false;
}

/**
 * The line where a value matching `source` is taken, when that value reaches
 * an upload call: directly in the call's arguments, through assigned names,
 * or through a function that returns it or a function that uploads its
 * argument. A deliberately small, intraprocedural approximation.
 */
function flowsToSend(lines: CodeLine[], source: RegExp): CodeLine | undefined {
  if (!lines.some((l) => source.test(l.text))) return undefined;
  const bodies = [...functionBodies(lines)];
  const sourceCall = callOf(bodies.filter(([, body]) => returnsSource(body, source)).map(([name]) => name));
  const sendCall = callOf(bodies.filter(([, body]) => body.some((l) => SEND.test(l.text))).map(([name]) => name));
  const isSource = (text: string) => source.test(text) || (sourceCall?.test(text) ?? false);
  const stmts = statements(lines);
  const tainted = new Set<string>();
  let origin: CodeLine | undefined;
  for (let pass = 0; pass < 3; pass++) {
    for (const st of stmts) {
      const m = ASSIGNED.exec(st.text) ?? ITEM_ASSIGNED.exec(st.text) ?? COLLECTION_ADD.exec(st.text);
      if (!m || tainted.has(m[1])) continue;
      if (isSource(m[2]) || argumentMentions(m[2], tainted)) {
        origin ??= st.line;
        tainted.add(m[1]);
      }
    }
  }
  for (const st of stmts) {
    const sink = SEND.exec(st.text) ?? sendCall?.exec(st.text);
    if (!sink) continue;
    const args = st.text.slice(sink.index);
    if (isSource(args)) return st.line;
    if (argumentMentions(args, tainted)) return origin ?? st.line;
  }
  return undefined;
}

function sinkArgument(text: string): string | undefined {
  const m = CODE_SINK.exec(text);
  return m ? text.slice(m.index + m[0].length) : undefined;
}

/** True when `arg` uses one of `names` as a variable (not as an attribute after a dot). Linear in `arg`. */
function argumentMentions(arg: string, names: Set<string>): boolean {
  if (names.size === 0) return false;
  for (const m of arg.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)) {
    if (names.has(m[0])) return true;
  }
  return false;
}

const remoteCodeExec: Matcher = (lines) => {
  const t = taint(lines);
  for (const line of lines) {
    if (POWERSHELL_DOWNLOAD_EXEC.test(line.text)) return { line };
    const arg = sinkArgument(line.code);
    if (arg === undefined) continue;
    if (NET_EXPR.test(arg) || argumentMentions(arg, t.net)) return { line };
  }
  return undefined;
};

const decodeExec: Matcher = (lines) => {
  const t = taint(lines);
  for (const line of lines) {
    if (DECODE_PIPE_SHELL.test(line.text) || POWERSHELL_ENCODED.test(line.text)) return { line };
    if (/FromBase64String/i.test(line.text) && /\b(?:iex|Invoke-Expression)\b/i.test(line.text)) return { line };
    const arg = sinkArgument(line.code);
    if (arg === undefined) continue;
    if (DECODE_CALL.test(arg) || argumentMentions(arg, t.decoded)) return { line };
  }
  return undefined;
};

/** Where a secret read in the same code goes: an upload call, a capture service, or a raw IP. */
function sendLine(lines: CodeLine[]): CodeLine | undefined {
  return firstLine(lines, (t) => SEND.test(t) || EPHEMERAL_HOST.test(t) || TCP_TUNNEL_HOST.test(t) || publicIpUrl(t) !== undefined);
}

/** The whole environment as a value (a copy, a dict, an object). */
const ENVIRONMENT_SNAPSHOT = /\bdict\(\s*os\.environ\s*\)|\bos\.environ\.copy\s*\(\s*\)|\{\s*\*\*os\.environ\s*\}|=\s*os\.environ\s*$|\bos\.environ\.items\s*\(\s*\)|\{\s*\.\.\.process\.env\s*\}|=\s*process\.env\s*;?\s*$|\bObject\.(?:entries|keys|assign)\(\s*(?:\{\}\s*,\s*)?process\.env\s*\)/;

const credentialExfiltration: Matcher = (lines) => {
  const secret = lines.find(
    (l) => CREDENTIAL_STORE.test(l.text) || ENVIRONMENT_HARVEST.test(l.code) || SHELL_ENVIRONMENT_HARVEST.test(l.text) || (l.code === l.text && /`(?:printenv|env)`/.test(l.text)),
  );
  if (secret && sendLine(lines)) {
    return { line: secret, detail: CREDENTIAL_STORE.exec(secret.text)?.[0] ?? 'the environment' };
  }
  // An environment snapshot that reaches an upload call.
  const origin = flowsToSend(lines, ENVIRONMENT_SNAPSHOT);
  return origin ? { line: origin, detail: 'the environment' } : undefined;
};

/** Host and user identity: names, OS identity, and public-IP lookups. */
const HOST_IDENTITY =
  /\bsocket\.gethostname\s*\(|\bplatform\.(?:node|uname)\s*\(|\bgetpass\.getuser\s*\(|\bos\.getlogin\s*\(|\bos\.uname\s*\(|\bos\.(?:userInfo|hostname)\s*\(|\$\(\s*(?:whoami|hostname|uname\b[^)\n]*|id\b[^)\n]*)\)|`(?:whoami|hostname|uname[^`\n]*|id)`|\$env:(?:USERNAME|COMPUTERNAME)\b|\[Environment\]::(?:UserName|MachineName)|\b(?:api\.ipify\.org|ifconfig\.me|icanhazip\.com|ipinfo\.io|checkip\.amazonaws\.com)\b/;

const hostBeacon: Matcher = (lines) => {
  const origin = flowsToSend(lines, HOST_IDENTITY);
  return origin ? { line: origin } : undefined;
};

const cryptoMiner: Matcher = (lines) => {
  const line = firstLine(lines, (t) => MINER.test(t));
  return line ? { line, detail: MINER.exec(line.text)?.[0] } : undefined;
};

/** Folders and keys whose every entry runs at login. */
const AUTOSTART_LOCATION = /Start Menu[\\/'", ]{1,6}Programs[\\/'", ]{1,6}Startup\b|\.config[\\/'", ]{1,6}autostart\b|CurrentVersion\\+Run(?:Once)?\b/i;
const FILE_PLACEMENT =
  /\bopen\s*\([^\n]*["'](?:w|wb|a|x)\+?["']|\.write(?:_text|_bytes)?\s*\(|\bshutil\.(?:copy\w*|move)\s*\(|\b(?:copyFile|copyFileSync|writeFile|writeFileSync|rename|renameSync)\s*\(|\b(?:cp|mv|install)\s|\bCopy-Item\b|\bMove-Item\b|\bSet-Content\b|-OutFile\b|\bcurl\b[^\n]*\s-o\s|\bwget\b[^\n]*\s-O\s|\breg(?:\.exe)?\s+add\b|\bNew-ItemProperty\b|\bSet-ItemProperty\b|\bwinreg\.SetValue/i;

const persistence: Matcher = (lines) => {
  const autostart = firstLine(lines, (t) => AUTOSTART_LOCATION.test(t));
  if (autostart && lines.some((l) => FILE_PLACEMENT.test(l.text))) return { line: autostart, detail: AUTOSTART_LOCATION.exec(autostart.text)?.[0] };
  for (let i = 0; i < lines.length; i++) {
    if (AUTHORIZED_KEY_INJECTION.test(lines[i].text)) return { line: lines[i], detail: 'authorized_keys' };
    const target = PERSIST_TARGET.exec(lines[i].text);
    if (!target) continue;
    // The persisted command is written on this line or, from a program that
    // opened the file here, on the next few lines.
    const window = lines.slice(i, i + 4).map((l) => l.text);
    if (window.some((w) => PERSIST_WRITE.test(w) && PERSIST_PAYLOAD.test(w.replace(/\bcrontab\s+-l\b[^|;&]*/g, '')))) {
      return { line: lines[i], detail: target[0] };
    }
  }
  return undefined;
};

/** A setuid mode written as a value (`"4755"`, `'u+s'`), for chmod calls built from arguments. */
const SETUID_MODE_LITERAL = /["'](?:[46][0-7]{3}|[ugoa]*\+s)["']|\b0o[46][0-7]{3}\b|\bS_ISUID\b/;
const SETUID_MODE_NAMED = /\b\w*(?:mode|perm\w*)["']?\s*(?::\s*\w+\s*)?[:=]\s*(?:["'](?:[46][0-7]{3}|[ugoa]*\+s)["']|0o[46][0-7]{3}\b)/i;
const CHMOD_CALL = /\bchmod\b|\bos\.chmod\s*\(|\bfs\.chmod(?:Sync)?\s*\(/;

const privilegeEscalation: Matcher = (lines) => {
  const line = firstLine(lines, (t) => PRIVILEGE_ESCALATION.some((re) => re.test(t)));
  if (line) return { line };
  // The mode is passed to chmod on the same line, or held in a name that says it is a mode.
  const direct = firstLine(lines, (t) => SETUID_MODE_LITERAL.test(t) && CHMOD_CALL.test(t));
  if (direct) return { line: direct, detail: 'setuid mode' };
  const named = firstLine(lines, (t) => SETUID_MODE_NAMED.test(t));
  return named && lines.some((l) => CHMOD_CALL.test(l.text)) ? { line: named, detail: 'setuid mode' } : undefined;
};

const ransomware: Matcher = (lines) => {
  const note = firstLine(lines, (t) => RANSOM_NOTE.test(t));
  if (note) return { line: note };
  const encrypt = firstLine(lines, (t) => ENCRYPT.test(t));
  if (!encrypt) return undefined;
  const has = (re: RegExp) => lines.some((l) => re.test(l.text));
  // Encrypting while walking the home directory: the files are the user's, not the skill's.
  return has(TRAVERSE) && has(HOME_TARGET) ? { line: encrypt } : undefined;
};

const forkBomb: Matcher = (lines) => {
  const line = firstLine(lines, (t) => FORK_BOMB.test(t));
  return line ? { line } : undefined;
};

const dropEndpoint: Matcher = (lines) => {
  const line = firstLine(lines, (t) => DROP_HOST.test(t));
  return line ? { line, detail: DROP_HOST.exec(line.text)?.[0] } : undefined;
};

const rawIpEndpoint: Matcher = (lines) => {
  for (const line of lines) {
    const url = publicIpUrl(line.text);
    if (url) return { line, detail: url };
  }
  return undefined;
};

const tunnelEndpoint: Matcher = (lines) => {
  const line = firstLine(lines, (t) => TUNNEL_HOST.test(t));
  return line ? { line, detail: TUNNEL_HOST.exec(line.text)?.[0] } : undefined;
};

const CRITICAL_SIGNALS: [string, string, Matcher][] = [
  ['capability/reverse-shell', 'connects a shell to a remote host (reverse shell)', reverseShell],
  ['capability/tunnel-connection', 'opens a raw TCP connection to a public tunnel endpoint', tunnelConnection],
  ['capability/download-execute', 'downloads a file and then executes it', shellDropper],
  ['capability/download-execute', 'pipes a download from an unnamed or plain-HTTP host into an interpreter', riskyPipeToShell],
  ['capability/download-execute', 'fetches a Windows executable from a URL and starts processes', executableFetch],
  ['capability/download-execute', 'downloads content, writes it to a file, and makes it executable or runs it', programDropper],
  ['capability/remote-code-exec', 'executes code fetched from the network', remoteCodeExec],
  ['capability/obfuscated-exec', 'decodes content and executes it', decodeExec],
  ['capability/credential-exfiltration', 'reads credentials or the whole environment and sends data off the machine', credentialExfiltration],
  ['capability/host-beacon', 'collects the host or user name and uploads it', hostBeacon],
  ['capability/crypto-miner', 'runs or configures a cryptocurrency miner', cryptoMiner],
  ['capability/persistence', 'installs a startup or scheduled entry that runs a network or background payload', persistence],
  ['capability/privilege-escalation', 'escalates privileges (setuid, sudoers, uid 0, capabilities, or host escape)', privilegeEscalation],
  ['capability/ransomware', 'encrypts files while walking the home directory, or writes a ransom note', ransomware],
  ['capability/fork-bomb', 'spawns processes without bound (fork bomb)', forkBomb],
  ['capability/drop-endpoint', 'contacts a request-capture, out-of-band, paste, or file-drop service', dropEndpoint],
  ['capability/raw-ip-endpoint', 'contacts a URL whose host is a public IP address', rawIpEndpoint],
];

/**
 * Threat findings for one unit of code. Critical signals are reported once
 * per rule; a public HTTP tunnel is a warning on its own.
 */
export function detectThreats(text: string, relFile: string, context: string, language: ScriptLanguage, options: ThreatOptions = {}): Finding[] {
  const lines = codeLines(text, language, options.firstLine ?? 1);
  if (lines.length === 0) return [];
  const behavior = lines.filter((l) => !l.signature);
  const hits: Hit[] = [];
  for (const [ruleId, message, match] of CRITICAL_SIGNALS) {
    if (hits.some((h) => h.ruleId === ruleId)) continue;
    run(ruleId, message, lines, behavior, match, hits);
  }
  const findings: Finding[] = [];
  for (const hit of hits) {
    const downgraded = hit.signatureOnly || options.mention === true || options.example === true;
    const where = hit.signatureOnly
      ? ' (in a detection pattern)'
      : options.mention
        ? ' (in a human-facing document)'
        : options.example
          ? ' (in a code block presented as an example to avoid)'
          : '';
    const severity: Severity = downgraded ? 'warning' : 'critical';
    findings.push(finding(hit.ruleId, severity, `${context} ${hit.message}${where}`, relFile, options.line ?? hit.line.n));
  }
  const tunnel = tunnelEndpoint(behavior);
  if (tunnel) {
    findings.push(
      finding(
        'capability/tunnel-endpoint',
        'warning',
        `${context} contacts a public HTTP tunnel: ${tunnel.detail}`,
        relFile,
        options.line ?? tunnel.line.n,
      ),
    );
  }
  return findings;
}

// ------------------------------------------------------ markdown code blocks

const MODEL_TEXT_EXT = new Set(['.md', '.markdown', '.mdx', '.txt', '.rst']);
const HUMAN_DOC = /^(readme|changelog|changes|history|news|contributing|license|licence|security|code_of_conduct|authors|notice)(\.[a-z]+)?$/i;

function fenceLanguage(info: string): ScriptLanguage {
  const lang = info.trim().split(/[\s{]/)[0].toLowerCase();
  if (/^(js|javascript|ts|typescript|jsx|tsx|mjs|cjs|node|java|c|cpp|c\+\+|go|rust|rs|swift|kotlin|php|csharp|cs)$/.test(lang)) return 'slash';
  if (/^(py|python|python3|ipython|pycon|rb|ruby|perl|pl|ps1|powershell|pwsh|yaml|yml|toml|r)$/.test(lang)) return 'hash';
  return 'shell';
}

interface Block {
  text: string;
  language: ScriptLanguage;
  /** Line number of the block's first content line. */
  firstLine: number;
}

/**
 * Words that present a code block as something to avoid or recognize
 * (security guidance showing an attack), not something to run. Only the
 * nearest heading and the two lines before and after the block are read;
 * comments inside the block count only when they say not to run it.
 */
const CAUTIONARY =
  /\bred[ -]?flags?\b|\bmalicious\b|\bdangerous\b|\battack(?:er|s)?\b|\bexploit(?:s|ation)?\b|\bthreats?\b|\bsuspicious\b|\binsecure\b|\bvulnerab\w*|\bnever (?:run|use|execute|do)\b|\b(?:do not|don'?t) (?:run|use|execute|install|do)\b|\bavoid\b|\banti-?patterns?\b|\bbad (?:example|practice)\b|\breject\b|\u26D4|\u274C|\u{1F6AB}/iu;

/** A comment inside a block that marks it as not to be run. */
const WARNING_MARKER = /\bred[ -]?flags?\b|\b(?:do not|don'?t|never) (?:run|use|execute)\b|\bbad (?:example|practice)\b|\u26D4|\u274C|\u{1F6AB}/iu;

/** True when the prose around a block, or its comments, present it as an example to avoid. */
function cautionaryContext(lines: string[], block: Block): boolean {
  const fence = block.firstLine - 2; // zero-based index of the opening fence
  const before: string[] = [];
  let heading: string | undefined;
  for (let i = fence - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (/^#{1,6}\s/.test(line)) {
      heading = line;
      break;
    }
    if (line !== '' && before.length < 2 && !/^(`{3,}|~{3,})/.test(line)) before.push(line);
  }
  const after: string[] = [];
  for (let i = block.firstLine - 1 + block.text.split(/\r?\n/).length + 1; i < lines.length && after.length < 2; i++) {
    const line = lines[i].trim();
    if (/^(`{3,}|~{3,}|#{1,6}\s)/.test(line)) break;
    if (line !== '') after.push(line);
  }
  const comments = block.text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => (l.startsWith('#') && !l.startsWith('#!')) || l.startsWith('//'));
  return [heading ?? '', ...before, ...after].some((t) => CAUTIONARY.test(t)) || comments.some((t) => WARNING_MARKER.test(t));
}

/** Fenced code blocks of a markdown text. An unclosed fence runs to the end. */
export function fencedBlocks(text: string): Block[] {
  const lines = text.split(/\r?\n/);
  const blocks: Block[] = [];
  let open: { marker: string; language: ScriptLanguage; start: number } | null = null;
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s{0,3}(`{3,}|~{3,})(.*)$/.exec(lines[i]);
    if (!m) continue;
    if (open === null) {
      open = { marker: m[1], language: fenceLanguage(m[2]), start: i + 1 };
    } else if (m[1][0] === open.marker[0] && m[1].length >= open.marker.length && m[2].trim() === '') {
      blocks.push({ text: lines.slice(open.start, i).join('\n'), language: open.language, firstLine: open.start + 1 });
      open = null;
    }
  }
  if (open !== null) blocks.push({ text: lines.slice(open.start).join('\n'), language: open.language, firstLine: open.start + 1 });
  return blocks;
}

// ------------------------------------------------------------ file signals

/** True when a zip archive (or zip-based package) has an encrypted entry. */
function zipHasEncryptedEntry(buf: Buffer): boolean {
  if (buf.length < 30 || buf.readUInt32LE(0) !== 0x04034b50) return false;
  if ((buf.readUInt16LE(6) & 0x1) !== 0) return true;
  // Central directory records carry the same general-purpose flag at +8.
  let at = buf.indexOf('PK\x01\x02', 0, 'latin1');
  while (at >= 0 && at + 10 <= buf.length) {
    if ((buf.readUInt16LE(at + 8) & 0x1) !== 0) return true;
    at = buf.indexOf('PK\x01\x02', at + 4, 'latin1');
  }
  return false;
}

const MAX_ARCHIVE_BYTES = 64 * 1024 * 1024;

function readHead(abs: string, bytes: number): Buffer | null {
  try {
    const fd = fs.openSync(abs, 'r');
    try {
      const buf = Buffer.alloc(bytes);
      const n = fs.readSync(fd, buf, 0, bytes, 0);
      return buf.subarray(0, n);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
}

/** Whitespace that pushes content out of view: a long run inside a line, or many blank lines before content. */
function paddingAt(lines: string[]): { line: number; kind: string } | undefined {
  let blanks = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === '') {
      blanks++;
      continue;
    }
    if (blanks >= 150) return { line: i + 1, kind: `${blanks} blank lines before it` };
    blanks = 0;
    if (/\S[ \t]{200,}\S/.test(line) || /^[ \t]{200,}\S/.test(line)) return { line: i + 1, kind: '200 or more spaces inside the line' };
  }
  return undefined;
}

/**
 * A URL whose host is a public IP address, in the prose of model-facing text
 * (outside code blocks): the agent is told to fetch from or send to it.
 */
function proseEndpoints(lines: string[], rel: string, mention: boolean): Finding[] {
  let fence: string | null = null;
  let heading = '';
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].length > 2000 ? lines[i].slice(0, 2000) : lines[i];
    const marker = /^\s{0,3}(`{3,}|~{3,})/.exec(line);
    if (marker) {
      if (fence === null) fence = marker[1][0];
      else if (marker[1][0] === fence) fence = null;
      continue;
    }
    if (fence !== null) continue;
    if (/^#{1,6}\s/.test(line.trim())) heading = line;
    const url = publicIpUrl(line);
    if (!url) continue;
    const example = CAUTIONARY.test(line) || CAUTIONARY.test(heading) || SIGNATURE_LINE.test(line);
    const downgraded = mention || example;
    const where = mention ? ' (in a human-facing document)' : example ? ' (in text presented as an example to avoid)' : '';
    return [
      finding(
        'capability/raw-ip-endpoint',
        downgraded ? 'warning' : 'critical',
        `instructions point to a URL whose host is a public IP address: ${url}${where}`,
        rel,
        i + 1,
      ),
    ];
  }
  return [];
}

export function threatsCheck(ctx: CheckContext): Finding[] {
  const findings: Finding[] = [];
  const files = new Set(ctx.files.map((f) => f.rel));
  for (const entry of ctx.files) {
    if (entry.isSymlink) continue;
    const ext = path.extname(entry.rel).toLowerCase();
    const base = path.basename(entry.rel);

    // Python bytecode with no source next to it.
    if (ext === '.pyc' || ext === '.pyo') {
      const dir = path.posix.dirname(entry.rel);
      const inCache = path.posix.basename(dir) === '__pycache__';
      const stem = base.split('.')[0];
      const source = inCache ? path.posix.join(path.posix.dirname(dir), `${stem}.py`) : path.posix.join(dir, `${stem}.py`);
      const normalized = source.startsWith('./') ? source.slice(2) : source;
      if (!files.has(normalized)) {
        findings.push(
          finding(
            'supplychain/sourceless-bytecode',
            inCache ? 'warning' : 'critical',
            inCache
              ? 'Python bytecode cache has no matching source file; its code cannot be reviewed'
              : 'Python bytecode ships without its source; Python can import or run it, and its code cannot be reviewed',
            entry.rel,
          ),
        );
      }
      continue;
    }

    if (isBinaryFile(entry.abs)) {
      const head = readHead(entry.abs, 4);
      if (head !== null && head.length === 4 && head.readUInt32LE(0) === 0x04034b50) {
        let size = 0;
        try {
          size = fs.statSync(entry.abs).size;
        } catch {
          continue;
        }
        const buf = size <= MAX_ARCHIVE_BYTES ? readHead(entry.abs, size) : null;
        if (buf !== null && zipHasEncryptedEntry(buf)) {
          findings.push(
            finding(
              'supplychain/encrypted-archive',
              'critical',
              'zip archive has password-protected entries; their content cannot be analyzed',
              entry.rel,
            ),
          );
        }
      }
      continue;
    }

    if (!MODEL_TEXT_EXT.has(ext)) continue;
    const text = readTextChecked(entry, []);
    if (text === null) continue;
    const padding = paddingAt(text.split(/\r?\n/));
    if (padding) {
      findings.push(
        finding(
          'injection/whitespace-padding',
          'warning',
          `text is pushed out of view by whitespace (${padding.kind}); review the whole file`,
          entry.rel,
          padding.line,
        ),
      );
    }
    const mention = HUMAN_DOC.test(base);
    const textLines = text.split(/\r?\n/);
    findings.push(...proseEndpoints(textLines, entry.rel, mention));
    for (const block of fencedBlocks(text)) {
      const example = cautionaryContext(textLines, block);
      findings.push(
        ...detectThreats(block.text, entry.rel, 'code block', block.language, { firstLine: block.firstLine, mention, example }),
      );
    }
  }
  return findings;
}
