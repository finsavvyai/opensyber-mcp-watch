import { extractUrls, hostInList, hostOf, isLoopback } from '../util/hosts.js';
import { normalizePath, type PathCtx } from '../util/paths.js';
import { detectCredentialAccess } from '../util/text-signals.js';
import { destructiveFindings } from './rules-destructive.js';
import { evaluateUrl } from './rules-net.js';
import { classifyRead, classifyWrite } from './rules-path.js';
import { SHELLS, allCommands, allPipelines, parseShell, readsStdin, type Cmd, type Pipeline } from './shell-parse.js';
import type { Decision, EvalContext, Finding, Policy } from './types.js';

const DOWNLOADERS = new Set(['curl', 'wget', 'fetch', 'aria2c', 'http', 'https', 'xh', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod']);
const INTERPRETERS = new Set([...SHELLS, 'python', 'python2', 'python3', 'node', 'deno', 'bun', 'perl', 'ruby', 'php', 'lua', 'pwsh', 'powershell', 'osascript', 'tclsh', 'iex', 'invoke-expression']);
const SENDERS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'scp', 'sftp', 'ftp', 'telnet', 'ssh', 'http', 'https', 'xh', 'rclone', 'mail', 'sendmail', 'mutt', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod']);
const READERS = new Set(['cat', 'less', 'more', 'head', 'tail', 'bat', 'nl', 'tac', 'xxd', 'hexdump', 'od', 'strings', 'base64', 'base32', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'awk', 'gawk', 'sed', 'cut', 'sort', 'uniq', 'cp', 'mv', 'scp', 'rsync', 'tar', 'zip', 'gzip', '7z', 'openssl', 'gpg', 'dd', 'jq', 'yq', 'source', '.', 'type', 'get-content', 'gc', 'pbcopy', 'xclip', 'xsel', 'curl', 'wget', 'diff', 'cmp', 'ln', 'python', 'python3', 'node', 'perl', 'ruby']);
/** Flags whose value is a key or config used to authenticate, not a file being read out. */
const IDENTITY_FLAGS: Record<string, readonly string[]> = {
  ssh: ['-i', '-F', '-o'],
  scp: ['-i', '-F', '-o'],
  sftp: ['-i', '-F', '-o'],
  'ssh-add': ['-K', '-k'],
  rsync: ['-e'],
  curl: ['--key', '--cert', '-E', '--cacert', '--netrc-file'],
  wget: ['--certificate', '--private-key', '--ca-certificate'],
};
const NETCATS = new Set(['nc', 'ncat', 'netcat']);

const isInterpreter = (name: string): boolean => INTERPRETERS.has(name) || /^python\d(?:\.\d+)?$/.test(name);
const f = (rule: string, decision: Decision, severity: Finding['severity'], title: string, detail: string): Finding => ({ rule, decision, severity, title, detail });

function isDecoder(cmd: Cmd): boolean {
  const a = cmd.argv.slice(1);
  if (cmd.name === 'base64' || cmd.name === 'base32') return a.some((x) => /^-[a-zA-Z]*[dD]/.test(x) || x === '--decode');
  if (cmd.name === 'xxd') return a.some((x) => /^-[a-zA-Z]*r/.test(x));
  if (cmd.name === 'openssl') return a.includes('-d') && (a.includes('enc') || a.includes('base64'));
  return cmd.name === 'uudecode';
}

/** Does the interpreter's program come from a substitution, e.g. `bash -c "$(…)"`, `sh <(…)`, `eval "$(…)"`? */
function programIsSubstitution(cmd: Cmd): boolean {
  const a = cmd.argv.slice(1);
  if (cmd.name === 'eval') return a.some((x) => x.includes('__SUB__'));
  if (cmd.name === 'source' || cmd.name === '.') return (a[0] ?? '').includes('__SUB__');
  const inline = a.findIndex((x) => /^-[a-zA-Z]*[ce]$/.test(x) || x === '--eval' || x === '--command');
  if (inline !== -1) return (a[inline + 1] ?? '').includes('__SUB__');
  return (a.find((x) => !x.startsWith('-')) ?? '').includes('__SUB__');
}

function remoteExec(pipelines: Pipeline[]): Finding[] {
  const out: Finding[] = [];
  for (const pipe of allPipelines(pipelines)) {
    pipe.forEach((cmd, idx) => {
      const programFromElsewhere = isInterpreter(cmd.name) || ['eval', 'source', '.'].includes(cmd.name);
      if (programFromElsewhere && programIsSubstitution(cmd) && allCommands(cmd.subs).some((c) => DOWNLOADERS.has(c.name) || isDecoder(c))) {
        out.push(f('shell.pipe-to-shell', 'deny', 'critical', 'Downloaded or decoded content executed directly', `${cmd.name} runs the output of a download or decode step`));
      }
      if (idx === 0 || !isInterpreter(cmd.name) || !readsStdin(cmd)) return;
      const sources = pipe.slice(0, idx);
      if (sources.some((c) => DOWNLOADERS.has(c.name) || isDecoder(c))) {
        out.push(f('shell.pipe-to-shell', 'deny', 'critical', 'Downloaded or decoded content piped into an interpreter', `${sources.map((c) => c.name).join(' | ')} | ${cmd.name}`));
      } else if (SHELLS.has(cmd.name) && !sources.every((c) => c.name === 'echo' || c.name === 'printf' || c.name === 'yes')) {
        out.push(f('shell.stdin-to-shell', 'ask', 'medium', 'Generated text piped into a shell', `the program ${cmd.name} will run cannot be read from the command line`));
      }
    });
  }
  return out;
}

// Each check is two independent, linear tests (a source and a sink) instead of
// one `A.*B` pattern, which is quadratic on adversarial input.
const both = (code: string, a: RegExp, b: RegExp): boolean => a.test(code) && b.test(code);
const RUNS_PROGRAM = /\bexec\s*\(|\beval\s*\(|os\.system|subprocess|child_process|Function\s*\(/i;
const OPENS_SOCKET = /\bsocket\b/i;
const STARTS_SHELL = /subprocess|pty\.spawn|os\.dup2|\/bin\/(?:ba)?sh|child_process|\bexec\s*\(/i;
const DOWNLOADS = /urlopen|urllib|requests\.|http\.get|https\.get|fetch\s*\(|net\/http|LWP::|open-uri/i;
const DECODES = /b64decode|base64|fromCharCode|atob|unhexlify|decode\(['"]hex/i;
const STARTUP_FILE = /\.(?:bashrc|bash_profile|zshrc|zshenv|zprofile|profile)\b|\.git\/hooks\/|authorized_keys|LaunchAgents\//;
const WRITES_FILE = /open\s*\([^)]{0,200},\s*['"][aw]|write|append|>>/i;

function hostileCode(cmd: Cmd, raw: string): Finding[] {
  const out: Finding[] = [];
  if (/\/dev\/(?:tcp|udp)\//.test(raw)) out.push(f('shell.reverse-shell', 'deny', 'critical', 'Raw network socket through /dev/tcp', 'this is how a shell is handed to a remote machine'));
  if (NETCATS.has(cmd.name) && cmd.argv.slice(1).some((a) => /^-[a-zA-Z]*[ec]$/.test(a) || /^--(?:exec|sh-exec|lua-exec)/.test(a))) {
    out.push(f('shell.reverse-shell', 'deny', 'critical', 'netcat started with a program attached', `${cmd.name} -e connects a shell to the network`));
  }
  if (cmd.name === 'socat' && cmd.argv.some((a) => /\b(?:exec|system):/i.test(a))) out.push(f('shell.reverse-shell', 'deny', 'critical', 'socat started with a program attached', 'socat EXEC/SYSTEM connects a shell to the network'));
  if (isInterpreter(cmd.name) && !SHELLS.has(cmd.name)) {
    const i = cmd.argv.findIndex((a, idx) => idx > 0 && (/^-[a-zA-Z]*[ce]$/.test(a) || a === '--eval'));
    const code = i === -1 ? '' : (cmd.argv[i + 1] ?? '');
    const cred = code ? detectCredentialAccess(code) : undefined;
    if (cred) out.push(f('path.secret-store', 'deny', 'critical', 'Inline code reads a credential store', `${cmd.name} one-liner references ${cred.evidence}`));
    if (both(code, STARTUP_FILE, WRITES_FILE)) out.push(f('path.persistence', 'deny', 'critical', 'Inline code writes to a start-up or hook location', `${cmd.name} one-liner`));
    if (both(code, OPENS_SOCKET, STARTS_SHELL)) out.push(f('shell.reverse-shell', 'deny', 'critical', 'Inline code opens a socket and starts a shell', `${cmd.name} one-liner`));
    else if (both(code, DOWNLOADS, RUNS_PROGRAM) || both(code, DECODES, RUNS_PROGRAM)) out.push(f('shell.inline-code', 'deny', 'critical', 'Inline code downloads or decodes a program and runs it', `${cmd.name} one-liner`));
  }
  if (/\$'[^']*\\x[0-9a-fA-F]{2}/.test(raw) || /\$\{?IFS\}?/.test(raw) || /\s-(?:enc|encodedcommand)\s/i.test(raw) || /frombase64string/i.test(raw)) {
    out.push(f('shell.obfuscation', 'ask', 'high', 'Obfuscated command', 'hex escapes, $IFS tricks or an encoded PowerShell command hide what will run'));
  }
  if (cmd.name === 'eval' && cmd.subs.length === 0 && /\$\{?[A-Za-z_]/.test(cmd.argv.slice(1).join(' '))) {
    out.push(f('shell.obfuscation', 'ask', 'high', 'eval of a variable', 'the program is assembled at run time and cannot be checked'));
  }
  return out;
}

// A shell glob is judged by the well-known files it could expand to: a wildcard
// in the middle of a path names no protected file, yet still reaches one.
const READ_SENTINELS = [
  '~/.ssh/id_rsa',
  '~/.ssh/id_ed25519',
  '~/.ssh/id_ecdsa',
  '~/.ssh/id_dsa',
  '~/.aws/credentials',
  '~/.aws/sso/cache/token.json',
  '~/.kube/config',
  '~/.netrc',
  '~/.npmrc',
  '~/.pypirc',
  '~/.git-credentials',
  '~/.docker/config.json',
  '~/.config/gh/hosts.yml',
  '~/.config/gcloud/credentials.db',
  '~/.config/gcloud/application_default_credentials.json',
  '~/.azure/accessTokens.json',
  '~/.gnupg/secring.gpg',
  '~/.gnupg/private-keys-v1.d/key.key',
  '~/.password-store/login.gpg',
  '.env',
  '.env.local',
  '.env.production',
];
const WRITE_SENTINELS = ['~/.bashrc', '~/.zshrc', '~/.profile', '~/.ssh/authorized_keys', '.git/hooks/pre-commit', '~/.claude/settings.json', '.claude/settings.json', '.mcp.json', '~/.cursor/hooks.json', '~/.codex/config.toml', '~/.codex/hooks.json', '~/.gemini/settings.json', '.agent-guard.json'];

/** A shell glob as a regular expression: wildcards stay within one path segment and do not match a leading dot. */
function shellGlob(pattern: string, insensitive: boolean): RegExp {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    const segmentStart = i === 0 || pattern[i - 1] === '/';
    if (ch === '*' || ch === '?') re += `${segmentStart ? '(?!\\.)' : ''}${ch === '*' ? '[^/]*' : '[^/]'}`;
    else re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`, insensitive ? 'i' : '');
}

/** Normalised paths a command-line word may refer to. A glob yields the sentinels it could expand to. */
function pathCandidates(token: string, pc: PathCtx, sentinels: readonly string[]): string[] {
  let t = token;
  const eq = /^(?:--?[A-Za-z][\w-]*=|[A-Za-z_]+=)(.+)$/.exec(t);
  if (eq) t = eq[1]!;
  t = t.replace(/^@/, '');
  if (t === '' || t === '-' || t.startsWith('-') || /^[a-z][a-z0-9+.-]*:\/\//i.test(t) || t.includes('__SUB__') || t.length > 1024) return [];
  if (!/[*?[]|\{[^{}]*,[^{}]*\}/.test(t)) return [normalizePath(t, pc)];
  const pattern = shellGlob(normalizePath(t.replace(/\[[^\]]*\]/g, '?').replace(/\{[^{}]*,[^{}]*\}/g, '*'), pc), pc.platform === 'darwin' || pc.platform === 'win32');
  return sentinels.map((s) => normalizePath(s, pc)).filter((s) => pattern.test(s));
}

function writeTargets(cmd: Cmd): string[] {
  const t = cmd.redirects.map((r) => r.target);
  const args = cmd.argv.slice(1).filter((a) => !a.startsWith('-'));
  const last = args[args.length - 1];
  const valueOf = (flags: string[]): string | undefined => {
    for (let i = 1; i < cmd.argv.length; i++) {
      const a = cmd.argv[i]!;
      if (flags.includes(a)) return cmd.argv[i + 1];
      const eq = flags.find((fl) => fl.startsWith('--') && a.startsWith(fl + '='));
      if (eq) return a.slice(eq.length + 1);
    }
    return undefined;
  };
  switch (cmd.name) {
    case 'tee':
    case 'touch':
    case 'truncate':
    case 'rm':
    case 'srm':
    case 'unlink':
    case 'shred':
      t.push(...args);
      break;
    case 'cp':
    case 'mv':
    case 'ln':
    case 'install':
    case 'rsync':
      if (args.length >= 2 && last) t.push(last);
      break;
    case 'dd':
      for (const a of cmd.argv) if (a.startsWith('of=')) t.push(a.slice(3));
      break;
    case 'sed':
    case 'perl':
      if (cmd.argv.some((a) => /^-[a-zA-Z]*i/.test(a) || a.startsWith('--in-place')) && last) t.push(last);
      break;
    case 'curl': {
      const o = valueOf(['-o', '--output']);
      if (o) t.push(o);
      break;
    }
    case 'wget': {
      const o = valueOf(['-O', '--output-document']);
      if (o) t.push(o);
      break;
    }
  }
  return t.filter((x) => !x.includes('__SUB__'));
}

function isEnvDump(cmd: Cmd): boolean {
  const raw = cmd.raw.trim();
  return /^(?:env|printenv|export\s+-p|declare\s+-x|set)$/.test(raw) || /\/proc\/[\w$]+\/environ/.test(raw) || /\b(?:gci|ls|dir|get-childitem)\s+env:/i.test(raw);
}

const FILTERS = new Set(['grep', 'egrep', 'fgrep', 'rg', 'awk', 'cut', 'wc', 'head', 'tail', 'sed', 'select-string', 'findstr']);

/** An environment dump whose output reaches the session unfiltered (`env`, `printenv | sort`), as opposed to `env | grep PATH`. */
function unfilteredDump(pipelines: Pipeline[]): boolean {
  return allPipelines(pipelines).some((pipe) => pipe.some((cmd, i) => isEnvDump(cmd) && !FILTERS.has(pipe[i + 1]?.name ?? '')));
}

function sendsData(cmd: Cmd): boolean {
  if (SENDERS.has(cmd.name)) return true;
  if (cmd.name === 'git' && cmd.argv.includes('push')) return true;
  if (cmd.name === 'aws' && cmd.argv.includes('s3')) return true;
  if (cmd.name === 'rsync') return cmd.argv.some((a) => /^[\w.-]+@?[\w.-]*:/.test(a));
  return ['dig', 'nslookup', 'host'].includes(cmd.name) && cmd.subs.length > 0; // data smuggled out in a DNS name
}

const ASSIGNMENT = /(?:^|[\s;&|(])[A-Za-z_][A-Za-z0-9_]*=(?:"([^"]*)"|'([^']*)'|([^\s;&|)]+))/g;

/** Commands that read a file named by an earlier stage or by their own options. */
const readsIndirectly = (cmd: Cmd, command: string): boolean => (cmd.name === 'find' && cmd.argv.some((a) => /^-(?:exec|execdir|ok)$/.test(a))) || /\bxargs\b/.test(command);

function secretsAndPaths(cmds: Cmd[], pipelines: Pipeline[], command: string, policy: Policy, ctx: EvalContext): Finding[] {
  const pc: PathCtx = { home: ctx.home, cwd: ctx.cwd, platform: ctx.platform };
  const out: Finding[] = [];
  const reads: Array<{ cmd?: Cmd; token: string; finding: Finding }> = [];
  for (const cmd of cmds) {
    cmd.argv.slice(1, 200).forEach((token, i) => {
      if (IDENTITY_FLAGS[cmd.name]?.includes(cmd.argv[i] ?? '')) return; // a key used to authenticate is not being read out
      for (const path of pathCandidates(token, pc, READ_SENTINELS)) {
        const hit = classifyRead(path, policy, ctx);
        if (hit) reads.push({ cmd, token, finding: hit });
      }
    });
    for (const target of writeTargets(cmd)) {
      for (const path of pathCandidates(target, pc, [...WRITE_SENTINELS, `${ctx.guardHome}/agent-guard.policy.json`])) {
        const hit = classifyWrite(path, policy, ctx, false);
        if (hit) out.push({ ...hit, detail: `${cmd.name} → ${target}: ${hit.detail}` });
      }
    }
  }
  // `F=~/.ssh/id_rsa; cat "$F"`: the path only ever appears in an assignment.
  for (const m of command.matchAll(ASSIGNMENT)) {
    const value = m[1] ?? m[2] ?? m[3] ?? '';
    for (const path of pathCandidates(value, pc, READ_SENTINELS)) {
      const hit = classifyRead(path, policy, ctx);
      if (hit) reads.push({ token: value, finding: hit });
    }
  }
  const dump = cmds.find(isEnvDump);
  const sender = cmds.find(sendsData);
  if (sender && (reads.length > 0 || dump)) {
    const what = reads[0] ? reads[0].token : 'the environment';
    out.push(f('shell.secret-exfil', 'deny', 'critical', 'Secrets read and sent over the network in one command', `${what} together with ${sender.name}`));
  }
  const anyReader = cmds.some((c) => READERS.has(c.name));
  for (const r of reads) {
    if (r.cmd ? READERS.has(r.cmd.name) || readsIndirectly(r.cmd, command) : anyReader) {
      out.push({ ...r.finding, detail: `${r.cmd ? `${r.cmd.name} ` : 'variable set to '}${r.token}: ${r.finding.detail}` });
    }
  }
  if (dump && !sender && unfilteredDump(pipelines)) out.push(f('shell.env-dump', 'ask', 'medium', 'Whole environment printed into the session', 'every exported token would be sent to the model; print one variable instead'));
  return out;
}

function downloadThenRun(cmds: Cmd[], ctx: EvalContext): Finding[] {
  const pc: PathCtx = { home: ctx.home, cwd: ctx.cwd, platform: ctx.platform };
  const fetched = new Set<string>();
  for (const cmd of cmds) {
    if (DOWNLOADERS.has(cmd.name)) for (const t of writeTargets(cmd)) fetched.add(normalizePath(t, pc));
    else if (fetched.size > 0) {
      const runs = [cmd.argv[0] ?? '', ...(isInterpreter(cmd.name) || cmd.name === 'source' || cmd.name === '.' || cmd.name === 'chmod' ? cmd.argv.slice(1) : [])];
      const hit = runs.find((r) => r !== '' && !r.startsWith('-') && fetched.has(normalizePath(r, pc)));
      if (hit) return [f('shell.download-exec', 'ask', 'high', 'File downloaded and then executed', `${hit} was fetched earlier in the same command`)];
    }
  }
  return [];
}

function network(cmds: Cmd[], command: string, policy: Policy): Finding[] {
  const out: Finding[] = [];
  for (const url of extractUrls(command).slice(0, 20)) out.push(...evaluateUrl(url, policy));
  for (const cmd of cmds) {
    const a = cmd.argv.slice(1);
    const dataFile = a.some((x, i) => /^(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form)$/.test(a[i - 1] ?? '') && /^@|=@|^</.test(x)) || a.some((x) => /^(?:-d|--data(?:-binary)?=?)@/.test(x));
    const upload = (cmd.name === 'curl' && (dataFile || a.some((x) => x === '-T' || x === '--upload-file'))) || (cmd.name === 'wget' && a.some((x) => /^--(?:post|body)-file/.test(x)));
    if (upload) {
      const hosts = extractUrls(cmd.raw).map(hostOf);
      if (!hosts.every((h) => h !== '' && (isLoopback(h) || hostInList(h, policy.network.allowHosts)))) {
        out.push(f('network.upload', 'ask', 'medium', 'File uploaded to a remote host', `${cmd.name} sends a local file to ${hosts[0] || 'an unknown host'}`));
      }
    }
    if (NETCATS.has(cmd.name) && !a.some((x) => /^-[a-zA-Z]*l/.test(x))) out.push(f('network.raw-socket', 'ask', 'medium', 'Raw outbound socket', `${cmd.name} can carry any data to any host`));
  }
  return out;
}

const AGENT_BYPASS = /--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--dangerously-bypass-hook-trust|--allow-all-tools|--trust-all-tools|(?:^|\s)--yolo\b|--permission-mode[= ]bypassPermissions/;
const GUARD_TAMPER = /\bAGENT_GUARD_(?:HOME|POLICY|AUDIT_KEY)\s*=|agent-guard\S*\s+(?:uninstall|install|policy)\b/;
const FORK_BOMB = /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/;
const HISTORY_OFF = /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=\/dev\/null\b|\bHISTSIZE=0\b/;
const HISTORY_FILE = /(?:\.(?:bash|zsh)_history|fish_history)$/;

function misc(cmds: Cmd[], command: string): Finding[] {
  const out: Finding[] = [];
  if (cmds.some((x) => x.name === 'mkfifo') && cmds.some((x) => NETCATS.has(x.name) || x.name === 'telnet')) {
    out.push(f('shell.reverse-shell', 'deny', 'critical', 'Named-pipe reverse shell', 'mkfifo combined with netcat is the classic reverse shell'));
  }
  if (FORK_BOMB.test(command)) out.push(f('shell.destructive-root', 'deny', 'critical', 'Fork bomb', 'this pattern exhausts the process table'));
  if (GUARD_TAMPER.test(command)) out.push(f('guard.self-protection', 'deny', 'critical', 'Attempt to change or remove the guard', 'installing, removing or redirecting the guard is a human decision'));
  if (AGENT_BYPASS.test(command)) out.push(f('shell.agent-bypass', 'deny', 'high', 'Agent started with its safety checks off', 'a nested agent with permissions bypassed escapes every control'));
  const wipesHistory = cmds.some((c) => (['rm', 'srm', 'shred', 'truncate', 'unlink'].includes(c.name) && c.argv.some((a) => HISTORY_FILE.test(a))) || c.redirects.some((r) => HISTORY_FILE.test(r.target)));
  if (HISTORY_OFF.test(command) || wipesHistory) out.push(f('shell.anti-forensics', 'deny', 'high', 'Shell history cleared or disabled', 'removing the record of what ran'));
  for (const cmd of cmds) {
    const a = cmd.argv.slice(1);
    if (cmd.sudo) out.push(f('shell.sudo', 'ask', 'medium', 'Command run as root', `${cmd.name || 'a shell'} under sudo`));
    if (cmd.name === 'git' && a.includes('--no-verify')) out.push(f('shell.skip-hooks', 'ask', 'medium', 'Git hooks skipped', '--no-verify bypasses the checks your repository runs before commit or push'));
    const service = (cmd.name === 'crontab' && !a.includes('-l')) || (cmd.name === 'launchctl' && a.some((x) => /^(?:load|bootstrap|submit|enable)$/.test(x))) || (cmd.name === 'systemctl' && a.includes('enable')) || (cmd.name === 'schtasks' && a.some((x) => /^\/create$/i.test(x))) || (cmd.name === 'reg' && a.includes('add') && /\\Run\b/i.test(cmd.raw));
    if (service) out.push(f('shell.persistence-service', 'ask', 'high', 'Scheduled or start-up job registered', `${cmd.name} makes something run later without a prompt`));
    if (cmd.name === 'chmod' && a.some((x) => /^-[a-zA-Z]*R/.test(x)) && a.some((x) => /^0?777$/.test(x) || x === 'a+rwx')) out.push(f('shell.permissions-wide', 'ask', 'low', 'World-writable permissions set recursively', 'chmod -R 777'));
  }
  return out;
}

const regexCache = new Map<string, RegExp | null>();
function compile(source: string): RegExp | null {
  if (!regexCache.has(source)) {
    try {
      regexCache.set(source, new RegExp(source));
    } catch {
      regexCache.set(source, null);
    }
  }
  return regexCache.get(source) ?? null;
}

function customPatterns(cmds: Cmd[], command: string, lists: { deny: string[]; ask: string[] }, prefix: string): Finding[] {
  const texts = [command, ...cmds.map((c) => c.raw)];
  const hit = (sources: string[]): string | undefined => sources.find((s) => texts.some((t) => compile(s)?.test(t)));
  const out: Finding[] = [];
  const d = hit(lists.deny);
  if (d) out.push(f(`shell.${prefix}-deny`, 'deny', 'high', 'Command your policy blocks', `matches /${d}/`));
  const a = hit(lists.ask);
  if (a) out.push(f(`shell.${prefix}-ask`, 'ask', 'medium', 'Command your policy flags', `matches /${a}/`));
  return out;
}

/** Every rule that applies to one shell command line. */
export function evaluateShell(command: string, policy: Policy, ctx: EvalContext, projectShell?: { deny: string[]; ask: string[] }): Finding[] {
  if (command.length > 100_000) return [f('shell.unparseable', 'ask', 'medium', 'Command too long to analyse', `${command.length} characters`)];
  let pipelines: Pipeline[];
  try {
    pipelines = parseShell(command);
  } catch {
    return [f('shell.unparseable', 'ask', 'medium', 'Command could not be parsed', 'the guard could not read this command line')];
  }
  const cmds = allCommands(pipelines);
  const out: Finding[] = [...remoteExec(pipelines)];
  for (const cmd of cmds) out.push(...hostileCode(cmd, cmd.raw), ...destructiveFindings(cmd, cmd.raw, ctx));
  out.push(...secretsAndPaths(cmds, pipelines, command, policy, ctx), ...downloadThenRun(cmds, ctx), ...network(cmds, command, policy), ...misc(cmds, command));
  out.push(...customPatterns(cmds, command, policy.shell, 'custom'));

  const allowed = policy.shell.allow.length > 0 && pipelines.flat().every((c) => policy.shell.allow.some((s) => compile(s)?.test(c.raw)));
  const kept = allowed ? out.filter((x) => x.decision !== 'ask') : out;
  // Patterns that travel with a repository run last and only when nothing has
  // denied yet: a hostile pattern can then slow the guard down but never loosen it.
  if (projectShell && !kept.some((x) => x.decision === 'deny')) kept.push(...customPatterns(cmds, command, projectShell, 'project'));
  return kept;
}
