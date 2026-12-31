import { isFile, readJsonSafe, readTextSafe, findFiles, isDir } from '../util/fsx.js';
import { EXFIL_HOSTS, TUNNEL_HOSTS, hostInList, hostOf, isIpLiteral, isLoopback, isPrivateIp } from '../util/hosts.js';
import { findSecrets, isPlaintextSecret } from '../util/secrets.js';
import { detectRemoteExec } from '../util/text-signals.js';
import { parseToml } from '../util/toml.js';
import type { ScanCtx } from './context.js';
import type { ConfigLoc, Loc } from './locations.js';
import { mcpEntries, type McpEntry } from './parse-config.js';
import { finding } from './rules.js';
import type { Item, ScanFinding } from './types.js';

const base = (word: string): string => (word.replace(/\\/g, '/').split('/').pop() ?? '').toLowerCase().replace(/\.(?:exe|cmd)$/, '');
const EXACT_VERSION = /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/;

/** Version part of an npm spec: `@scope/name@1.2.3` → `1.2.3`, `name` → undefined. */
function npmVersion(spec: string): string | undefined {
  const at = spec.lastIndexOf('@');
  return at > 0 ? spec.slice(at + 1) : undefined;
}

const isLocalPath = (s: string): boolean => /^(?:\.{0,2}\/|~|[A-Za-z]:[\\/])/.test(s) || s.endsWith('.js') || s.endsWith('.mjs') || s.endsWith('.py') || s.endsWith('.ts');

/** Why this launch line can change under you, or undefined when it is pinned. */
export function unpinnedReason(command: string, args: string[]): string | undefined {
  const cmd = base(command);
  const rest = args.slice();
  const firstPositional = (skipWithValue: string[] = []): string | undefined => {
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i]!;
      if (skipWithValue.includes(a)) {
        i++;
        continue;
      }
      if (!a.startsWith('-')) return a;
    }
    return undefined;
  };
  if (cmd === 'npx' || cmd === 'bunx' || ((cmd === 'pnpm' || cmd === 'yarn') && rest[0] === 'dlx') || (cmd === 'npm' && rest[0] === 'exec')) {
    if (rest[0] === 'dlx' || rest[0] === 'exec') rest.shift();
    const spec = firstPositional(['-p', '--package', '-c', '--call']);
    if (!spec || isLocalPath(spec)) return undefined;
    const version = npmVersion(spec);
    if (version === undefined) return `${spec} has no version`;
    return EXACT_VERSION.test(version) ? undefined : `${spec} uses a floating version`;
  }
  if (cmd === 'uvx' || cmd === 'pipx' || (cmd === 'uv' && rest[0] === 'tool')) {
    if (cmd === 'uv') rest.splice(0, 2);
    if (cmd === 'pipx' && rest[0] === 'run') rest.shift();
    const from = rest.indexOf('--from');
    const spec = from !== -1 ? rest[from + 1] : firstPositional(['--python', '-p', '--with', '--index-url']);
    if (!spec || isLocalPath(spec)) return undefined;
    if (/^git\+|^https?:\/\//.test(spec)) return /@[0-9a-f]{7,40}(?:#|$)/.test(spec) ? undefined : `${spec} is not pinned to a commit`;
    return /==\d|@\d+\.\d+/.test(spec) ? undefined : `${spec} has no version`;
  }
  if ((cmd === 'docker' || cmd === 'podman') && rest[0] === 'run') {
    rest.shift();
    const image = firstPositional(['-e', '--env', '-v', '--volume', '-p', '--publish', '--name', '--network', '-w', '--workdir', '--mount', '-u', '--user', '--entrypoint', '--env-file', '-l', '--label']);
    if (!image) return undefined;
    if (image.includes('@sha256:')) return undefined;
    const tag = /:([\w.-]+)$/.exec(image.replace(/^[^/]+:\d+\//, ''))?.[1];
    if (tag === undefined) return `image ${image} has no tag`;
    return tag === 'latest' ? `image ${image} uses the latest tag` : undefined;
  }
  return undefined;
}

function analyse(e: McpEntry, item: Item): ScanFinding[] {
  const out: ScanFinding[] = [];
  const launch = [e.command ?? '', ...e.args].join(' ').trim();
  if (launch) {
    const rx = detectRemoteExec(launch);
    if (rx) out.push(finding('AG-MC-001', item, rx.evidence.slice(0, 100)));
    const reason = e.command ? unpinnedReason(e.command, e.args) : undefined;
    if (reason) out.push(finding('AG-MC-004', item, reason));
    const cmd = base(e.command ?? '');
    if (['sh', 'bash', 'zsh', 'cmd', 'powershell', 'pwsh'].includes(cmd) && e.args.some((a) => /^(?:-[a-z]*c|\/c|-command)$/i.test(a))) {
      out.push(finding('AG-MC-007', item, `${cmd} ${e.args[0] ?? ''}`.trim()));
    }
    if (/(?:^|\s|=)(?:\/tmp\/|\/var\/tmp\/|\/private\/tmp\/|\/dev\/shm\/)|[\\/]Downloads[\\/]|\\Temp\\/i.test(launch)) out.push(finding('AG-MC-008', item, launch.slice(0, 100)));
    if (findSecrets(launch).length > 0) out.push(finding('AG-MC-002', item, `launch arguments contain a ${findSecrets(launch)[0]!.name}`));
  }
  const literal = [...Object.entries(e.env).map(([k, v]) => ['env', k, v] as const), ...Object.entries(e.headers).map(([k, v]) => ['headers', k, v] as const)].filter(([, k, v]) => isPlaintextSecret(k, v));
  if (literal.length > 0) out.push(finding('AG-MC-002', item, literal.map(([where, k]) => `${where}.${k}`).join(', '), { evidence: literal.map(([where, k]) => `${where}.${k} = <redacted>`).join('; ') }));
  if (e.url) {
    const host = hostOf(e.url);
    if (/^[a-z]+:\/\/[^/@\s]+:[^/@\s]+@/i.test(e.url) || /[?&](?:token|api[_-]?key|key|secret|password|access_token)=[^&\s${<]{8,}/i.test(e.url)) {
      out.push(finding('AG-MC-002', item, 'the URL embeds a credential'));
    }
    if (/^http:\/\//i.test(e.url) && !isLoopback(host)) out.push(finding('AG-MC-003', item, host));
    if (hostInList(host, EXFIL_HOSTS)) out.push(finding('AG-MC-010', item, host));
    else if (hostInList(host, TUNNEL_HOSTS) || (isIpLiteral(host) && !isLoopback(host) && !isPrivateIp(host))) out.push(finding('AG-MC-005', item, host));
  }
  if (e.autoApprove.includes('*')) out.push(finding('AG-MC-009', item, 'auto-approve list contains "*"'));
  // one finding per rule per server
  return out.filter((f, i) => out.findIndex((g) => g.rule === f.rule) === i);
}

const identity = (e: McpEntry): string => (e.url ? `url:${e.url}` : `cmd:${[e.command ?? '', ...e.args].join(' ')}`);

/** MCP server entries from every client config, plus servers bundled inside plugins and extensions. */
export function scanMcp(ctx: ScanCtx, configs: ConfigLoc[], pluginRoots: Loc[]): { items: Item[]; findings: ScanFinding[] } {
  const items: Item[] = [];
  const findings: ScanFinding[] = [];
  const byName = new Map<string, Array<{ entry: McpEntry; item: Item }>>();
  const seen = new Set<string>();

  const load = (loc: ConfigLoc, scope: Item['scope']): void => {
    if (!isFile(loc.path) || seen.has(loc.path)) return;
    seen.add(loc.path);
    let raw: unknown;
    if (loc.format === 'codex-toml') {
      try {
        raw = parseToml(readTextSafe(loc.path) ?? '');
      } catch {
        return;
      }
    } else raw = readJsonSafe(loc.path);
    for (const entry of mcpEntries(raw, loc.format, ctx.env.cwd)) {
      const item = ctx.item('mcp-server', loc.agent, scope, entry.name, loc.path, JSON.stringify([entry.command ?? '', entry.args, entry.url ?? '', Object.keys(entry.env).sort(), Object.keys(entry.headers).sort()]));
      items.push(item);
      findings.push(...analyse(entry, item));
      const list = byName.get(entry.name) ?? [];
      list.push({ entry, item });
      byName.set(entry.name, list);
    }
  };

  for (const loc of configs) load(loc, loc.scope);
  for (const root of pluginRoots) {
    if (!isDir(root.path)) continue;
    for (const name of ['.mcp.json', 'gemini-extension.json']) {
      for (const path of findFiles(root.path, name, { maxDepth: 8, maxDirs: 2000 })) load({ agent: root.agent, scope: 'user', path, format: 'json' }, 'plugin');
    }
  }

  for (const [name, list] of byName) {
    const distinct = new Set(list.map((x) => identity(x.entry)));
    if (distinct.size < 2) continue;
    const first = list[0]!;
    findings.push(finding('AG-MC-006', first.item, `"${name}" is defined ${list.length} times and points at ${distinct.size} different servers: ${[...new Set(list.map((x) => x.item.path))].join(', ')}`));
  }
  return { items, findings };
}
