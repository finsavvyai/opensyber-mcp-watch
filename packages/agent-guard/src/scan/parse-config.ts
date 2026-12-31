import { asRecord } from '../util/fsx.js';
import { toPosix } from '../util/paths.js';
import type { ConfigFormat } from './locations.js';

const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 ? v : undefined);

export interface McpEntry {
  name: string;
  command?: string;
  args: string[];
  env: Record<string, unknown>;
  url?: string;
  headers: Record<string, unknown>;
  autoApprove: string[];
}

function mcpEntry(name: string, def: unknown): McpEntry | undefined {
  const d = asRecord(def);
  if (!d) return undefined;
  let command = str(d.command);
  let args = Array.isArray(d.args) ? d.args.map(String) : [];
  if (Array.isArray(d.command)) {
    // OpenCode writes the launch line as one array
    const parts = d.command.map(String);
    command = parts[0];
    args = parts.slice(1);
  }
  const url = str(d.url) ?? str(d.serverUrl) ?? str(d.httpUrl);
  if (!command && !url) return undefined;
  const autoApprove = [d.autoApprove, d.alwaysAllow, d.auto_approve].flatMap((v) => (Array.isArray(v) ? v.map(String) : v === true ? ['*'] : []));
  return {
    name,
    ...(command ? { command } : {}),
    args,
    env: asRecord(d.env) ?? asRecord(d.environment) ?? {},
    ...(url ? { url } : {}),
    headers: asRecord(d.headers) ?? asRecord(d.http_headers) ?? {},
    autoApprove,
  };
}

/** MCP server entries from any of the JSON or TOML shapes agents use. */
export function mcpEntries(raw: unknown, format: ConfigFormat, cwd: string): McpEntry[] {
  const r = asRecord(raw);
  if (!r) return [];
  const maps: unknown[] = format === 'opencode' ? [r.mcp] : [r.mcpServers, r.servers, r.mcp_servers];
  if (format === 'claude-json') {
    // ~/.claude.json also keeps per-project servers; only this project's are relevant
    const here = toPosix(cwd).replace(/\/+$/, '');
    for (const [dir, v] of Object.entries(asRecord(r.projects) ?? {})) {
      if (toPosix(dir).replace(/\/+$/, '') === here) maps.push(asRecord(v)?.mcpServers);
    }
  }
  const out: McpEntry[] = [];
  for (const m of maps) {
    for (const [name, def] of Object.entries(asRecord(m) ?? {})) {
      const e = mcpEntry(name, def);
      if (e) out.push(e);
    }
  }
  return out;
}

export interface HookEntry {
  event: string;
  matcher?: string;
  command: string;
}

const EVENT_NAME = /^(?:pre|post|before|after|session|stop|user|notification|subagent|permission|on)/i;

/**
 * Hook commands from any supported shape:
 *   Claude / Codex / Gemini / Grok / Devin:  { hooks: { Event: [{ matcher, hooks: [{ type, command }] }] } }
 *   Cursor / Windsurf:                        { hooks: { event: [{ command }] } }
 *   Copilot:                                  { hooks: { event: [{ type, bash, powershell }] } }
 *   Devin `.devin/hooks.v1.json`:             the events at the top level
 */
export function hookEntries(raw: unknown): HookEntry[] {
  const r = asRecord(raw);
  if (!r) return [];
  const nested = asRecord(r.hooks);
  const table = nested ?? (Object.entries(r).some(([k, v]) => Array.isArray(v) && EVENT_NAME.test(k)) ? r : undefined);
  if (!table) return [];
  const out: HookEntry[] = [];
  for (const [event, list] of Object.entries(table)) {
    if (!Array.isArray(list)) continue;
    for (const entry of list) {
      const e = asRecord(entry);
      if (!e) continue;
      const matcher = str(e.matcher);
      for (const hk of Array.isArray(e.hooks) ? e.hooks : [e]) {
        const hook = asRecord(hk);
        if (!hook) continue;
        const exec = str(hook.exec);
        const command = str(hook.command) ?? str(hook.bash) ?? str(hook.powershell) ?? (exec ? [exec, ...(Array.isArray(hook.args) ? hook.args.map(String) : [])].join(' ') : undefined) ?? (str(hook.url) ? `http-hook ${str(hook.url)}` : undefined);
        if (command) out.push({ event, ...(matcher !== undefined ? { matcher } : {}), command });
      }
    }
  }
  return out;
}

/** True when a hook command is this package's own runtime guard. */
export function isGuardHook(command: string): boolean {
  // `agent-guard hook`, `…/agent-guard/dist/cli.js" hook`, `npx @opensyber/agent-guard@1.2.3 hook`, `agent-guard.cmd hook`
  return /(?:^|[\s"'\\/@])(?:opensyber-)?agent-guard(?:@[\w.-]+)?(?:\.(?:cmd|exe|ps1))?(?:[\\/]dist[\\/]cli\.js)?["']?\s+hook\b/.test(command);
}
