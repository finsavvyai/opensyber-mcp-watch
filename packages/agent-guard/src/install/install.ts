// Wires the runtime guard into each agent's hook configuration. Every change
// is idempotent, keeps the rest of the file intact, leaves a one-time backup
// next to it, and can be undone with `uninstall`.
import { copyFileSync, existsSync, mkdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { AgentId } from '../guard/adapters.js';
import { asRecord, isDir, isFile, readJsonSafe, readTextSafe, stripJsonComments } from '../util/fsx.js';
import { isGuardHook } from '../scan/parse-config.js';

export type InstallScope = 'user' | 'project';

export interface InstallEnv {
  home: string;
  cwd: string;
  env: NodeJS.ProcessEnv;
}

type Obj = Record<string, unknown>;

interface Target {
  /** Config file the hook entry lives in. */
  file(scope: InstallScope, e: InstallEnv): string;
  /** Folder whose presence means the agent is in use. */
  marker(scope: InstallScope, e: InstallEnv): string;
  /** Add the guard to a config that no longer contains it. */
  add(cfg: Obj, command: string, scope: InstallScope): Obj;
  /** The whole file belongs to the guard: uninstall deletes it. */
  ownsFile?: boolean;
  /** For formats whose file is the hooks table itself (no `hooks` key). */
  rootIsHooks?(scope: InstallScope): boolean;
  note?: string;
}

const xdg = (e: InstallEnv): string => e.env.XDG_CONFIG_HOME || join(e.home, '.config');
const at = (scope: InstallScope, e: InstallEnv, user: string[], project: string[]): string => (scope === 'user' ? join(e.home, ...user) : join(e.cwd, ...project));

function pushEvent(cfg: Obj, event: string, entry: Obj, root = false): Obj {
  const table = root ? cfg : (asRecord(cfg.hooks) ?? {});
  const list = Array.isArray(table[event]) ? (table[event] as unknown[]) : [];
  table[event] = [...list, entry];
  return root ? table : { ...cfg, hooks: table };
}

const claudeStyle = (command: string, timeout: number, matcher?: string): Obj => ({ ...(matcher !== undefined ? { matcher } : {}), hooks: [{ type: 'command', command, timeout }] });

export const TARGETS: Record<AgentId, Target> = {
  claude: {
    file: (s, e) => (s === 'user' ? join(e.env.CLAUDE_CONFIG_DIR || join(e.home, '.claude'), 'settings.json') : join(e.cwd, '.claude', 'settings.json')),
    marker: (s, e) => (s === 'user' ? e.env.CLAUDE_CONFIG_DIR || join(e.home, '.claude') : join(e.cwd, '.claude')),
    add: (cfg, command) => pushEvent(cfg, 'PreToolUse', claudeStyle(command, 10, '*')),
    note: 'Run /hooks in Claude Code to confirm the hook is loaded.',
  },
  codex: {
    file: (s, e) => (s === 'user' ? join(e.env.CODEX_HOME || join(e.home, '.codex'), 'hooks.json') : join(e.cwd, '.codex', 'hooks.json')),
    marker: (s, e) => (s === 'user' ? e.env.CODEX_HOME || join(e.home, '.codex') : join(e.cwd, '.codex')),
    add: (cfg, command) => pushEvent(cfg, 'PreToolUse', claudeStyle(command, 10)),
    note: 'Codex skips a new hook until you trust it: run /hooks in Codex and approve agent-guard.',
  },
  cursor: {
    file: (s, e) => at(s, e, ['.cursor', 'hooks.json'], ['.cursor', 'hooks.json']),
    marker: (s, e) => at(s, e, ['.cursor'], ['.cursor']),
    add: (cfg, command) => {
      let out: Obj = { version: 1, ...cfg };
      for (const event of ['beforeShellExecution', 'beforeMCPExecution', 'beforeReadFile', 'preToolUse']) out = pushEvent(out, event, { command, timeout: 10 });
      return out;
    },
    note: 'Restart the editor so it reloads hooks.json.',
  },
  copilot: {
    file: (s, e) => at(s, e, ['.copilot', 'hooks', 'agent-guard.json'], ['.github', 'hooks', 'agent-guard.json']),
    marker: (s, e) => at(s, e, ['.copilot'], ['.github']),
    add: (_cfg, command) => ({ version: 1, hooks: { preToolUse: [{ type: 'command', bash: command, powershell: command, timeoutSec: 10 }] } }),
    ownsFile: true,
    note: 'Copilot denies the tool call if a hook command fails to start, so keep the path below valid.',
  },
  gemini: {
    file: (s, e) => at(s, e, ['.gemini', 'settings.json'], ['.gemini', 'settings.json']),
    marker: (s, e) => at(s, e, ['.gemini'], ['.gemini']),
    add: (cfg, command) => pushEvent(cfg, 'BeforeTool', { hooks: [{ name: 'agent-guard', type: 'command', command, timeout: 10000 }] }),
  },
  windsurf: {
    file: (s, e) => at(s, e, ['.codeium', 'windsurf', 'hooks.json'], ['.windsurf', 'hooks.json']),
    marker: (s, e) => at(s, e, ['.codeium', 'windsurf'], ['.windsurf']),
    add: (cfg, command) => {
      let out = cfg;
      for (const event of ['pre_run_command', 'pre_write_code', 'pre_read_code', 'pre_mcp_tool_use']) out = pushEvent(out, event, { command, show_output: true });
      return out;
    },
    note: 'Cascade hooks only. Devin Local (the newer agent in Devin Desktop) uses the "devin" target.',
  },
  devin: {
    file: (s, e) => (s === 'user' ? join(xdg(e), 'devin', 'config.json') : join(e.cwd, '.devin', 'hooks.v1.json')),
    marker: (s, e) => (s === 'user' ? join(xdg(e), 'devin') : join(e.cwd, '.devin')),
    rootIsHooks: (s) => s === 'project',
    add: (cfg, command, s) => pushEvent(cfg, 'PreToolUse', claudeStyle(command, 10, ''), s === 'project'),
    note: 'Run /hooks in Devin to confirm the hook is loaded.',
  },
  grok: {
    file: (s, e) => at(s, e, ['.grok', 'hooks', 'agent-guard.json'], ['.grok', 'hooks', 'agent-guard.json']),
    marker: (s, e) => at(s, e, ['.grok'], ['.grok']),
    add: (_cfg, command) => ({ hooks: { PreToolUse: [claudeStyle(command, 10)] } }),
    ownsFile: true,
    note: 'Experimental: written from the public hook docs and not yet run against Grok Build. Project hooks also need /hooks-trust.',
  },
};

/** Remove every agent-guard entry from a hooks table, pruning groups and events left empty. */
export function stripGuard(cfg: Obj, root = false): { config: Obj; removed: number } {
  const table = root ? cfg : asRecord(cfg.hooks);
  if (!table) return { config: cfg, removed: 0 };
  let removed = 0;
  const next: Obj = {};
  for (const [event, list] of Object.entries(table)) {
    if (!Array.isArray(list)) {
      next[event] = list;
      continue;
    }
    const kept: unknown[] = [];
    for (const entry of list) {
      const e = asRecord(entry);
      if (!e) {
        kept.push(entry);
        continue;
      }
      const own = (h: unknown): boolean => [asRecord(h)?.command, asRecord(h)?.bash, asRecord(h)?.powershell].some((c) => typeof c === 'string' && isGuardHook(c));
      if (Array.isArray(e.hooks)) {
        const inner = e.hooks.filter((h) => !own(h));
        removed += e.hooks.length - inner.length;
        if (inner.length > 0) kept.push({ ...e, hooks: inner });
      } else if (own(e)) removed++;
      else kept.push(entry);
    }
    if (kept.length > 0) next[event] = kept;
  }
  if (root) return { config: next, removed };
  const out: Obj = { ...cfg };
  if (Object.keys(next).length > 0) out.hooks = next;
  else delete out.hooks;
  return { config: out, removed };
}

export type InstallAction = 'installed' | 'updated' | 'unchanged' | 'removed' | 'absent' | 'skipped';
export interface InstallResult {
  agent: AgentId;
  file: string;
  action: InstallAction;
  detail?: string;
  note?: string;
}

/**
 * The command agents will run. An absolute node + script path survives the
 * thin PATH that GUI editors start with; an npx cache path does not survive at
 * all, so that case falls back to the bare command name.
 */
export function hookCommandBase(script: string, execPath: string, scope: InstallScope, override?: string): { base: string; warning?: string } {
  if (override) return { base: override };
  if (scope === 'project') return { base: 'agent-guard', warning: "Project hooks call 'agent-guard' from PATH so the file can be committed; each contributor needs it installed (npm i -g @opensyber/agent-guard)." };
  let real = script;
  try {
    real = realpathSync(script);
  } catch {
    /* keep as given */
  }
  if (/[\\/]_npx[\\/]/.test(real)) {
    return { base: 'agent-guard', warning: "Running from a temporary npx cache. Install it for good (npm i -g @opensyber/agent-guard) or the hook will not be found." };
  }
  return { base: `"${execPath}" "${real}"` };
}

function readConfig(file: string): { cfg: Obj; hadComments: boolean; invalid: boolean; exists: boolean } {
  if (!isFile(file)) return { cfg: {}, hadComments: false, invalid: false, exists: false };
  const text = readTextSafe(file) ?? '';
  const parsed = readJsonSafe(file);
  const cfg = asRecord(parsed);
  if (!cfg) return { cfg: {}, hadComments: false, invalid: text.trim().length > 0, exists: true };
  let hadComments = false;
  try {
    JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    hadComments = stripJsonComments(text) !== text;
  }
  return { cfg, hadComments, invalid: false, exists: true };
}

function write(file: string, cfg: Obj, existed: boolean): void {
  mkdirSync(dirname(file), { recursive: true });
  const backup = `${file}.agent-guard.bak`;
  if (existed && !existsSync(backup)) copyFileSync(file, backup);
  writeFileSync(file, JSON.stringify(cfg, null, 2) + '\n');
}

export interface InstallOptions {
  dryRun?: boolean;
  /** Rewrite a config even though its comments will be lost. */
  force?: boolean;
}

export function installAgent(agent: AgentId, scope: InstallScope, e: InstallEnv, base: string, opts: InstallOptions = {}): InstallResult {
  const t = TARGETS[agent];
  const file = t.file(scope, e);
  const command = `${base} hook --agent ${agent}`;
  const { cfg, hadComments, invalid, exists } = readConfig(file);
  if (invalid) return { agent, file, action: 'skipped', detail: 'the existing file is not valid JSON; fix it and run install again' };
  if (hadComments && !opts.force) return { agent, file, action: 'skipped', detail: 'the file has comments that a rewrite would remove; pass --force to accept that' };
  const root = t.rootIsHooks?.(scope) ?? false;
  const stripped = t.ownsFile ? { config: {}, removed: exists ? 1 : 0 } : stripGuard(cfg, root);
  const next = t.add(stripped.config, command, scope);
  const same = exists && JSON.stringify(next) === JSON.stringify(cfg);
  const action: InstallAction = same ? 'unchanged' : stripped.removed > 0 ? 'updated' : 'installed';
  if (!same && !opts.dryRun) write(file, next, exists);
  return { agent, file, action, ...(t.note ? { note: t.note } : {}) };
}

export function uninstallAgent(agent: AgentId, scope: InstallScope, e: InstallEnv, opts: InstallOptions = {}): InstallResult {
  const t = TARGETS[agent];
  const file = t.file(scope, e);
  if (!isFile(file)) return { agent, file, action: 'absent' };
  if (t.ownsFile) {
    if (!opts.dryRun) rmSync(file, { force: true });
    return { agent, file, action: 'removed' };
  }
  const { cfg, hadComments, invalid } = readConfig(file);
  if (invalid) return { agent, file, action: 'skipped', detail: 'the existing file is not valid JSON' };
  const { config, removed } = stripGuard(cfg, t.rootIsHooks?.(scope) ?? false);
  if (removed === 0) return { agent, file, action: 'absent' };
  if (hadComments && !opts.force) return { agent, file, action: 'skipped', detail: 'the file has comments that a rewrite would remove; pass --force to accept that' };
  if (!opts.dryRun) write(file, config, true);
  return { agent, file, action: 'removed' };
}

/** Agents with a config folder for this scope. */
export function detectAgents(scope: InstallScope, e: InstallEnv): AgentId[] {
  return (Object.keys(TARGETS) as AgentId[]).filter((a) => isDir(TARGETS[a].marker(scope, e)));
}

export interface GuardStatus {
  agent: AgentId;
  scope: InstallScope;
  file: string;
  installed: boolean;
  command?: string;
  /** A path in the hook command that no longer exists. */
  broken?: string;
}

export function guardStatus(agent: AgentId, scope: InstallScope, e: InstallEnv): GuardStatus {
  const t = TARGETS[agent];
  const file = t.file(scope, e);
  const cfg = asRecord(readJsonSafe(file));
  const root = t.rootIsHooks?.(scope) ?? false;
  const table = cfg ? (root ? cfg : asRecord(cfg.hooks)) : undefined;
  let command: string | undefined;
  for (const list of Object.values(table ?? {})) {
    for (const entry of Array.isArray(list) ? list : []) {
      const entryObj = asRecord(entry);
      for (const h of entryObj && Array.isArray(entryObj.hooks) ? entryObj.hooks : [entry]) {
        const c = [asRecord(h)?.command, asRecord(h)?.bash].find((x): x is string => typeof x === 'string' && isGuardHook(x));
        if (c) command ??= c;
      }
    }
  }
  if (!command) return { agent, scope, file, installed: false };
  const broken = (command.match(/"([^"]+)"/g) ?? []).map((q) => q.slice(1, -1)).find((p) => /^(?:\/|[A-Za-z]:[\\/])/.test(p) && !existsSync(p));
  return { agent, scope, file, installed: true, command, ...(broken ? { broken } : {}) };
}
