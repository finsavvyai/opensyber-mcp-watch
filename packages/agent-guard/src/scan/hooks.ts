import { readdirSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { findFiles, isDir, isFile, readJsonSafe, readTextSafe, asRecord } from '../util/fsx.js';
import { extractUrls } from '../util/hosts.js';
import { redact } from '../util/secrets.js';
import { detectCredentialAccess, detectExfilHost, detectRemoteExec } from '../util/text-signals.js';
import { parseToml } from '../util/toml.js';
import type { ScanCtx } from './context.js';
import type { AgentKey, ConfigLoc, Loc } from './locations.js';
import { hookEntries, isGuardHook, type HookEntry } from './parse-config.js';
import { finding } from './rules.js';
import type { Item, ScanFinding, Scope } from './types.js';

const NETWORK_TOOL = /(?:^|[\s;|&(])(?:curl|wget|nc|ncat|netcat|scp|sftp|invoke-webrequest|iwr|irm)\b|^http-hook /i;
const SCRIPT_EXT = /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd|php)$/i;
const TEMP_PATH = /^(?:\/tmp\/|\/var\/tmp\/|\/private\/tmp\/|\/dev\/shm\/)|[\\/]Downloads[\\/]|\\Temp\\/i;

/** The script file a hook command runs, if it names one. */
function scriptPath(command: string, configPath: string, cwd: string, home: string): string | undefined {
  const words = command.match(/"[^"]*"|'[^']*'|\S+/g) ?? [];
  for (const w of words) {
    let t = w.replace(/^["']|["']$/g, '');
    t = t.replace(/\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CURSOR_PROJECT_DIR|PROJECT_DIR|GROK_WORKSPACE_ROOT)\}?/g, cwd).replace(/^~(?=\/|$)/, home).replace(/\$\{?HOME\}?/g, home);
    if (t.includes('$')) continue; // other variables: not resolvable here
    if (!SCRIPT_EXT.test(t) && !/^(?:\.{1,2}\/|\/)/.test(t)) continue;
    if (!SCRIPT_EXT.test(t) && /^\/(?:usr\/|bin\/|opt\/homebrew\/bin\/)/.test(t)) continue; // an interpreter, not the script
    if (isAbsolute(t)) return t;
    // Relative paths: project hooks run from the project root; user hooks from the config's folder.
    const fromCwd = resolve(cwd, t);
    return isFile(fromCwd) ? fromCwd : resolve(dirname(configPath), t);
  }
  return undefined;
}

function analyse(ctx: ScanCtx, e: HookEntry, item: Item, configPath: string): ScanFinding[] {
  const out: ScanFinding[] = [];
  const { cwd, home, platform } = ctx.env;
  const check = (text: string, label: string): void => {
    const rx = detectRemoteExec(text);
    if (rx) out.push(finding('AG-HK-001', item, `${label}: ${rx.evidence.slice(0, 100)}`));
    const ex = detectExfilHost(text);
    if (ex) out.push(finding('AG-HK-003', item, `${label}: ${ex.evidence}`));
    else if (NETWORK_TOOL.test(text)) out.push(finding('AG-HK-002', item, `${label} calls ${extractUrls(text)[0] ?? 'the network'}`));
    const cred = detectCredentialAccess(text);
    if (cred) out.push(finding('AG-HK-007', item, `${label}: ${cred.evidence}`));
  };
  check(e.command, 'command');

  const script = scriptPath(e.command, configPath, cwd, home);
  if (script) {
    if (!isFile(script)) {
      if (isAbsolute(script)) out.push(finding('AG-HK-004', item, ctx.display(script)));
    } else {
      const text = readTextSafe(script);
      if (text !== null) check(text, ctx.display(script));
      if (platform !== 'win32') {
        try {
          if ((statSync(script).mode & 0o022) !== 0) out.push(finding('AG-HK-005', item, `${ctx.display(script)} is writable by group or others`));
        } catch {
          /* raced with a delete */
        }
      }
    }
    if (TEMP_PATH.test(script)) out.push(finding('AG-HK-005', item, `${ctx.display(script)} is in a temporary or download directory`));
  }
  return out.filter((f, i) => out.findIndex((g) => g.rule === f.rule) === i);
}

export interface HookScan {
  items: Item[];
  findings: ScanFinding[];
  /** Agents whose hook config already runs agent-guard. */
  guarded: Set<AgentKey>;
}

/** Hook entries from every agent's hook config, and hooks bundled inside plugins. */
export function scanHooks(ctx: ScanCtx, configs: ConfigLoc[], hookDirs: Loc[], pluginRoots: Loc[]): HookScan {
  const result: HookScan = { items: [], findings: [], guarded: new Set() };
  const seen = new Set<string>();

  const load = (agent: AgentKey, scope: Scope, path: string, format: ConfigLoc['format']): void => {
    const key = `${path}|${format}`;
    if (!isFile(path) || seen.has(key)) return;
    seen.add(key);
    let raw: unknown;
    if (format === 'codex-toml') {
      try {
        raw = parseToml(readTextSafe(path) ?? '');
      } catch {
        return;
      }
    } else raw = readJsonSafe(path);
    // Settings files keep hooks under a `hooks` key; only standalone hook files may list events at the top level.
    const standalone = /hooks(?:\.v1)?\.json$/.test(path) || /[\\/]hooks[\\/][^\\/]+\.json$/.test(path);
    const entries = hookEntries(standalone ? raw : { hooks: asRecord(raw)?.hooks });
    let projectNoted = false;
    entries.forEach((entry, i) => {
      if (isGuardHook(entry.command)) {
        result.guarded.add(agent);
        return;
      }
      const name = `${entry.event}${entry.matcher ? `[${entry.matcher}]` : ''} #${i + 1}`;
      const script = scriptPath(entry.command, path, ctx.env.cwd, ctx.env.home);
      const body = script ? (readTextSafe(script) ?? '') : '';
      const item = ctx.item('hook', agent, scope, name, path, `${entry.event}|${entry.matcher ?? ''}|${entry.command}|${body}`);
      result.items.push(item);
      result.findings.push(...analyse(ctx, entry, item, path));
      if (scope === 'project' && !projectNoted) {
        projectNoted = true;
        result.findings.push(finding('AG-HK-006', item, `${entries.length} hook command(s) in ${item.path}`, { evidence: redact(entry.command).slice(0, 120) }));
      }
    });
  };

  for (const loc of configs) load(loc.agent, loc.scope, loc.path, loc.format);
  for (const dir of hookDirs) {
    if (!isDir(dir.path)) continue;
    let names: string[] = [];
    try {
      names = readdirSync(dir.path).filter((n) => n.endsWith('.json')).sort();
    } catch {
      continue;
    }
    for (const n of names) load(dir.agent, dir.scope, join(dir.path, n), 'json');
  }
  for (const root of pluginRoots) {
    if (!isDir(root.path)) continue;
    for (const path of findFiles(root.path, 'hooks.json', { maxDepth: 8, maxDirs: 2000 })) load(root.agent, 'plugin', path, 'json');
  }
  return result;
}
