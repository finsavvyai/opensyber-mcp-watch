import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import type { Severity } from '../guard/types.js';
import { STATE_FILE, guardHome } from '../guard/policy.js';
import { tildify, toPosix } from '../util/paths.js';
import { TOOL_NAME, VERSION } from '../version.js';
import { scanContext } from './context.js';
import { applyDrift } from './drift.js';
import { scanHooks } from './hooks.js';
import { AGENT_NAMES, locations, type AgentKey, type ScanEnv } from './locations.js';
import { scanMcp } from './mcp.js';
import { scanInstructions, scanSettings } from './settings.js';
import { scanSkills } from './skills.js';
import { SEVERITIES, type AgentStatus, type Item, type ItemKind, type Report, type ScanFinding } from './types.js';

export interface ScanOptions {
  /** Project root to scan. Default: the current directory. */
  cwd?: string;
  home?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  /** Scan the user's home configuration as well as the project. Default: true. */
  includeHome?: boolean;
  /** Compare with, and update, the fingerprint state from the previous scan. Default: true. */
  useState?: boolean;
  statePath?: string;
  now?: Date;
}

const WEIGHT: Record<Severity, number> = { critical: 30, high: 12, medium: 4, low: 1, info: 0 };
const ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/**
 * 100 minus a weight per finding. The grade is capped by the worst finding:
 * anything critical cannot score above D, anything high cannot score above B.
 */
export function score(findings: ScanFinding[]): { score: number; grade: Report['summary']['grade'] } {
  const counts = countBySeverity(findings);
  const value = Math.max(0, 100 - findings.reduce((sum, f) => sum + WEIGHT[f.severity], 0));
  let grade: Report['summary']['grade'] = value >= 90 ? 'A' : value >= 80 ? 'B' : value >= 65 ? 'C' : value >= 40 ? 'D' : 'F';
  if (counts.high > 0 && grade === 'A') grade = 'B';
  if (counts.critical > 0 && (grade === 'A' || grade === 'B' || grade === 'C')) grade = 'D';
  if (counts.critical >= 2) grade = 'F';
  return { score: value, grade };
}

function countBySeverity(findings: ScanFinding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

/** Agents the runtime guard can hook, and the scanner key each one's hook config is found under. */
const GUARDABLE: AgentKey[] = ['claude', 'codex', 'cursor', 'grok', 'copilot', 'gemini', 'windsurf', 'devin'];

/** Scan the installed agent surface and return a report. Reads files only; the one thing it writes is the drift state. */
export function runScan(opts: ScanOptions = {}): Report {
  const env: ScanEnv = {
    home: opts.home ?? homedir(),
    cwd: resolve(opts.cwd ?? process.cwd()),
    platform: opts.platform ?? process.platform,
    env: opts.env ?? process.env,
    includeHome: opts.includeHome ?? true,
  };
  const now = opts.now ?? new Date();
  const ctx = scanContext(env);
  const locs = locations(env);

  const skills = scanSkills(ctx, locs.skillDirs, locs.pluginRoots);
  const mcp = scanMcp(ctx, locs.mcp, locs.pluginRoots);
  const hooks = scanHooks(ctx, locs.hooks, locs.hookDirs, locs.pluginRoots);
  const settings = scanSettings(ctx, locs.settings);
  const instructions = scanInstructions(ctx, locs.instructionFiles, locs.instructionDirs);

  const items: Item[] = [...skills.items, ...mcp.items, ...hooks.items, ...settings.items, ...instructions.items];
  const findings: ScanFinding[] = [...skills.findings, ...mcp.findings, ...hooks.findings, ...settings.findings, ...instructions.findings];

  let drift: Report['drift'];
  if (opts.useState ?? true) {
    const statePath = opts.statePath ?? join(guardHome(env.env, env.home), STATE_FILE);
    const d = applyDrift(statePath, toPosix(env.cwd), env.includeHome, items, now);
    drift = d.summary;
    findings.push(...d.findings);
  }

  findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.rule.localeCompare(b.rule) || a.path.localeCompare(b.path));

  // Cursor, Grok Build and Devin also load Claude Code's hook file, so a guard installed there covers them too.
  const viaClaude: AgentKey[] = ['cursor', 'grok', 'devin'];
  const agents: AgentStatus[] = (Object.keys(AGENT_NAMES) as AgentKey[])
    .filter((k) => k !== 'shared')
    .map((k) => ({
      id: k,
      label: AGENT_NAMES[k],
      detected: locs.detected.has(k),
      guard: GUARDABLE.includes(k) ? hooks.guarded.has(k) || (viaClaude.includes(k) && hooks.guarded.has('claude')) : null,
    }));

  const itemCounts: Record<ItemKind, number> = { skill: 0, 'mcp-server': 0, hook: 0, settings: 0, instruction: 0 };
  for (const i of items) itemCounts[i.kind]++;
  const scored = score(findings);
  const counts = countBySeverity(findings);
  return {
    tool: TOOL_NAME,
    version: VERSION,
    generatedAt: now.toISOString(),
    root: tildify(env.cwd, env.home),
    homeScanned: env.includeHome,
    agents,
    summary: { items: itemCounts, findings: Object.fromEntries(SEVERITIES.map((s) => [s, counts[s]])) as Record<Severity, number>, score: scored.score, grade: scored.grade },
    ...(drift ? { drift } : {}),
    items,
    findings,
  };
}
