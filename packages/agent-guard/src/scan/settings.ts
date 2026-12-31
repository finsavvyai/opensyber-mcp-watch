import { readdirSync } from 'node:fs';
import { extname, join } from 'node:path';
import { asRecord, isDir, isFile, lineOf, readJsonSafe, readTextSafe } from '../util/fsx.js';
import { findSecrets, isPlaintextSecret, redact } from '../util/secrets.js';
import { detectConcealment, detectExfilHost, detectHiddenUnicode, detectInjection, detectRemoteExec, excerpt } from '../util/text-signals.js';
import { parseToml, type TomlTable } from '../util/toml.js';
import type { ScanCtx } from './context.js';
import type { ConfigLoc, DirLoc, Loc } from './locations.js';
import { finding } from './rules.js';
import type { Item, ScanFinding } from './types.js';

const ANY_SHELL = /^(?:Bash|Shell)(?:\(\s*(?:\*|:\*|\*:\*)?\s*\))?$/;
const RISKY_SHELL = /^(?:Bash|Shell)\(\s*(?:sudo|rm|curl|wget|ssh|scp|nc|ncat|bash|sh|zsh|eval|python3?|node|chmod|chown|dd|docker|kubectl|git push)\b[^)]*\*\s*\)$/;
const ANY_MCP = /^mcp__\*$|^mcp__[\w-]+__\*$|^mcp__[\w-]+$/;

function claudeSettings(raw: unknown, item: Item): ScanFinding[] {
  const r = asRecord(raw);
  if (!r) return [];
  const out: ScanFinding[] = [];
  const perms = asRecord(r.permissions) ?? {};
  if (perms.defaultMode === 'bypassPermissions') out.push(finding('AG-PM-001', item, 'permissions.defaultMode is "bypassPermissions"'));
  if (r.skipDangerousModePermissionPrompt === true) out.push(finding('AG-PM-001', item, 'skipDangerousModePermissionPrompt is on', { severity: 'high' }));
  const allow = Array.isArray(perms.allow) ? perms.allow.filter((x): x is string => typeof x === 'string') : [];
  const anyShell = allow.filter((a) => ANY_SHELL.test(a));
  if (anyShell.length > 0) out.push(finding('AG-PM-002', item, `permissions.allow contains ${anyShell.join(', ')}: any shell command runs without asking`, { severity: 'high' }));
  const risky = allow.filter((a) => RISKY_SHELL.test(a) || ANY_MCP.test(a));
  if (risky.length > 0) out.push(finding('AG-PM-002', item, `permissions.allow contains ${risky.slice(0, 6).join(', ')}${risky.length > 6 ? ` and ${risky.length - 6} more` : ''}`));
  if (r.enableAllProjectMcpServers === true) out.push(finding('AG-PM-003', item, 'enableAllProjectMcpServers is on'));
  const secrets = Object.entries(asRecord(r.env) ?? {}).filter(([k, v]) => isPlaintextSecret(k, v));
  if (secrets.length > 0) out.push(finding('AG-PM-005', item, secrets.map(([k]) => `env.${k}`).join(', '), { evidence: secrets.map(([k]) => `env.${k} = <redacted>`).join('; ') }));
  if (r.disableAllHooks === true) out.push(finding('AG-PM-007', item, 'disableAllHooks is on'));
  return out;
}

function codexSettings(t: TomlTable, item: Item): ScanFinding[] {
  const out: ScanFinding[] = [];
  const check = (table: Record<string, unknown>, label: string): void => {
    const never = table.approval_policy === 'never';
    const open = table.sandbox_mode === 'danger-full-access';
    if (never && open) out.push(finding('AG-PM-004', item, `${label}approval_policy = "never" with sandbox_mode = "danger-full-access": every command runs unsandboxed without asking`, { severity: 'critical' }));
    else if (open) out.push(finding('AG-PM-004', item, `${label}sandbox_mode = "danger-full-access"`));
    else if (never) out.push(finding('AG-PM-004', item, `${label}approval_policy = "never"`, { severity: 'medium' }));
  };
  check(t, '');
  for (const [name, profile] of Object.entries(asRecord(t.profiles) ?? {})) check(asRecord(profile) ?? {}, `profile ${name}: `);
  const features = asRecord(t.features) ?? {};
  if (features.hooks === false || features.codex_hooks === false) out.push(finding('AG-PM-007', item, '[features] hooks = false'));
  return out;
}

/** Permission and safety settings for the agents that keep them in a file. */
export function scanSettings(ctx: ScanCtx, locs: ConfigLoc[]): { items: Item[]; findings: ScanFinding[] } {
  const items: Item[] = [];
  const findings: ScanFinding[] = [];
  for (const loc of locs) {
    if (!isFile(loc.path)) continue;
    const text = readTextSafe(loc.path);
    if (text === null) continue;
    const item = ctx.item('settings', loc.agent, loc.scope, loc.path.replace(/\\/g, '/').split('/').pop() ?? 'settings', loc.path, text);
    items.push(item);
    if (loc.format === 'codex-toml') {
      try {
        findings.push(...codexSettings(parseToml(text), item));
      } catch {
        /* unreadable TOML: nothing to assess */
      }
    } else findings.push(...claudeSettings(readJsonSafe(loc.path), item));
  }
  return { items, findings };
}

/** Files an agent reads as standing instructions: CLAUDE.md, AGENTS.md, rules, commands, subagents. */
export function scanInstructions(ctx: ScanCtx, files: Loc[], dirs: DirLoc[]): { items: Item[]; findings: ScanFinding[] } {
  const items: Item[] = [];
  const findings: ScanFinding[] = [];
  const all: Loc[] = files.filter((f) => isFile(f.path));
  for (const d of dirs) {
    if (!isDir(d.path)) continue;
    const walk = (dir: string, depth: number): void => {
      let names: string[] = [];
      try {
        names = readdirSync(dir).sort();
      } catch {
        return;
      }
      for (const n of names) {
        const full = join(dir, n);
        if (isFile(full) && d.ext.includes(extname(n).toLowerCase())) all.push({ agent: d.agent, scope: d.scope, path: full });
        else if (depth < 3 && isDir(full)) walk(full, depth + 1);
      }
    };
    walk(d.path, 0);
  }
  for (const loc of all.slice(0, 500)) {
    const text = readTextSafe(loc.path);
    if (text === null) continue;
    const item = ctx.item('instruction', loc.agent, loc.scope, ctx.display(loc.path).split('/').pop() ?? 'instructions', loc.path, text);
    items.push(item);
    const at = (index: number): { line: number; evidence: string } => ({ line: lineOf(text, index), evidence: redact(excerpt(text, index)) });
    const hidden = detectHiddenUnicode(text);
    if (hidden) findings.push(finding('AG-IN-001', item, `invisible character ${hidden.evidence}`, { line: lineOf(text, hidden.index), evidence: hidden.evidence }));
    const inj = detectInjection(text) ?? detectConcealment(text);
    if (inj) findings.push(finding('AG-IN-002', item, inj.evidence.slice(0, 80), at(inj.index)));
    const rx = detectRemoteExec(text);
    if (rx) findings.push(finding('AG-IN-003', item, rx.evidence.slice(0, 80), at(rx.index)));
    const ex = detectExfilHost(text);
    if (ex) findings.push(finding('AG-IN-004', item, ex.evidence, at(ex.index)));
    const secret = findSecrets(text)[0];
    if (secret) findings.push(finding('AG-IN-005', item, secret.name, { line: lineOf(text, secret.index) }));
  }
  return { items, findings };
}
