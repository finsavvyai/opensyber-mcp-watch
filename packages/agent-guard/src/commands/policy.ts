import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { readAudit, verifyAudit } from '../guard/audit.js';
import { GUARD_RULES } from '../guard/catalog.js';
import { AUDIT_FILE, defaultPolicy, guardHome, loadPolicy, userPolicyPath } from '../guard/policy.js';
import type { Decision } from '../guard/types.js';
import { flag, hasFlag } from '../util/args.js';
import { c } from '../util/color.js';
import { tildify } from '../util/paths.js';
import { printGuardStatus } from './install.js';

const PAINT: Record<Decision, (s: string) => string> = { allow: c.ok, ask: c.warn, deny: c.alert };

export async function policyCommand(args: string[]): Promise<number> {
  const sub = args[0] ?? 'show';
  const path = userPolicyPath();
  switch (sub) {
    case 'path':
      process.stdout.write(path + '\n');
      return 0;
    case 'init': {
      if (existsSync(path) && !hasFlag(args, '--force')) {
        process.stderr.write(c.warn(`${path} already exists. Pass --force to replace it.\n`));
        return 1;
      }
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      writeFileSync(path, JSON.stringify(defaultPolicy(), null, 2) + '\n', { mode: 0o600 });
      process.stdout.write(c.ok(`✓ Wrote ${path}\n`) + c.dim("  Lists you add extend the built-in rules. 'agent-guard policy rules' shows every rule id you can override.\n"));
      return 0;
    }
    case 'rules':
      for (const r of GUARD_RULES) process.stdout.write(`${PAINT[r.decision](r.decision.padEnd(5))} ${r.id.padEnd(30)} ${c.dim(r.summary)}\n`);
      return 0;
    case 'show': {
      const loaded = loadPolicy();
      if (hasFlag(args, '--json')) {
        process.stdout.write(JSON.stringify({ policy: loaded.policy, project: { shell: loaded.shell, rules: loaded.rules }, sources: loaded.sources, warnings: loaded.warnings }, null, 2) + '\n');
        return 0;
      }
      process.stdout.write(c.bold('Effective policy\n'));
      process.stdout.write(`  sources: ${loaded.sources.length > 0 ? loaded.sources.map((s) => tildify(s, homedir())).join(', ') : 'built-in defaults only'}\n`);
      process.stdout.write(JSON.stringify(loaded.policy, null, 2) + '\n');
      for (const w of loaded.warnings) process.stderr.write(c.warn(`policy: ${w}\n`));
      return 0;
    }
    default:
      process.stderr.write("usage: agent-guard policy [show [--json] | init [--force] | path | rules]\n");
      return 64;
  }
}

function auditPath(): string {
  const { policy } = loadPolicy();
  return policy.audit.path ?? join(guardHome(), AUDIT_FILE);
}

export async function logCommand(args: string[]): Promise<number> {
  const path = auditPath();
  const key = process.env.AGENT_GUARD_AUDIT_KEY;
  if (args[0] === 'verify') {
    const v = verifyAudit(path, key ? { key } : {});
    if (v.ok) {
      process.stdout.write(c.ok(`✓ ${v.entries} entries, chain intact`) + c.dim(`${v.signed > 0 ? ` · ${v.signed} signed${key ? ' and verified' : ' (set AGENT_GUARD_AUDIT_KEY to verify signatures)'}` : ''}\n`));
      return 0;
    }
    process.stdout.write(c.alert(`✗ audit log broken at line ${v.brokenAt}: ${v.reason}\n`));
    return 2;
  }
  const tail = Number(flag(args, '--tail', '20'));
  const entries = readAudit(path, Number.isFinite(tail) && tail > 0 ? tail : 20);
  if (hasFlag(args, '--json')) {
    process.stdout.write(entries.map((e) => JSON.stringify(e)).join('\n') + (entries.length > 0 ? '\n' : ''));
    return 0;
  }
  if (entries.length === 0) {
    process.stdout.write(c.dim(`No audit entries yet (${path}).\n`));
    return 0;
  }
  for (const e of entries) {
    const tag = e.outcome === e.decision ? PAINT[e.outcome](e.outcome.padEnd(5)) : `${PAINT[e.outcome](e.outcome)}${c.dim(` (policy: ${e.decision})`)}`;
    process.stdout.write(`${c.dim(e.ts.replace('T', ' ').slice(0, 19))} ${tag} ${e.agent.padEnd(8)} ${e.action}${e.rules.length > 0 ? c.dim(`  [${e.rules.join(', ')}]`) : ''}\n`);
  }
  return 0;
}

export async function statusCommand(): Promise<number> {
  printGuardStatus();
  const loaded = loadPolicy();
  const home = homedir();
  process.stdout.write(c.bold('\nPolicy\n'));
  process.stdout.write(`  mode ${loaded.policy.mode === 'enforce' ? c.ok('enforce') : c.warn('monitor (records, never blocks)')} · ask fallback ${loaded.policy.askFallback} · fail ${loaded.policy.failClosed ? 'closed' : 'open'}\n`);
  process.stdout.write(`  ${loaded.sources.length > 0 ? loaded.sources.map((s) => tildify(s, home)).join(', ') : 'built-in defaults only'}\n`);
  for (const w of loaded.warnings) process.stdout.write(c.warn(`  ${w}\n`));
  const path = auditPath();
  const v = verifyAudit(path, process.env.AGENT_GUARD_AUDIT_KEY ? { key: process.env.AGENT_GUARD_AUDIT_KEY } : {});
  process.stdout.write(c.bold('\nAudit log\n'));
  process.stdout.write(`  ${tildify(path, home)} · ${v.entries} entries · ${v.ok ? c.ok('chain intact') : c.alert(`broken at line ${v.brokenAt}`)}\n`);
  return v.ok ? 0 : 2;
}
