import { homedir } from 'node:os';
import { AGENTS, AGENT_LABEL, isAgentId, type AgentId } from '../guard/adapters.js';
import { detectAgents, guardStatus, hookCommandBase, installAgent, uninstallAgent, type InstallEnv, type InstallResult, type InstallScope } from '../install/install.js';
import { isGuardHook } from '../scan/parse-config.js';
import { flag, hasFlag, listFlag } from '../util/args.js';
import { c } from '../util/color.js';
import { tildify } from '../util/paths.js';
import { VERSION } from '../version.js';

const env = (): InstallEnv => ({ home: homedir(), cwd: process.cwd(), env: process.env });

function pickScope(args: string[]): InstallScope | undefined {
  const s = flag(args, '--scope', 'user');
  return s === 'user' || s === 'project' ? s : undefined;
}

function pickAgents(args: string[], scope: InstallScope, e: InstallEnv): { agents: AgentId[]; error?: string } {
  if (hasFlag(args, '--all')) return { agents: [...AGENTS] };
  const named = listFlag(args, '--agent');
  if (named.length > 0) {
    const bad = named.filter((n) => !isAgentId(n));
    if (bad.length > 0) return { agents: [], error: `Unknown agent '${bad.join(', ')}'. Known: ${AGENTS.join(', ')}` };
    return { agents: named.filter(isAgentId) };
  }
  return { agents: detectAgents(scope, e) };
}

const ACTION_PAINT: Record<InstallResult['action'], (s: string) => string> = { installed: c.ok, updated: c.ok, unchanged: c.dim, removed: c.ok, absent: c.dim, skipped: c.warn };

function print(results: InstallResult[], home: string, dryRun: boolean): void {
  for (const r of results) {
    process.stdout.write(`  ${AGENT_LABEL[r.agent].padEnd(26)} ${ACTION_PAINT[r.action]((dryRun && r.action !== 'unchanged' && r.action !== 'absent' && r.action !== 'skipped' ? 'would be ' : '') + r.action)}  ${c.dim(tildify(r.file, home))}\n`);
    if (r.detail) process.stdout.write(c.warn(`      ${r.detail}\n`));
    if (r.note && (r.action === 'installed' || r.action === 'updated')) process.stdout.write(c.dim(`      ${r.note}\n`));
  }
}

export async function installCommand(args: string[]): Promise<number> {
  const scope = pickScope(args);
  if (!scope) {
    process.stderr.write(c.alert("Invalid --scope. Use 'user' or 'project'.\n"));
    return 64;
  }
  const e = env();
  const { agents, error } = pickAgents(args, scope, e);
  if (error) {
    process.stderr.write(c.alert(error + '\n'));
    return 64;
  }
  if (agents.length === 0) {
    process.stdout.write(c.dim(`No supported agent found for the ${scope} scope. Name one with --agent (${AGENTS.join(', ')}) or use --all.\n`));
    return 0;
  }
  const dryRun = hasFlag(args, '--dry-run');
  const override = flag(args, '--command', '');
  if (override && !isGuardHook(`${override} hook`)) {
    process.stderr.write(c.alert("--command must run agent-guard (for example 'npx -y @opensyber/agent-guard@" + VERSION + "'), so the entry can be recognised and removed later.\n"));
    return 64;
  }
  const { base, warning } = hookCommandBase(process.argv[1] ?? 'agent-guard', process.execPath, scope, override || undefined);
  process.stdout.write(c.bold(`agent-guard install (${scope} scope)${dryRun ? ' — dry run' : ''}\n`));
  process.stdout.write(c.dim(`  hook command: ${base} hook --agent <name>\n`));
  if (warning) process.stdout.write(c.warn(`  ${warning}\n`));
  const results = agents.map((a) => installAgent(a, scope, e, base, { dryRun, force: hasFlag(args, '--force') }));
  print(results, e.home, dryRun);
  process.stdout.write(c.dim("\nThe guard starts in enforce mode with the built-in policy. 'agent-guard policy init' writes a policy file you can edit;\n'agent-guard check --shell \"…\"' shows what a command would get.\n"));
  return results.some((r) => r.action === 'skipped') ? 1 : 0;
}

export async function uninstallCommand(args: string[]): Promise<number> {
  const scope = pickScope(args);
  if (!scope) {
    process.stderr.write(c.alert("Invalid --scope. Use 'user' or 'project'.\n"));
    return 64;
  }
  const e = env();
  const named = listFlag(args, '--agent');
  const bad = named.filter((n) => !isAgentId(n));
  if (bad.length > 0) {
    process.stderr.write(c.alert(`Unknown agent '${bad.join(', ')}'. Known: ${AGENTS.join(', ')}\n`));
    return 64;
  }
  const agents = named.length > 0 ? named.filter(isAgentId) : [...AGENTS];
  const dryRun = hasFlag(args, '--dry-run');
  process.stdout.write(c.bold(`agent-guard uninstall (${scope} scope)${dryRun ? ' — dry run' : ''}\n`));
  const results = agents.map((a) => uninstallAgent(a, scope, e, { dryRun, force: hasFlag(args, '--force') }));
  print(results.filter((r) => r.action !== 'absent' || named.length > 0), e.home, dryRun);
  if (results.every((r) => r.action === 'absent')) process.stdout.write(c.dim('  nothing to remove\n'));
  return results.some((r) => r.action === 'skipped') ? 1 : 0;
}

export function printGuardStatus(): void {
  const e = env();
  process.stdout.write(c.bold('Runtime guard\n'));
  for (const agent of AGENTS) {
    const user = guardStatus(agent, 'user', e);
    const project = guardStatus(agent, 'project', e);
    const present = detectAgents('user', e).includes(agent) || detectAgents('project', e).includes(agent);
    if (!present && !user.installed && !project.installed) continue;
    const where = [user.installed ? 'user' : '', project.installed ? 'project' : ''].filter(Boolean).join(' + ');
    const broken = user.broken ?? project.broken;
    const state = broken ? c.alert(`broken: ${broken} no longer exists; run install again`) : where ? c.ok(`on (${where})`) : c.warn('off');
    process.stdout.write(`  ${AGENT_LABEL[agent].padEnd(26)} ${state}\n`);
  }
}
