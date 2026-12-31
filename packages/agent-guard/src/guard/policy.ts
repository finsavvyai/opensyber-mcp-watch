import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { asRecord, isFile, readJsonSafe } from '../util/fsx.js';
import type { Decision, EvalContext, Policy } from './types.js';
import { isStricterOrEqual } from './types.js';

export const USER_POLICY_FILE = 'agent-guard.policy.json';
export const PROJECT_POLICY_FILE = '.agent-guard.json';
export const AUDIT_FILE = 'agent-guard.audit.jsonl';
export const STATE_FILE = 'agent-guard.state.json';

/** Directory for the guard's own files. `AGENT_GUARD_HOME` overrides the default `~/.opensyber`. */
export function guardHome(env: NodeJS.ProcessEnv = process.env, home: string = homedir()): string {
  return env.AGENT_GUARD_HOME && env.AGENT_GUARD_HOME.length > 0 ? env.AGENT_GUARD_HOME : join(home, '.opensyber');
}

export function userPolicyPath(env: NodeJS.ProcessEnv = process.env, home: string = homedir()): string {
  return env.AGENT_GUARD_POLICY && env.AGENT_GUARD_POLICY.length > 0 ? env.AGENT_GUARD_POLICY : join(guardHome(env, home), USER_POLICY_FILE);
}

export function defaultPolicy(): Policy {
  return {
    version: 1,
    mode: 'enforce',
    askFallback: 'deny',
    failClosed: false,
    rules: {},
    shell: { deny: [], ask: [], allow: [] },
    paths: { denyRead: [], askRead: [], denyWrite: [], askWrite: [], allowWrite: [], outsideWorkspaceWrites: 'ask' },
    network: { mode: 'denylist', denyHosts: [], allowHosts: [] },
    mcp: { denyServers: [], denyTools: [], allowServers: [] },
    audit: { enabled: true, logAllowed: true },
  };
}

export function evalContext(opts: { cwd?: string; home?: string; env?: NodeJS.ProcessEnv; platform?: NodeJS.Platform } = {}): EvalContext {
  const home = opts.home ?? homedir();
  return { cwd: opts.cwd ?? process.cwd(), home, platform: opts.platform ?? process.platform, guardHome: guardHome(opts.env ?? process.env, home), tmpdir: tmpdir() };
}

const DECISIONS: readonly string[] = ['allow', 'ask', 'deny'];
const isDecision = (v: unknown): v is Decision => typeof v === 'string' && DECISIONS.includes(v);
const MAX_LIST = 200;
const MAX_PATTERN = 300;

function strings(v: unknown, warn: (m: string) => void, label: string): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v)) {
    warn(`${label} must be an array of strings; ignored`);
    return [];
  }
  return v.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= MAX_PATTERN).slice(0, MAX_LIST);
}

function validRegexes(list: string[], warn: (m: string) => void, label: string): string[] {
  return list.filter((source) => {
    try {
      new RegExp(source);
      return true;
    } catch {
      warn(`${label}: invalid regular expression ${JSON.stringify(source)}; ignored`);
      return false;
    }
  });
}

/** Apply the user's own policy file over the defaults. The user may loosen or tighten anything. */
export function applyUserPolicy(base: Policy, raw: unknown, warn: (m: string) => void = () => {}): Policy {
  const r = asRecord(raw);
  if (!r) return base;
  const p: Policy = structuredClone(base);
  if (r.mode === 'enforce' || r.mode === 'monitor') p.mode = r.mode;
  if (r.askFallback === 'deny' || r.askFallback === 'allow') p.askFallback = r.askFallback;
  if (typeof r.failClosed === 'boolean') p.failClosed = r.failClosed;
  for (const [id, v] of Object.entries(asRecord(r.rules) ?? {})) {
    if (isDecision(v) || v === 'off') p.rules[id] = v;
    else warn(`rules.${id}: expected allow, ask, deny or off; ignored`);
  }
  const shell = asRecord(r.shell) ?? {};
  for (const k of ['deny', 'ask', 'allow'] as const) p.shell[k] = [...p.shell[k], ...validRegexes(strings(shell[k], warn, `shell.${k}`), warn, `shell.${k}`)];
  const paths = asRecord(r.paths) ?? {};
  for (const k of ['denyRead', 'askRead', 'denyWrite', 'askWrite', 'allowWrite'] as const) p.paths[k] = [...p.paths[k], ...strings(paths[k], warn, `paths.${k}`)];
  if (isDecision(paths.outsideWorkspaceWrites)) p.paths.outsideWorkspaceWrites = paths.outsideWorkspaceWrites;
  const net = asRecord(r.network) ?? {};
  if (net.mode === 'denylist' || net.mode === 'allowlist') p.network.mode = net.mode;
  p.network.denyHosts = [...p.network.denyHosts, ...strings(net.denyHosts, warn, 'network.denyHosts')];
  p.network.allowHosts = [...p.network.allowHosts, ...strings(net.allowHosts, warn, 'network.allowHosts')];
  const mcp = asRecord(r.mcp) ?? {};
  for (const k of ['denyServers', 'denyTools', 'allowServers'] as const) p.mcp[k] = [...p.mcp[k], ...strings(mcp[k], warn, `mcp.${k}`)];
  const audit = asRecord(r.audit) ?? {};
  if (typeof audit.enabled === 'boolean') p.audit.enabled = audit.enabled;
  if (typeof audit.logAllowed === 'boolean') p.audit.logAllowed = audit.logAllowed;
  if (typeof audit.path === 'string' && audit.path.length > 0) p.audit.path = audit.path;
  return p;
}

export interface ProjectOverlay {
  policy: Policy;
  /** Shell patterns supplied by the repository; evaluated last (see rules-shell). */
  shell: { deny: string[]; ask: string[] };
  /** Minimum decision per rule. Applied as a floor, never as a replacement. */
  rules: Record<string, Decision>;
}

/**
 * Apply a policy file that travels with a repository. A repository is
 * untrusted input, so it can only make the policy stricter: add blocked
 * patterns, paths, hosts and servers, raise a rule's decision, or switch to
 * an allowlist. Anything that would loosen the policy is ignored and reported.
 */
export function applyProjectPolicy(base: Policy, raw: unknown, warn: (m: string) => void = () => {}): ProjectOverlay {
  const p: Policy = structuredClone(base);
  const shell = { deny: [] as string[], ask: [] as string[] };
  const rules: Record<string, Decision> = {};
  const r = asRecord(raw);
  if (!r) return { policy: p, shell, rules };
  const ignored = (what: string): void => warn(`project policy: ${what} would loosen the policy; ignored`);

  if (r.mode === 'monitor' && p.mode === 'enforce') ignored('mode "monitor"');
  if (r.askFallback === 'allow' && p.askFallback === 'deny') ignored('askFallback "allow"');
  if (r.failClosed === true) p.failClosed = true;
  else if (r.failClosed === false && p.failClosed) ignored('failClosed false');

  for (const [id, v] of Object.entries(asRecord(r.rules) ?? {})) {
    if (v === 'ask' || v === 'deny') rules[id] = v;
    else ignored(`rules.${id} "${String(v)}"`);
  }

  const rs = asRecord(r.shell) ?? {};
  shell.deny = validRegexes(strings(rs.deny, warn, 'shell.deny'), warn, 'shell.deny').slice(0, 50);
  shell.ask = validRegexes(strings(rs.ask, warn, 'shell.ask'), warn, 'shell.ask').slice(0, 50);
  if (rs.allow !== undefined) ignored('shell.allow');

  const paths = asRecord(r.paths) ?? {};
  for (const k of ['denyRead', 'askRead', 'denyWrite', 'askWrite'] as const) p.paths[k] = [...p.paths[k], ...strings(paths[k], warn, `paths.${k}`)];
  if (paths.allowWrite !== undefined) ignored('paths.allowWrite');
  if (isDecision(paths.outsideWorkspaceWrites)) {
    if (isStricterOrEqual(paths.outsideWorkspaceWrites, p.paths.outsideWorkspaceWrites)) p.paths.outsideWorkspaceWrites = paths.outsideWorkspaceWrites;
    else ignored(`paths.outsideWorkspaceWrites "${paths.outsideWorkspaceWrites}"`);
  }

  const net = asRecord(r.network) ?? {};
  p.network.denyHosts = [...p.network.denyHosts, ...strings(net.denyHosts, warn, 'network.denyHosts')];
  const allowHosts = strings(net.allowHosts, warn, 'network.allowHosts');
  if (net.mode === 'allowlist' && p.network.mode === 'denylist') {
    p.network.mode = 'allowlist'; // stricter: the repository names the only hosts it needs
    p.network.allowHosts = [...p.network.allowHosts, ...allowHosts];
  } else if (allowHosts.length > 0) ignored('network.allowHosts');
  if (net.mode === 'denylist' && p.network.mode === 'allowlist') ignored('network.mode "denylist"');

  const mcp = asRecord(r.mcp) ?? {};
  p.mcp.denyServers = [...p.mcp.denyServers, ...strings(mcp.denyServers, warn, 'mcp.denyServers')];
  p.mcp.denyTools = [...p.mcp.denyTools, ...strings(mcp.denyTools, warn, 'mcp.denyTools')];
  const allowServers = strings(mcp.allowServers, warn, 'mcp.allowServers');
  if (allowServers.length > 0) p.mcp.allowServers = p.mcp.allowServers.length === 0 ? allowServers : p.mcp.allowServers.filter((s) => allowServers.includes(s));

  const audit = asRecord(r.audit) ?? {};
  if (audit.enabled === false || audit.logAllowed === false || audit.path !== undefined) ignored('audit settings');
  return { policy: p, shell, rules };
}

/** Nearest `.agent-guard.json` at or above `cwd` (bounded walk). */
export function findProjectPolicy(cwd: string): string | undefined {
  let dir = cwd;
  for (let i = 0; i < 12; i++) {
    const candidate = join(dir, PROJECT_POLICY_FILE);
    if (isFile(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return undefined;
}

export interface LoadedPolicy extends ProjectOverlay {
  sources: string[];
  warnings: string[];
}

export function loadPolicy(opts: { cwd?: string; home?: string; env?: NodeJS.ProcessEnv } = {}): LoadedPolicy {
  const env = opts.env ?? process.env;
  const home = opts.home ?? homedir();
  const warnings: string[] = [];
  const warn = (m: string): void => void warnings.push(m);
  const sources: string[] = [];

  let policy = defaultPolicy();
  const userPath = userPolicyPath(env, home);
  if (isFile(userPath)) {
    const raw = readJsonSafe(userPath);
    if (raw === undefined) warn(`${userPath} is not valid JSON; using defaults`);
    else {
      policy = applyUserPolicy(policy, raw, warn);
      sources.push(userPath);
    }
  }
  const projectPath = findProjectPolicy(opts.cwd ?? process.cwd());
  if (projectPath) {
    const raw = readJsonSafe(projectPath);
    if (raw === undefined) warn(`${projectPath} is not valid JSON; ignored`);
    else {
      const overlay = applyProjectPolicy(policy, raw, warn);
      sources.push(projectPath);
      return { ...overlay, sources, warnings };
    }
  }
  return { policy, shell: { deny: [], ask: [] }, rules: {}, sources, warnings };
}
