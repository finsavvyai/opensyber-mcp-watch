import { extractUrls } from '../util/hosts.js';
import { findSecrets } from '../util/secrets.js';
import { evaluateUrl } from './rules-net.js';
import { evaluateFileRead, evaluateFileWrite } from './rules-path.js';
import { evaluateShell } from './rules-shell.js';
import type { Action, Decision, EvalContext, Finding, Policy, Verdict } from './types.js';
import { stricter } from './types.js';

/** Restrictions contributed by a repository's own policy file. */
export interface ProjectRules {
  shell: { deny: string[]; ask: string[] };
  rules: Record<string, Decision>;
}

const same = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

function evaluateMcp(action: Extract<Action, { kind: 'mcp' }>, policy: Policy): Finding[] {
  const out: Finding[] = [];
  const full = `${action.server}/${action.tool}`;
  if (policy.mcp.denyServers.some((s) => same(s, action.server))) {
    out.push({ rule: 'mcp.denied-server', decision: 'deny', severity: 'high', title: 'MCP server your policy blocks', detail: action.server });
  }
  if (policy.mcp.denyTools.some((t) => same(t, action.tool) || same(t, full) || same(t, `mcp__${action.server}__${action.tool}`))) {
    out.push({ rule: 'mcp.denied-tool', decision: 'deny', severity: 'high', title: 'MCP tool your policy blocks', detail: full });
  }
  if (policy.mcp.allowServers.length > 0 && !policy.mcp.allowServers.some((s) => same(s, action.server))) {
    out.push({ rule: 'mcp.server-not-allowlisted', decision: 'deny', severity: 'high', title: 'MCP server not on the allowlist', detail: action.server });
  }
  let text = '';
  try {
    text = typeof action.args === 'string' ? action.args : (JSON.stringify(action.args) ?? '');
  } catch {
    text = '';
  }
  const secret = findSecrets(text)[0];
  if (secret) {
    out.push({ rule: 'mcp.secret-in-args', decision: 'ask', severity: 'high', title: 'Credential passed to an MCP tool', detail: `the arguments for ${full} contain what looks like a ${secret.name}` });
  }
  for (const url of extractUrls(text).slice(0, 10)) out.push(...evaluateUrl(url, policy));
  return out;
}

function findingsFor(action: Action, policy: Policy, ctx: EvalContext, project?: ProjectRules): Finding[] {
  switch (action.kind) {
    case 'shell':
      return evaluateShell(action.command, policy, ctx, project?.shell);
    case 'file-read':
      return evaluateFileRead(action.path, policy, ctx);
    case 'file-write':
      return evaluateFileWrite(action.path, action.content, policy, ctx);
    case 'mcp':
      return evaluateMcp(action, policy);
    case 'web':
      return evaluateUrl(action.url, policy);
    default:
      return [];
  }
}

/**
 * Decide what to do with one or more actions from a single tool call.
 * User overrides replace a rule's decision; a repository's overrides only
 * raise it. The verdict is the strictest surviving finding.
 */
export function evaluate(actions: Action | Action[], policy: Policy, ctx: EvalContext, project?: ProjectRules): Verdict {
  const byRule = new Map<string, Finding>();
  for (const action of Array.isArray(actions) ? actions : [actions]) {
    for (const raw of findingsFor(action, policy, ctx, project)) {
      let decision: Decision | 'off' = policy.rules[raw.rule] ?? raw.decision;
      const floor = project?.rules[raw.rule];
      if (floor) decision = decision === 'off' ? floor : stricter(decision, floor);
      if (decision === 'off') continue;
      const finding: Finding = { ...raw, decision };
      const prior = byRule.get(finding.rule);
      if (!prior || stricter(finding.decision, prior.decision) !== prior.decision) byRule.set(finding.rule, finding);
    }
  }
  const order: Record<Decision, number> = { deny: 0, ask: 1, allow: 2 };
  const findings = [...byRule.values()].sort((a, b) => order[a.decision] - order[b.decision]);
  const decision = findings.reduce<Decision>((acc, x) => stricter(acc, x.decision), 'allow');
  return { decision, effective: policy.mode === 'monitor' ? 'allow' : decision, findings };
}
