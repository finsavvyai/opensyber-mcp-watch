import { join } from 'node:path';
import { redact } from '../util/secrets.js';
import { CAN_ASK, normalize, reasonText, render, type AgentId, type HookEvent } from './adapters.js';
import { appendAudit } from './audit.js';
import { evaluate } from './evaluate.js';
import { AUDIT_FILE, evalContext, guardHome, loadPolicy } from './policy.js';
import type { Action, Decision, Verdict } from './types.js';

export interface HookOptions {
  agent?: AgentId;
  cwd?: string;
  home?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  now?: Date;
}

export interface HookResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  /** What the hook did after monitor mode and the ask fallback. */
  outcome: Decision;
  verdict?: Verdict;
  event?: HookEvent;
}

function describe(action: Action): string {
  switch (action.kind) {
    case 'shell':
      return `$ ${action.command}`;
    case 'file-read':
      return `read ${action.path}`;
    case 'file-write':
      return `write ${action.path}`;
    case 'mcp':
      return `mcp ${action.server}/${action.tool}`;
    case 'web':
      return `fetch ${action.url}`;
    default:
      return `tool ${action.tool}`;
  }
}

/** Redacted, single-line, bounded summary for the audit log. */
export function summarize(actions: Action[]): string {
  const text = redact(actions.map(describe).join(' ; ')).replace(/\s+/g, ' ').trim();
  return text.length > 500 ? `${text.slice(0, 499)}…` : text;
}

/**
 * Handle one hook invocation: read the agent's payload, decide, record, and
 * answer in the agent's dialect. Never throws; the caller writes `stdout` and
 * `stderr` and exits with `exitCode`.
 */
export function runHook(input: string, opts: HookOptions = {}): HookResult {
  const env = opts.env ?? process.env;
  let failClosed = false;
  try {
    let payload: unknown;
    try {
      payload = JSON.parse(input);
    } catch {
      const { policy } = loadPolicy({ ...(opts.cwd ? { cwd: opts.cwd } : {}), ...(opts.home ? { home: opts.home } : {}), env });
      if (!policy.failClosed) return { stdout: '', stderr: 'agent-guard: hook input was not JSON; allowing (failClosed is off)\n', exitCode: 0, outcome: 'allow' };
      return { stdout: '', stderr: 'agent-guard blocked this action: hook input was not JSON and failClosed is on.\n', exitCode: 2, outcome: 'deny' };
    }

    const event = normalize(payload, opts.agent);
    const cwd = event.cwd ?? opts.cwd ?? process.cwd();
    const loaded = loadPolicy({ cwd, ...(opts.home ? { home: opts.home } : {}), env });
    const { policy } = loaded;
    failClosed = policy.failClosed;
    if (!event.preTool || event.actions.length === 0) return { stdout: '', stderr: '', exitCode: 0, outcome: 'allow', event };

    const ctx = evalContext({ cwd, ...(opts.home ? { home: opts.home } : {}), env, ...(opts.platform ? { platform: opts.platform } : {}) });
    const verdict = evaluate(event.actions, policy, ctx, { shell: loaded.shell, rules: loaded.rules });

    let outcome = verdict.effective;
    const downgraded = outcome === 'ask' && !CAN_ASK[event.agent];
    if (downgraded) outcome = policy.askFallback;

    let warning = '';
    if (policy.audit.enabled && (policy.audit.logAllowed || verdict.decision !== 'allow')) {
      try {
        appendAudit(
          policy.audit.path ?? join(guardHome(env, opts.home), AUDIT_FILE),
          {
            agent: event.agent,
            event: event.event,
            tool: event.tool,
            action: summarize(event.actions),
            decision: verdict.decision,
            outcome,
            mode: policy.mode,
            rules: verdict.findings.map((x) => x.rule),
            ...(event.session ? { session: event.session } : {}),
            cwd,
          },
          { ...(env.AGENT_GUARD_AUDIT_KEY ? { key: env.AGENT_GUARD_AUDIT_KEY } : {}), ...(opts.now ? { now: opts.now } : {}) },
        );
      } catch (err) {
        warning = `agent-guard: could not write the audit log (${err instanceof Error ? err.message : String(err)})\n`;
      }
    }

    const rendered = render(event.agent, event.event, outcome, outcome === 'allow' ? '' : reasonText(verdict, outcome, downgraded));
    return { ...rendered, stderr: rendered.stderr + warning, outcome, verdict, event };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (failClosed) return { stdout: '', stderr: `agent-guard blocked this action: internal error (${msg}) and failClosed is on.\n`, exitCode: 2, outcome: 'deny' };
    return { stdout: '', stderr: `agent-guard: internal error (${msg}); allowing (failClosed is off)\n`, exitCode: 0, outcome: 'allow' };
  }
}
