import { evaluate } from '../guard/evaluate.js';
import { evalContext, loadPolicy } from '../guard/policy.js';
import type { Action, Decision } from '../guard/types.js';
import { flag, hasFlag } from '../util/args.js';
import { c } from '../util/color.js';

const USAGE = `usage:
  agent-guard check --shell "<command>"
  agent-guard check --read <path>
  agent-guard check --write <path> [--content "<text>"]
  agent-guard check --url <url>
  agent-guard check --mcp <server>/<tool> [--args '<json>']
  add --json for machine-readable output
`;

function actionFrom(args: string[]): Action | undefined {
  if (hasFlag(args, '--shell')) return { kind: 'shell', command: flag(args, '--shell') };
  if (hasFlag(args, '--read')) return { kind: 'file-read', path: flag(args, '--read') };
  if (hasFlag(args, '--write')) return { kind: 'file-write', path: flag(args, '--write'), ...(hasFlag(args, '--content') ? { content: flag(args, '--content') } : {}) };
  if (hasFlag(args, '--url')) return { kind: 'web', url: flag(args, '--url') };
  if (hasFlag(args, '--mcp')) {
    const [server, ...tool] = flag(args, '--mcp').split('/');
    let parsed: unknown = {};
    try {
      parsed = JSON.parse(flag(args, '--args', '{}'));
    } catch {
      parsed = flag(args, '--args');
    }
    return { kind: 'mcp', server: server ?? '', tool: tool.join('/'), args: parsed };
  }
  return undefined;
}

const PAINT: Record<Decision, (s: string) => string> = { allow: c.ok, ask: c.warn, deny: c.alert };
const EXIT: Record<Decision, number> = { allow: 0, deny: 2, ask: 3 };

/** Try an action against the policy without an agent in the loop. Exit code: 0 allow, 2 deny, 3 ask. */
export async function checkCommand(args: string[]): Promise<number> {
  const action = actionFrom(args);
  if (!action || ('command' in action && !action.command) || ('path' in action && !action.path) || ('url' in action && !action.url)) {
    process.stderr.write(USAGE);
    return 64;
  }
  const loaded = loadPolicy();
  const verdict = evaluate(action, loaded.policy, evalContext(), { shell: loaded.shell, rules: loaded.rules });
  if (hasFlag(args, '--json')) {
    process.stdout.write(JSON.stringify({ action, ...verdict, mode: loaded.policy.mode }, null, 2) + '\n');
    return EXIT[verdict.decision];
  }
  process.stdout.write(`${PAINT[verdict.decision](verdict.decision.toUpperCase())}${loaded.policy.mode === 'monitor' ? c.dim(' (monitor mode: recorded, not enforced)') : ''}\n`);
  for (const f of verdict.findings) {
    process.stdout.write(`  ${PAINT[f.decision](f.decision.padEnd(5))} ${f.title} ${c.dim(`[${f.rule}]`)}\n        ${c.dim(f.detail)}\n`);
  }
  for (const w of loaded.warnings) process.stderr.write(c.warn(`policy: ${w}\n`));
  return EXIT[verdict.decision];
}
