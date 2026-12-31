import { checkCommand } from './commands/check.js';
import { demoCommand } from './commands/demo.js';
import { hookCommand } from './commands/hook.js';
import { installCommand, uninstallCommand } from './commands/install.js';
import { logCommand, policyCommand, statusCommand } from './commands/policy.js';
import { scanCommand } from './commands/scan.js';
import { c } from './util/color.js';
import { VERSION } from './version.js';

const HELP = `${c.bold('agent-guard')} ${VERSION}
Audit what your AI coding agents load, and block dangerous tool calls before they run.

usage:
  agent-guard <command> [options]

audit:
  scan [--path dir] [--json | --sarif | --md] [--out file] [--fail-on high]
                                audit installed skills, hooks, MCP configs, permission settings and
                                instruction files for Claude Code, Codex, Copilot, Cursor, Grok Build,
                                Gemini CLI, Windsurf, Devin and OpenCode; reports what changed since last time
       --no-home                scan only the project (for CI on a repository)
       --no-state               do not read or update the drift state
  demo                          scan a simulated compromised setup in a temp folder; touches nothing real

runtime guard:
  install [--agent a,b | --all] [--scope user|project] [--dry-run]
                                add the guard to each agent's pre-tool hook
  uninstall [--agent a,b] [--scope user|project]
  status                        where the guard is installed, the policy in force, audit log health
  check --shell "<cmd>" | --read <path> | --write <path> | --url <url> | --mcp server/tool
                                see what the policy says about an action (exit 0 allow, 2 deny, 3 ask)
  policy [show | init | path | rules]
  log [--tail 20] [--json]      recent decisions
  log verify                    check the audit log's hash chain
  hook [--agent name]           hook entry point; reads the agent's JSON on stdin

environment:
  AGENT_GUARD_HOME              folder for policy, state and audit log (default: ~/.opensyber)
  AGENT_GUARD_POLICY            path to the policy file
  AGENT_GUARD_AUDIT_KEY         sign audit entries with HMAC-SHA256 using this key
  NO_COLOR                      disable ANSI color

exit codes:
  scan   0 clean · 2 findings at or above --fail-on · 64 usage · 1 error
  hook   0 allow or ask · 2 blocked

docs:    https://github.com/finsavvyai/opensyber-mcp-watch/blob/main/docs/agent-guard.md
report:  https://github.com/finsavvyai/opensyber-mcp-watch/issues
`;

async function main(): Promise<number> {
  const [, , cmd, ...rest] = process.argv;
  switch (cmd) {
    case undefined:
    case '--help':
    case '-h':
    case 'help':
      process.stdout.write(HELP);
      return 0;
    case '--version':
    case '-v':
    case 'version':
      process.stdout.write(VERSION + '\n');
      return 0;
    case 'scan':
      return scanCommand(rest);
    case 'demo':
      return demoCommand();
    case 'hook':
      return hookCommand(rest);
    case 'check':
      return checkCommand(rest);
    case 'install':
      return installCommand(rest);
    case 'uninstall':
      return uninstallCommand(rest);
    case 'status':
      return statusCommand();
    case 'policy':
      return policyCommand(rest);
    case 'log':
      return logCommand(rest);
    default:
      process.stderr.write(c.alert(`Unknown command '${cmd}'.\n`));
      process.stderr.write(HELP);
      return 64;
  }
}

// A reader that closes the pipe early (`| head`, or an agent that stops listening) is not an error.
for (const stream of [process.stdout, process.stderr]) {
  stream.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code !== 'EPIPE') throw err;
  });
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(c.alert(`✗ ${msg}\n`));
    // A crash in the hook path must not look like a deliberate block (exit 2).
    process.exitCode = 1;
  });
