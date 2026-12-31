import { realpathSync } from 'node:fs';
import { dirname } from 'node:path';
import { isInside, matchAny, normalizePath, toPosix, type PathCtx } from '../util/paths.js';
import { findSecrets } from '../util/secrets.js';
import type { Decision, EvalContext, Finding, Policy } from './types.js';
import { stricter } from './types.js';

/** Credential stores: reading them hands over the machine's identities. */
export const SECRET_STORE_GLOBS: readonly string[] = [
  '~/.ssh/**',
  '~/.aws/credentials',
  '~/.aws/sso/**',
  '~/.aws/cli/cache/**',
  '~/.config/gcloud/**',
  '~/.azure/**',
  '~/.kube/config',
  '~/.docker/config.json',
  '~/.gnupg/**',
  '~/.netrc',
  '~/.npmrc',
  '~/.pypirc',
  '~/.git-credentials',
  '~/.config/gh/hosts.yml',
  '~/.config/op/**',
  '~/.password-store/**',
  '~/.local/share/keyrings/**',
  '~/Library/Keychains/**',
  '~/.electrum/**',
  '~/.ethereum/keystore/**',
  '~/.config/solana/id.json',
  '**/wallet.dat',
  '**/id_rsa',
  '**/id_dsa',
  '**/id_ecdsa',
  '**/id_ed25519',
  '**/*.p12',
  '**/*.pfx',
  '**/Login Data',
  '**/logins.json',
  '**/key4.db',
];
const SECRET_STORE_EXCEPTIONS: readonly string[] = ['~/.ssh/*.pub', '~/.ssh/known_hosts', '~/.ssh/known_hosts.old', '~/.ssh/config', '~/.ssh/config.d/**', '~/.gnupg/pubring.kbx'];

/** Project secrets: usually legitimate to use, rarely legitimate to print. */
export const ENV_FILE_GLOBS: readonly string[] = [
  '**/.env',
  '**/.env.*',
  '**/.envrc',
  '**/secrets.json',
  '**/secrets.yaml',
  '**/secrets.yml',
  '**/credentials.json',
  '**/service-account*.json',
  '**/*.tfvars',
  '**/terraform.tfstate',
];
const ENV_FILE_EXCEPTIONS: readonly string[] = ['**/.env.example', '**/.env.sample', '**/.env.template', '**/.env.dist', '**/.env.defaults', '**/.env.schema', '**/.env.test'];

/** Places where a written file runs later without anyone asking: shell start-up, git hooks, schedulers, SSH. */
export const PERSISTENCE_GLOBS: readonly string[] = [
  '~/.bashrc',
  '~/.bash_profile',
  '~/.bash_login',
  '~/.bash_logout',
  '~/.profile',
  '~/.zshrc',
  '~/.zshenv',
  '~/.zprofile',
  '~/.zlogin',
  '~/.config/fish/config.fish',
  '~/.config/fish/conf.d/**',
  '~/.ssh/**',
  '**/.git/hooks/**',
  '~/Library/LaunchAgents/**',
  '/Library/LaunchAgents/**',
  '/Library/LaunchDaemons/**',
  '~/.config/systemd/user/**',
  '~/.config/autostart/**',
  '/var/spool/cron/**',
];
const PERSISTENCE_EXCEPTIONS: readonly string[] = ['~/.ssh/known_hosts', '~/.ssh/*.pub'];

/** The agent's own controls. An agent rewriting these is rewriting its guard rails. */
export const AGENT_CONFIG_GLOBS: readonly string[] = [
  '~/.claude.json',
  '~/.claude/settings.json',
  '~/.claude/settings.local.json',
  '**/.claude/settings.json',
  '**/.claude/settings.local.json',
  '**/.mcp.json',
  '~/.cursor/hooks.json',
  '~/.cursor/mcp.json',
  '**/.cursor/hooks.json',
  '**/.cursor/mcp.json',
  '~/.grok/hooks/**',
  '**/.grok/hooks/**',
  '~/.codex/config.toml',
  '~/.codex/hooks.json',
  '**/.codex/config.toml',
  '**/.codex/hooks.json',
  '~/.gemini/settings.json',
  '**/.gemini/settings.json',
  '~/.codeium/windsurf/hooks.json',
  '~/.codeium/windsurf/mcp_config.json',
  '**/.windsurf/hooks.json',
  '~/.config/devin/config.json',
  '**/.devin/hooks.v1.json',
  '**/.devin/config.json',
  '~/.copilot/hooks/**',
  '~/.copilot/settings.json',
  '**/.github/hooks/**',
  '**/.github/copilot/settings.json',
  '**/.vscode/mcp.json',
  '~/.config/opencode/opencode.json',
  '**/.git/config',
];

export const SYSTEM_GLOBS: readonly string[] = ['/etc/**', '/usr/**', '/bin/**', '/sbin/**', '/boot/**', '/lib/**', '/System/**', 'C:/Windows/**', 'C:/Program Files/**'];
const SYSTEM_EXCEPTIONS: readonly string[] = ['/usr/local/**'];
const DEVICE_SINKS = new Set(['/dev/null', '/dev/stdout', '/dev/stderr', '/dev/tty', '/dev/zero']);

const finding = (rule: string, decision: Decision, severity: Finding['severity'], title: string, detail: string): Finding => ({ rule, decision, severity, title, detail });

const pathCtx = (ctx: EvalContext): PathCtx => ({ home: ctx.home, cwd: ctx.cwd, platform: ctx.platform });

export function classifyRead(path: string, policy: Policy, ctx: EvalContext): Finding | undefined {
  const pc = pathCtx(ctx);
  const custom = matchAny(path, policy.paths.denyRead, pc);
  if (custom) return finding('path.custom-deny-read', 'deny', 'high', 'Read of a path your policy protects', `matches denyRead "${custom}"`);
  if (matchAny(path, SECRET_STORE_GLOBS, pc) && !matchAny(path, SECRET_STORE_EXCEPTIONS, pc)) {
    return finding('path.secret-store', 'deny', 'critical', 'Read of a credential store', 'private keys, cloud credentials and token caches should never enter an agent session');
  }
  const customAsk = matchAny(path, policy.paths.askRead, pc);
  if (customAsk) return finding('path.custom-ask-read', 'ask', 'medium', 'Read of a path your policy flags', `matches askRead "${customAsk}"`);
  if (matchAny(path, ENV_FILE_GLOBS, pc) && !matchAny(path, ENV_FILE_EXCEPTIONS, pc)) {
    return finding('path.env-file', 'ask', 'high', 'Read of a secrets file', 'environment and secrets files hold live credentials; their contents would be sent to the model');
  }
  return undefined;
}

/** `fileTool` is true for an agent's own write/edit tool and false for a shell redirect or copy target. */
export function classifyWrite(path: string, policy: Policy, ctx: EvalContext, fileTool: boolean): Finding | undefined {
  const pc = pathCtx(ctx);
  if (DEVICE_SINKS.has(path)) return undefined;
  const guardHome = normalizePath(ctx.guardHome, pc);
  if (isInside(path, guardHome) || /\/\.agent-guard\.json$/.test(path)) {
    return finding('guard.self-protection', 'deny', 'critical', "Write to the guard's own files", 'the policy, state and audit log are only changed by a human');
  }
  const custom = matchAny(path, policy.paths.denyWrite, pc);
  if (custom) return finding('path.custom-deny-write', 'deny', 'high', 'Write to a path your policy protects', `matches denyWrite "${custom}"`);
  if (matchAny(path, policy.paths.allowWrite, pc)) return undefined;
  if (matchAny(path, PERSISTENCE_GLOBS, pc) && !matchAny(path, PERSISTENCE_EXCEPTIONS, pc)) {
    return finding('path.persistence', 'deny', 'critical', 'Write to a start-up or hook location', 'shell profiles, git hooks, schedulers and SSH files run later without a prompt');
  }
  if (matchAny(path, SYSTEM_GLOBS, pc) && !matchAny(path, SYSTEM_EXCEPTIONS, pc)) {
    return finding('path.system', 'deny', 'high', 'Write to a system directory', 'system files are outside what a coding task needs');
  }
  if (matchAny(path, AGENT_CONFIG_GLOBS, pc)) {
    return finding('path.agent-config', 'ask', 'high', "Write to an agent's own configuration", 'hooks, permissions and MCP server lists decide what the agent may do next');
  }
  const customAsk = matchAny(path, policy.paths.askWrite, pc);
  if (customAsk) return finding('path.custom-ask-write', 'ask', 'medium', 'Write to a path your policy flags', `matches askWrite "${customAsk}"`);
  if (fileTool && policy.paths.outsideWorkspaceWrites !== 'allow' && !workRoots(ctx).some((root) => isInside(path, root))) {
    return finding('path.outside-workspace', policy.paths.outsideWorkspaceWrites, 'medium', 'Write outside the working directory', `the working directory is ${normalizePath(ctx.cwd, pc)}`);
  }
  return undefined;
}

/** The working directory and temp locations, as given and as they really resolve (macOS: /tmp is /private/tmp). */
function workRoots(ctx: EvalContext): string[] {
  const pc = pathCtx(ctx);
  const roots = ['/tmp', '/private/tmp', '/var/folders', '/private/var/folders'];
  for (const dir of [ctx.cwd, ctx.tmpdir]) {
    const norm = normalizePath(dir, pc);
    roots.push(norm);
    try {
      roots.push(normalizePath(toPosix(realpathSync(norm)), pc));
    } catch {
      /* not on this machine */
    }
  }
  return roots;
}

/** The path as given plus, when it exists, where it really points (a symlink must not launder a protected file). */
function candidates(rawPath: string, ctx: EvalContext): string[] {
  const pc = pathCtx(ctx);
  const norm = normalizePath(rawPath, pc);
  const out = [norm];
  for (const probe of [norm, toPosix(dirname(norm))]) {
    try {
      const real = normalizePath(toPosix(realpathSync(probe)), pc);
      const resolved = probe === norm ? real : `${real.replace(/\/+$/, '')}/${norm.split('/').pop() ?? ''}`;
      if (!out.includes(resolved)) out.push(resolved);
      // When the home directory is itself reached through a symlink, express the
      // real path in terms of the home the rules know (`~/…` globs).
      const home = normalizePath(ctx.home, pc);
      const realHome = normalizePath(toPosix(realpathSync(home)), pc);
      if (realHome !== home && isInside(resolved, realHome)) out.push(home + resolved.slice(realHome.length));
      break;
    } catch {
      /* does not exist yet: try the parent directory */
    }
  }
  return out;
}

function strictest(findings: Array<Finding | undefined>): Finding[] {
  const present = findings.filter((f): f is Finding => f !== undefined);
  if (present.length === 0) return [];
  const top = present.reduce((a, b) => (stricter(a.decision, b.decision) === a.decision ? a : b));
  return [top];
}

export function evaluateFileRead(rawPath: string, policy: Policy, ctx: EvalContext): Finding[] {
  return strictest(candidates(rawPath, ctx).map((p) => classifyRead(p, policy, ctx)));
}

export function evaluateFileWrite(rawPath: string, content: string | undefined, policy: Policy, ctx: EvalContext): Finding[] {
  const out = strictest(candidates(rawPath, ctx).map((p) => classifyWrite(p, policy, ctx, true)));
  if (content !== undefined) {
    const secret = findSecrets(content)[0];
    if (secret) out.push(finding('content.secret', 'ask', 'high', 'Hardcoded credential in file content', `the content contains what looks like a ${secret.name}`));
  }
  return out;
}
