import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { AGENTS, normalize } from '../src/guard/adapters.js';
import { runHook } from '../src/guard/hook.js';
import { detectAgents, guardStatus, hookCommandBase, installAgent, stripGuard, uninstallAgent, type InstallEnv } from '../src/install/install.js';
import { hookEntries, isGuardHook, mcpEntries } from '../src/scan/parse-config.js';
import { unpinnedReason } from '../src/scan/mcp.js';
import { parseFrontmatter } from '../src/scan/skills.js';
import { runScan } from '../src/scan/scan.js';
import { tempDir, writeTree } from './helpers.js';

let t: ReturnType<typeof tempDir>;
let e: InstallEnv;
const BASE = '"/usr/bin/node" "/opt/agent-guard/dist/cli.js"';
const json = (file: string): Record<string, unknown> => JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;

beforeEach(() => {
  t = tempDir();
  writeTree(t.dir, { 'home/.keep': '', 'proj/.keep': '' });
  e = { home: join(t.dir, 'home'), cwd: join(t.dir, 'proj'), env: {} };
});
afterEach(() => t.cleanup());

describe('install', () => {
  it('writes a hook entry in each agent`s own format', () => {
    for (const agent of AGENTS) expect(installAgent(agent, 'user', e, BASE).action, agent).toBe('installed');
    const cmd = (a: string): string => `${BASE} hook --agent ${a}`;

    expect(json(join(e.home, '.claude', 'settings.json'))).toEqual({ hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: cmd('claude'), timeout: 10 }] }] } });
    expect(json(join(e.home, '.codex', 'hooks.json'))).toEqual({ hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: cmd('codex'), timeout: 10 }] }] } });
    const cursor = json(join(e.home, '.cursor', 'hooks.json')) as { version: number; hooks: Record<string, unknown[]> };
    expect(cursor.version).toBe(1);
    expect(Object.keys(cursor.hooks).sort()).toEqual(['beforeMCPExecution', 'beforeReadFile', 'beforeShellExecution', 'preToolUse']);
    expect(cursor.hooks.beforeShellExecution).toEqual([{ command: cmd('cursor'), timeout: 10 }]);
    expect(json(join(e.home, '.copilot', 'hooks', 'agent-guard.json'))).toEqual({ version: 1, hooks: { preToolUse: [{ type: 'command', bash: cmd('copilot'), powershell: cmd('copilot'), timeoutSec: 10 }] } });
    expect(json(join(e.home, '.gemini', 'settings.json'))).toEqual({ hooks: { BeforeTool: [{ hooks: [{ name: 'agent-guard', type: 'command', command: cmd('gemini'), timeout: 10000 }] }] } });
    const windsurf = json(join(e.home, '.codeium', 'windsurf', 'hooks.json')) as { hooks: Record<string, unknown[]> };
    expect(Object.keys(windsurf.hooks).sort()).toEqual(['pre_mcp_tool_use', 'pre_read_code', 'pre_run_command', 'pre_write_code']);
    expect(json(join(e.home, '.config', 'devin', 'config.json'))).toEqual({ hooks: { PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: cmd('devin'), timeout: 10 }] }] } });
    expect(json(join(e.home, '.grok', 'hooks', 'agent-guard.json'))).toEqual({ hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: cmd('grok'), timeout: 10 }] }] } });
  });

  it('keeps everything else in the file, backs it up once, and is idempotent', () => {
    const file = join(e.home, '.claude', 'settings.json');
    const original = { permissions: { allow: ['Bash(npm test:*)'] }, hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: './mine.sh' }] }], Stop: [{ hooks: [{ type: 'command', command: 'say done' }] }] } };
    writeTree(e.home, { '.claude/settings.json': original });

    expect(installAgent('claude', 'user', e, BASE).action).toBe('installed');
    const after = json(file) as typeof original & { hooks: { PreToolUse: unknown[] } };
    expect(after.permissions).toEqual(original.permissions);
    expect(after.hooks.Stop).toEqual(original.hooks.Stop);
    expect(after.hooks.PreToolUse).toHaveLength(2);
    expect(after.hooks.PreToolUse[0]).toEqual(original.hooks.PreToolUse[0]);
    expect(json(`${file}.agent-guard.bak`)).toEqual(original);

    expect(installAgent('claude', 'user', e, BASE).action).toBe('unchanged');
    expect(installAgent('claude', 'user', e, '"/new/node" "/new/agent-guard/dist/cli.js"').action).toBe('updated');
    expect((json(file) as typeof after).hooks.PreToolUse).toHaveLength(2);
    expect(json(`${file}.agent-guard.bak`)).toEqual(original); // the first backup is kept
  });

  it('uninstall removes only the guard and restores the original shape', () => {
    const original = { model: 'x', hooks: { Stop: [{ hooks: [{ type: 'command', command: 'say done' }] }] } };
    writeTree(e.home, { '.claude/settings.json': original, '.gemini/settings.json': { theme: 'dark' } });
    for (const agent of AGENTS) installAgent(agent, 'user', e, BASE);
    for (const agent of AGENTS) expect(uninstallAgent(agent, 'user', e).action, agent).toBe('removed');
    expect(json(join(e.home, '.claude', 'settings.json'))).toEqual(original);
    expect(json(join(e.home, '.gemini', 'settings.json'))).toEqual({ theme: 'dark' });
    expect(existsSync(join(e.home, '.copilot', 'hooks', 'agent-guard.json'))).toBe(false);
    expect(existsSync(join(e.home, '.grok', 'hooks', 'agent-guard.json'))).toBe(false);
    for (const agent of AGENTS) expect(uninstallAgent(agent, 'user', e).action, agent).toBe('absent');
  });

  it('dry run changes nothing', () => {
    expect(installAgent('claude', 'user', e, BASE, { dryRun: true }).action).toBe('installed');
    expect(existsSync(join(e.home, '.claude', 'settings.json'))).toBe(false);
  });

  it('refuses to touch a file it cannot parse, and one with comments unless forced', () => {
    writeTree(e.home, { '.claude/settings.json': '{ broken', '.gemini/settings.json': '{\n  // my notes\n  "theme": "dark",\n}' });
    expect(installAgent('claude', 'user', e, BASE)).toMatchObject({ action: 'skipped' });
    expect(readFileSync(join(e.home, '.claude', 'settings.json'), 'utf8')).toBe('{ broken');
    expect(installAgent('gemini', 'user', e, BASE)).toMatchObject({ action: 'skipped' });
    expect(installAgent('gemini', 'user', e, BASE, { force: true }).action).toBe('installed');
    expect(json(join(e.home, '.gemini', 'settings.json')).theme).toBe('dark');
  });

  it('project scope writes into the repository, with the hooks table at the top level for Devin', () => {
    expect(installAgent('claude', 'project', e, 'agent-guard').file).toBe(join(e.cwd, '.claude', 'settings.json'));
    installAgent('devin', 'project', e, 'agent-guard');
    expect(json(join(e.cwd, '.devin', 'hooks.v1.json'))).toEqual({ PreToolUse: [{ matcher: '', hooks: [{ type: 'command', command: 'agent-guard hook --agent devin', timeout: 10 }] }] });
    installAgent('copilot', 'project', e, 'agent-guard');
    expect(existsSync(join(e.cwd, '.github', 'hooks', 'agent-guard.json'))).toBe(true);
    expect(uninstallAgent('devin', 'project', e).action).toBe('removed');
    expect(json(join(e.cwd, '.devin', 'hooks.v1.json'))).toEqual({});
  });

  it('detects agents by their config folder and reports guard status', () => {
    writeTree(e.home, { '.claude/.keep': '', '.codex/.keep': '', '.config/devin/.keep': '' });
    expect(detectAgents('user', e).sort()).toEqual(['claude', 'codex', 'devin']);
    expect(guardStatus('claude', 'user', e).installed).toBe(false);
    installAgent('claude', 'user', e, BASE);
    const st = guardStatus('claude', 'user', e);
    expect(st).toMatchObject({ installed: true, command: `${BASE} hook --agent claude` });
    const gone = join(t.dir, 'gone', 'agent-guard', 'dist', 'cli.js');
    installAgent('codex', 'user', e, `"${process.execPath}" "${gone}"`);
    expect(guardStatus('codex', 'user', e).broken).toBe(gone);
  });

  it('chooses a hook command that will still resolve later', () => {
    expect(hookCommandBase('/opt/agent-guard/dist/cli.js', '/usr/bin/node', 'user').base).toBe('"/usr/bin/node" "/opt/agent-guard/dist/cli.js"');
    const npx = hookCommandBase('/home/u/.npm/_npx/abc123/node_modules/@opensyber/agent-guard/dist/cli.js', '/usr/bin/node', 'user');
    expect(npx.base).toBe('agent-guard');
    expect(npx.warning).toContain('npx');
    expect(hookCommandBase('/x/cli.js', '/usr/bin/node', 'project').base).toBe('agent-guard');
    expect(hookCommandBase('/x/cli.js', '/usr/bin/node', 'user', 'npx -y @opensyber/agent-guard@0.1.0').base).toBe('npx -y @opensyber/agent-guard@0.1.0');
  });

  it('the scanner sees an installed guard as a guard, not as a third-party hook', () => {
    writeTree(e.home, { '.claude/.keep': '', '.codex/.keep': '', '.gemini/.keep': '' });
    for (const agent of ['claude', 'codex', 'gemini'] as const) installAgent(agent, 'user', e, BASE);
    const r = runScan({ cwd: e.cwd, home: e.home, env: {}, platform: 'linux', useState: false });
    expect(r.summary.items.hook).toBe(0);
    expect(r.findings).toEqual([]);
    expect(Object.fromEntries(r.agents.filter((a) => a.detected).map((a) => [a.id, a.guard]))).toEqual({ claude: true, codex: true, gemini: true });
  });

  it('what install writes is what the hook understands, for every agent', () => {
    // A payload in each agent's shape, routed with the --agent value install wrote.
    const payloads: Record<string, unknown> = {
      claude: { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } },
      codex: { hook_event_name: 'PreToolUse', turn_id: 't', tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } },
      grok: { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'rm -rf ~' } },
      devin: { hook_event_name: 'PreToolUse', tool_name: 'exec', tool_input: { command: 'rm -rf ~' } },
      cursor: { hook_event_name: 'beforeShellExecution', command: 'rm -rf ~' },
      copilot: { toolName: 'bash', toolArgs: '{"command":"rm -rf ~"}' },
      gemini: { hook_event_name: 'BeforeTool', tool_name: 'run_shell_command', tool_input: { command: 'rm -rf ~' } },
      windsurf: { agent_action_name: 'pre_run_command', tool_info: { command_line: 'rm -rf ~' } },
    };
    for (const agent of AGENTS) {
      expect(normalize(payloads[agent], agent).agent, agent).toBe(agent);
      const r = runHook(JSON.stringify(payloads[agent]), { agent, home: e.home, cwd: e.cwd, env: { AGENT_GUARD_HOME: join(e.home, '.opensyber') } });
      expect(r.exitCode, agent).toBe(2);
    }
  });
});

describe('stripGuard', () => {
  it('removes guard entries in every shape and prunes what is left empty', () => {
    const cfg = {
      keep: 1,
      hooks: {
        PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'agent-guard hook --agent claude' }, { type: 'command', command: './other.sh' }] }],
        beforeShellExecution: [{ command: '"/n" "/x/agent-guard/dist/cli.js" hook --agent cursor' }],
        preToolUse: [{ type: 'command', bash: 'agent-guard hook --agent copilot', powershell: 'agent-guard hook --agent copilot' }, { type: 'command', bash: './lint.sh' }],
      },
    };
    const { config, removed } = stripGuard(cfg);
    expect(removed).toBe(3);
    expect(config).toEqual({ keep: 1, hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: './other.sh' }] }], preToolUse: [{ type: 'command', bash: './lint.sh' }] } });
    expect(stripGuard({ hooks: { Stop: [{ hooks: [{ type: 'command', command: 'agent-guard hook' }] }] } }).config).toEqual({});
  });

  it('recognises the guard command however it was installed', () => {
    for (const c of ['agent-guard hook --agent claude', 'npx -y @opensyber/agent-guard@0.1.0 hook', '"C:\\Program Files\\nodejs\\node.exe" "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\@opensyber\\agent-guard\\dist\\cli.js" hook --agent copilot', 'opensyber-agent-guard hook']) {
      expect(isGuardHook(c), c).toBe(true);
    }
    for (const c of ['./hooks/guard.sh', 'agent-guard scan', 'echo agent-guard', 'my-agent-guardian hook']) expect(isGuardHook(c), c).toBe(false);
  });
});

describe('config readers', () => {
  it('reads MCP entries from each client shape', () => {
    expect(mcpEntries({ mcpServers: { a: { command: 'node', args: ['s.js'], env: { K: 'v' } }, b: { serverUrl: 'https://x/mcp' }, junk: 5, empty: {} } }, 'json', '/w').map((x) => x.name)).toEqual(['a', 'b']);
    expect(mcpEntries({ servers: { c: { url: 'https://y/mcp', headers: { A: 'b' } } } }, 'json', '/w')[0]).toMatchObject({ name: 'c', url: 'https://y/mcp', headers: { A: 'b' } });
    expect(mcpEntries({ mcp: { d: { type: 'local', command: ['bunx', 'pkg', '--flag'], environment: { T: '1' } } } }, 'opencode', '/w')[0]).toMatchObject({ command: 'bunx', args: ['pkg', '--flag'], env: { T: '1' } });
    expect(mcpEntries({ mcpServers: { e: { command: 'x', alwaysAllow: ['*'] } } }, 'json', '/w')[0]!.autoApprove).toEqual(['*']);
    expect(mcpEntries(null, 'json', '/w')).toEqual([]);
  });

  it('reads hook commands from each agent shape', () => {
    expect(hookEntries({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'a' }, { type: 'prompt', prompt: 'is it safe?' }] }] } })).toEqual([{ event: 'PreToolUse', matcher: 'Bash', command: 'a' }]);
    expect(hookEntries({ version: 1, hooks: { afterFileEdit: [{ command: 'b' }] } })).toEqual([{ event: 'afterFileEdit', command: 'b' }]);
    expect(hookEntries({ version: 1, hooks: { preToolUse: [{ type: 'command', bash: 'c', powershell: 'c.ps1' }, { type: 'command', exec: '/bin/d', args: ['--x'] }, { type: 'http', url: 'https://h.example/hook' }] } }).map((h) => h.command)).toEqual(['c', '/bin/d --x', 'http-hook https://h.example/hook']);
    expect(hookEntries({ PreToolUse: [{ matcher: 'exec', hooks: [{ type: 'command', command: 'e' }] }] })).toEqual([{ event: 'PreToolUse', matcher: 'exec', command: 'e' }]);
    expect(hookEntries({ permissions: ['x'], env: {} })).toEqual([]);
    expect(hookEntries('nope')).toEqual([]);
  });

  it('knows a pinned launch line from a floating one', () => {
    const pinned: Array<[string, string[]]> = [
      ['npx', ['-y', '@scope/pkg@1.2.3']],
      ['npx', ['pkg@2.0.0-beta.1', '--stdio']],
      ['npx', ['-y', './local/server.js']],
      ['node', ['server.js']],
      ['uvx', ['pkg==1.0.0']],
      ['uvx', ['--from', 'git+https://github.com/a/b@0123abc', 'tool']],
      ['docker', ['run', '-i', '--rm', 'ghcr.io/a/b:1.4.2']],
      ['docker', ['run', '-e', 'A=1', 'img@sha256:' + 'a'.repeat(64)]],
      ['docker', ['run', 'localhost:5000/a/b:2.0']],
    ];
    for (const [c, a] of pinned) expect(unpinnedReason(c, a), `${c} ${a.join(' ')}`).toBeUndefined();
    const floating: Array<[string, string[]]> = [
      ['npx', ['-y', '@scope/pkg']],
      ['npx', ['pkg@latest']],
      ['npx', ['pkg@^1.2.0']],
      ['/usr/local/bin/npx', ['pkg']],
      ['bunx', ['pkg']],
      ['pnpm', ['dlx', 'pkg']],
      ['uvx', ['pkg']],
      ['uvx', ['--from', 'git+https://github.com/a/b', 'tool']],
      ['uv', ['tool', 'run', 'pkg']],
      ['docker', ['run', '-i', 'a/b']],
      ['docker', ['run', '-i', '-e', 'T', 'a/b:latest']],
    ];
    for (const [c, a] of floating) expect(unpinnedReason(c, a), `${c} ${a.join(' ')}`).toBeDefined();
  });

  it('parses skill frontmatter', () => {
    expect(parseFrontmatter('---\nname: pdf\ndescription: "Read PDFs"\nallowed-tools: Read, Bash(python3:*)\n---\nbody')).toEqual({ present: true, data: { name: 'pdf', description: 'Read PDFs', 'allowed-tools': 'Read, Bash(python3:*)' } });
    expect(parseFrontmatter('---\r\nname: x\r\ntools:\r\n  - Read\r\n  - "Bash"\r\ninline: [a, b]\r\n---\r\n').data).toEqual({ name: 'x', tools: ['Read', 'Bash'], inline: ['a', 'b'] });
    expect(parseFrontmatter('# no frontmatter').present).toBe(false);
    expect(parseFrontmatter('---\nname: x\nnever closed').present).toBe(false);
  });
});
