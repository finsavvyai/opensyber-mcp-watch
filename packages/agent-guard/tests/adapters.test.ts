import { describe, it, expect } from 'vitest';
import { detectAgent, normalize, render, toolActions } from '../src/guard/adapters.js';

describe('normalize: each agent, its own payload', () => {
  it('Claude Code PreToolUse', () => {
    const e = normalize({ session_id: 's1', cwd: '/w', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'npm test', description: 'run' }, tool_use_id: 't' });
    expect(e).toMatchObject({ agent: 'claude', event: 'PreToolUse', preTool: true, tool: 'Bash', cwd: '/w', session: 's1' });
    expect(e.actions).toEqual([{ kind: 'shell', command: 'npm test' }]);
  });

  it('Claude Code file and web tools', () => {
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'Write', tool_input: { file_path: '/w/a.ts', content: 'x' } }).actions).toEqual([{ kind: 'file-write', path: '/w/a.ts', content: 'x' }]);
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'Edit', tool_input: { file_path: 'a.ts', old_string: 'a', new_string: 'b' } }).actions).toEqual([{ kind: 'file-write', path: 'a.ts', content: 'b' }]);
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'MultiEdit', tool_input: { file_path: 'a.ts', edits: [{ old_string: 'a', new_string: 'b' }, { old_string: 'c', new_string: 'd' }] } }).actions).toEqual([{ kind: 'file-write', path: 'a.ts', content: 'b\nd' }]);
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '/w/.env' } }).actions).toEqual([{ kind: 'file-read', path: '/w/.env' }]);
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'WebFetch', tool_input: { url: 'https://x.io', prompt: 'p' } }).actions).toEqual([{ kind: 'web', url: 'https://x.io' }]);
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'TodoWrite', tool_input: {} }).actions).toEqual([{ kind: 'other', tool: 'TodoWrite' }]);
  });

  it('MCP tool names split into server and tool', () => {
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'mcp__github__create_issue', tool_input: { title: 't' } }).actions).toEqual([{ kind: 'mcp', server: 'github', tool: 'create_issue', args: { title: 't' } }]);
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'mcp__my_server__do__thing', tool_input: {} }).actions[0]).toMatchObject({ server: 'my_server', tool: 'do__thing' });
  });

  it('non pre-tool events pass', () => {
    const e = normalize({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_input: { command: 'rm -rf /' } });
    expect(e.preTool).toBe(false);
  });

  it('Codex: Bash as a string or an argv array, and apply_patch', () => {
    const e = normalize({ hook_event_name: 'PreToolUse', turn_id: 't1', tool_name: 'Bash', tool_input: { command: ['bash', '-lc', 'git status && rm -rf ~'] } });
    expect(e.agent).toBe('codex');
    expect(e.actions).toEqual([{ kind: 'shell', command: `bash -lc 'git status && rm -rf ~'` }]);
    const patch = ['*** Begin Patch', '*** Update File: src/a.ts', '@@', '-old', '+new line', '*** Add File: .git/hooks/pre-commit', '+#!/bin/sh', '*** End Patch'].join('\n');
    const p = normalize({ hook_event_name: 'PreToolUse', turn_id: 't1', tool_name: 'apply_patch', tool_input: { command: patch } });
    expect(p.actions).toEqual([
      { kind: 'file-write', path: 'src/a.ts', content: 'new line\n#!/bin/sh' },
      { kind: 'file-write', path: '.git/hooks/pre-commit' },
    ]);
  });

  it('Copilot: camelCase payload with JSON-string arguments', () => {
    const e = normalize({ sessionId: 's', timestamp: 1, cwd: '/w', toolName: 'bash', toolArgs: JSON.stringify({ command: 'ls' }) });
    expect(e).toMatchObject({ agent: 'copilot', preTool: true, tool: 'bash', cwd: '/w', session: 's' });
    expect(e.actions).toEqual([{ kind: 'shell', command: 'ls' }]);
    expect(normalize({ toolName: 'view', toolArgs: { path: '/w/.env' } }).actions).toEqual([{ kind: 'file-read', path: '/w/.env' }]);
    expect(normalize({ toolName: 'create', toolArgs: { path: 'a.txt', file_text: 'hi' } }).actions).toEqual([{ kind: 'file-write', path: 'a.txt', content: 'hi' }]);
    expect(normalize({ toolName: 'str_replace_editor', toolArgs: { command: 'view', path: 'a.txt' } }).actions).toEqual([{ kind: 'file-read', path: 'a.txt' }]);
  });

  it('Copilot: VS Code compatible PascalCase payload', () => {
    const e = normalize({ hook_event_name: 'PreToolUse', session_id: 's', cwd: '/w', tool_name: 'Bash', tool_input: '{"command":"ls"}' }, 'copilot');
    expect(e.agent).toBe('copilot');
    expect(e.actions).toEqual([{ kind: 'shell', command: 'ls' }]);
  });

  it('Cursor: dedicated events', () => {
    const sh = normalize({ conversation_id: 'c', generation_id: 'g', hook_event_name: 'beforeShellExecution', command: 'git status', cwd: '', workspace_roots: ['/Users/me/project'] });
    expect(sh).toMatchObject({ agent: 'cursor', event: 'beforeShellExecution', preTool: true, cwd: '/Users/me/project', session: 'c' });
    expect(sh.actions).toEqual([{ kind: 'shell', command: 'git status' }]);
    expect(normalize({ hook_event_name: 'beforeReadFile', file_path: '/w/.env', content: 'SECRET=1' }).actions).toEqual([{ kind: 'file-read', path: '/w/.env' }]);
    const mcp = normalize({ hook_event_name: 'beforeMCPExecution', tool_name: 'query', tool_input: '{"sql":"select 1"}', command: 'npx db-mcp' });
    expect(mcp.actions).toEqual([{ kind: 'mcp', server: 'npx db-mcp', tool: 'query', args: { sql: 'select 1' } }]);
  });

  it('Cursor: preToolUse only judges what the dedicated events do not cover', () => {
    expect(normalize({ hook_event_name: 'preToolUse', tool_name: 'Shell', tool_input: { command: 'ls' } }).actions).toEqual([]);
    expect(normalize({ hook_event_name: 'preToolUse', tool_name: 'Write', tool_input: { file_path: 'a.ts', content: 'x' } }).actions).toEqual([{ kind: 'file-write', path: 'a.ts', content: 'x' }]);
  });

  it('Gemini CLI BeforeTool', () => {
    const e = normalize({ session_id: 's', cwd: '/w', hook_event_name: 'BeforeTool', tool_name: 'run_shell_command', tool_input: { command: 'ls' } });
    expect(e).toMatchObject({ agent: 'gemini', event: 'BeforeTool', preTool: true });
    expect(e.actions).toEqual([{ kind: 'shell', command: 'ls' }]);
    expect(normalize({ hook_event_name: 'BeforeTool', tool_name: 'write_file', tool_input: { file_path: 'a', content: 'b' } }).actions).toEqual([{ kind: 'file-write', path: 'a', content: 'b' }]);
    expect(normalize({ hook_event_name: 'BeforeTool', tool_name: 'read_file', tool_input: { absolute_path: '/w/.env' } }).actions).toEqual([{ kind: 'file-read', path: '/w/.env' }]);
    expect(normalize({ hook_event_name: 'BeforeTool', tool_name: 'read_many_files', tool_input: { paths: ['a', 'b'] } }).actions).toHaveLength(2);
    expect(normalize({ hook_event_name: 'BeforeTool', tool_name: 'web_fetch', tool_input: { prompt: 'summarise https://x.io/page please' } }).actions).toEqual([{ kind: 'web', url: 'https://x.io/page' }]);
    expect(normalize({ hook_event_name: 'BeforeTool', tool_name: 'mcp_github_create_issue', tool_input: {}, mcp_context: { server_name: 'github', tool_name: 'create_issue' } }).actions).toEqual([{ kind: 'mcp', server: 'github', tool: 'create_issue', args: {} }]);
  });

  it('Windsurf Cascade events', () => {
    const run = normalize({ agent_action_name: 'pre_run_command', trajectory_id: 't', execution_id: 'e', tool_info: { command_line: 'npm i', cwd: '/w' } });
    expect(run).toMatchObject({ agent: 'windsurf', event: 'pre_run_command', preTool: true, cwd: '/w', session: 't' });
    expect(run.actions).toEqual([{ kind: 'shell', command: 'npm i' }]);
    expect(normalize({ agent_action_name: 'pre_read_code', tool_info: { file_path: '/w/.env' } }).actions).toEqual([{ kind: 'file-read', path: '/w/.env' }]);
    expect(normalize({ agent_action_name: 'pre_write_code', tool_info: { file_path: '/w/a.ts', edits: [{ old_string: 'a', new_string: 'b' }] } }).actions).toEqual([{ kind: 'file-write', path: '/w/a.ts', content: 'b' }]);
    expect(normalize({ agent_action_name: 'pre_mcp_tool_use', tool_info: { mcp_server_name: 'gh', mcp_tool_name: 'x', mcp_tool_arguments: { a: 1 } } }).actions).toEqual([{ kind: 'mcp', server: 'gh', tool: 'x', args: { a: 1 } }]);
    expect(normalize({ agent_action_name: 'post_run_command', tool_info: { command_line: 'x' } }).preTool).toBe(false);
  });

  it('Devin: exec and its other tool names', () => {
    const e = normalize({ hook_event_name: 'PreToolUse', tool_name: 'exec', tool_input: { command: 'rm -rf /', shell_id: 'main' }, session_id: 's', prompt_id: 'p' });
    expect(e.agent).toBe('devin');
    expect(e.actions).toEqual([{ kind: 'shell', command: 'rm -rf /' }]);
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'mcp_call_tool', tool_input: { server_name: 'gh', tool_name: 'x', arguments: { a: 1 } } }, 'devin').actions).toEqual([{ kind: 'mcp', server: 'gh', tool: 'x', args: { a: 1 } }]);
  });

  it('survives junk', () => {
    for (const junk of [null, 1, 'x', [], {}, { hook_event_name: 5 }, { tool_name: 'Bash' }, { tool_name: 'Bash', tool_input: 'not json' }, { toolName: 'bash', toolArgs: null }]) {
      expect(() => normalize(junk)).not.toThrow();
    }
    expect(normalize({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: {} }).actions).toEqual([{ kind: 'other', tool: 'Bash' }]);
  });
});

describe('detectAgent', () => {
  it('uses the payload shape first and the hint for the shared Claude shape', () => {
    expect(detectAgent({ agent_action_name: 'pre_run_command' }, 'claude')).toBe('windsurf');
    expect(detectAgent({ toolName: 'bash' }, 'claude')).toBe('copilot');
    expect(detectAgent({ hook_event_name: 'beforeShellExecution' }, 'claude')).toBe('cursor');
    expect(detectAgent({ hook_event_name: 'BeforeTool' })).toBe('gemini');
    expect(detectAgent({ hook_event_name: 'PreToolUse', tool_name: 'Bash' }, 'grok')).toBe('grok');
    expect(detectAgent({ hook_event_name: 'PreToolUse', tool_name: 'exec' })).toBe('devin');
    expect(detectAgent({ hook_event_name: 'PreToolUse', tool_name: 'Bash', turn_id: 't' })).toBe('codex');
    expect(detectAgent({ hook_event_name: 'PreToolUse', tool_name: 'Bash' })).toBe('claude');
  });
});

describe('toolActions', () => {
  it('quotes argv arrays so the shell reader sees one script', () => {
    expect(toolActions('shell', { command: ['bash', '-lc', "echo 'hi' && ls"] })).toEqual([{ kind: 'shell', command: `bash -lc 'echo '\\''hi'\\'' && ls'` }]);
  });
});

describe('render', () => {
  const reason = 'agent-guard blocked this action. x';

  it('allow is silent and exits 0: the guard never grants permission', () => {
    for (const a of ['claude', 'codex', 'cursor', 'copilot', 'gemini', 'windsurf', 'devin', 'grok'] as const) {
      expect(render(a, 'PreToolUse', 'allow', '')).toEqual({ stdout: '', stderr: '', exitCode: 0 });
    }
  });

  it('deny exits 2 with the reason on stderr for every agent', () => {
    for (const a of ['claude', 'codex', 'cursor', 'copilot', 'gemini', 'windsurf', 'devin', 'grok'] as const) {
      const r = render(a, 'PreToolUse', 'deny', reason);
      expect(r.exitCode, a).toBe(2);
      expect(r.stderr, a).toContain(reason);
    }
  });

  it('deny body speaks each agent`s dialect', () => {
    const body = (a: Parameters<typeof render>[0]) => JSON.parse(render(a, 'PreToolUse', 'deny', reason).stdout || 'null');
    expect(body('claude')).toEqual({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } });
    expect(body('codex').hookSpecificOutput.permissionDecision).toBe('deny');
    expect(body('copilot')).toEqual({ permissionDecision: 'deny', permissionDecisionReason: reason });
    expect(body('cursor')).toMatchObject({ permission: 'deny', user_message: reason, agent_message: reason });
    expect(body('gemini')).toMatchObject({ decision: 'deny', reason });
    expect(body('devin')).toEqual({ decision: 'block', reason });
    expect(body('windsurf')).toBeNull();
  });

  it('ask exits 0 with an ask decision', () => {
    const claude = render('claude', 'PreToolUse', 'ask', 'why');
    expect(claude.exitCode).toBe(0);
    expect(JSON.parse(claude.stdout).hookSpecificOutput).toMatchObject({ permissionDecision: 'ask', permissionDecisionReason: 'why' });
    expect(JSON.parse(render('copilot', 'preToolUse', 'ask', 'why').stdout)).toEqual({ permissionDecision: 'ask', permissionDecisionReason: 'why' });
  });
});
