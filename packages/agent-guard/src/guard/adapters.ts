// One guard, many agents. Each coding agent hands its pre-tool hook a different
// JSON payload and expects a different answer. This module turns any of them
// into the same `Action` list and renders the verdict back in the agent's own
// dialect.
//
// Payload shapes follow each vendor's hook reference as of December 2026:
//   Claude Code  PreToolUse           tool_name / tool_input
//   Codex        PreToolUse           tool_name / tool_input (+ turn_id)
//   Copilot      preToolUse           toolName / toolArgs   (PascalCase events use the Claude shape)
//   Cursor       beforeShellExecution command, beforeMCPExecution, beforeReadFile, preToolUse
//   Gemini CLI   BeforeTool           tool_name / tool_input
//   Windsurf     pre_run_command …    agent_action_name / tool_info
//   Devin        PreToolUse           tool_name ("exec", "edit", …) / tool_input
//   Grok Build   PreToolUse           Claude-compatible
import type { Action, Decision, Verdict } from './types.js';

export type AgentId = 'claude' | 'codex' | 'cursor' | 'copilot' | 'gemini' | 'windsurf' | 'devin' | 'grok';
export const AGENTS: readonly AgentId[] = ['claude', 'codex', 'cursor', 'copilot', 'gemini', 'windsurf', 'devin', 'grok'];

export const AGENT_LABEL: Record<AgentId, string> = {
  claude: 'Claude Code',
  codex: 'Codex',
  cursor: 'Cursor',
  copilot: 'GitHub Copilot',
  gemini: 'Gemini CLI',
  windsurf: 'Windsurf (Cascade hooks)',
  devin: 'Devin (Desktop and CLI)',
  grok: 'Grok Build',
};

/** Agents whose hook protocol can hand a decision to the human. The rest get the policy's `askFallback`. */
export const CAN_ASK: Record<AgentId, boolean> = { claude: true, copilot: true, codex: false, cursor: false, gemini: false, windsurf: false, devin: false, grok: false };

export function isAgentId(v: string): v is AgentId {
  return (AGENTS as readonly string[]).includes(v);
}

export interface HookEvent {
  agent: AgentId;
  event: string;
  tool: string;
  actions: Action[];
  /** False for events that are not a pre-execution tool check; those always pass. */
  preTool: boolean;
  cwd?: string;
  session?: string;
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {});
const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 ? v : undefined);
const firstStr = (o: Obj, keys: string[]): string | undefined => {
  for (const k of keys) {
    const v = str(o[k]);
    if (v !== undefined) return v;
  }
  return undefined;
};

/** Tool arguments arrive as an object or as a JSON string, depending on the agent. */
function args(v: unknown): Obj {
  if (typeof v !== 'string') return obj(v);
  try {
    return obj(JSON.parse(v));
  } catch {
    return {};
  }
}

const quote = (word: string): string => (/^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, `'\\''`)}'`);

const SHELL_TOOLS = new Set(['bash', 'shell', 'exec', 'powershell', 'run_shell_command', 'run_terminal_cmd', 'run_terminal_command', 'local_shell', 'terminal', 'run_command', 'execute_command', 'bashtool']);
const WRITE_TOOLS = new Set(['write', 'edit', 'multiedit', 'notebookedit', 'notebook_edit', 'create', 'str_replace_editor', 'str_replace_based_edit_tool', 'write_file', 'replace', 'edit_file', 'insert', 'create_file', 'search_replace', 'delete_file', 'write_to_file', 'replace_in_file', 'apply_patch']);
const READ_TOOLS = new Set(['read', 'view', 'read_file', 'notebookread', 'notebook_read', 'cat', 'grep', 'search_file_content', 'read_many_files']);
const WEB_TOOLS = new Set(['webfetch', 'web_fetch', 'fetch', 'fetch_url', 'read_url', 'browser_navigate']);
const MCP_CALL_TOOLS = new Set(['mcp_call_tool', 'call_mcp_tool', 'use_mcp_tool']);
const PATH_KEYS = ['file_path', 'path', 'filePath', 'notebook_path', 'absolute_path', 'target_file', 'filename', 'TargetFile'];

function patchActions(patch: string): Action[] {
  const files = [...patch.matchAll(/^\*\*\* (?:Add|Update|Delete) File: (.+)$/gm), ...patch.matchAll(/^\*\*\* Move to: (.+)$/gm)].map((m) => m[1]!.trim());
  const added = patch
    .split('\n')
    .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
    .map((l) => l.slice(1))
    .join('\n');
  return [...new Set(files)].map((path, i) => ({ kind: 'file-write' as const, path, ...(i === 0 && added ? { content: added } : {}) }));
}

function writtenText(input: Obj): string | undefined {
  const parts: string[] = [];
  for (const k of ['content', 'new_string', 'new_str', 'file_text', 'insert_text', 'new_source', 'text', 'CodeContent']) {
    const v = str(input[k]);
    if (v) parts.push(v);
  }
  if (Array.isArray(input.edits)) {
    for (const e of input.edits) {
      const v = firstStr(obj(e), ['new_string', 'newText', 'new_str']);
      if (v) parts.push(v);
    }
  }
  return parts.length > 0 ? parts.join('\n') : undefined;
}

/** Map a tool name and its arguments to actions. Unknown tools become a single `other`. */
export function toolActions(tool: string, input: Obj, mcpServer?: string): Action[] {
  const n = tool.toLowerCase();
  if (n.startsWith('mcp__')) {
    const rest = tool.slice(5);
    const cut = rest.indexOf('__');
    return [{ kind: 'mcp', server: cut === -1 ? rest : rest.slice(0, cut), tool: cut === -1 ? '' : rest.slice(cut + 2), args: input }];
  }
  if (MCP_CALL_TOOLS.has(n)) {
    return [{ kind: 'mcp', server: firstStr(input, ['server_name', 'server', 'serverName']) ?? 'unknown', tool: firstStr(input, ['tool_name', 'tool', 'toolName']) ?? 'unknown', args: input.arguments ?? input.args ?? input }];
  }
  if (mcpServer !== undefined) return [{ kind: 'mcp', server: mcpServer, tool, args: input }];

  if (n === 'apply_patch') {
    const raw = input.command ?? input.patch ?? input.input;
    const patch = Array.isArray(raw) ? raw.map(String).join('\n') : str(raw);
    const fromPatch = patch ? patchActions(patch) : [];
    if (fromPatch.length > 0) return fromPatch;
  }
  if (SHELL_TOOLS.has(n) || /^(?:run_)?(?:shell|terminal|bash)/.test(n)) {
    const raw = input.command ?? input.cmd ?? input.script ?? input.command_line ?? input.CommandLine;
    const command = Array.isArray(raw) ? raw.map((w) => quote(String(w))).join(' ') : str(raw);
    return command ? [{ kind: 'shell', command }] : [{ kind: 'other', tool }];
  }
  if (n === 'read_many_files') {
    const list = [input.paths, input.include].flatMap((v) => (Array.isArray(v) ? v : [])).filter((v): v is string => typeof v === 'string');
    return list.length > 0 ? list.map((path) => ({ kind: 'file-read' as const, path })) : [{ kind: 'other', tool }];
  }
  const path = firstStr(input, PATH_KEYS);
  const viewing = n.startsWith('str_replace') && input.command === 'view';
  if (path && (READ_TOOLS.has(n) || viewing)) return [{ kind: 'file-read', path }];
  if (path && WRITE_TOOLS.has(n)) {
    const content = writtenText(input);
    return [{ kind: 'file-write', path, ...(content !== undefined ? { content } : {}) }];
  }
  if (WEB_TOOLS.has(n)) {
    const url = str(input.url) ?? /\bhttps?:\/\/[^\s"'<>)]+/i.exec(str(input.prompt) ?? '')?.[0];
    return url ? [{ kind: 'web', url }] : [{ kind: 'other', tool }];
  }
  return [{ kind: 'other', tool }];
}

const PRE_TOOL_EVENTS = new Set(['PreToolUse', 'preToolUse', 'BeforeTool', 'beforeShellExecution', 'beforeMCPExecution', 'beforeReadFile', 'pre_run_command', 'pre_read_code', 'pre_write_code', 'pre_mcp_tool_use']);
const DEVIN_TOOLS = new Set(['exec', 'get_output', 'write_to_process', 'kill_shell', 'webfetch', 'todo_write', 'run_subagent', 'mcp_call_tool']);

/** Which agent sent this payload. An explicit hint wins when the shape is shared by several agents. */
export function detectAgent(payload: Obj, hint?: AgentId): AgentId {
  if (typeof payload.agent_action_name === 'string') return 'windsurf';
  if (typeof payload.toolName === 'string') return 'copilot';
  const event = str(payload.hook_event_name) ?? '';
  if (event === 'BeforeTool' || event === 'AfterTool') return 'gemini';
  if (/^(?:before|after)[A-Z]/.test(event) || event === 'preToolUse' || event === 'postToolUse') return 'cursor';
  if (hint) return hint;
  if (DEVIN_TOOLS.has(str(payload.tool_name) ?? '')) return 'devin';
  if (typeof payload.turn_id === 'string') return 'codex';
  return 'claude';
}

/** Turn any supported hook payload into a normalised event. */
export function normalize(payload: unknown, hint?: AgentId): HookEvent {
  const p = obj(payload);
  const agent = detectAgent(p, hint);
  const cwd = str(p.cwd) ?? (Array.isArray(p.workspace_roots) ? str(p.workspace_roots[0]) : undefined);
  const session = firstStr(p, ['session_id', 'sessionId', 'conversation_id', 'trajectory_id']);
  const base = { agent, ...(cwd ? { cwd } : {}), ...(session ? { session } : {}) };

  if (typeof p.agent_action_name === 'string') {
    const event = p.agent_action_name;
    const info = obj(p.tool_info);
    const wcwd = str(info.cwd);
    const out = { ...base, ...(wcwd ? { cwd: wcwd } : {}), event, preTool: PRE_TOOL_EVENTS.has(event) };
    if (event === 'pre_run_command') {
      const command = str(info.command_line);
      return { ...out, tool: 'run_command', actions: command ? [{ kind: 'shell', command }] : [] };
    }
    const path = str(info.file_path);
    if (event === 'pre_read_code') return { ...out, tool: 'read_code', actions: path ? [{ kind: 'file-read', path }] : [] };
    if (event === 'pre_write_code') {
      const content = writtenText(info);
      return { ...out, tool: 'write_code', actions: path ? [{ kind: 'file-write', path, ...(content !== undefined ? { content } : {}) }] : [] };
    }
    if (event === 'pre_mcp_tool_use') {
      return { ...out, tool: 'mcp', actions: [{ kind: 'mcp', server: str(info.mcp_server_name) ?? 'unknown', tool: str(info.mcp_tool_name) ?? 'unknown', args: info.mcp_tool_arguments }] };
    }
    return { ...out, tool: event, actions: [] };
  }

  if (typeof p.toolName === 'string') {
    return { ...base, event: 'preToolUse', preTool: true, tool: p.toolName, actions: toolActions(p.toolName, args(p.toolArgs)) };
  }

  const event = str(p.hook_event_name) ?? 'PreToolUse';
  const preTool = PRE_TOOL_EVENTS.has(event);
  if (event === 'beforeShellExecution') {
    const command = str(p.command);
    return { ...base, event, preTool, tool: 'shell', actions: command ? [{ kind: 'shell', command }] : [] };
  }
  if (event === 'beforeReadFile') {
    const path = str(p.file_path);
    return { ...base, event, preTool, tool: 'read_file', actions: path ? [{ kind: 'file-read', path }] : [] };
  }
  if (event === 'beforeMCPExecution') {
    const tool = str(p.tool_name) ?? 'unknown';
    const server = firstStr(p, ['server_name', 'server', 'url', 'command']) ?? 'unknown';
    return { ...base, event, preTool, tool, actions: [{ kind: 'mcp', server, tool, args: args(p.tool_input) }] };
  }

  const tool = str(p.tool_name) ?? '';
  const input = args(p.tool_input);
  if (agent === 'gemini' && /^mcp_/.test(tool) && !tool.startsWith('mcp__')) {
    const server = str(obj(p.mcp_context).server_name) ?? tool.split('_')[1] ?? 'unknown';
    const name = str(obj(p.mcp_context).tool_name) ?? tool.slice(`mcp_${server}_`.length);
    return { ...base, event, preTool, tool, actions: [{ kind: 'mcp', server, tool: name, args: input }] };
  }
  let actions = tool ? toolActions(tool, input) : [];
  // Cursor reports shell, MCP and file reads through dedicated events as well; judge them once.
  if (agent === 'cursor' && event === 'preToolUse') actions = actions.filter((a) => a.kind !== 'shell' && a.kind !== 'mcp' && a.kind !== 'file-read');
  return { ...base, event, preTool, tool, actions };
}

/** One-paragraph explanation the agent (and the human) will read. */
export function reasonText(verdict: Verdict, outcome: Decision, downgraded: boolean): string {
  const why = verdict.findings
    .filter((x) => x.decision !== 'allow')
    .slice(0, 3)
    .map((x) => `${x.title} [${x.rule}]: ${x.detail}`)
    .join(' | ');
  if (outcome === 'ask') return `agent-guard needs a human to approve this action. ${why}.`;
  const head = downgraded ? 'agent-guard blocked this action: it needs human approval and this agent cannot ask for it. Run it yourself if you intend it.' : 'agent-guard blocked this action.';
  return `${head} ${why}. Do not retry with an equivalent command; tell the user what you wanted to do.`;
}

export interface Rendered {
  stdout: string;
  stderr: string;
  exitCode: number;
}

function denyBody(agent: AgentId, event: string, reason: string): Obj | undefined {
  switch (agent) {
    case 'claude':
    case 'codex':
    case 'grok':
      return { hookSpecificOutput: { hookEventName: event === 'PreToolUse' ? event : 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } };
    case 'devin':
      return { decision: 'block', reason };
    case 'copilot':
      return { permissionDecision: 'deny', permissionDecisionReason: reason };
    case 'cursor':
      return { permission: 'deny', user_message: reason, agent_message: reason, userMessage: reason, agentMessage: reason };
    case 'gemini':
      return { decision: 'deny', reason, systemMessage: reason };
    case 'windsurf':
      return undefined; // Cascade reads only the exit code and stderr
  }
}

/**
 * Render the final decision for an agent.
 *
 *  - allow: say nothing. The guard never grants permission; it only withholds
 *    it, so the agent's own approval flow still applies.
 *  - ask:   only for agents that can put the question to a human.
 *  - deny:  the agent's JSON on stdout, the reason on stderr, exit code 2.
 *    Exit code 2 is the one signal every supported agent treats as "blocked",
 *    including agents that load another agent's hook file.
 */
export function render(agent: AgentId, event: string, outcome: Decision, reason: string): Rendered {
  if (outcome === 'allow') return { stdout: '', stderr: '', exitCode: 0 };
  if (outcome === 'ask') {
    const body = agent === 'copilot' ? { permissionDecision: 'ask', permissionDecisionReason: reason } : { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: reason } };
    return { stdout: JSON.stringify(body) + '\n', stderr: '', exitCode: 0 };
  }
  const body = denyBody(agent, event, reason);
  return { stdout: body ? JSON.stringify(body) + '\n' : '', stderr: reason + '\n', exitCode: 2 };
}
