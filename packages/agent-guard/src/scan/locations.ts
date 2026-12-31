// Where each agent keeps the things it loads. Paths are taken from each
// vendor's documentation; agents that read each other's folders (Cursor, Grok
// Build and Devin all read `.claude/`) are covered by scanning the owner once.
import { join } from 'node:path';
import { isDir, isFile } from '../util/fsx.js';

export type AgentKey = 'claude' | 'claude-desktop' | 'codex' | 'cursor' | 'grok' | 'copilot' | 'gemini' | 'windsurf' | 'devin' | 'opencode' | 'shared';

export const AGENT_NAMES: Record<AgentKey, string> = {
  claude: 'Claude Code',
  'claude-desktop': 'Claude Desktop',
  codex: 'Codex',
  cursor: 'Cursor',
  grok: 'Grok Build',
  copilot: 'Copilot / VS Code',
  gemini: 'Gemini CLI',
  windsurf: 'Windsurf / Devin Desktop',
  devin: 'Devin',
  opencode: 'OpenCode',
  shared: 'Shared (.agents)',
};

export interface ScanEnv {
  home: string;
  cwd: string;
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  /** False to scan only the project (for CI on a repository). */
  includeHome: boolean;
}

export interface Loc {
  agent: AgentKey;
  scope: 'user' | 'project';
  path: string;
}
export type ConfigFormat = 'json' | 'claude-json' | 'codex-toml' | 'opencode' | 'devin-config';
export interface ConfigLoc extends Loc {
  format: ConfigFormat;
}
export interface DirLoc extends Loc {
  /** File extensions to pick up from the directory. */
  ext: string[];
}

export interface Locations {
  /** Directories that contain `<name>/SKILL.md`. */
  skillDirs: Loc[];
  /** Roots searched recursively for plugin-bundled skills, hooks and MCP configs. */
  pluginRoots: Loc[];
  mcp: ConfigLoc[];
  hooks: ConfigLoc[];
  /** Directories of hook files (`*.json`). */
  hookDirs: Loc[];
  settings: ConfigLoc[];
  instructionFiles: Loc[];
  instructionDirs: DirLoc[];
  /** Agents with a config folder on this machine or in this project. */
  detected: Set<AgentKey>;
}

export function locations(e: ScanEnv): Locations {
  const out: Locations = { skillDirs: [], pluginRoots: [], mcp: [], hooks: [], hookDirs: [], settings: [], instructionFiles: [], instructionDirs: [], detected: new Set() };
  const h = (...p: string[]): string => join(e.home, ...p);
  const c = (...p: string[]): string => join(e.cwd, ...p);
  const mark = (agent: AgentKey, ...paths: string[]): void => {
    if (paths.some((p) => isDir(p) || isFile(p))) out.detected.add(agent);
  };

  if (e.includeHome) {
    const u = 'user' as const;
    const claude = e.env.CLAUDE_CONFIG_DIR || h('.claude');
    const codex = e.env.CODEX_HOME || h('.codex');
    const xdg = e.env.XDG_CONFIG_HOME || h('.config');
    const desktop = e.platform === 'darwin' ? h('Library', 'Application Support', 'Claude') : e.platform === 'win32' && e.env.APPDATA ? join(e.env.APPDATA, 'Claude') : join(xdg, 'Claude');

    mark('claude', claude, h('.claude.json'));
    mark('claude-desktop', join(desktop, 'claude_desktop_config.json'));
    mark('codex', codex);
    mark('cursor', h('.cursor'));
    mark('grok', h('.grok'));
    mark('copilot', h('.copilot'));
    mark('gemini', h('.gemini'));
    mark('windsurf', h('.codeium', 'windsurf'));
    mark('devin', join(xdg, 'devin'));
    mark('opencode', join(xdg, 'opencode'));

    out.skillDirs.push(
      { agent: 'claude', scope: u, path: join(claude, 'skills') },
      { agent: 'codex', scope: u, path: join(codex, 'skills') },
      { agent: 'shared', scope: u, path: h('.agents', 'skills') },
      { agent: 'cursor', scope: u, path: h('.cursor', 'skills') },
      { agent: 'grok', scope: u, path: h('.grok', 'skills') },
      { agent: 'copilot', scope: u, path: h('.copilot', 'skills') },
      { agent: 'gemini', scope: u, path: h('.gemini', 'skills') },
      { agent: 'windsurf', scope: u, path: h('.codeium', 'windsurf', 'skills') },
      { agent: 'opencode', scope: u, path: join(xdg, 'opencode', 'skill') },
      { agent: 'opencode', scope: u, path: join(xdg, 'opencode', 'skills') },
    );
    out.pluginRoots.push({ agent: 'claude', scope: u, path: join(claude, 'plugins') }, { agent: 'gemini', scope: u, path: h('.gemini', 'extensions') });
    out.mcp.push(
      { agent: 'claude', scope: u, path: h('.claude.json'), format: 'claude-json' },
      { agent: 'claude-desktop', scope: u, path: join(desktop, 'claude_desktop_config.json'), format: 'json' },
      { agent: 'codex', scope: u, path: join(codex, 'config.toml'), format: 'codex-toml' },
      { agent: 'cursor', scope: u, path: h('.cursor', 'mcp.json'), format: 'json' },
      { agent: 'copilot', scope: u, path: h('.copilot', 'mcp-config.json'), format: 'json' },
      { agent: 'gemini', scope: u, path: h('.gemini', 'settings.json'), format: 'json' },
      { agent: 'windsurf', scope: u, path: h('.codeium', 'windsurf', 'mcp_config.json'), format: 'json' },
      { agent: 'devin', scope: u, path: join(xdg, 'devin', 'config.json'), format: 'json' },
      { agent: 'opencode', scope: u, path: join(xdg, 'opencode', 'opencode.json'), format: 'opencode' },
    );
    out.hooks.push(
      { agent: 'claude', scope: u, path: join(claude, 'settings.json'), format: 'json' },
      { agent: 'claude', scope: u, path: join(claude, 'settings.local.json'), format: 'json' },
      { agent: 'codex', scope: u, path: join(codex, 'hooks.json'), format: 'json' },
      { agent: 'codex', scope: u, path: join(codex, 'config.toml'), format: 'codex-toml' },
      { agent: 'cursor', scope: u, path: h('.cursor', 'hooks.json'), format: 'json' },
      { agent: 'copilot', scope: u, path: h('.copilot', 'settings.json'), format: 'json' },
      { agent: 'gemini', scope: u, path: h('.gemini', 'settings.json'), format: 'json' },
      { agent: 'windsurf', scope: u, path: h('.codeium', 'windsurf', 'hooks.json'), format: 'json' },
      { agent: 'devin', scope: u, path: join(xdg, 'devin', 'config.json'), format: 'devin-config' },
    );
    out.hookDirs.push({ agent: 'grok', scope: u, path: h('.grok', 'hooks') }, { agent: 'copilot', scope: u, path: h('.copilot', 'hooks') });
    out.settings.push(
      { agent: 'claude', scope: u, path: join(claude, 'settings.json'), format: 'json' },
      { agent: 'claude', scope: u, path: join(claude, 'settings.local.json'), format: 'json' },
      { agent: 'codex', scope: u, path: join(codex, 'config.toml'), format: 'codex-toml' },
    );
    out.instructionFiles.push(
      { agent: 'claude', scope: u, path: join(claude, 'CLAUDE.md') },
      { agent: 'codex', scope: u, path: join(codex, 'AGENTS.md') },
      { agent: 'gemini', scope: u, path: h('.gemini', 'GEMINI.md') },
      { agent: 'windsurf', scope: u, path: h('.codeium', 'windsurf', 'memories', 'global_rules.md') },
      { agent: 'opencode', scope: u, path: join(xdg, 'opencode', 'AGENTS.md') },
    );
    out.instructionDirs.push({ agent: 'claude', scope: u, path: join(claude, 'commands'), ext: ['.md'] }, { agent: 'claude', scope: u, path: join(claude, 'agents'), ext: ['.md'] });
  }

  const p = 'project' as const;
  mark('claude', c('.claude'), c('.mcp.json'), c('CLAUDE.md'));
  mark('codex', c('.codex'), c('AGENTS.md'));
  mark('cursor', c('.cursor'), c('.cursorrules'));
  mark('grok', c('.grok'));
  mark('copilot', c('.github', 'copilot-instructions.md'), c('.github', 'hooks'), c('.github', 'skills'), c('.vscode', 'mcp.json'));
  mark('gemini', c('.gemini'), c('GEMINI.md'));
  mark('windsurf', c('.windsurf'), c('.windsurfrules'));
  mark('devin', c('.devin'));
  mark('opencode', c('.opencode'), c('opencode.json'));

  out.skillDirs.push(
    { agent: 'claude', scope: p, path: c('.claude', 'skills') },
    { agent: 'codex', scope: p, path: c('.codex', 'skills') },
    { agent: 'shared', scope: p, path: c('.agents', 'skills') },
    { agent: 'cursor', scope: p, path: c('.cursor', 'skills') },
    { agent: 'grok', scope: p, path: c('.grok', 'skills') },
    { agent: 'copilot', scope: p, path: c('.github', 'skills') },
    { agent: 'gemini', scope: p, path: c('.gemini', 'skills') },
    { agent: 'windsurf', scope: p, path: c('.windsurf', 'skills') },
    { agent: 'opencode', scope: p, path: c('.opencode', 'skill') },
    { agent: 'opencode', scope: p, path: c('.opencode', 'skills') },
  );
  out.mcp.push(
    { agent: 'claude', scope: p, path: c('.mcp.json'), format: 'json' },
    { agent: 'codex', scope: p, path: c('.codex', 'config.toml'), format: 'codex-toml' },
    { agent: 'cursor', scope: p, path: c('.cursor', 'mcp.json'), format: 'json' },
    { agent: 'copilot', scope: p, path: c('.vscode', 'mcp.json'), format: 'json' },
    { agent: 'gemini', scope: p, path: c('.gemini', 'settings.json'), format: 'json' },
    { agent: 'opencode', scope: p, path: c('opencode.json'), format: 'opencode' },
  );
  out.hooks.push(
    { agent: 'claude', scope: p, path: c('.claude', 'settings.json'), format: 'json' },
    { agent: 'claude', scope: p, path: c('.claude', 'settings.local.json'), format: 'json' },
    { agent: 'codex', scope: p, path: c('.codex', 'hooks.json'), format: 'json' },
    { agent: 'codex', scope: p, path: c('.codex', 'config.toml'), format: 'codex-toml' },
    { agent: 'cursor', scope: p, path: c('.cursor', 'hooks.json'), format: 'json' },
    { agent: 'copilot', scope: p, path: c('.github', 'copilot', 'settings.json'), format: 'json' },
    { agent: 'copilot', scope: p, path: c('.github', 'copilot', 'settings.local.json'), format: 'json' },
    { agent: 'gemini', scope: p, path: c('.gemini', 'settings.json'), format: 'json' },
    { agent: 'windsurf', scope: p, path: c('.windsurf', 'hooks.json'), format: 'json' },
    { agent: 'devin', scope: p, path: c('.devin', 'hooks.v1.json'), format: 'json' },
    { agent: 'devin', scope: p, path: c('.devin', 'config.json'), format: 'devin-config' },
    { agent: 'devin', scope: p, path: c('.devin', 'config.local.json'), format: 'devin-config' },
  );
  out.hookDirs.push({ agent: 'grok', scope: p, path: c('.grok', 'hooks') }, { agent: 'copilot', scope: p, path: c('.github', 'hooks') });
  out.settings.push(
    { agent: 'claude', scope: p, path: c('.claude', 'settings.json'), format: 'json' },
    { agent: 'claude', scope: p, path: c('.claude', 'settings.local.json'), format: 'json' },
    { agent: 'codex', scope: p, path: c('.codex', 'config.toml'), format: 'codex-toml' },
  );
  out.instructionFiles.push(
    { agent: 'claude', scope: p, path: c('CLAUDE.md') },
    { agent: 'claude', scope: p, path: c('CLAUDE.local.md') },
    { agent: 'claude', scope: p, path: c('.claude', 'CLAUDE.md') },
    { agent: 'codex', scope: p, path: c('AGENTS.md') },
    { agent: 'codex', scope: p, path: c('AGENTS.override.md') },
    { agent: 'cursor', scope: p, path: c('.cursorrules') },
    { agent: 'copilot', scope: p, path: c('.github', 'copilot-instructions.md') },
    { agent: 'gemini', scope: p, path: c('GEMINI.md') },
    { agent: 'windsurf', scope: p, path: c('.windsurfrules') },
  );
  out.instructionDirs.push(
    { agent: 'claude', scope: p, path: c('.claude', 'commands'), ext: ['.md'] },
    { agent: 'claude', scope: p, path: c('.claude', 'agents'), ext: ['.md'] },
    { agent: 'cursor', scope: p, path: c('.cursor', 'rules'), ext: ['.mdc', '.md'] },
    { agent: 'copilot', scope: p, path: c('.github', 'instructions'), ext: ['.md'] },
    { agent: 'windsurf', scope: p, path: c('.windsurf', 'rules'), ext: ['.md'] },
  );
  return out;
}
