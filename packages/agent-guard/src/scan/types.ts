import type { Severity } from '../guard/types.js';

export type ItemKind = 'skill' | 'mcp-server' | 'hook' | 'settings' | 'instruction';
export type Scope = 'user' | 'project' | 'plugin';

/** One thing an agent will load: a skill, an MCP server entry, a hook, a settings file or an instruction file. */
export interface Item {
  /** Stable across runs; the key for drift tracking. */
  id: string;
  kind: ItemKind;
  agent: string;
  scope: Scope;
  name: string;
  /** Display path: relative to the scanned project, or `~/…` for the home directory. */
  path: string;
  /** SHA-256 over the item's content. */
  fingerprint: string;
}

export interface ScanFinding {
  rule: string;
  severity: Severity;
  title: string;
  detail: string;
  remediation: string;
  kind: ItemKind;
  agent: string;
  name: string;
  path: string;
  line?: number;
  /** Bounded excerpt with credentials redacted. */
  evidence?: string;
}

export interface AgentStatus {
  id: string;
  label: string;
  detected: boolean;
  /** Whether agent-guard's runtime hook is present in this agent's hook config. `null` when the agent has no hook mechanism the guard supports. */
  guard: boolean | null;
}

export interface DriftSummary {
  /** True on the first run, when there is nothing to compare against. */
  baseline: boolean;
  changed: number;
  added: number;
  removed: number;
}

export interface Report {
  tool: string;
  version: string;
  generatedAt: string;
  root: string;
  homeScanned: boolean;
  agents: AgentStatus[];
  summary: {
    items: Record<ItemKind, number>;
    findings: Record<Severity, number>;
    score: number;
    grade: 'A' | 'B' | 'C' | 'D' | 'F';
  };
  drift?: DriftSummary;
  items: Item[];
  findings: ScanFinding[];
}

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
