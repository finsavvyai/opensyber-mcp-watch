export type Decision = 'allow' | 'ask' | 'deny';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** What an agent is about to do, independent of which agent asked. */
export type Action =
  | { kind: 'shell'; command: string }
  | { kind: 'file-read'; path: string }
  | { kind: 'file-write'; path: string; content?: string }
  | { kind: 'mcp'; server: string; tool: string; args?: unknown }
  | { kind: 'web'; url: string }
  | { kind: 'other'; tool: string };

export interface Finding {
  /** Stable rule id, e.g. `shell.pipe-to-shell`. Usable as a key under `rules` in the policy. */
  rule: string;
  decision: Decision;
  severity: Severity;
  title: string;
  detail: string;
}

export interface Verdict {
  /** What the policy says about the action. */
  decision: Decision;
  /** What the hook will actually do: `allow` in monitor mode, otherwise `decision`. */
  effective: Decision;
  findings: Finding[];
}

export interface EvalContext {
  cwd: string;
  home: string;
  platform: NodeJS.Platform;
  /** Directory holding the guard's own policy, state and audit log. */
  guardHome: string;
  /** Temp directory, exempt from the outside-workspace write rule. */
  tmpdir: string;
}

export interface Policy {
  version: 1;
  /** `monitor` records what would have happened and never blocks. */
  mode: 'enforce' | 'monitor';
  /** What `ask` becomes on agents whose hooks cannot ask a human. */
  askFallback: 'deny' | 'allow';
  /** Block the tool call when the guard itself fails (bad input, internal error). */
  failClosed: boolean;
  /** Per-rule override: change the decision of a built-in rule or switch it off. */
  rules: Record<string, Decision | 'off'>;
  /** Extra regular expressions matched against each simple command. */
  shell: { deny: string[]; ask: string[]; allow: string[] };
  paths: {
    denyRead: string[];
    askRead: string[];
    denyWrite: string[];
    askWrite: string[];
    /** Globs exempt from the write rules above. */
    allowWrite: string[];
    /** File-tool writes outside the working directory. */
    outsideWorkspaceWrites: Decision;
  };
  network: {
    mode: 'denylist' | 'allowlist';
    denyHosts: string[];
    allowHosts: string[];
  };
  mcp: { denyServers: string[]; denyTools: string[]; allowServers: string[] };
  audit: { enabled: boolean; logAllowed: boolean; path?: string };
}

const RANK: Record<Decision, number> = { allow: 0, ask: 1, deny: 2 };

export function stricter(a: Decision, b: Decision): Decision {
  return RANK[a] >= RANK[b] ? a : b;
}

export function isStricterOrEqual(candidate: Decision, than: Decision): boolean {
  return RANK[candidate] >= RANK[than];
}
