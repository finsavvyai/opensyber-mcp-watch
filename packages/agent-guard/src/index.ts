// Programmatic API. The CLI is a thin layer over these.
export { VERSION } from './version.js';

// Scanner
export { runScan, score, type ScanOptions } from './scan/scan.js';
export { formatJson, formatMarkdown, formatSarif, formatText } from './scan/report.js';
export { SCAN_RULES, type RuleMeta } from './scan/rules.js';
export type { AgentStatus, DriftSummary, Item, ItemKind, Report, ScanFinding, Scope } from './scan/types.js';

// Runtime guard
export { evaluate, type ProjectRules } from './guard/evaluate.js';
export { runHook, summarize, type HookOptions, type HookResult } from './guard/hook.js';
export { AGENTS, AGENT_LABEL, CAN_ASK, detectAgent, normalize, render, toolActions, type AgentId, type HookEvent } from './guard/adapters.js';
export { applyProjectPolicy, applyUserPolicy, defaultPolicy, evalContext, guardHome, loadPolicy, userPolicyPath, type LoadedPolicy } from './guard/policy.js';
export { appendAudit, readAudit, verifyAudit, type AuditEntry, type AuditRecord, type VerifyResult } from './guard/audit.js';
export { GUARD_RULES, type GuardRule } from './guard/catalog.js';
export { allCommands, parseShell, type Cmd, type Pipeline } from './guard/shell-parse.js';
export type { Action, Decision, EvalContext, Finding, Policy, Severity, Verdict } from './guard/types.js';

// Installer
export { detectAgents, guardStatus, installAgent, uninstallAgent, type GuardStatus, type InstallResult, type InstallScope } from './install/install.js';
