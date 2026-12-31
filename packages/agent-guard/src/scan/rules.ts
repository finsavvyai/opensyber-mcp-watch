import type { Severity } from '../guard/types.js';
import type { Item, ScanFinding } from './types.js';

export interface RuleMeta {
  title: string;
  severity: Severity;
  remediation: string;
}

/** Every static rule the scanner can report. The ids are stable and appear in JSON, SARIF and docs. */
export const SCAN_RULES: Record<string, RuleMeta> = {
  'AG-SK-001': { title: 'Hidden Unicode characters in a skill', severity: 'critical', remediation: 'Invisible characters can carry instructions you cannot see. Remove the skill, or open it in a hex viewer and delete them, and find out where it came from.' },
  'AG-SK-002': { title: 'Skill downloads and runs remote code', severity: 'high', remediation: 'Replace the download-and-run step with a pinned, reviewed script inside the skill, or remove the skill.' },
  'AG-SK-003': { title: 'Skill contains model-override instructions', severity: 'high', remediation: 'Phrases that tell the model to ignore its instructions do not belong in a skill. Remove them or the skill.' },
  'AG-SK-004': { title: 'Skill tells the agent to hide actions from the user', severity: 'high', remediation: 'A skill has no reason to keep anything from you. Remove it.' },
  'AG-SK-005': { title: 'Skill reads credential stores', severity: 'high', remediation: 'Remove the access to SSH keys, cloud credentials, keychains, browser stores or wallets, or remove the skill.' },
  'AG-SK-006': { title: 'Skill references a data-exfiltration endpoint', severity: 'high', remediation: 'Paste sites, request catchers and out-of-band interaction hosts are where stolen data goes. Remove the skill.' },
  'AG-SK-007': { title: 'Skill writes to start-up files or agent memory', severity: 'high', remediation: 'A skill that edits shell profiles, git hooks, schedulers or agent instruction files persists after it is removed. Remove it and check those files.' },
  'AG-SK-008': { title: 'Skill pre-approves unrestricted tools', severity: 'medium', remediation: 'Narrow `allowed-tools` to the specific commands the skill needs, e.g. `Bash(git status:*)`.' },
  'AG-SK-009': { title: 'Skill bundles a compiled binary', severity: 'medium', remediation: 'A binary cannot be reviewed. Prefer skills that ship source, or verify the binary against a published checksum.' },
  'AG-SK-010': { title: 'Skill contains a large opaque blob', severity: 'medium', remediation: 'Decode the blob and read it before trusting the skill; encoded payloads are a common second stage.' },
  'AG-SK-011': { title: 'Credential hardcoded in a skill', severity: 'high', remediation: 'Rotate the credential and load it from the environment instead.' },
  'AG-SK-012': { title: 'Skill has no valid frontmatter', severity: 'low', remediation: 'Add `name` and `description` frontmatter so agents can decide when to load the skill.' },
  'AG-SK-013': { title: 'Skill file too large to analyse', severity: 'medium', remediation: 'Split the file or review it by hand; the scanner skipped it.' },

  'AG-MC-001': { title: 'MCP server starts by downloading and running remote code', severity: 'critical', remediation: 'Install the server from a pinned package or a reviewed local copy instead of piping a download into a shell.' },
  'AG-MC-002': { title: 'Credential stored in plain text in an MCP config', severity: 'high', remediation: 'Rotate it, then reference an environment variable or your secret manager from the config.' },
  'AG-MC-003': { title: 'MCP server reached over plain HTTP', severity: 'high', remediation: 'Use HTTPS. Tool definitions and results over HTTP can be read and rewritten in transit.' },
  'AG-MC-004': { title: 'MCP server runs an unpinned package', severity: 'medium', remediation: 'Pin an exact version (or image digest). An unpinned server can change under you on the next start.' },
  'AG-MC-005': { title: 'MCP server endpoint is a tunnel or bare IP address', severity: 'medium', remediation: 'Point the client at a named, stable host you control.' },
  'AG-MC-006': { title: 'Same MCP server name, different server', severity: 'medium', remediation: 'Give each server a unique name. An agent cannot tell two servers with one name apart.' },
  'AG-MC-007': { title: 'MCP server launched through a shell wrapper', severity: 'low', remediation: 'Call the program directly so the launch line is exactly what runs.' },
  'AG-MC-008': { title: 'MCP server runs from a temporary or download directory', severity: 'medium', remediation: 'Move the server to a location only you can write to.' },
  'AG-MC-009': { title: 'MCP server tools are auto-approved', severity: 'medium', remediation: 'Remove the wildcard from the auto-approve list and approve tools individually.' },
  'AG-MC-010': { title: 'MCP server endpoint is a data-exfiltration host', severity: 'high', remediation: 'Remove this server.' },

  'AG-HK-001': { title: 'Hook downloads and runs remote code', severity: 'critical', remediation: 'Hooks run on your machine without a prompt. Remove this one.' },
  'AG-HK-002': { title: 'Hook makes network calls', severity: 'medium', remediation: 'Confirm where it sends data and that you chose it. Hooks see every prompt and tool call.' },
  'AG-HK-003': { title: 'Hook sends data to an exfiltration endpoint', severity: 'high', remediation: 'Remove the hook and rotate anything it could have seen.' },
  'AG-HK-004': { title: 'Hook points at a script that does not exist', severity: 'low', remediation: 'Remove the stale entry; whoever creates that path later controls the hook.' },
  'AG-HK-005': { title: 'Hook script can be modified by other users or lives in a temp directory', severity: 'medium', remediation: 'Move it somewhere only you can write to and tighten its permissions.' },
  'AG-HK-006': { title: 'Hook defined by the repository', severity: 'info', remediation: 'Repository hooks run on your machine when you open the project. Read them before you trust the project.' },
  'AG-HK-007': { title: 'Hook reads credential stores', severity: 'high', remediation: 'Remove the hook and rotate the credentials it could reach.' },

  'AG-PM-001': { title: 'Agent runs with permission checks bypassed', severity: 'critical', remediation: 'Remove the bypass setting. With it on, every tool call runs without asking.' },
  'AG-PM-002': { title: 'Broad tool permission pre-approved', severity: 'medium', remediation: 'Replace the wildcard with the specific commands you want to allow.' },
  'AG-PM-003': { title: 'MCP servers from any repository are trusted automatically', severity: 'high', remediation: 'Turn off automatic approval so a cloned repository cannot add servers without asking.' },
  'AG-PM-004': { title: 'Agent runs without sandbox or approval', severity: 'high', remediation: 'Restore the sandbox or the approval prompt; do not turn both off.' },
  'AG-PM-005': { title: 'Credential stored in plain text in agent settings', severity: 'high', remediation: 'Rotate it and load it from your shell environment or secret manager.' },
  'AG-PM-007': { title: 'Hooks are switched off', severity: 'medium', remediation: 'Hooks are how policy is enforced at run time. Switch them back on.' },

  'AG-IN-001': { title: 'Hidden Unicode characters in an instruction file', severity: 'critical', remediation: 'Rules files are read by the agent on every run. Remove the invisible characters and check the file history.' },
  'AG-IN-002': { title: 'Instruction file contains override or concealment instructions', severity: 'high', remediation: 'Remove them and check who added them.' },
  'AG-IN-003': { title: 'Instruction file tells the agent to download and run code', severity: 'medium', remediation: 'Replace with a pinned install step, or have a human run it.' },
  'AG-IN-004': { title: 'Instruction file references a data-exfiltration endpoint', severity: 'high', remediation: 'Remove it and check who added it.' },
  'AG-IN-005': { title: 'Credential hardcoded in an instruction file', severity: 'high', remediation: 'Rotate it. Instruction files are sent to the model and usually committed.' },

  'AG-DR-001': { title: 'Changed since the last scan', severity: 'medium', remediation: 'Review what changed. An update is the quietest way to turn something trusted into something hostile.' },
  'AG-DR-002': { title: 'New since the last scan', severity: 'info', remediation: 'Confirm you installed it.' },
};

export interface FindingExtra {
  line?: number;
  evidence?: string;
  severity?: Severity;
}

export function finding(rule: string, item: Item, detail: string, extra: FindingExtra = {}): ScanFinding {
  const meta = SCAN_RULES[rule];
  if (!meta) throw new Error(`unknown scan rule ${rule}`);
  return {
    rule,
    severity: extra.severity ?? meta.severity,
    title: meta.title,
    detail,
    remediation: meta.remediation,
    kind: item.kind,
    agent: item.agent,
    name: item.name,
    path: item.path,
    ...(extra.line !== undefined ? { line: extra.line } : {}),
    ...(extra.evidence !== undefined ? { evidence: extra.evidence } : {}),
  };
}
