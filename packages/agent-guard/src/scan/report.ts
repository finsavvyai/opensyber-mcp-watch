import type { Severity } from '../guard/types.js';
import { c } from '../util/color.js';
import { INFO_URL, TOOL_NAME } from '../version.js';
import { SCAN_RULES } from './rules.js';
import { SEVERITIES, type ItemKind, type Report, type ScanFinding } from './types.js';

const KIND_LABEL: Record<ItemKind, [one: string, many: string]> = {
  skill: ['skill', 'skills'],
  'mcp-server': ['MCP server', 'MCP servers'],
  hook: ['hook', 'hooks'],
  settings: ['settings file', 'settings files'],
  instruction: ['instruction file', 'instruction files'],
};

const paint: Record<Severity, (s: string) => string> = { critical: c.alert, high: c.red, medium: c.warn, low: c.info, info: c.dim };

function inventoryLine(r: Report): string {
  const parts = (Object.keys(KIND_LABEL) as ItemKind[]).map((k) => `${r.summary.items[k]} ${KIND_LABEL[k][r.summary.items[k] === 1 ? 0 : 1]}`);
  return parts.join(' · ');
}

function countsLine(r: Report): string {
  return SEVERITIES.filter((s) => r.summary.findings[s] > 0)
    .map((s) => `${r.summary.findings[s]} ${s}`)
    .join(' · ');
}

const where = (f: ScanFinding): string => `${f.path}${f.line !== undefined ? `:${f.line}` : ''}`;

/** Agents the guard could be protecting but is not. */
export function unguarded(r: Report): string[] {
  return r.agents.filter((a) => a.detected && a.guard === false).map((a) => a.label);
}

export function formatText(r: Report): string {
  const out: string[] = [];
  out.push(`${c.bold(TOOL_NAME)} ${r.version} — agent surface audit`);
  out.push(c.dim(`project ${r.root} · home ${r.homeScanned ? 'scanned' : 'skipped'}`));
  out.push('');
  out.push(c.bold('Agents'));
  const detected = r.agents.filter((a) => a.detected);
  if (detected.length === 0) out.push(c.dim('  none found'));
  for (const a of detected) {
    const guard = a.guard === null ? c.dim('guard: not applicable') : a.guard ? c.ok('guard: on') : c.warn('guard: off');
    out.push(`  ${a.label.padEnd(26)} ${guard}`);
  }
  out.push('');
  out.push(c.bold('Inventory'));
  out.push(`  ${inventoryLine(r)}`);
  if (r.drift) {
    out.push(c.dim(r.drift.baseline ? '  baseline recorded: the next scan reports what changed' : `  since the last scan: ${r.drift.changed} changed · ${r.drift.added} new · ${r.drift.removed} removed`));
  }
  out.push('');
  out.push(c.bold('Findings'));
  if (r.findings.length === 0) out.push(c.ok('  none'));
  for (const f of r.findings) {
    out.push(`  ${paint[f.severity](f.severity.toUpperCase().padEnd(8))} ${c.bold(f.title)} ${c.dim(`[${f.rule}]`)}`);
    out.push(`           ${where(f)} ${c.dim(`(${f.agent}, ${f.kind} "${f.name}")`)}`);
    out.push(`           ${f.detail}`);
    out.push(c.dim(`           fix: ${f.remediation}`));
  }
  out.push('');
  const gradePaint = r.summary.grade === 'A' || r.summary.grade === 'B' ? c.ok : r.summary.grade === 'C' ? c.warn : c.alert;
  out.push(`${c.bold('Grade')} ${gradePaint(r.summary.grade)}  ${c.dim(`score ${r.summary.score}/100${r.findings.length > 0 ? ` · ${countsLine(r)}` : ''}`)}`);
  const open = unguarded(r);
  if (open.length > 0) {
    out.push('');
    out.push(`${c.warn('No runtime guard on:')} ${open.join(', ')}`);
    out.push(c.dim(`  run '${TOOL_NAME} install' to block dangerous tool calls before they run`));
  }
  return out.join('\n') + '\n';
}

const mdEscape = (s: string): string => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

/** A report card you can paste into a PR, an issue or a chat. Paths are project-relative or `~/…`; credentials are never included. */
export function formatMarkdown(r: Report): string {
  const out: string[] = [];
  out.push(`# Agent surface audit: grade ${r.summary.grade} (${r.summary.score}/100)`);
  out.push('');
  out.push(`Scanned \`${r.root}\`${r.homeScanned ? ' and the home configuration' : ''} on ${r.generatedAt.slice(0, 10)} with [${TOOL_NAME}](${INFO_URL}) ${r.version}.`);
  out.push('');
  out.push(`**Inventory:** ${inventoryLine(r)}`);
  out.push('');
  out.push(`**Findings:** ${r.findings.length === 0 ? 'none' : countsLine(r)}`);
  if (r.drift && !r.drift.baseline) out.push('', `**Since the last scan:** ${r.drift.changed} changed, ${r.drift.added} new, ${r.drift.removed} removed`);
  const detected = r.agents.filter((a) => a.detected);
  if (detected.length > 0) {
    out.push('', '| Agent | Runtime guard |', '|---|---|');
    for (const a of detected) out.push(`| ${a.label} | ${a.guard === null ? 'not applicable' : a.guard ? 'on' : 'off'} |`);
  }
  if (r.findings.length > 0) {
    out.push('', '| Severity | Finding | Where | Detail |', '|---|---|---|---|');
    for (const f of r.findings) out.push(`| ${f.severity} | ${mdEscape(f.title)} \`${f.rule}\` | \`${mdEscape(where(f))}\` | ${mdEscape(f.detail)} |`);
  }
  out.push('');
  return out.join('\n');
}

const SARIF_LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SECURITY_SEVERITY: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };

/** SARIF 2.1.0, for GitHub code scanning and other CI consumers. */
export function formatSarif(r: Report): string {
  const used = [...new Set(r.findings.map((f) => f.rule))].sort();
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: r.version,
            informationUri: INFO_URL,
            rules: used.map((id) => {
              const meta = SCAN_RULES[id]!;
              return {
                id,
                name: id,
                shortDescription: { text: meta.title },
                fullDescription: { text: meta.title },
                help: { text: meta.remediation },
                defaultConfiguration: { level: SARIF_LEVEL[meta.severity] },
                properties: { 'security-severity': SECURITY_SEVERITY[meta.severity], tags: ['security', 'ai-agents'] },
              };
            }),
          },
        },
        results: r.findings.map((f) => {
          const inHome = f.path.startsWith('~/');
          return {
            ruleId: f.rule,
            level: SARIF_LEVEL[f.severity],
            message: { text: `${f.title}: ${f.detail} (${f.agent}, ${f.kind} "${f.name}"). ${f.remediation}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: inHome ? f.path.slice(2) : f.path, uriBaseId: inHome ? 'HOME' : '%SRCROOT%' },
                  region: { startLine: f.line ?? 1 },
                },
              },
            ],
            properties: { 'security-severity': SECURITY_SEVERITY[f.severity], agent: f.agent, kind: f.kind },
          };
        }),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2) + '\n';
}

export function formatJson(r: Report): string {
  return JSON.stringify(r, null, 2) + '\n';
}
