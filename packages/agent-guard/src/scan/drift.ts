// Memory across scans. A skill, hook or MCP entry that was clean when you
// installed it and different today is the supply-chain case a one-off scan
// cannot see. The state file records each item's fingerprint; the next scan
// reports what changed.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { asRecord, readJsonSafe } from '../util/fsx.js';
import { finding } from './rules.js';
import type { DriftSummary, Item, ScanFinding } from './types.js';

interface Seen {
  fingerprint: string;
  firstSeen: string;
  lastSeen: string;
}
interface State {
  version: 1;
  items: Record<string, Seen>;
}

/** State is kept per scan root, so a project scan does not report every home item as removed. */
const scopeKey = (root: string, homeScanned: boolean): string => `${homeScanned ? 'home+' : ''}${root}`;

function load(path: string): Record<string, State> {
  const raw = asRecord(readJsonSafe(path));
  const scopes = asRecord(raw?.scopes) ?? {};
  const out: Record<string, State> = {};
  for (const [k, v] of Object.entries(scopes)) {
    const items = asRecord(asRecord(v)?.items);
    if (items) out[k] = { version: 1, items: items as Record<string, Seen> };
  }
  return out;
}

export function applyDrift(statePath: string, root: string, homeScanned: boolean, items: Item[], now: Date, write = true): { summary: DriftSummary; findings: ScanFinding[] } {
  const scopes = load(statePath);
  const key = scopeKey(root, homeScanned);
  const prior = scopes[key];
  const stamp = now.toISOString();
  const next: State = { version: 1, items: {} };
  const findings: ScanFinding[] = [];
  let changed = 0;
  let added = 0;

  for (const item of items) {
    const before = prior?.items[item.id];
    next.items[item.id] = { fingerprint: item.fingerprint, firstSeen: before?.firstSeen ?? stamp, lastSeen: stamp };
    if (!prior) continue;
    if (!before) {
      added++;
      findings.push(finding('AG-DR-002', item, `first seen in this scan (previous scan: ${lastScan(prior)})`));
    } else if (before.fingerprint !== item.fingerprint) {
      changed++;
      findings.push(finding('AG-DR-001', item, `content differs from the scan on ${before.lastSeen.slice(0, 10)}`, { severity: item.kind === 'hook' ? 'high' : 'medium' }));
    }
  }
  const removed = prior ? Object.keys(prior.items).filter((id) => !(id in next.items)).length : 0;

  if (write) {
    scopes[key] = next;
    try {
      mkdirSync(dirname(statePath), { recursive: true, mode: 0o700 });
      writeFileSync(statePath, JSON.stringify({ version: 1, scopes }, null, 2) + '\n', { mode: 0o600 });
    } catch {
      /* state is best-effort: a read-only home must not fail the scan */
    }
  }
  return { summary: { baseline: !prior, changed, added, removed }, findings };
}

function lastScan(state: State): string {
  const stamps = Object.values(state.items).map((s) => s.lastSeen).sort();
  return (stamps[stamps.length - 1] ?? 'unknown').slice(0, 10);
}
