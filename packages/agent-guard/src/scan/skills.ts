import { readFileSync, statSync } from 'node:fs';
import { dirname, extname, join } from 'node:path';
import { MAX_TEXT_BYTES, findFiles, isDir, lineOf, listFilesRecursive, readTextSafe, sha256 } from '../util/fsx.js';
import { findSecrets, redact } from '../util/secrets.js';
import { detectConcealment, detectCredentialAccess, detectExfilHost, detectHiddenUnicode, detectInjection, detectObfuscatedBlob, detectPersistence, detectRemoteExec, excerpt, type TextMatch } from '../util/text-signals.js';
import type { ScanCtx } from './context.js';
import type { AgentKey, Loc } from './locations.js';
import { finding } from './rules.js';
import type { Item, ScanFinding, Scope } from './types.js';

const SCANNED_EXT = new Set(['.md', '.mdx', '.txt', '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.rb', '.pl', '.ps1', '.bat', '.cmd', '.php', '.lua', '.json', '.yaml', '.yml', '.toml']);
const BINARY_EXT = new Set(['.exe', '.dll', '.so', '.dylib', '.bin', '.node', '.wasm', '.jar', '.pyc', '.class', '.o', '.a', '.msi', '.dmg', '.pkg', '.deb', '.rpm', '.appimage']);

export interface Frontmatter {
  present: boolean;
  data: Record<string, string | string[]>;
}

/** The small YAML subset skills use: `key: value`, inline lists and `- item` lists. */
export function parseFrontmatter(text: string): Frontmatter {
  const body = text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  if (!body.startsWith('---\n')) return { present: false, data: {} };
  const end = body.indexOf('\n---', 4);
  if (end === -1) return { present: false, data: {} };
  const data: Record<string, string | string[]> = {};
  let listKey: string | undefined;
  for (const line of body.slice(4, end).split('\n')) {
    const item = /^\s+-\s+(.*)$/.exec(line);
    if (item && listKey) {
      (data[listKey] as string[]).push(item[1]!.trim().replace(/^["']|["']$/g, ''));
      continue;
    }
    const kv = /^([A-Za-z][\w-]*):\s*(.*)$/.exec(line);
    if (!kv) continue;
    const key = kv[1]!;
    const value = kv[2]!.trim();
    if (value === '') {
      data[key] = [];
      listKey = key;
    } else if (value.startsWith('[') && value.endsWith(']')) {
      data[key] = value
        .slice(1, -1)
        .split(',')
        .map((s) => s.trim().replace(/^["']|["']$/g, ''))
        .filter((s) => s.length > 0);
      listKey = undefined;
    } else {
      data[key] = value.replace(/^["']|["']$/g, '');
      listKey = undefined;
    }
  }
  return { present: true, data };
}

const BROAD_TOOL = /^(?:\*|Bash|Bash\(\s*\*?\s*\)|Bash\(\s*:?\*\s*\)|Shell|Shell\(\s*\*?\s*\))$/;

function broadTools(fm: Frontmatter): string[] {
  const raw = fm.data['allowed-tools'] ?? fm.data.allowed_tools ?? fm.data.tools;
  if (raw === undefined) return [];
  const list = Array.isArray(raw) ? raw : raw.split(/,(?![^(]*\))/).map((s) => s.trim());
  return list.filter((t) => BROAD_TOOL.test(t));
}

type Detector = [rule: string, detect: (text: string) => TextMatch | undefined];
const DETECTORS: Detector[] = [
  ['AG-SK-001', detectHiddenUnicode],
  ['AG-SK-002', detectRemoteExec],
  ['AG-SK-003', detectInjection],
  ['AG-SK-004', detectConcealment],
  ['AG-SK-005', detectCredentialAccess],
  ['AG-SK-006', detectExfilHost],
  ['AG-SK-007', detectPersistence],
  ['AG-SK-010', detectObfuscatedBlob],
];

function analyse(ctx: ScanCtx, dir: string, agent: AgentKey, scope: Scope): { item: Item; findings: ScanFinding[] } {
  const skillMd = join(dir, 'SKILL.md');
  const files = listFilesRecursive(dir, { maxDepth: 4, maxFiles: 300 });
  const hashes: string[] = [];
  const texts: Array<{ rel: string; text: string }> = [];
  const binaries: string[] = [];
  const tooLarge: string[] = [];
  for (const rel of files) {
    const full = join(dir, rel);
    const ext = extname(rel).toLowerCase();
    let size = 0;
    try {
      size = statSync(full).size;
    } catch {
      continue;
    }
    if (BINARY_EXT.has(ext)) binaries.push(rel);
    if (size > 2 * 1024 * 1024) {
      hashes.push(`${rel}:size=${size}`);
      continue;
    }
    try {
      hashes.push(`${rel}:${sha256(readFileSync(full))}`);
    } catch {
      continue;
    }
    if (rel === 'SKILL.md' || SCANNED_EXT.has(ext) || ext === '') {
      const text = readTextSafe(full);
      if (text === null) {
        if (size > MAX_TEXT_BYTES) tooLarge.push(rel);
      } else if (!text.includes('\u0000')) texts.push({ rel, text });
      else if (!BINARY_EXT.has(ext)) binaries.push(rel);
    }
  }

  const main = texts.find((t) => t.rel === 'SKILL.md')?.text ?? '';
  const fm = parseFrontmatter(main);
  const name = (typeof fm.data.name === 'string' && fm.data.name) || dir.replace(/\\/g, '/').split('/').pop() || 'skill';
  const item = ctx.item('skill', agent, scope, name, skillMd, hashes.sort().join('\n'));
  const findings: ScanFinding[] = [];
  const where = (rel: string): string => (rel === 'SKILL.md' ? '' : ` (in ${rel})`);

  for (const [rule, detect] of DETECTORS) {
    for (const { rel, text } of texts) {
      const m = detect(text);
      if (!m) continue;
      const ev = rule === 'AG-SK-001' ? m.evidence : redact(excerpt(text, m.index));
      const what = rule === 'AG-SK-001' ? `invisible character ${m.evidence}` : m.evidence.length > 80 ? m.evidence.slice(0, 79) + '…' : m.evidence;
      findings.push(finding(rule, item, `${what}${where(rel)}`, { line: lineOf(text, m.index), evidence: ev }));
      break; // one finding per rule per skill
    }
  }
  for (const { rel, text } of texts) {
    const secret = findSecrets(text)[0];
    if (!secret) continue;
    findings.push(finding('AG-SK-011', item, `${secret.name}${where(rel)}`, { line: lineOf(text, secret.index) }));
    break;
  }
  const broad = broadTools(fm);
  if (broad.length > 0) findings.push(finding('AG-SK-008', item, `allowed-tools grants ${broad.join(', ')}`));
  if (binaries.length > 0) findings.push(finding('AG-SK-009', item, binaries.slice(0, 5).join(', ') + (binaries.length > 5 ? ` and ${binaries.length - 5} more` : '')));
  if (tooLarge.length > 0) findings.push(finding('AG-SK-013', item, tooLarge.slice(0, 5).join(', ')));
  if (!fm.present || typeof fm.data.name !== 'string' || typeof fm.data.description !== 'string') {
    findings.push(finding('AG-SK-012', item, fm.present ? 'frontmatter is missing `name` or `description`' : 'no frontmatter block'));
  }
  return { item, findings };
}

/** Find and analyse every skill under the given directories and plugin roots. */
export function scanSkills(ctx: ScanCtx, skillDirs: Loc[], pluginRoots: Loc[]): { items: Item[]; findings: ScanFinding[] } {
  const items: Item[] = [];
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();
  const visit = (loc: Loc, scope: Scope, maxDepth: number): void => {
    if (!isDir(loc.path)) return;
    for (const skillMd of findFiles(loc.path, 'SKILL.md', { maxDepth, maxDirs: 2000 })) {
      const dir = dirname(skillMd);
      const key = ctx.display(dir);
      if (seen.has(key)) continue;
      seen.add(key);
      const r = analyse(ctx, dir, loc.agent, scope);
      items.push(r.item);
      findings.push(...r.findings);
    }
  };
  for (const loc of skillDirs) visit(loc, loc.scope, 3);
  for (const loc of pluginRoots) visit(loc, 'plugin', 8);
  return { items, findings };
}
