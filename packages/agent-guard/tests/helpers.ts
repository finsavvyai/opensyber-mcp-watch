import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { evaluate } from '../src/guard/evaluate.js';
import { defaultPolicy } from '../src/guard/policy.js';
import type { Action, EvalContext, Policy, Verdict } from '../src/guard/types.js';

/** A fixed, platform-independent context: rules are pure string logic, so no real files are needed. */
export const ctx: EvalContext = { cwd: '/home/u/proj', home: '/home/u', platform: 'linux', guardHome: '/home/u/.opensyber', tmpdir: '/tmp' };

export function shell(command: string, policy: Policy = defaultPolicy(), c: EvalContext = ctx): Verdict {
  return evaluate({ kind: 'shell', command }, policy, c);
}

export function act(action: Action, policy: Policy = defaultPolicy(), c: EvalContext = ctx): Verdict {
  return evaluate(action, policy, c);
}

export const rules = (v: Verdict): string[] => v.findings.map((f) => f.rule);

export function tempDir(prefix = 'ag-'): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

/** Write files given as { 'relative/path': 'content' | object }. Objects are written as JSON. */
export function writeTree(root: string, files: Record<string, string | object>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  }
}

// Credential-shaped strings are assembled at run time so that no literal
// token ever sits in the repository (and trips a secret scanner).
export const fakeGithubToken = (): string => 'ghp_' + 'a1B2c3D4e5'.repeat(4);
export const fakeAwsKey = (): string => 'AKIA' + 'IOSFODNN7EXAMPLE';
export const fakeOpenAiKey = (): string => 'sk-proj-' + 'x9Y8z7W6v5'.repeat(4);

/** Zero-width space, built from its code point so no invisible character lives in the test files. */
export const ZWSP = String.fromCharCode(0x200b);
