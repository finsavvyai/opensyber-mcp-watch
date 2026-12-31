// Append-only, hash-chained audit log (JSON Lines). Each entry carries the
// hash of the one before it, so editing or removing an entry in the middle
// breaks the chain. With AGENT_GUARD_AUDIT_KEY set, each entry is also signed
// with HMAC-SHA256, which makes the log unforgeable by anyone without the key.
//
// What this does not do: detect truncation of the tail. That needs an anchor
// outside the machine (ship the log, or its latest hash, somewhere else).
import { createHmac } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, readSync, rmSync, statSync, fstatSync } from 'node:fs';
import { dirname } from 'node:path';
import { sha256 } from '../util/fsx.js';
import type { Decision } from './types.js';

export interface AuditRecord {
  agent: string;
  event: string;
  tool: string;
  /** Redacted, bounded summary of what was attempted. */
  action: string;
  decision: Decision;
  /** What the hook actually did (differs from `decision` in monitor mode or after an ask fallback). */
  outcome: Decision;
  mode: 'enforce' | 'monitor';
  rules: string[];
  session?: string;
  cwd?: string;
}

export interface AuditEntry extends AuditRecord {
  v: 1;
  seq: number;
  ts: string;
  prev: string;
  hash: string;
  hmac?: string;
}

export const GENESIS = '0'.repeat(64);

/** Stable serialisation: keys sorted, no hash/hmac. */
function canonical(entry: Omit<AuditEntry, 'hash' | 'hmac'>): string {
  const sorted: Record<string, unknown> = {};
  for (const k of Object.keys(entry).sort()) sorted[k] = (entry as Record<string, unknown>)[k];
  return JSON.stringify(sorted);
}

function entryHash(entry: Omit<AuditEntry, 'hash' | 'hmac'>): string {
  return sha256(`${entry.prev}\n${canonical(entry)}`);
}

function lastLine(path: string): string | undefined {
  let fd: number | undefined;
  try {
    fd = openSync(path, 'r');
    const size = fstatSync(fd).size;
    if (size === 0) return undefined;
    const len = Math.min(size, 64 * 1024);
    const buf = Buffer.alloc(len);
    readSync(fd, buf, 0, len, size - len);
    const lines = buf.toString('utf8').split('\n').filter((l) => l.trim().length > 0);
    return lines[lines.length - 1];
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function sleep(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Tool calls run in parallel, so appends take a short-lived lock to keep the chain linear. */
function withLock<T>(path: string, fn: () => T): T {
  const lock = `${path}.lock`;
  let fd: number | undefined;
  for (let attempt = 0; attempt < 80 && fd === undefined; attempt++) {
    try {
      fd = openSync(lock, 'wx');
    } catch {
      try {
        if (Date.now() - statSync(lock).mtimeMs > 2000) rmSync(lock, { force: true }); // stale lock from a killed hook
      } catch {
        /* lock vanished between the two calls */
      }
      sleep(5);
    }
  }
  try {
    return fn();
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
      rmSync(lock, { force: true });
    }
  }
}

export function appendAudit(path: string, record: AuditRecord, opts: { key?: string; now?: Date } = {}): AuditEntry {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  return withLock(path, () => {
    let prev = GENESIS;
    let seq = 1;
    const tail = existsSync(path) ? lastLine(path) : undefined;
    if (tail) {
      try {
        const last = JSON.parse(tail) as Partial<AuditEntry>;
        if (typeof last.hash === 'string') prev = last.hash;
        if (typeof last.seq === 'number') seq = last.seq + 1;
      } catch {
        prev = sha256(tail); // corrupt tail: chain from its bytes so the break is visible to `verify`
      }
    }
    const body: Omit<AuditEntry, 'hash' | 'hmac'> = { v: 1, seq, ts: (opts.now ?? new Date()).toISOString(), ...record, prev };
    const hash = entryHash(body);
    const entry: AuditEntry = { ...body, hash, ...(opts.key ? { hmac: createHmac('sha256', opts.key).update(hash).digest('hex') } : {}) };
    appendFileSync(path, JSON.stringify(entry) + '\n', { mode: 0o600 });
    return entry;
  });
}

export interface VerifyResult {
  ok: boolean;
  entries: number;
  /** 1-based line of the first problem. */
  brokenAt?: number;
  reason?: string;
  signed: number;
}

export function verifyAudit(path: string, opts: { key?: string } = {}): VerifyResult {
  if (!existsSync(path)) return { ok: true, entries: 0, signed: 0 };
  const lines = readFileSync(path, 'utf8').split('\n').filter((l) => l.trim().length > 0);
  let prev = GENESIS;
  let signed = 0;
  for (let i = 0; i < lines.length; i++) {
    const at = i + 1;
    let e: AuditEntry;
    try {
      e = JSON.parse(lines[i]!) as AuditEntry;
    } catch {
      return { ok: false, entries: lines.length, brokenAt: at, reason: 'entry is not valid JSON', signed };
    }
    const { hash, hmac, ...body } = e;
    if (body.prev !== prev) return { ok: false, entries: lines.length, brokenAt: at, reason: 'entry does not follow the previous one (removed or reordered)', signed };
    if (entryHash(body) !== hash) return { ok: false, entries: lines.length, brokenAt: at, reason: 'entry content does not match its hash (edited)', signed };
    if (hmac !== undefined) {
      signed++;
      if (opts.key && createHmac('sha256', opts.key).update(hash).digest('hex') !== hmac) {
        return { ok: false, entries: lines.length, brokenAt: at, reason: 'signature does not match the key', signed };
      }
    } else if (opts.key) return { ok: false, entries: lines.length, brokenAt: at, reason: 'entry is not signed', signed };
    prev = hash;
  }
  return { ok: true, entries: lines.length, signed };
}

export function readAudit(path: string, tail?: number): AuditEntry[] {
  if (!existsSync(path)) return [];
  const lines = readFileSync(path, 'utf8').split('\n').filter((l) => l.trim().length > 0);
  const slice = tail !== undefined ? lines.slice(-tail) : lines;
  const out: AuditEntry[] = [];
  for (const l of slice) {
    try {
      out.push(JSON.parse(l) as AuditEntry);
    } catch {
      /* skipped here; `verify` reports it */
    }
  }
  return out;
}
