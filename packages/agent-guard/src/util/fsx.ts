import { readFileSync, readdirSync, statSync, realpathSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';

export const MAX_TEXT_BYTES = 512 * 1024;

export function sha256(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

export function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

export function isDir(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/** Read a text file, or null when it is missing, not a file, or too large. */
export function readTextSafe(path: string, maxBytes = MAX_TEXT_BYTES): string | null {
  try {
    const st = statSync(path);
    if (!st.isFile() || st.size > maxBytes) return null;
    return readFileSync(path, 'utf8');
  } catch {
    return null;
  }
}

/**
 * Remove `//` and block comments and trailing commas, leaving strings intact.
 * Agent settings files are often JSONC (VS Code, Claude Code, OpenCode).
 */
export function stripJsonComments(src: string): string {
  let out = '';
  let inString = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!;
    if (inString) {
      out += ch;
      if (ch === '\\') {
        out += src[i + 1] ?? '';
        i++;
      } else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
    } else if (ch === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i++;
      out += '\n';
    } else if (ch === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end === -1 ? src.length : end + 1;
    } else if (ch === ',') {
      let j = i + 1;
      while (j < src.length && /\s/.test(src[j]!)) j++;
      if (src[j] !== '}' && src[j] !== ']') out += ch;
    } else out += ch;
  }
  return out;
}

/** Parse JSON or JSONC. Returns undefined when the file is missing or invalid. */
export function readJsonSafe(path: string): unknown {
  const text = readTextSafe(path);
  if (text === null) return undefined;
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  try {
    return JSON.parse(body);
  } catch {
    try {
      return JSON.parse(stripJsonComments(body));
    } catch {
      return undefined;
    }
  }
}

export function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

export interface FindOpts {
  maxDepth: number;
  maxDirs: number;
}

// Only folders that are never content. A skill may legitimately be called `build` or `dist`.
const SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', '.venv', 'venv', '__pycache__']);

/**
 * Breadth-first search for files named `fileName` under `root`. Follows
 * symlinked directories (skills are commonly symlinked into each agent's
 * folder) and guards against cycles with the real path of each directory.
 */
export function findFiles(root: string, fileName: string, opts: FindOpts): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  let queue: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }];
  let visited = 0;
  while (queue.length > 0 && visited < opts.maxDirs) {
    const next: Array<{ dir: string; depth: number }> = [];
    for (const { dir, depth } of queue) {
      if (visited >= opts.maxDirs) break;
      let real: string;
      try {
        real = realpathSync(dir);
      } catch {
        continue;
      }
      if (seen.has(real)) continue;
      seen.add(real);
      visited++;
      let names: string[];
      try {
        names = readdirSync(dir);
      } catch {
        continue;
      }
      for (const name of names.sort()) {
        const full = join(dir, name);
        if (name === fileName) {
          if (isFile(full)) found.push(full);
          continue;
        }
        if (SKIP_DIRS.has(name) || depth >= opts.maxDepth) continue;
        if (isDir(full)) next.push({ dir: full, depth: depth + 1 });
      }
    }
    queue = next;
  }
  return found;
}

/** List regular files below `root` (bounded), as paths relative to `root` with `/` separators. */
export function listFilesRecursive(root: string, opts: { maxDepth: number; maxFiles: number }): string[] {
  const out: string[] = [];
  const walk = (dir: string, rel: string, depth: number): void => {
    if (out.length >= opts.maxFiles) return;
    let names: string[];
    try {
      names = readdirSync(dir);
    } catch {
      return;
    }
    for (const name of names.sort()) {
      if (out.length >= opts.maxFiles) return;
      if (SKIP_DIRS.has(name)) continue;
      const full = join(dir, name);
      const r = rel ? `${rel}/${name}` : name;
      if (isFile(full)) out.push(r);
      else if (depth < opts.maxDepth && isDir(full)) walk(full, r, depth + 1);
    }
  };
  walk(root, '', 0);
  return out;
}

/** 1-based line number of a character offset. */
export function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text[i] === '\n') line++;
  return line;
}
