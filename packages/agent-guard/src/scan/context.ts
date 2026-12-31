import { sha256 } from '../util/fsx.js';
import { isInside, tildify, toPosix } from '../util/paths.js';
import { AGENT_NAMES, type AgentKey, type ScanEnv } from './locations.js';
import type { Item, ItemKind, Scope } from './types.js';

export interface ScanCtx {
  env: ScanEnv;
  /** Project-relative path, `~/…` for the home directory, or the absolute path when it is neither. */
  display(absPath: string): string;
  item(kind: ItemKind, agent: AgentKey, scope: Scope, name: string, absPath: string, content: string): Item;
}

export function scanContext(env: ScanEnv): ScanCtx {
  const cwd = toPosix(env.cwd).replace(/\/+$/, '');
  const display = (absPath: string): string => {
    const p = toPosix(absPath);
    if (p === cwd) return '.';
    if (isInside(p, cwd)) return p.slice(cwd.length + 1);
    return tildify(p, env.home);
  };
  return {
    env,
    display,
    item: (kind, agent, scope, name, absPath, content) => {
      const path = display(absPath);
      return { id: `${kind}|${path}|${name}`, kind, agent: AGENT_NAMES[agent], scope, name, path, fingerprint: sha256(content) };
    },
  };
}
