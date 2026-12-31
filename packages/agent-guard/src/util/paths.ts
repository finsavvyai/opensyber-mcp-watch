// Pure string path handling. Everything is normalised to forward slashes so
// that rules behave the same on Linux, macOS and Windows, and so that tests do
// not depend on the host's path flavour.

export interface PathCtx {
  home: string;
  cwd: string;
  platform?: NodeJS.Platform;
}

export function toPosix(p: string): string {
  return p.replace(/\\/g, '/');
}

export function isAbsolutePath(p: string): boolean {
  return p.startsWith('/') || /^[A-Za-z]:\//.test(p);
}

export function expandHome(p: string, home: string): string {
  if (p === '~') return home;
  if (p.startsWith('~/')) return home + p.slice(1);
  return p.replace(/^(?:\$HOME|\$\{HOME\}|%USERPROFILE%)(?=\/|$)/, home);
}

function collapse(p: string): string {
  const drive = /^[A-Za-z]:/.exec(p)?.[0] ?? '';
  const out: string[] = [];
  for (const seg of p.slice(drive.length).split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return `${drive}/${out.join('/')}`;
}

/** Absolute, forward-slash, `.`/`..`-free form of `p`, resolved against the context. */
export function normalizePath(p: string, ctx: PathCtx): string {
  let s = toPosix(p.trim());
  s = expandHome(s, toPosix(ctx.home));
  if (!isAbsolutePath(s)) s = `${toPosix(ctx.cwd)}/${s}`;
  return collapse(s);
}

/** True when `path` is `dir` or lies beneath it (both already normalised). */
export function isInside(path: string, dir: string): boolean {
  const d = dir.replace(/\/+$/, '');
  return path === d || path.startsWith(d + '/');
}

const caseInsensitive = (platform?: NodeJS.Platform): boolean => platform === 'darwin' || platform === 'win32';

const cache = new Map<string, RegExp>();

/** `**` crosses directories, `*` and `?` stay within one path segment. */
export function globToRegExp(glob: string, insensitive = false): RegExp {
  const cacheKey = `${insensitive ? 'i' : 's'}:${glob}`;
  const hit = cache.get(cacheKey);
  if (hit) return hit;
  let body = glob;
  let tail = '';
  if (body.endsWith('/**')) {
    body = body.slice(0, -3);
    tail = '(?:/.*)?'; // the directory itself and everything below it
  }
  let re = '';
  for (let i = 0; i < body.length; i++) {
    const ch = body[i]!;
    if (ch === '*' && body[i + 1] === '*') {
      if (body[i + 2] === '/') {
        re += '(?:.*/)?';
        i += 2;
      } else {
        re += '.*';
        i += 1;
      }
    } else if (ch === '*') re += '[^/]*';
    else if (ch === '?') re += '[^/]';
    else re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  const compiled = new RegExp(`^${re}${tail}$`, insensitive ? 'i' : '');
  cache.set(cacheKey, compiled);
  return compiled;
}

// Match a normalised path against a glob. A glob may be absolute ("/etc/**"),
// home-relative ("~/.ssh/**"), anywhere (starting with "**") or relative to
// the working directory ("config/*.pem").
export function matchGlob(path: string, glob: string, ctx: PathCtx): boolean {
  let g = expandHome(toPosix(glob), toPosix(ctx.home));
  if (!g.startsWith('**') && !isAbsolutePath(g)) g = `${toPosix(ctx.cwd).replace(/\/+$/, '')}/${g}`;
  return globToRegExp(g, caseInsensitive(ctx.platform)).test(path);
}

export function matchAny(path: string, globs: readonly string[], ctx: PathCtx): string | undefined {
  return globs.find((g) => matchGlob(path, g, ctx));
}

/** Replace the home prefix with `~` for display and shareable reports. */
export function tildify(path: string, home: string): string {
  const p = toPosix(path);
  const h = toPosix(home).replace(/\/+$/, '');
  if (h.length > 0 && (p === h || p.startsWith(h + '/'))) return '~' + p.slice(h.length);
  return p;
}
