// A small TOML reader — enough for Codex's config.toml (tables, arrays of
// tables, dotted and quoted keys, strings, numbers, booleans, arrays and inline
// tables). It reads untrusted files from cloned repositories, so tables are
// prototype-less and a parse error throws instead of guessing.

export type TomlValue = string | number | boolean | TomlValue[] | TomlTable;
export interface TomlTable {
  [key: string]: TomlValue;
}

const newTable = (): TomlTable => Object.create(null) as TomlTable;
const isTable = (v: unknown): v is TomlTable => v !== null && typeof v === 'object' && !Array.isArray(v);

export function parseToml(src: string): TomlTable {
  const s = src.replace(/\r\n/g, '\n');
  let i = 0;
  const root = newTable();
  let current = root;

  const fail = (msg: string): never => {
    throw new Error(`TOML parse error at offset ${i}: ${msg}`);
  };
  const skipSpace = (): void => {
    while (s[i] === ' ' || s[i] === '\t') i++;
  };
  const skipComment = (): void => {
    if (s[i] === '#') while (i < s.length && s[i] !== '\n') i++;
  };
  const skipTrivia = (): void => {
    for (;;) {
      skipSpace();
      skipComment();
      if (s[i] !== '\n') return;
      i++;
    }
  };
  const endOfLine = (): void => {
    skipSpace();
    skipComment();
    if (i < s.length && s[i] !== '\n') fail('expected end of line');
  };

  const ESCAPES: Record<string, string> = { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f', '"': '"', '\\': '\\' };

  function basicString(multi: boolean): string {
    let out = '';
    for (;;) {
      if (i >= s.length) fail('unterminated string');
      const ch = s[i]!;
      if (multi ? s.startsWith('"""', i) : ch === '"') {
        i += multi ? 3 : 1;
        return out;
      }
      if (!multi && ch === '\n') fail('newline in string');
      if (ch !== '\\') {
        out += ch;
        i++;
        continue;
      }
      const e = s[i + 1] ?? '';
      if (e === 'u' || e === 'U') {
        const len = e === 'u' ? 4 : 8;
        const hex = s.slice(i + 2, i + 2 + len);
        if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== len) fail('bad unicode escape');
        out += String.fromCodePoint(parseInt(hex, 16));
        i += 2 + len;
      } else if (multi && (e === '\n' || e === ' ' || e === '\t')) {
        i++;
        while (s[i] === '\n' || s[i] === ' ' || s[i] === '\t') i++;
      } else if (e in ESCAPES) {
        out += ESCAPES[e];
        i += 2;
      } else fail('bad escape');
    }
  }

  function literalString(multi: boolean): string {
    const close = multi ? "'''" : "'";
    const end = s.indexOf(close, i);
    if (end === -1) fail('unterminated string');
    const out = s.slice(i, end);
    if (!multi && out.includes('\n')) fail('newline in string');
    i = end + close.length;
    return out;
  }

  function stringValue(): string {
    if (s.startsWith('"""', i)) {
      i += 3;
      if (s[i] === '\n') i++;
      return basicString(true);
    }
    if (s.startsWith("'''", i)) {
      i += 3;
      if (s[i] === '\n') i++;
      return literalString(true);
    }
    if (s[i] === '"') {
      i++;
      return basicString(false);
    }
    i++;
    return literalString(false);
  }

  function key(): string[] {
    const parts: string[] = [];
    for (;;) {
      skipSpace();
      if (s[i] === '"' || s[i] === "'") parts.push(stringValue());
      else {
        const m = /^[A-Za-z0-9_-]+/.exec(s.slice(i, i + 256));
        if (!m) fail('expected key');
        parts.push(m![0]);
        i += m![0].length;
      }
      skipSpace();
      if (s[i] !== '.') return parts;
      i++;
    }
  }

  function scalar(): TomlValue {
    const start = i;
    while (i < s.length && !',]}\n#'.includes(s[i]!)) i++;
    const raw = s.slice(start, i).trim();
    if (raw === '') fail('expected value');
    if (raw === 'true') return true;
    if (raw === 'false') return false;
    const numeric = raw.replace(/_/g, '');
    if (/^[+-]?(\d+)(\.\d+)?([eE][+-]?\d+)?$/.test(numeric) || /^0[xob][0-9a-fA-F]+$/.test(numeric)) return Number(numeric);
    // dates, times, inf and nan are kept as text; anything else is a syntax error
    if (!/^[+-]?(?:inf|nan)$/.test(raw) && !/^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:\d{2})?)?$/.test(raw) && !/^\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/.test(raw)) {
      fail(`invalid value '${raw.slice(0, 40)}'`);
    }
    return raw;
  }

  function value(): TomlValue {
    const ch = s[i];
    if (ch === '"' || ch === "'") return stringValue();
    if (ch === '[') {
      i++;
      const arr: TomlValue[] = [];
      for (;;) {
        skipTrivia();
        if (s[i] === ']') break;
        arr.push(value());
        skipTrivia();
        if (s[i] === ',') i++;
        else if (s[i] !== ']') fail('expected , or ] in array');
      }
      i++;
      return arr;
    }
    if (ch === '{') {
      i++;
      const t = newTable();
      for (;;) {
        skipTrivia();
        if (s[i] === '}') break;
        assign(t);
        skipTrivia();
        if (s[i] === ',') i++;
        else if (s[i] !== '}') fail('expected , or } in inline table');
      }
      i++;
      return t;
    }
    return scalar();
  }

  function descend(from: TomlTable, path: string[]): TomlTable {
    let t = from;
    for (const k of path) {
      const existing = t[k];
      if (existing === undefined) {
        const created = newTable();
        t[k] = created;
        t = created;
      } else if (Array.isArray(existing)) {
        const last = existing[existing.length - 1];
        if (!isTable(last)) fail(`key '${k}' is not a table`);
        t = last as TomlTable;
      } else if (isTable(existing)) t = existing;
      else fail(`key '${k}' is not a table`);
    }
    return t;
  }

  function assign(into: TomlTable): void {
    const k = key();
    if (s[i] !== '=') fail('expected =');
    i++;
    skipSpace();
    const v = value();
    descend(into, k.slice(0, -1))[k[k.length - 1]!] = v;
  }

  for (;;) {
    skipTrivia();
    if (i >= s.length) break;
    if (s[i] === '[') {
      const arrayOfTables = s[i + 1] === '[';
      i += arrayOfTables ? 2 : 1;
      const k = key();
      if (!s.startsWith(arrayOfTables ? ']]' : ']', i)) fail('expected ]');
      i += arrayOfTables ? 2 : 1;
      if (arrayOfTables) {
        const parent = descend(root, k.slice(0, -1));
        const name = k[k.length - 1]!;
        const list = parent[name];
        const entry = newTable();
        if (list === undefined) parent[name] = [entry];
        else if (Array.isArray(list)) list.push(entry);
        else fail(`key '${name}' is not an array of tables`);
        current = entry;
      } else current = descend(root, k);
    } else assign(current);
    endOfLine();
  }
  return root;
}
