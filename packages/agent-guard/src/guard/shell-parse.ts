// A deliberately small shell reader. It does not execute or expand anything;
// it splits a command line into simple commands so rules can look at what will
// actually run: through `sudo`, `env`, `bash -c`, `eval`, `$(…)`, backticks,
// process substitution, here-strings and here-documents fed to a shell.
//
// It is a seatbelt, not a sandbox: a command assembled at run time from
// variables or decoded data cannot be read statically. The rules treat those
// constructs as suspicious instead of pretending to understand them.

export interface Redirect {
  op: string;
  target: string;
}

export interface Cmd {
  /** Words with quotes removed and wrappers (sudo, env, nohup, timeout…) stripped. */
  argv: string[];
  /** Lower-cased basename of argv[0]; '' for an empty command. */
  name: string;
  raw: string;
  sudo: boolean;
  /** Output redirections (`>`, `>>`, `&>`). Input redirections are folded into argv. */
  redirects: Redirect[];
  /** Pipelines inside `$(…)`, backticks, `<(…)` and `>(…)` of this command. */
  subs: Pipeline[];
  /** Text fed with a here-string (`<<<`). */
  hereString?: string;
}

export type Pipeline = Cmd[];

const MAX_DEPTH = 5;
export const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'ash']);
const KEYWORDS = new Set(['{', '}', '!', 'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until']);

interface Wrapper {
  flagsWithArg: string[];
  positional?: number;
}
const WRAPPERS: Record<string, Wrapper> = {
  sudo: { flagsWithArg: ['-u', '-g', '-p', '-C', '-h', '-r', '-t', '-T', '-U', '-D', '--user', '--group'] },
  doas: { flagsWithArg: ['-u', '-C'] },
  env: { flagsWithArg: ['-u', '--unset', '-C', '--chdir'] },
  nohup: { flagsWithArg: [] },
  time: { flagsWithArg: ['-f', '-o'] },
  command: { flagsWithArg: [] },
  builtin: { flagsWithArg: [] },
  exec: { flagsWithArg: ['-a'] },
  nice: { flagsWithArg: ['-n'] },
  ionice: { flagsWithArg: ['-c', '-n', '-p'] },
  stdbuf: { flagsWithArg: ['-i', '-o', '-e'] },
  timeout: { flagsWithArg: ['-s', '--signal', '-k', '--kill-after'], positional: 1 },
  setsid: { flagsWithArg: [] },
  chronic: { flagsWithArg: [] },
  unbuffer: { flagsWithArg: [] },
  caffeinate: { flagsWithArg: ['-t', '-w'] },
  xargs: { flagsWithArg: ['-I', '-n', '-P', '-L', '-d', '-E', '-s', '-a', '--max-args', '--max-procs', '--replace', '--delimiter'] },
  watch: { flagsWithArg: ['-n', '--interval'] },
  busybox: { flagsWithArg: [] },
};

export function baseName(word: string): string {
  const b = word.replace(/\\/g, '/').split('/').pop() ?? '';
  return b.toLowerCase().replace(/\.exe$/, '');
}

function stripWrappers(words: string[]): { argv: string[]; sudo: boolean } {
  const a = words.slice();
  let sudo = false;
  for (let guard = 0; guard < 20; guard++) {
    while (a.length > 0 && (KEYWORDS.has(a[0]!) || /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(a[0]!))) a.shift();
    const head = baseName(a[0] ?? '');
    const w = WRAPPERS[head];
    if (!w) break;
    if (head === 'sudo' || head === 'doas') sudo = true;
    const before = a.slice();
    a.shift();
    while (a.length > 0 && a[0]!.startsWith('-') && a[0] !== '-') {
      const f = a.shift()!;
      if (f === '--') break;
      if (w.flagsWithArg.includes(f)) a.shift();
    }
    for (let k = 0; k < (w.positional ?? 0); k++) a.shift();
    if (a.length === 0) return { argv: before, sudo }; // the wrapper is the command: bare `env`, `sudo -s`
  }
  return { argv: a, sudo };
}

interface Tok {
  value: string;
  op: boolean;
}

function tokenize(s: string): Tok[] {
  const toks: Tok[] = [];
  let cur = '';
  let has = false;
  let quoted = false;
  const push = (): void => {
    if (has) toks.push({ value: cur, op: false });
    cur = '';
    has = false;
    quoted = false;
  };
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!;
    if (ch === "'") {
      const end = s.indexOf("'", i + 1);
      const stop = end === -1 ? s.length : end;
      cur += s.slice(i + 1, stop);
      has = quoted = true;
      i = stop;
    } else if (ch === '"') {
      i++;
      while (i < s.length && s[i] !== '"') {
        if (s[i] === '\\' && i + 1 < s.length && '"\\$`\n'.includes(s[i + 1]!)) i++;
        cur += s[i];
        i++;
      }
      has = quoted = true;
    } else if (ch === '\\') {
      if (i + 1 < s.length) {
        if (s[i + 1] !== '\n') cur += s[i + 1];
        has = true;
        i++;
      }
    } else if (ch === ' ' || ch === '\t' || ch === '\n') push();
    else if (ch === '>' || ch === '<') {
      let prefix = '';
      if (has && !quoted && /^(?:\d+|&)$/.test(cur)) {
        prefix = cur;
        cur = '';
        has = false;
      } else push();
      let op: string = ch;
      while (i + 1 < s.length && '><|'.includes(s[i + 1]!) && op.length < 3) op += s[++i];
      if (s[i + 1] === '&') {
        i++;
        let fd = '';
        while (i + 1 < s.length && /[\d-]/.test(s[i + 1]!)) fd += s[++i];
        if (fd === '') toks.push({ value: prefix + op, op: true }); // `>& file` is `&> file`
        continue; // otherwise a descriptor copy such as 2>&1: nothing is written to a file
      }
      toks.push({ value: prefix + op, op: true });
    } else {
      cur += ch;
      has = true;
    }
  }
  push();
  return toks;
}

interface Seg {
  raw: string;
  tok: string;
  subs: string[];
  sep: string;
}

function matchParen(s: string, open: number): number {
  let depth = 0;
  let q = '';
  for (let i = open; i < s.length; i++) {
    const ch = s[i]!;
    if (q === "'") {
      if (ch === "'") q = '';
    } else if (ch === '\\') i++;
    else if (q === '"') {
      if (ch === '"') q = '';
    } else if (ch === "'" || ch === '"') q = ch;
    else if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return i;
  }
  return s.length;
}

function splitSegments(s: string): Seg[] {
  const segs: Seg[] = [];
  let raw = '';
  let tok = '';
  let subs: string[] = [];
  let q = '';
  const add = (t: string): void => {
    raw += t;
    tok += t;
  };
  const flush = (sep: string): void => {
    if (raw.trim().length > 0) segs.push({ raw, tok, subs, sep });
    else if (sep === '|' && segs.length > 0) segs[segs.length - 1]!.sep = '|'; // `( … ) | next`: the group is piped on
    raw = '';
    tok = '';
    subs = [];
  };
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!;
    const nx = s[i + 1];
    if (q === "'") {
      add(ch);
      if (ch === "'") q = '';
    } else if (ch === '\\') {
      add(ch + (nx ?? ''));
      i++;
    } else if (ch === '`') {
      let end = i + 1;
      while (end < s.length && s[end] !== '`') end += s[end] === '\\' ? 2 : 1;
      subs.push(s.slice(i + 1, end));
      raw += s.slice(i, end + 1);
      tok += '__SUB__';
      i = end;
    } else if ((ch === '$' || ((ch === '<' || ch === '>') && q === '')) && nx === '(') {
      const end = matchParen(s, i + 1);
      const inner = s.slice(i + 2, end);
      if (!(ch === '$' && inner.startsWith('('))) subs.push(inner); // skip $(( arithmetic ))
      raw += s.slice(i, end + 1);
      tok += '__SUB__';
      i = end;
    } else if (q === '"') {
      add(ch);
      if (ch === '"') q = '';
    } else if (ch === "'" || ch === '"') {
      q = ch;
      add(ch);
    } else if (ch === '#' && (i === 0 || /\s/.test(s[i - 1]!))) {
      while (i + 1 < s.length && s[i + 1] !== '\n') i++;
    } else if (ch === '\n' || ch === ';') flush(';');
    else if (ch === '&' && nx === '&') {
      flush('&&');
      i++;
    } else if (ch === '|' && nx === '|') {
      flush('||');
      i++;
    } else if (ch === '|') {
      if (s[i - 1] === '>') add(ch); // `>|` clobber redirect
      else {
        if (nx === '&') i++;
        flush('|');
      }
    } else if (ch === '&') {
      if (s[i - 1] === '>' || s[i - 1] === '<' || nx === '>') add(ch);
      else flush('&');
    } else if (ch === '(' || ch === ')') flush(';');
    else add(ch);
  }
  flush('');
  return segs;
}

function buildCmd(seg: Seg): Cmd {
  const toks = tokenize(seg.tok);
  const words: string[] = [];
  const redirects: Redirect[] = [];
  let hereString: string | undefined;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    if (!t.op) {
      words.push(t.value);
      continue;
    }
    const base = t.value.replace(/^(?:\d+|&)/, '');
    const target = toks[i + 1];
    if (!target || target.op) continue;
    i++;
    if (base === '<<<') hereString = target.value;
    else if (base.startsWith('<<')) continue; // here-document delimiter
    else if (base.startsWith('>')) redirects.push({ op: t.value, target: target.value });
    else words.push(target.value); // input redirection: the file is read
  }
  const { argv, sudo } = stripWrappers(words);
  return { argv, name: baseName(argv[0] ?? ''), raw: seg.raw.trim(), sudo, redirects, subs: [], ...(hereString !== undefined ? { hereString } : {}) };
}

/** Remove here-document bodies; return the bodies that are fed to a shell so they can be parsed as commands. */
function stripHereDocs(src: string): { text: string; shellBodies: string[] } {
  if (!src.includes('<<')) return { text: src, shellBodies: [] };
  const lines = src.split('\n');
  const out: string[] = [];
  const shellBodies: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    out.push(line);
    const m = /<<(-?)\s*(?:'([^']+)'|"([^"]+)"|\\?([A-Za-z_][A-Za-z0-9_]*))/.exec(line);
    if (!m || line.includes('<<<')) continue;
    const delim = m[2] ?? m[3] ?? m[4]!;
    let j = i + 1;
    const body: string[] = [];
    for (; j < lines.length; j++) {
      const l = m[1] ? lines[j]!.replace(/^\t+/, '') : lines[j]!;
      if (l === delim) break;
      body.push(lines[j]!);
    }
    if (j >= lines.length && body.length === 0) continue;
    if (/(?:^|[|;&(]\s*|\bsudo\s+(?:-\S+\s+)*)(?:ba|z|da|k|a)?sh\b[^|;&]*<</.test(line)) shellBodies.push(body.join('\n'));
    i = j;
  }
  return { text: out.join('\n'), shellBodies };
}

/** True when an interpreter will read its program from standard input. */
export function readsStdin(cmd: Cmd): boolean {
  const args = cmd.argv.slice(1);
  if (args.some((a) => /^-[a-zA-Z]*[cem]$/.test(a) || a === '--eval' || a === '--command' || a === '-p')) return false;
  const positional = args.filter((a) => !a.startsWith('-') || a === '-');
  if (positional.includes('-')) return true;
  if (SHELLS.has(cmd.name) && args.some((a) => /^-[a-zA-Z]*s[a-zA-Z]*$/.test(a))) return true;
  return positional.length === 0;
}

/** Program text that this command will hand to another interpreter. */
function nestedScripts(cmd: Cmd): string[] {
  const scripts: string[] = [];
  const a = cmd.argv;
  if (SHELLS.has(cmd.name)) {
    const ci = a.findIndex((x, idx) => idx > 0 && /^-[a-zA-Z]*c[a-zA-Z]*$/.test(x));
    if (ci !== -1 && a[ci + 1] !== undefined) scripts.push(a[ci + 1]!);
    if (cmd.hereString !== undefined && ci === -1) scripts.push(cmd.hereString);
  } else if (cmd.name === 'eval') scripts.push(a.slice(1).join(' '));
  else if (cmd.name === 'pwsh' || cmd.name === 'powershell') {
    const ci = a.findIndex((x) => /^-(?:c|command)$/i.test(x));
    if (ci !== -1 && a[ci + 1] !== undefined) scripts.push(a.slice(ci + 1).join(' '));
  } else if (cmd.name === 'find') {
    for (let i = 1; i < a.length; i++) {
      if (a[i] !== '-exec' && a[i] !== '-execdir' && a[i] !== '-ok') continue;
      const end = a.findIndex((x, idx) => idx > i && (x === ';' || x === '+'));
      const part = a.slice(i + 1, end === -1 ? a.length : end);
      if (part.length > 0) scripts.push(part.map((p) => (/[\s'"$]/.test(p) ? `'${p.replace(/'/g, `'\\''`)}'` : p)).join(' '));
    }
  }
  return scripts.filter((s) => s.trim().length > 0);
}

/**
 * Split a command line into pipelines of simple commands. Programs passed to
 * `sh -c`, `eval`, `find -exec`, a here-string, a here-document fed to a
 * shell, or `echo … | sh` are parsed too and appended after the top level.
 */
export function parseShell(command: string, depth = 0): Pipeline[] {
  if (depth > MAX_DEPTH || command.trim().length === 0) return [];
  const { text, shellBodies } = stripHereDocs(command);
  const pipelines: Pipeline[] = [];
  let cur: Pipeline = [];
  for (const seg of splitSegments(text)) {
    const cmd = buildCmd(seg);
    for (const sub of seg.subs) cmd.subs.push(...parseShell(sub, depth + 1));
    if (cmd.argv.length === 0 && cmd.redirects.length === 0 && cmd.subs.length === 0) {
      // A bare keyword such as `}` or `done`. `{ a; b; } | next` pipes the group on.
      if (seg.sep === '|' && cur.length === 0 && pipelines.length > 0) cur = pipelines.pop()!;
      else if (seg.sep !== '|' && cur.length > 0) {
        pipelines.push(cur);
        cur = [];
      }
      continue;
    }
    cur.push(cmd);
    if (seg.sep !== '|') {
      pipelines.push(cur);
      cur = [];
    }
  }
  if (cur.length > 0) pipelines.push(cur);

  const nested: Pipeline[] = [];
  for (const body of shellBodies) nested.push(...parseShell(body, depth + 1));
  for (const pipe of pipelines) {
    pipe.forEach((cmd, idx) => {
      for (const script of nestedScripts(cmd)) nested.push(...parseShell(script, depth + 1));
      // `echo 'rm -rf ~' | sh`: the echoed text is the program.
      if ((cmd.name === 'echo' || cmd.name === 'printf') && pipe.slice(idx + 1).some((c) => SHELLS.has(c.name) && readsStdin(c))) {
        nested.push(...parseShell(cmd.argv.slice(1).filter((x) => !/^-[neE]+$/.test(x)).join(' '), depth + 1));
      }
    });
  }
  return [...pipelines, ...nested];
}

/** Every simple command, including those inside substitutions. */
export function allCommands(pipelines: Pipeline[]): Cmd[] {
  const out: Cmd[] = [];
  const visit = (cmd: Cmd): void => {
    out.push(cmd);
    for (const p of cmd.subs) p.forEach(visit);
  };
  for (const p of pipelines) p.forEach(visit);
  return out;
}

/** Pipelines at every level: top level, nested programs and substitutions. */
export function allPipelines(pipelines: Pipeline[]): Pipeline[] {
  const out: Pipeline[] = [];
  const visit = (p: Pipeline): void => {
    out.push(p);
    for (const cmd of p) cmd.subs.forEach(visit);
  };
  pipelines.forEach(visit);
  return out;
}
