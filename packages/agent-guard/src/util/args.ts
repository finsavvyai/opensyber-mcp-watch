/** Value of `--name value` or `--name=value`; `def` when absent. */
export function flag(args: string[], name: string, def = ''): string {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === name) {
      const next = args[i + 1];
      return next !== undefined ? next : def;
    }
    if (a.startsWith(name + '=')) return a.slice(name.length + 1);
  }
  return def;
}

export function hasFlag(args: string[], name: string): boolean {
  return args.some((a) => a === name || a.startsWith(name + '='));
}

/** Comma-separated list flag: `--agent claude,codex`. */
export function listFlag(args: string[], name: string): string[] {
  const raw = flag(args, name, '');
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}
