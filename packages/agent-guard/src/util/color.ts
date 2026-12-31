// Tiny ANSI helper. The package ships with zero runtime dependencies so that
// `npx` and the per-tool-call hook both start instantly.
function colorEnabled(): boolean {
  const env = process.env;
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  if (env.TERM === 'dumb') return false;
  if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== '0') return true;
  return Boolean(process.stdout.isTTY);
}

const on = colorEnabled();
const wrap =
  (open: number, close: number) =>
  (s: string): string =>
    on ? `\u001b[${open}m${s}\u001b[${close}m` : s;

const red = wrap(31, 39);
const bold = wrap(1, 22);

export const c = {
  alert: (s: string) => bold(red(s)),
  red,
  warn: wrap(33, 39),
  info: wrap(36, 39),
  ok: wrap(32, 39),
  magenta: wrap(35, 39),
  dim: wrap(2, 22),
  bold,
};
