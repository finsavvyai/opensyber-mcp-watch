import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { Severity } from '../guard/types.js';
import { formatJson, formatMarkdown, formatSarif, formatText } from '../scan/report.js';
import { runScan } from '../scan/scan.js';
import { flag, hasFlag } from '../util/args.js';
import { c } from '../util/color.js';

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export async function scanCommand(args: string[]): Promise<number> {
  const failOn = flag(args, '--fail-on', 'high');
  if (failOn !== 'none' && !(failOn in RANK)) {
    process.stderr.write(c.alert(`Invalid --fail-on '${failOn}'. Use critical, high, medium, low or none.\n`));
    return 64;
  }
  const path = flag(args, '--path', '');
  const report = runScan({
    ...(path ? { cwd: resolve(path) } : {}),
    includeHome: !hasFlag(args, '--no-home'),
    useState: !hasFlag(args, '--no-state'),
  });

  const body = hasFlag(args, '--json') ? formatJson(report) : hasFlag(args, '--sarif') ? formatSarif(report) : hasFlag(args, '--md') ? formatMarkdown(report) : formatText(report);
  const out = flag(args, '--out', '');
  if (out) {
    writeFileSync(resolve(out), body);
    process.stderr.write(c.dim(`report written to ${out} (grade ${report.summary.grade}, ${report.findings.length} findings)\n`));
  } else process.stdout.write(body);

  if (failOn === 'none') return 0;
  const threshold = RANK[failOn as Severity];
  return report.findings.some((f) => RANK[f.severity] >= threshold && f.severity !== 'info') ? 2 : 0;
}
