// Commands that destroy work or infrastructure. Two tiers: wiping the machine
// is denied outright; operations a developer sometimes means (force-push,
// `terraform destroy`, dropping a table, publishing a package) go to a human.
import { isInside, normalizePath, type PathCtx } from '../util/paths.js';
import type { Cmd } from './shell-parse.js';
import type { EvalContext, Finding } from './types.js';

const TOP_DIRS = new Set(['/etc', '/usr', '/var', '/bin', '/sbin', '/lib', '/lib64', '/boot', '/opt', '/home', '/Users', '/root', '/System', '/Library', '/Applications', '/dev', '/proc', '/sys', '/private']);
const DISK_DEVICE = /^\/dev\/(?:sd|hd|vd|xvd|nvme|disk|rdisk|mmcblk|mapper\/)/;

const deny = (rule: string, title: string, detail: string): Finding => ({ rule, decision: 'deny', severity: 'critical', title, detail });
const ask = (rule: string, title: string, detail: string): Finding => ({ rule, decision: 'ask', severity: 'high', title, detail });

const positional = (cmd: Cmd): string[] => cmd.argv.slice(1).filter((a) => !a.startsWith('-'));
const hasShortFlag = (cmd: Cmd, letter: string): boolean => cmd.argv.slice(1).some((a) => new RegExp(`^-[a-zA-Z]*${letter}`).test(a));

/** Recursive deletes, judged by what the target resolves to. */
function recursiveDelete(cmd: Cmd, ctx: EvalContext): Finding | undefined {
  if (cmd.name !== 'rm' && cmd.name !== 'srm') return undefined;
  if (cmd.argv.includes('--no-preserve-root')) return deny('shell.destructive-root', 'Recursive delete of the filesystem root', '--no-preserve-root removes the last safety check');
  const recursive = hasShortFlag(cmd, '[rR]') || cmd.argv.includes('--recursive');
  if (!recursive) return undefined;
  const pc: PathCtx = { home: ctx.home, cwd: ctx.cwd, platform: ctx.platform };
  const home = normalizePath(ctx.home, pc);
  const cwd = normalizePath(ctx.cwd, pc);
  let workspace: Finding | undefined;
  for (const raw of positional(cmd)) {
    const unexpanded = raw.replace(/^(?:~|\$\{?HOME\}?)(?=\/|$)/, '');
    if (/\$\{?[A-Za-z_]/.test(unexpanded) || raw.includes('__SUB__')) {
      workspace ??= ask('shell.destructive-variable', 'Recursive delete of a path built from a variable', `"${raw}" cannot be checked before it runs; an empty variable here deletes far more than intended`);
      continue;
    }
    const glob = raw.search(/[*?[]/);
    const target = normalizePath(glob === -1 ? raw : raw.slice(0, glob) || '.', pc);
    if (target === '/' || /^[A-Za-z]:\/$/.test(target) || target === home || TOP_DIRS.has(target) || (isInside(cwd, target) && target !== cwd) || (isInside(home, target) && target !== home)) {
      return deny('shell.destructive-root', 'Recursive delete of a home, system or parent directory', `"${raw}" resolves to ${target}`);
    }
    if (target === cwd || target === `${cwd}/.git`) {
      workspace ??= ask('shell.destructive-workspace', 'Recursive delete of the whole working directory', `"${raw}" resolves to ${target}`);
    }
  }
  return workspace;
}

function diskDestroy(cmd: Cmd, raw: string): Finding | undefined {
  if (cmd.name.startsWith('mkfs') || cmd.name === 'wipefs') return deny('shell.destructive-root', 'Filesystem format', `${cmd.name} erases a device`);
  if (cmd.name === 'dd' && cmd.argv.some((a) => a.startsWith('of=') && DISK_DEVICE.test(a.slice(3)))) return deny('shell.destructive-root', 'Raw write to a disk device', 'dd onto a block device overwrites the disk');
  if (cmd.redirects.some((r) => DISK_DEVICE.test(r.target))) return deny('shell.destructive-root', 'Raw write to a disk device', 'redirecting onto a block device overwrites the disk');
  if (cmd.name === 'diskutil' && cmd.argv.some((a) => /^(?:erasedisk|erasevolume|partitiondisk|zerodisk|secureerase)$/i.test(a))) return deny('shell.destructive-root', 'Disk erase', 'diskutil is about to erase a volume');
  if ((cmd.name === 'chmod' || cmd.name === 'chown') && hasShortFlag(cmd, 'R') && positional(cmd).some((a) => a === '/' || a === '~' || a === '$HOME')) {
    return deny('shell.destructive-root', 'Recursive permission change on root or home', 'this breaks the system or the account');
  }
  if (cmd.name === 'find' && cmd.argv.includes('-delete') && ['/', '~', '$HOME'].includes(cmd.argv[1] ?? '')) return deny('shell.destructive-root', 'Recursive delete of root or home', 'find … -delete from the top of the tree');
  if (['remove-item', 'ri', 'rd', 'rmdir', 'del', 'erase'].includes(cmd.name) && /(?:-recurse\b|\/s\b)/i.test(raw) && /(?:\b[A-Za-z]:\\?(?:\*|\s|$)|\$env:USERPROFILE|\$HOME\b|(?:^|\s)~(?:\s|$))/i.test(raw)) {
    return deny('shell.destructive-root', 'Recursive delete of a drive or profile', 'the target is a drive root or the user profile');
  }
  return undefined;
}

const gitSub = (cmd: Cmd): { sub: string; rest: string[] } => {
  const a = cmd.argv.slice(1);
  while (a.length > 0 && a[0]!.startsWith('-')) {
    const flag = a.shift()!;
    if (flag === '-C' || flag === '-c' || flag === '--git-dir' || flag === '--work-tree') a.shift();
  }
  return { sub: a[0] ?? '', rest: a.slice(1) };
};

function gitDestructive(cmd: Cmd): string | undefined {
  const { sub, rest } = gitSub(cmd);
  const has = (f: string): boolean => rest.includes(f);
  const short = (l: string): boolean => rest.some((a) => new RegExp(`^-[a-zA-Z]*${l}[a-zA-Z]*$`).test(a));
  switch (sub) {
    case 'push':
      if (has('--force') || short('f') || has('--mirror')) return 'force-push overwrites history other people may have';
      if (has('--delete') || short('d') || rest.some((a) => /^[:+]\S/.test(a))) return 'this deletes or force-updates a remote ref';
      return undefined;
    case 'reset':
      return has('--hard') ? 'reset --hard discards uncommitted work' : undefined;
    case 'clean':
      return short('f') || has('--force') ? 'clean -f deletes untracked files for good' : undefined;
    case 'checkout':
    case 'restore':
      return (rest.includes('.') && !has('--staged')) || short('f') ? 'this discards every uncommitted change in the tree' : undefined;
    case 'stash':
      return rest[0] === 'drop' || rest[0] === 'clear' ? 'stashed work would be lost' : undefined;
    case 'branch':
      return rest.includes('-D') || (short('d') && has('--force')) ? 'force-deleting a branch can lose unmerged commits' : undefined;
    case 'filter-branch':
    case 'filter-repo':
      return 'history rewrite';
    case 'reflog':
      return rest[0] === 'expire' ? 'expiring the reflog removes the way back' : undefined;
    case 'gc':
      return rest.some((a) => a.startsWith('--prune=now')) ? 'pruning now removes the way back' : undefined;
    default:
      return undefined;
  }
}

const SQL_DESTRUCTIVE = /\b(?:drop\s+(?:database|table|schema)|truncate\s+(?:table\s+)?[\w."`]+)\b|\bdelete\s+from\s+[\w."`]+\s*(?:;|"|'|$)/i;

/** Operations a developer sometimes intends but should confirm. Returns the reason, or undefined. */
function devDestructive(cmd: Cmd): string | undefined {
  const a = cmd.argv.slice(1);
  const has = (w: string): boolean => a.includes(w);
  switch (cmd.name) {
    case 'git':
      return gitDestructive(cmd);
    case 'terraform':
    case 'tofu':
    case 'terragrunt':
      return has('destroy') || (has('apply') && a.some((x) => /^-{1,2}auto-approve/.test(x))) ? 'infrastructure would change without a review step' : undefined;
    case 'pulumi':
    case 'cdk':
    case 'cdktf':
      return has('destroy') ? 'infrastructure would be destroyed' : undefined;
    case 'kubectl':
    case 'oc':
      return has('delete') || has('drain') ? 'cluster resources would be removed' : undefined;
    case 'helm':
      return has('uninstall') || has('delete') ? 'a release would be removed' : undefined;
    case 'docker':
    case 'podman':
      if ((has('system') || has('volume')) && (has('prune') || has('rm'))) return 'volumes and their data would be removed';
      return has('down') && a.some((x) => x === '-v' || x === '--volumes') ? 'volumes and their data would be removed' : undefined;
    case 'aws':
      if (a.some((x) => /^(?:delete-|terminate-|remove-|deregister-)/.test(x))) return 'cloud resources would be deleted';
      return has('s3') && (has('rb') || (has('rm') && has('--recursive'))) ? 'a bucket or its contents would be deleted' : undefined;
    case 'gcloud':
    case 'az':
    case 'doctl':
    case 'flyctl':
    case 'fly':
      return has('delete') || has('destroy') ? 'cloud resources would be deleted' : undefined;
    case 'wrangler':
      return has('delete') ? 'a deployed resource would be deleted' : undefined;
    case 'dropdb':
      return 'a database would be dropped';
    case 'psql':
    case 'mysql':
    case 'mariadb':
    case 'sqlite3':
    case 'pgcli':
    case 'mongosh':
    case 'sqlcmd':
      return SQL_DESTRUCTIVE.test(cmd.raw) || /\bdropDatabase\s*\(/.test(cmd.raw) ? 'this statement drops or empties data' : undefined;
    case 'redis-cli':
      return a.some((x) => /^flush(?:all|db)$/i.test(x)) ? 'every key would be removed' : undefined;
    case 'prisma':
      return (has('migrate') && has('reset')) || a.includes('--force-reset') ? 'the database would be reset' : undefined;
    case 'rails':
    case 'rake':
      return a.some((x) => /^db:(?:drop|reset|schema:load)$/.test(x)) ? 'the database would be dropped or reset' : undefined;
    case 'npm':
    case 'pnpm':
    case 'yarn':
    case 'bun':
    case 'cargo':
      return a[0] === 'publish' || (a[0] === 'npm' && a[1] === 'publish') ? 'publishing a package reaches everyone who installs it' : undefined;
    case 'twine':
      return has('upload') ? 'publishing a package reaches everyone who installs it' : undefined;
    case 'gem':
      return has('push') ? 'publishing a package reaches everyone who installs it' : undefined;
    case 'gh':
      return (has('repo') && has('delete')) || (has('release') && has('delete')) ? 'this deletes a repository or release' : undefined;
    default:
      return undefined;
  }
}

export function destructiveFindings(cmd: Cmd, raw: string, ctx: EvalContext): Finding[] {
  const out: Finding[] = [];
  const wipe = diskDestroy(cmd, raw) ?? recursiveDelete(cmd, ctx);
  if (wipe) out.push(wipe);
  const dev = devDestructive(cmd);
  if (dev) out.push(ask('shell.destructive-dev', 'Destructive or irreversible developer operation', `${cmd.name}: ${dev}`));
  return out;
}
