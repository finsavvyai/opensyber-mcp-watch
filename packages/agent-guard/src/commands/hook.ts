import { isAgentId } from '../guard/adapters.js';
import { runHook } from '../guard/hook.js';
import { flag } from '../util/args.js';

function readStdin(): Promise<string> {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) {
      resolve('');
      return;
    }
    const chunks: Buffer[] = [];
    process.stdin.on('data', (d: Buffer) => chunks.push(d));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

/** Entry point agents call before a tool runs. Reads the hook payload on stdin. */
export async function hookCommand(args: string[]): Promise<number> {
  const agent = flag(args, '--agent', '');
  if (agent && !isAgentId(agent)) {
    process.stderr.write(`agent-guard: unknown --agent '${agent}'; detecting from the payload instead\n`);
  }
  const input = await readStdin();
  const result = runHook(input, isAgentId(agent) ? { agent } : {});
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  return result.exitCode;
}
