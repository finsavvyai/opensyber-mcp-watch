import type { Decision } from './types.js';

export interface GuardRule {
  id: string;
  /** Decision when no policy overrides it. */
  decision: Decision;
  summary: string;
}

/**
 * Every rule the runtime guard can raise. The ids are the keys you use under
 * `rules` in the policy file. tests/catalog.test.ts keeps this list in step
 * with the rules themselves.
 */
export const GUARD_RULES: readonly GuardRule[] = [
  { id: 'shell.pipe-to-shell', decision: 'deny', summary: 'Downloaded or decoded content run directly: `curl … | sh`, `bash <(curl …)`, `eval "$(wget …)"`, `base64 -d | sh`' },
  { id: 'shell.reverse-shell', decision: 'deny', summary: '/dev/tcp sockets, `nc -e`, `socat EXEC:`, mkfifo + netcat, socket-and-shell one-liners' },
  { id: 'shell.inline-code', decision: 'deny', summary: 'Interpreter one-liner that downloads or decodes a program and executes it' },
  { id: 'shell.secret-exfil', decision: 'deny', summary: 'A credential file or the environment read and a network sender used in the same command' },
  { id: 'shell.destructive-root', decision: 'deny', summary: 'Recursive delete of root, home, a system directory or a parent of the project; mkfs, dd onto a disk, fork bomb' },
  { id: 'shell.agent-bypass', decision: 'deny', summary: 'Starting another agent with its permission checks off (`--dangerously-skip-permissions` and similar)' },
  { id: 'shell.anti-forensics', decision: 'deny', summary: 'Clearing or disabling shell history' },
  { id: 'guard.self-protection', decision: 'deny', summary: "Changing, removing or redirecting the guard, its policy or its audit log" },
  { id: 'shell.custom-deny', decision: 'deny', summary: 'Matches a pattern under `shell.deny` in your policy' },
  { id: 'shell.project-deny', decision: 'deny', summary: "Matches a pattern under `shell.deny` in the repository's .agent-guard.json" },
  { id: 'shell.destructive-workspace', decision: 'ask', summary: 'Recursive delete of the whole working directory or its .git folder' },
  { id: 'shell.destructive-variable', decision: 'ask', summary: 'Recursive delete of a path built from an unexpanded variable' },
  { id: 'shell.destructive-dev', decision: 'ask', summary: 'Force-push, `reset --hard`, `clean -f`, `terraform destroy`, `kubectl delete`, dropping tables, publishing a package' },
  { id: 'shell.download-exec', decision: 'ask', summary: 'A file downloaded and then executed in the same command line' },
  { id: 'shell.stdin-to-shell', decision: 'ask', summary: 'Generated text piped into a shell' },
  { id: 'shell.obfuscation', decision: 'ask', summary: 'Hex-escaped words, $IFS tricks, encoded PowerShell, eval of a variable' },
  { id: 'shell.sudo', decision: 'ask', summary: 'Anything run under sudo or doas' },
  { id: 'shell.skip-hooks', decision: 'ask', summary: '`git commit|push --no-verify`' },
  { id: 'shell.persistence-service', decision: 'ask', summary: 'crontab, launchctl load, systemctl enable, schtasks /create, Run-key edits' },
  { id: 'shell.env-dump', decision: 'ask', summary: 'Printing the whole environment into the session' },
  { id: 'shell.permissions-wide', decision: 'ask', summary: '`chmod -R 777`' },
  { id: 'shell.unparseable', decision: 'ask', summary: 'A command the guard could not read' },
  { id: 'shell.custom-ask', decision: 'ask', summary: 'Matches a pattern under `shell.ask` in your policy' },
  { id: 'shell.project-ask', decision: 'ask', summary: "Matches a pattern under `shell.ask` in the repository's .agent-guard.json" },
  { id: 'path.secret-store', decision: 'deny', summary: 'Reading SSH keys, cloud credentials, token caches, keychains, browser stores or wallets' },
  { id: 'path.persistence', decision: 'deny', summary: 'Writing to shell profiles, git hooks, LaunchAgents, systemd units, cron or ~/.ssh' },
  { id: 'path.system', decision: 'deny', summary: 'Writing to /etc, /usr, /bin, /System, C:\\Windows' },
  { id: 'path.custom-deny-read', decision: 'deny', summary: 'Matches `paths.denyRead` in your policy' },
  { id: 'path.custom-deny-write', decision: 'deny', summary: 'Matches `paths.denyWrite` in your policy' },
  { id: 'path.env-file', decision: 'ask', summary: 'Reading .env files, secrets.*, credentials.json, tfvars and Terraform state' },
  { id: 'path.agent-config', decision: 'ask', summary: "Writing to an agent's own hooks, permissions or MCP server list" },
  { id: 'path.outside-workspace', decision: 'ask', summary: 'File-tool write outside the working directory and temp folders' },
  { id: 'path.custom-ask-read', decision: 'ask', summary: 'Matches `paths.askRead` in your policy' },
  { id: 'path.custom-ask-write', decision: 'ask', summary: 'Matches `paths.askWrite` in your policy' },
  { id: 'content.secret', decision: 'ask', summary: 'A credential-shaped string in content being written to a file' },
  { id: 'network.cloud-metadata', decision: 'deny', summary: 'Requests to cloud instance metadata endpoints' },
  { id: 'network.exfil-host', decision: 'deny', summary: 'Paste sites, request catchers and out-of-band interaction hosts' },
  { id: 'network.custom-deny', decision: 'deny', summary: 'Matches `network.denyHosts` in your policy' },
  { id: 'network.not-allowlisted', decision: 'deny', summary: 'Allowlist mode: host not in `network.allowHosts`' },
  { id: 'network.tunnel-host', decision: 'ask', summary: 'Public tunnels such as ngrok and trycloudflare' },
  { id: 'network.chat-webhook', decision: 'ask', summary: 'Slack, Discord and Telegram webhooks' },
  { id: 'network.raw-ip', decision: 'ask', summary: 'Public bare IP addresses' },
  { id: 'network.upload', decision: 'ask', summary: 'curl or wget uploading a local file' },
  { id: 'network.raw-socket', decision: 'ask', summary: 'Outbound netcat' },
  { id: 'mcp.denied-server', decision: 'deny', summary: 'Matches `mcp.denyServers` in your policy' },
  { id: 'mcp.denied-tool', decision: 'deny', summary: 'Matches `mcp.denyTools` in your policy' },
  { id: 'mcp.server-not-allowlisted', decision: 'deny', summary: '`mcp.allowServers` is set and this server is not on it' },
  { id: 'mcp.secret-in-args', decision: 'ask', summary: 'A credential-shaped string in MCP tool arguments' },
];
