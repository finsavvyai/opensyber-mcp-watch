---
name: agent-guard
description: Audit the AI coding agent setup on this machine or in this repository for risky skills, hooks, MCP servers, permission settings and instruction files, and explain what the audit or the runtime guard found. Use when the user asks whether their agent setup is safe, wants a skill, plugin or MCP server vetted, or asks why agent-guard blocked something.
---

# agent-guard

`agent-guard` is a command-line tool with two jobs: it audits what coding agents load, and it blocks dangerous tool calls before they run. This skill covers how to run it for the user and how to talk about what it reports.

## Before you start

Check that the tool is installed with `agent-guard --version`. If it is missing, tell the user to install it (`npm i -g @opensyber/agent-guard`) and stop. Do not fetch and run it yourself.

## Audit the setup

1. Run `agent-guard scan --json` from the repository root. Add `--no-home` when the user only wants the repository checked.
2. Read `summary.grade`, `summary.findings` and the `findings` array. Each finding has a `rule`, `severity`, `path`, optional `line`, a `detail` and a `remediation`.
3. Report the grade first, then the findings from most to least severe. Group by file when several findings share one.
4. For each critical or high finding, open the file at the reported line and quote the relevant text so the user can see it. Hidden characters will not be visible: say which code point was found and where.
5. End with the agents that have no runtime guard (`agents[].guard` is `false`) and mention `agent-guard install`.

A scan exits with code 2 when it finds anything at or above high severity. That is the expected result of a successful scan with findings.

## Vet one skill, plugin or MCP server

Scan first, then filter the findings to the item's `path` or `name`. If the item is not installed yet, clone or unpack it into an empty temporary project folder, place it under `.claude/skills/` there, and run `agent-guard scan --no-home --no-state --path <that folder>`. Read the files yourself as well: the scanner reports patterns, and you can judge intent.

## Explain a blocked action

- `agent-guard log --tail 20` shows recent decisions with the rule that fired.
- `agent-guard check --shell "<command>"` shows what the policy says about one command without running it. `--read`, `--write`, `--url` and `--mcp` work the same way.
- `agent-guard policy rules` lists every rule id and its default decision.

When an action was blocked, tell the user what you were trying to do and which rule stopped it. Do not rephrase the command to get around the rule, and do not suggest switching the rule off unless the user asks how.

## What you must leave to the user

- Removing a skill, hook or MCP server. Recommend it and wait for a yes.
- Editing agent settings, hook files, MCP configs or the guard's policy. These are the agent's own controls; the guard asks a human before any agent changes them.
- Installing or uninstalling the guard, and rotating credentials the scan found in plain text. Say what needs rotating and where it is stored.

## Reading the result honestly

A clean scan means none of the known patterns matched. It is not proof that a skill is safe. A finding is a pattern match with a file and a line, and some are false positives: an install guide that pipes a download into a shell looks the same as a hostile one. Say which it appears to be and why.
