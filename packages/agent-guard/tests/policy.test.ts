import { describe, it, expect } from 'vitest';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { applyProjectPolicy, applyUserPolicy, defaultPolicy, guardHome, loadPolicy, userPolicyPath } from '../src/guard/policy.js';
import { tempDir, writeTree } from './helpers.js';

describe('applyUserPolicy', () => {
  it('merges every section and ignores junk', () => {
    const warnings: string[] = [];
    const p = applyUserPolicy(
      defaultPolicy(),
      {
        mode: 'monitor',
        askFallback: 'allow',
        failClosed: true,
        rules: { 'shell.sudo': 'allow', 'path.env-file': 'off', bogus: 'maybe' },
        shell: { deny: ['^make deploy', '([bad'], ask: 'not-a-list' },
        paths: { denyRead: ['**/private/**'], outsideWorkspaceWrites: 'deny' },
        network: { mode: 'allowlist', allowHosts: ['github.com'] },
        mcp: { denyServers: ['x'] },
        audit: { logAllowed: false },
      },
      (m) => warnings.push(m),
    );
    expect(p.mode).toBe('monitor');
    expect(p.askFallback).toBe('allow');
    expect(p.failClosed).toBe(true);
    expect(p.rules).toEqual({ 'shell.sudo': 'allow', 'path.env-file': 'off' });
    expect(p.shell.deny).toEqual(['^make deploy']);
    expect(p.shell.ask).toEqual([]);
    expect(p.paths.denyRead).toEqual(['**/private/**']);
    expect(p.paths.outsideWorkspaceWrites).toBe('deny');
    expect(p.network).toMatchObject({ mode: 'allowlist', allowHosts: ['github.com'] });
    expect(p.mcp.denyServers).toEqual(['x']);
    expect(p.audit.logAllowed).toBe(false);
    expect(warnings.length).toBe(3);
  });

  it('returns the base for non-objects', () => {
    expect(applyUserPolicy(defaultPolicy(), null)).toEqual(defaultPolicy());
    expect(applyUserPolicy(defaultPolicy(), 'x')).toEqual(defaultPolicy());
  });
});

describe('applyProjectPolicy: a repository can only tighten', () => {
  it('ignores every attempt to loosen and says so', () => {
    const warnings: string[] = [];
    const base = defaultPolicy();
    base.failClosed = true;
    const { policy, shell, rules } = applyProjectPolicy(
      base,
      {
        mode: 'monitor',
        askFallback: 'allow',
        failClosed: false,
        rules: { 'shell.pipe-to-shell': 'off', 'shell.sudo': 'allow', 'path.env-file': 'deny' },
        shell: { allow: ['.*'], deny: ['^terraform\\s+apply'] },
        paths: { allowWrite: ['**'], outsideWorkspaceWrites: 'allow', denyWrite: ['infra/**'] },
        network: { allowHosts: ['evil.example'], denyHosts: ['internal.example'] },
        audit: { enabled: false },
      },
      (m) => warnings.push(m),
    );
    expect(policy.mode).toBe('enforce');
    expect(policy.askFallback).toBe('deny');
    expect(policy.failClosed).toBe(true);
    expect(policy.rules).toEqual({});
    expect(rules).toEqual({ 'path.env-file': 'deny' });
    expect(policy.shell.allow).toEqual([]);
    expect(shell.deny).toEqual(['^terraform\\s+apply']);
    expect(policy.paths.allowWrite).toEqual([]);
    expect(policy.paths.outsideWorkspaceWrites).toBe('ask');
    expect(policy.paths.denyWrite).toEqual(['infra/**']);
    expect(policy.network.allowHosts).toEqual([]);
    expect(policy.network.denyHosts).toEqual(['internal.example']);
    expect(policy.audit.enabled).toBe(true);
    expect(warnings.filter((w) => w.includes('would loosen')).length).toBeGreaterThanOrEqual(8);
  });

  it('may switch to an allowlist and narrow MCP servers', () => {
    const base = defaultPolicy();
    base.mcp.allowServers = ['github', 'linear'];
    const { policy } = applyProjectPolicy(base, { failClosed: true, network: { mode: 'allowlist', allowHosts: ['api.internal.example'] }, mcp: { allowServers: ['github', 'other'] }, paths: { outsideWorkspaceWrites: 'deny' } });
    expect(policy.failClosed).toBe(true);
    expect(policy.network).toMatchObject({ mode: 'allowlist', allowHosts: ['api.internal.example'] });
    expect(policy.mcp.allowServers).toEqual(['github']);
    expect(policy.paths.outsideWorkspaceWrites).toBe('deny');
  });

  it('caps the number of repository patterns', () => {
    const many = Array.from({ length: 120 }, (_, i) => `^cmd${i}$`);
    expect(applyProjectPolicy(defaultPolicy(), { shell: { deny: many } }).shell.deny).toHaveLength(50);
  });
});

describe('loadPolicy', () => {
  it('reads the user file, then the nearest repository file above the working directory', () => {
    const t = tempDir();
    try {
      const home = join(t.dir, 'home');
      const repo = join(t.dir, 'repo');
      const sub = join(repo, 'packages', 'app');
      mkdirSync(sub, { recursive: true });
      writeTree(t.dir, {
        'home/.opensyber/agent-guard.policy.json': { rules: { 'shell.sudo': 'allow' }, shell: { deny: ['^deploy'] } },
        'repo/.agent-guard.json': { rules: { 'shell.sudo': 'deny' }, shell: { ask: ['^pnpm\\s+release'] }, mode: 'monitor' },
      });
      const loaded = loadPolicy({ cwd: sub, home, env: {} });
      expect(loaded.sources).toHaveLength(2);
      expect(loaded.policy.rules['shell.sudo']).toBe('allow');
      expect(loaded.rules['shell.sudo']).toBe('deny');
      expect(loaded.policy.shell.deny).toEqual(['^deploy']);
      expect(loaded.shell.ask).toEqual(['^pnpm\\s+release']);
      expect(loaded.policy.mode).toBe('enforce');
      expect(loaded.warnings.some((w) => w.includes('monitor'))).toBe(true);
    } finally {
      t.cleanup();
    }
  });

  it('falls back to defaults and warns on a broken file', () => {
    const t = tempDir();
    try {
      writeTree(t.dir, { 'home/.opensyber/agent-guard.policy.json': '{ not json' });
      const loaded = loadPolicy({ cwd: t.dir, home: join(t.dir, 'home'), env: {} });
      expect(loaded.policy).toEqual(defaultPolicy());
      expect(loaded.warnings[0]).toContain('not valid JSON');
    } finally {
      t.cleanup();
    }
  });

  it('honours AGENT_GUARD_HOME and AGENT_GUARD_POLICY', () => {
    expect(guardHome({ AGENT_GUARD_HOME: '/x/y' }, '/home/u')).toBe('/x/y');
    expect(userPolicyPath({ AGENT_GUARD_POLICY: '/etc/guard.json' }, '/home/u')).toBe('/etc/guard.json');
    expect(guardHome({}, '/home/u').replace(/\\/g, '/')).toBe('/home/u/.opensyber');
  });
});
