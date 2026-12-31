// Credential shapes. Used to flag secrets in configs and to keep them out of
// reports and the audit log. Values are never printed, only their kind.

interface SecretPattern {
  id: string;
  name: string;
  re: RegExp;
}

const PATTERNS: SecretPattern[] = [
  { id: 'private-key', name: 'private key block', re: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----/g },
  { id: 'aws-access-key', name: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', name: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/g },
  { id: 'slack-token', name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: 'stripe-key', name: 'Stripe live key', re: /\b[sr]k_live_[A-Za-z0-9]{16,}\b/g },
  { id: 'anthropic-key', name: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'openai-key', name: 'OpenAI API key', re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/g },
  { id: 'google-api-key', name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'npm-token', name: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: 'jwt', name: 'JSON Web Token', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
];

export interface SecretHit {
  id: string;
  name: string;
  index: number;
}

export function findSecrets(text: string): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const p of PATTERNS) {
    p.re.lastIndex = 0;
    const m = p.re.exec(text);
    if (m) hits.push({ id: p.id, name: p.name, index: m.index });
  }
  return hits.sort((a, b) => a.index - b.index);
}

/** Replace anything credential-shaped with a `<redacted:kind>` marker. */
export function redact(text: string): string {
  let out = text;
  for (const p of PATTERNS) out = out.replace(p.re, `<redacted:${p.id}>`);
  return out;
}

const SECRET_KEY_NAME = /(token|secret|passw(?:or)?d|api[_-]?key|access[_-]?key|private[_-]?key|credential|authorization|auth[_-]?key|bearer)/i;
const PLACEHOLDER = /^(?:<.*>|\[.*\]|\{\{.*\}\}|your[-_ ].*|.*[-_]here|x{3,}|\*{3,}|changeme|todo|example|placeholder|redacted|\.{3,}|none|null|true|false)$/i;

/** True when the value only points at a secret held elsewhere (env var, input prompt, vault reference). */
export function isIndirectValue(value: string): boolean {
  const v = value.trim();
  return (
    v.length === 0 ||
    /^\$\{?[A-Za-z_][A-Za-z0-9_:.-]*\}?$/.test(v) || // $VAR, ${VAR}, ${env:VAR}, ${input:x}
    /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v) ||
    /^(?:Bearer|Basic|token)\s+\$\{?[A-Za-z_][A-Za-z0-9_:.-]*\}?$/i.test(v) ||
    /^\{env:[A-Za-z_][A-Za-z0-9_]*\}$/.test(v) || // OpenCode
    /^op:\/\//.test(v) || // 1Password reference
    PLACEHOLDER.test(v)
  );
}

/**
 * A literal credential stored next to a key that names one, e.g.
 * `"GITHUB_TOKEN": "abc123…"`. Recognised token shapes count regardless of
 * the key name.
 */
export function isPlaintextSecret(key: string, value: unknown): boolean {
  if (typeof value !== 'string') return false;
  if (isIndirectValue(value)) return false;
  if (findSecrets(value).length > 0) return true;
  const literal = value.replace(/^(?:Bearer|Basic|token)\s+/i, '');
  return SECRET_KEY_NAME.test(key) && literal.length >= 8 && !/\s/.test(literal);
}
