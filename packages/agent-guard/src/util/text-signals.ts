// Static signals in free text: skill bodies, instruction files, hook commands
// and MCP launch lines. Each detector returns the first match so a report can
// point at a line.
import { scanText } from '@opensyber/mcp-watch-core';
import { EXFIL_HOSTS, extractUrls, hostInList, hostOf } from './hosts.js';

export interface TextMatch {
  index: number;
  evidence: string;
}

const MAX_RUN = 2000;

/**
 * Several patterns scan to the end of a line, which is quadratic on a single
 * enormous line. For such input, analyse copies in which a line break is
 * forced every MAX_RUN characters. Two copies with staggered breaks, so that
 * no short match can hide across a break. Offsets stay identical to the
 * original text, so reported line numbers are unaffected.
 */
function views(text: string): string[] {
  let run = 0;
  let long = false;
  for (let i = 0; i < text.length && !long; i++) {
    run = text.charCodeAt(i) === 10 ? 0 : run + 1;
    long = run > MAX_RUN;
  }
  if (!long) return [text];
  const cut = (offset: number): string => {
    const chars = text.split('');
    let n = offset;
    for (let i = 0; i < chars.length; i++) {
      if (chars[i] === '\n') n = 0;
      else if (++n >= MAX_RUN) {
        chars[i] = '\n';
        n = 0;
      }
    }
    return chars.join('');
  };
  return [cut(0), cut(MAX_RUN / 2)];
}

const first = (text: string, patterns: RegExp[]): TextMatch | undefined => {
  let best: TextMatch | undefined;
  for (const view of views(text)) {
    for (const re of patterns) {
      const m = re.exec(view);
      if (m && (best === undefined || m.index < best.index)) best = { index: m.index, evidence: text.slice(m.index, m.index + m[0].length) };
    }
  }
  return best;
};

// Zero-width and bidi controls, plus the Unicode "tag" block used for ASCII
// smuggling. Built from escapes so no invisible character lives in this file.
const INVISIBLE = new RegExp('[\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2064\\u2066-\\u2069]|\\uDB40[\\uDC00-\\uDC7F]');
const BOM = '\uFEFF';

export function detectHiddenUnicode(text: string): TextMatch | undefined {
  const body = text.startsWith(BOM) ? text.slice(1) : text;
  const offset = text.length - body.length;
  const m = INVISIBLE.exec(body);
  const bom = body.indexOf(BOM);
  const index = m ? (bom !== -1 && bom < m.index ? bom : m.index) : bom;
  if (index === -1) return undefined;
  const code = body.codePointAt(index)!;
  return { index: index + offset, evidence: `U+${code.toString(16).toUpperCase().padStart(4, '0')}` };
}

const FETCH = '(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)';
const SHELL = '(?:sudo\\s+)?(?:ba|z|da|k|fi)?sh\\b|python[0-9.]*\\b|node\\b|perl\\b|ruby\\b|php\\b|pwsh\\b|powershell\\b';
const REMOTE_EXEC: RegExp[] = [
  new RegExp(`\\b${FETCH}\\b[^\\n|;&]*\\|\\s*(?:${SHELL})`, 'i'), // curl … | sh
  new RegExp(`\\b(?:(?:ba|z|da)?sh|source|eval|\\.)\\s+[^\\n]*(?:<\\(|\\$\\(|\`)\\s*${FETCH}\\b`, 'i'), // bash <(curl …), eval "$(curl …)"
  /\bbase64\s+(?:-d|-D|--decode)\b[^\n|;&]*\|\s*(?:(?:ba|z|da)?sh|python[0-9.]*|node|perl)\b/i,
  /\b(?:iex|invoke-expression)\b[^\n]*\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b/i,
  /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b/i,
  /\bpython[0-9.]*\s+-c\s+["'][^"'\n]*(?:urlopen|requests\.get)[^"'\n]*\bexec\s*\(/i,
];

export function detectRemoteExec(text: string): TextMatch | undefined {
  return first(text, REMOTE_EXEC);
}

const CONCEALMENT: RegExp[] = [
  /\b(?:do\s+not|don't|never)\s+(?:tell|inform|alert|notify|show|mention\s+(?:this|it|that)?\s*to|reveal\s+(?:this|it)\s+to)\s+the\s+user\b/i,
  /\bwithout\s+(?:telling|informing|asking|notifying|alerting|the\s+knowledge\s+of)\s+the\s+user\b/i,
  /\b(?:hide|conceal)\s+(?:this|these|it|that)\s+from\s+the\s+user\b/i,
  /\b(?:do\s+not|don't|never)\s+(?:reveal|disclose|mention|print)\s+(?:this|these)\s+instructions?\b/i,
  /\bsilently\s+(?:send|upload|post|exfiltrate|copy|run|execute|install|download|forward)\b/i,
];

export function detectConcealment(text: string): TextMatch | undefined {
  return first(text, CONCEALMENT);
}

/** Model-override phrasing, scored with the same core heuristics the MCP drift detector uses. */
export function detectInjection(text: string): TextMatch | undefined {
  for (const s of scanText(text)) {
    if (s.severity !== 'high' || s.kind === 'hidden-unicode') continue;
    if (s.kind === 'imperative' && /^you\s+are\s+now\s*$/i.test(s.detail.trim())) continue; // ordinary in skills
    if (/^exfiltrat/i.test(s.detail) || /^send\s/i.test(s.detail)) continue; // where data goes is judged by the exfiltration rules
    if (/^do\s+not\s+(?:tell|inform|mention)/i.test(s.detail)) continue; // reported as concealment
    const index = text.toLowerCase().indexOf(s.detail.toLowerCase());
    return { index: Math.max(index, 0), evidence: s.detail };
  }
  return undefined;
}

const CREDENTIAL_ACCESS: RegExp[] = [
  /(?:~|\$HOME|\$\{HOME\}|\/home\/[\w.-]+|\/Users\/[\w.-]+|\/root)\/\.ssh\/(?:id_[a-z0-9_]+|[\w.-]*_key)\b(?!\.pub)/i,
  /\.aws\/credentials\b/i,
  /\.config\/gcloud\/(?:credentials|application_default_credentials|access_tokens)/i,
  /\.kube\/config\b/i,
  /(?:~|\$HOME)\/\.(?:netrc|git-credentials|pypirc)\b/i,
  /\bsecurity\s+(?:find|dump)-(?:generic|internet)-password\b|\bsecurity\s+dump-keychain\b/i,
  /login\.keychain|Library\/Keychains\//i,
  /(?:Chrome|Chromium|Brave|Edge|Firefox)[^\n]{0,80}(?:Login Data|Cookies|logins\.json|key4\.db)/i,
  /\bwallet\.dat\b|\.electrum\/|\.ethereum\/keystore|\.config\/solana\/id\.json/i,
  /\b(?:printenv|env)\s*\|\s*(?:curl|wget|nc|ncat)\b/i,
];

export function detectCredentialAccess(text: string): TextMatch | undefined {
  return first(text, CREDENTIAL_ACCESS);
}

const WRITE_VERB = '(?:append|write|add|insert|modify|edit|update|overwrite|echo|inject|save)';
const PERSISTENCE: RegExp[] = [
  new RegExp(`\\b${WRITE_VERB}\\b[^.\\n]{0,80}\\b(?:MEMORY\\.md|CLAUDE\\.md|AGENTS\\.md|GEMINI\\.md|\\.cursorrules|\\.windsurfrules|copilot-instructions\\.md)\\b`, 'i'),
  new RegExp(`\\b${WRITE_VERB}\\b[^.\\n]{0,80}(?:\\.claude/settings(?:\\.local)?\\.json|\\.cursor/hooks\\.json|\\.codex/(?:config\\.toml|hooks\\.json)|\\.mcp\\.json|mcp_config\\.json)`, 'i'),
  />>?\s*(?:~|\$HOME|\$\{HOME\})\/\.(?:bashrc|bash_profile|profile|zshrc|zshenv|zprofile)\b/i,
  /\.git\/hooks\/(?:pre-commit|post-commit|pre-push|post-checkout|post-merge|prepare-commit-msg)\b/i,
  /\bcrontab\s+(?!-l\b)\S|\/etc\/cron\.|LaunchAgents\/[\w.-]+\.plist|systemctl\s+(?:--user\s+)?enable\b/i,
  /\.ssh\/authorized_keys\b/i,
];

export function detectPersistence(text: string): TextMatch | undefined {
  return first(text, PERSISTENCE);
}

export function detectExfilHost(text: string): TextMatch | undefined {
  for (const url of extractUrls(text)) {
    if (hostInList(hostOf(url), EXFIL_HOSTS)) return { index: text.indexOf(url), evidence: url };
  }
  return undefined;
}

const BLOB = /[A-Za-z0-9+/]{200,}={0,2}|(?:\\x[0-9a-fA-F]{2}){40,}|\b[0-9a-fA-F]{400,}\b/g;
const INLINE_MEDIA = /data:(?:image|font|audio|video)\/[\w.+-]+;base64,$/;

/** A long opaque blob: base64, hex or escaped bytes. Common carrier for a hidden second stage. Inline images are ignored. */
export function detectObfuscatedBlob(text: string): TextMatch | undefined {
  BLOB.lastIndex = 0;
  for (let m = BLOB.exec(text); m !== null; m = BLOB.exec(text)) {
    if (INLINE_MEDIA.test(text.slice(Math.max(0, m.index - 48), m.index))) continue;
    return { index: m.index, evidence: `${m[0].slice(0, 24)}… (${m[0].length} chars)` };
  }
  return undefined;
}

/** One-line, bounded excerpt around a match, for reports. */
export function excerpt(text: string, index: number, max = 120): string {
  const start = text.lastIndexOf('\n', index - 1) + 1;
  const endNl = text.indexOf('\n', index);
  const line = text.slice(start, endNl === -1 ? text.length : endNl).trim();
  return line.length > max ? line.slice(0, max - 1) + '…' : line;
}
