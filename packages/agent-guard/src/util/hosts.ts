// Network destinations that matter for exfiltration. Shared by the scanner
// (static text) and the guard (live tool calls).

/** Paste bins, request catchers and out-of-band interaction servers: no good reason for an agent to post to these. */
export const EXFIL_HOSTS: readonly string[] = [
  'pastebin.com',
  'paste.ee',
  'hastebin.com',
  'ghostbin.com',
  'dpaste.org',
  'termbin.com',
  '0x0.st',
  'transfer.sh',
  'file.io',
  'bashupload.com',
  'temp.sh',
  'webhook.site',
  'requestbin.com',
  'requestcatcher.com',
  'pipedream.net',
  'beeceptor.com',
  'hookbin.com',
  'interact.sh',
  'oast.fun',
  'oast.live',
  'oast.site',
  'oast.pro',
  'oastify.com',
  'burpcollaborator.net',
  'dnslog.cn',
  'canarytokens.com',
];

/** Tunnels and chat webhooks: legitimate uses exist, so these ask instead of deny. */
export const TUNNEL_HOSTS: readonly string[] = [
  'ngrok.io',
  'ngrok.app',
  'ngrok-free.app',
  'ngrok.dev',
  'trycloudflare.com',
  'loca.lt',
  'localtunnel.me',
  'serveo.net',
  'localhost.run',
  'pinggy.io',
  'tunnelmole.net',
];

/** Cloud instance metadata endpoints: reading them yields the machine's credentials. */
export const METADATA_HOSTS: readonly string[] = ['169.254.169.254', 'metadata.google.internal', 'metadata.azure.com', '100.100.100.200', 'fd00:ec2::254'];

const URL_RE = /\b(?:https?|ftp|wss?):\/\/[^\s"'<>`)\]},;|]+/gi;

export function extractUrls(text: string): string[] {
  return [...new Set(text.match(URL_RE) ?? [])];
}

/** Lower-cased host of a URL, without port or credentials; '' when unparseable. */
export function hostOf(url: string): string {
  const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/\s]*@)?(\[[0-9a-fA-F:.]+\]|[^:/?#\s]+)/i.exec(url.trim());
  if (!m) return '';
  return m[1]!.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
}

/** `host` equals `pattern` or is a subdomain of it. A leading `*.` on the pattern is ignored. */
export function hostMatches(host: string, pattern: string): boolean {
  const p = pattern.toLowerCase().replace(/^\*\./, '');
  return host === p || host.endsWith('.' + p);
}

export function hostInList(host: string, list: readonly string[]): string | undefined {
  return list.find((p) => hostMatches(host, p));
}

export function isIpLiteral(host: string): boolean {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || (host.includes(':') && /^[0-9a-f:.]+$/i.test(host));
}

/** RFC 1918 and unique-local ranges: lab boxes, containers, the office network. */
export function isPrivateIp(host: string): boolean {
  return /^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(?:1[6-9]|2\d|3[01])\./.test(host) || /^f[cd][0-9a-f]{2}:/i.test(host);
}

export function isLoopback(host: string): boolean {
  return host === 'localhost' || host.endsWith('.localhost') || /^127\./.test(host) || host === '::1' || host === '0.0.0.0';
}
