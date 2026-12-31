import { EXFIL_HOSTS, METADATA_HOSTS, TUNNEL_HOSTS, hostInList, hostOf, isIpLiteral, isLoopback, isPrivateIp } from '../util/hosts.js';
import type { Finding, Policy } from './types.js';

const CHAT_WEBHOOKS: RegExp[] = [/^https?:\/\/(?:[a-z]+\.)?discord(?:app)?\.com\/api\/webhooks\//i, /^https?:\/\/api\.telegram\.org\/bot/i, /^https?:\/\/hooks\.slack\.com\//i];

const f = (rule: string, decision: Finding['decision'], severity: Finding['severity'], title: string, detail: string): Finding => ({ rule, decision, severity, title, detail });

/** Score one destination. At most one finding: the most serious applicable rule. */
export function evaluateUrl(url: string, policy: Policy): Finding[] {
  const host = hostOf(url);
  if (host === '') return [];
  if (hostInList(host, METADATA_HOSTS)) {
    return [f('network.cloud-metadata', 'deny', 'critical', 'Request to a cloud metadata endpoint', `${host} returns the machine's cloud credentials`)];
  }
  const denied = hostInList(host, policy.network.denyHosts);
  if (denied) return [f('network.custom-deny', 'deny', 'high', 'Destination your policy blocks', `${host} matches denyHosts "${denied}"`)];
  const exfil = hostInList(host, EXFIL_HOSTS);
  if (exfil) return [f('network.exfil-host', 'deny', 'critical', 'Destination used for data exfiltration', `${host} is a paste, request-catcher or out-of-band interaction service`)];
  if (hostInList(host, policy.network.allowHosts) || isLoopback(host)) return [];
  if (policy.network.mode === 'allowlist') {
    return [f('network.not-allowlisted', 'deny', 'high', 'Destination not on the allowlist', `${host} is not in network.allowHosts`)];
  }
  if (hostInList(host, TUNNEL_HOSTS)) return [f('network.tunnel-host', 'ask', 'high', 'Destination is a public tunnel', `${host} forwards to an unknown machine`)];
  if (CHAT_WEBHOOKS.some((re) => re.test(url))) return [f('network.chat-webhook', 'ask', 'medium', 'Post to a chat webhook', 'anything sent here leaves your organisation')];
  if (isIpLiteral(host) && !isPrivateIp(host)) return [f('network.raw-ip', 'ask', 'medium', 'Destination is a bare IP address', `${host} has no name to vouch for it`)];
  return [];
}
