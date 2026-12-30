import dns from 'node:dns/promises';
import net from 'node:net';

/**
 * SSRF protection helpers shared by untrusted outbound-fetch paths.
 *
 * A URL is "safe to contact from the server" only when it:
 *  - parses as a valid URL,
 *  - uses https (unless `allowHttp` is explicitly requested),
 *  - contains no embedded credentials,
 *  - does not target localhost / `.local` / `.internal` / `.localhost`,
 *  - does not resolve to a private, loopback, link-local, metadata, CGNAT,
 *    multicast or otherwise reserved IP address (IPv4 or IPv6).
 */

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp
    .trim()
    .toLowerCase()
    .replace(/^::ffff:/, '');
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // ULA
    if (
      ip.startsWith('fe8') ||
      ip.startsWith('fe9') ||
      ip.startsWith('fea') ||
      ip.startsWith('feb')
    ) {
      return true; // link-local fe80::/10
    }
    if (ip.startsWith('ff')) return true; // multicast
    return false;
  }
  return true;
}

export interface SafeUrlOptions {
  /** Allow plain http:// (default: https only). */
  allowHttp?: boolean;
  /** Custom error message prefix, e.g. "Provider URL". */
  label?: string;
}

export async function assertSafeOutboundUrl(
  inputUrl: string,
  options: SafeUrlOptions = {}
): Promise<URL> {
  const label = options.label ?? 'URL';
  let parsed: URL;
  try {
    parsed = new URL(inputUrl);
  } catch {
    throw new Error(`Please enter a valid ${label}.`);
  }
  const allowedProtocols = options.allowHttp ? ['https:', 'http:'] : ['https:'];
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new Error(`${label} must use ${options.allowHttp ? 'http://' : 'https://'}.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not contain embedded credentials.`);
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost')
  ) {
    throw new Error(`${label} host is not allowed.`);
  }
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error(`${label} must not point to a private or reserved IP address.`);
    }
    return parsed;
  }
  const addresses = await dns.lookup(host, { all: true }).catch(() => []);
  if (addresses.length === 0) {
    throw new Error(`Could not resolve ${label} host "${host}".`);
  }
  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr.address)) {
      throw new Error(`${label} resolves to a private or reserved IP address.`);
    }
  }
  return parsed;
}

/**
 * Validates an SMTP host used for server-side connection tests. Rejects
 * loopback / private hosts to prevent pre-setup SSRF and port scanning.
 */
export async function assertSafeOutboundHost(
  rawHost: string,
  label = 'SMTP host'
): Promise<string> {
  const host = rawHost.trim().toLowerCase();
  if (!host) {
    throw new Error(`${label} is required.`);
  }
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost')
  ) {
    throw new Error(`${label} is not allowed.`);
  }
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error(`${label} must not be a private or reserved IP address.`);
    }
    return host;
  }
  const addresses = await dns.lookup(host, { all: true }).catch(() => []);
  if (addresses.length === 0) {
    throw new Error(`Could not resolve ${label} host "${host}".`);
  }
  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr.address)) {
      throw new Error(`${label} resolves to a private or reserved IP address.`);
    }
  }
  return host;
}
