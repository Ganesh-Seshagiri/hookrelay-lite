import dns from 'node:dns/promises';
import ipaddr from 'ipaddr.js';

/**
 * Checks if an IP address is private, loopback, link-local, or otherwise non-public.
 */
export function isPrivateOrRestrictedIp(ip: string): boolean {
  if (!ipaddr.isValid(ip)) return true;

  let parsed = ipaddr.parse(ip);
  if (parsed.kind() === 'ipv6') {
    const v6 = parsed as ipaddr.IPv6;
    if (v6.isIPv4MappedAddress()) {
      parsed = v6.toIPv4Address();
    } else {
      return v6.range() !== 'unicast';
    }
  }

  return (parsed as ipaddr.IPv4).range() !== 'unicast';
}

/**
 * Validates an endpoint URL to ensure HTTPS (unless allowed in dev) and prevent SSRF.
 */
export async function validateEndpointUrl(
  rawUrl: string,
  options: { allowHttp: boolean; blockPrivateRanges: boolean },
): Promise<void> {
  const url = new URL(rawUrl);

  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('URL must use http or https');
  }

  if (url.protocol === 'http:' && !options.allowHttp) {
    throw new Error('Only HTTPS URLs are allowed');
  }

  if (!options.blockPrivateRanges) return;

  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    throw new Error('SSRF blocked: localhost is not allowed');
  }

  if (ipaddr.isValid(hostname)) {
    if (isPrivateOrRestrictedIp(hostname)) {
      throw new Error(`SSRF blocked: restricted IP ${hostname}`);
    }
    return;
  }

  const records = await dns.lookup(hostname, { all: true });
  for (const record of records) {
    if (isPrivateOrRestrictedIp(record.address)) {
      throw new Error(`SSRF blocked: ${hostname} resolves to restricted IP ${record.address}`);
    }
  }
}
