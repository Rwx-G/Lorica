/**
 * IP address text read the way Rust's `Ipv4Addr`, `Ipv6Addr` and `IpAddr`
 * read it, for the dashboard modules that mirror a lorica-config rule
 * over addresses (`stream-exposure.ts`, `stream-attachments.ts`). Each of
 * those modules is held to its Rust rule by a vector set it replays, so
 * a reading here that drifted from Rust's turns those replays red.
 *
 * @module ip-parse
 * @author Romain G.
 * @license Apache-2.0
 */

/** The octets of `text` when it is four decimal numbers from 0 to 255 without leading zeros, the spelling Rust's `Ipv4Addr` reads; null otherwise. */
export function ipv4Octets(text: string): number[] | null {
  const parts = text.split('.');
  if (parts.length !== 4 || !parts.every((part) => /^(0|[1-9][0-9]{0,2})$/.test(part))) return null;
  const octets = parts.map(Number);
  return octets.every((octet) => octet <= 255) ? octets : null;
}

/** The eight 16-bit groups of `text` as an IPv6 address, or null. The browser's URL parser reads it, and writes it back in hex groups with one run of zero groups as `::`. */
export function ipv6Groups(text: string): number[] | null {
  if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(':')) return null;
  let host: string;
  try {
    host = new URL(`http://[${text}]/`).hostname;
  } catch {
    return null;
  }
  const groupsOf = (part: string) => (part === '' ? [] : part.split(':').map((group) => parseInt(group, 16)));
  const [head, tail] = host.slice(1, -1).split('::');
  if (tail === undefined) return groupsOf(head);
  const before = groupsOf(head);
  const after = groupsOf(tail);
  return [...before, ...new Array<number>(8 - before.length - after.length).fill(0), ...after];
}

/** An address read as Rust's `IpAddr` reads it, then `to_canonical`: an IPv4-mapped IPv6 address is the IPv4 address it carries. */
export type CanonicalIp = { v4: number[] } | { v6: number[] };

/** `text` read as a {@link CanonicalIp}, or null when it is not an address. */
export function canonicalIp(text: string): CanonicalIp | null {
  const v4 = ipv4Octets(text);
  if (v4) return { v4 };
  const v6 = ipv6Groups(text);
  if (!v6) return null;
  const mapped = v6.slice(0, 5).every((group) => group === 0) && v6[5] === 0xffff;
  return mapped ? { v4: [v6[6] >> 8, v6[6] & 0xff, v6[7] >> 8, v6[7] & 0xff] } : { v6 };
}
