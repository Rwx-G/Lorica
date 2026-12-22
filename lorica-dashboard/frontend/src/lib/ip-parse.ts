/**
 * IP address and network text read the way Rust reads it: `Ipv4Addr`,
 * `Ipv6Addr` and `IpAddr` from std, `IpNet` as lorica-config's
 * `parse_cidr` reads one, for the dashboard modules that mirror a
 * lorica-config rule over addresses (`stream-exposure.ts`,
 * `stream-attachments.ts`, `stream-cidrs.ts`). Each of those modules is
 * held to its Rust rule by a vector set it replays, and `ip-parse.test.ts`
 * replays `STREAM_CIDR_VECTORS` against `parseIpNetwork`, so a reading
 * here that drifted from Rust's turns a replay red.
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

/** An address of either family as it is written: an IPv4-mapped IPv6 address stays IPv6. */
export type IpAddress = { v4: number[] } | { v6: number[] };

/** `text` read as Rust's `IpAddr` reads it, or null when it is not an address. */
export function readIp(text: string): IpAddress | null {
  const v4 = ipv4Octets(text);
  if (v4) return { v4 };
  const v6 = ipv6Groups(text);
  return v6 ? { v6 } : null;
}

/** Why Rust's `IpAddr` reads no address in a text: the first spelling rule it breaks. */
export type IpRefusal = 'leading_zero' | 'empty_compression' | 'not_an_address';

/** Each {@link IpRefusal} as a clause about the text ("it ..."). */
export const IP_REFUSAL_REASONS: Readonly<Record<IpRefusal, string>> = {
  leading_zero: 'it writes an IPv4 octet with a leading zero, which Lorica does not read',
  empty_compression: 'its `::` stands for no group, and Lorica reads `::` only for one or more',
  not_an_address: 'it is no IP address',
};

/**
 * Whether `text` writes eight groups or more around one `::`, each a
 * hex group of one to four digits or, last, an IPv4 address counting
 * for two: the `::` would then stand for no group.
 */
function compressesNoGroup(text: string): boolean {
  const halves = text.split('::');
  if (halves.length !== 2) return false;
  const parts = halves.flatMap((half) => (half === '' ? [] : half.split(':')));
  const wellFormed = parts.every(
    (part, i) => /^[0-9a-f]{1,4}$/i.test(part) || (i === parts.length - 1 && ipv4Octets(part) !== null),
  );
  const groups = parts.reduce((count, part) => count + (part.includes('.') ? 2 : 1), 0);
  return wellFormed && groups >= 8;
}

/**
 * `text` read as {@link readIp} reads it, or why it reads no address.
 * Whether it reads one is `readIp`'s answer, which the vectors hold; the
 * reason only names the rule a refused text breaks: an IPv4 part, alone
 * or ending an IPv6 address, of four decimal octets one of which has a
 * leading zero, or groups that leave its `::` standing for none.
 */
export function readIpOrRefusal(text: string): IpAddress | IpRefusal {
  const ip = readIp(text);
  if (ip) return ip;
  const octets = text.slice(text.lastIndexOf(':') + 1).split('.');
  if (octets.length === 4 && octets.every((octet) => /^[0-9]+$/.test(octet)) && octets.some((octet) => /^0[0-9]/.test(octet))) {
    return 'leading_zero';
  }
  return compressesNoGroup(text) ? 'empty_compression' : 'not_an_address';
}

/** Whether the groups of an IPv6 address are an IPv4-mapped address (`::ffff:a.b.c.d`). */
export function isIpv4Mapped(groups: readonly number[]): boolean {
  return groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff;
}

/** An address read as Rust's `IpAddr` reads it, then `to_canonical`: an IPv4-mapped IPv6 address is the IPv4 address it carries. */
export type CanonicalIp = IpAddress;

/** `text` read as a {@link CanonicalIp}, or null when it is not an address. */
export function canonicalIp(text: string): CanonicalIp | null {
  const ip = readIp(text);
  if (!ip || 'v4' in ip || !isIpv4Mapped(ip.v6)) return ip;
  const [high, low] = ip.v6.slice(6);
  return { v4: [high >> 8, high & 0xff, low >> 8, low & 0xff] };
}

/** An address and a prefix length, the address as written (its host bits are kept, as `IpNet` keeps them). */
export interface IpNetwork {
  address: IpAddress;
  prefix: number;
}

/** Leading and trailing Unicode white space, which Rust's `str::trim` removes. */
const SURROUNDING_WHITE_SPACE = /^\p{White_Space}+|\p{White_Space}+$/gu;

/**
 * `text` read as lorica-config's `parse_cidr` reads it, or null: trimmed,
 * then an address and a prefix length, at most two decimal digits up to
 * 32 for IPv4 and three up to 128 for IPv6 (leading zeros allowed there,
 * as `IpNet` reads them), or an address alone, whose prefix is its full
 * length.
 */
export function parseIpNetwork(text: string): IpNetwork | null {
  const trimmed = text.replace(SURROUNDING_WHITE_SPACE, '');
  const slash = trimmed.indexOf('/');
  if (slash === -1) {
    const address = readIp(trimmed);
    if (!address) return null;
    return { address, prefix: 'v4' in address ? 32 : 128 };
  }
  const address = readIp(trimmed.slice(0, slash));
  if (!address) return null;
  const prefixText = trimmed.slice(slash + 1);
  const [digits, bits] = 'v4' in address ? [2, 32] : [3, 128];
  if (!new RegExp(`^[0-9]{1,${digits}}$`).test(prefixText)) return null;
  const prefix = Number(prefixText);
  return prefix <= bits ? { address, prefix } : null;
}
