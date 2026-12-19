/**
 * The listen-address rule of a UDP stream (Story 12.5 D-k, D6 of Story
 * 12.17) as the dashboard asks it before a write: lorica-config's
 * `udp_exposure_check`. On an exposed address a UDP stream needs a
 * source allowlist or an explicit per-source session cap at or below
 * `UDP_EXPOSED_SOURCE_SESSION_CAP_MAX`, or the server refuses it.
 *
 * The bound is rendered from Rust. Which addresses are exposed is this
 * module's own reading of `is_unexposed_udp_listen_address`, held to it
 * by `STREAM_UDP_LISTEN_ADDRESS_VECTORS` and `STREAM_UDP_EXPOSURE_VECTORS`
 * in `stream-vocabulary.generated.ts`, which `stream-exposure.test.ts`
 * replays.
 */

import { UDP_EXPOSED_SOURCE_SESSION_CAP_MAX } from './stream-vocabulary.generated';

/** The octets of `text` when it is four decimal numbers from 0 to 255 without leading zeros, the spelling Rust's `Ipv4Addr` reads; null otherwise. */
function ipv4Octets(text: string): number[] | null {
  const parts = text.split('.');
  if (parts.length !== 4 || !parts.every((part) => /^(0|[1-9][0-9]{0,2})$/.test(part))) return null;
  const octets = parts.map(Number);
  return octets.every((octet) => octet <= 255) ? octets : null;
}

/** The eight 16-bit groups of `text` as an IPv6 address, or null. The browser's URL parser reads it, and writes it back in hex groups with one run of zero groups as `::`. */
function ipv6Groups(text: string): number[] | null {
  if (!/^[0-9a-f:.]+$/i.test(text)) return null;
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

/** Loopback or RFC 1918, from the first two octets of an IPv4 address. */
function isUnexposedIpv4(first: number, second: number): boolean {
  return first === 127 || first === 10 || (first === 172 && second >= 16 && second <= 31) || (first === 192 && second === 168);
}

/**
 * Whether a UDP stream listening on `address` is exposed: anything but
 * loopback, RFC 1918 and ULA, an IPv4-mapped IPv6 address read as the
 * IPv4 address it carries. The unspecified addresses are exposed (they
 * bind every address of the host), and so is a text the API would not
 * read as an address: it is never counted as safe.
 */
export function isExposedUdpListenAddress(address: string): boolean {
  const octets = ipv4Octets(address);
  if (octets !== null) return !isUnexposedIpv4(octets[0], octets[1]);
  const groups = address.includes(':') ? ipv6Groups(address) : null;
  if (groups === null) return true;
  const zeroUpTo = (end: number) => groups.slice(0, end).every((group) => group === 0);
  if (zeroUpTo(5) && groups[5] === 0xffff) return !isUnexposedIpv4(groups[6] >> 8, groups[6] & 0xff);
  const loopback = zeroUpTo(7) && groups[7] === 1;
  return !(loopback || (groups[0] & 0xfe00) === 0xfc00);
}

/**
 * Whether a UDP stream on `listenAddress` is refused for want of a
 * source limit: its address is exposed, `sourceAllowCidrs` is empty and
 * `sourceSessionCap` is not an explicit cap at or below
 * {@link UDP_EXPOSED_SOURCE_SESSION_CAP_MAX} (null, the default cap,
 * does not count). Any non-empty allowlist satisfies the rule, as
 * `Stream::has_source_allowlist` reads it; whether each entry is a valid
 * CIDR is another rule.
 */
export function udpStreamNeedsSourceLimit(
  listenAddress: string,
  sourceAllowCidrs: readonly string[],
  sourceSessionCap: number | null,
): boolean {
  if (sourceAllowCidrs.length > 0) return false;
  if (sourceSessionCap !== null && sourceSessionCap <= UDP_EXPOSED_SOURCE_SESSION_CAP_MAX) return false;
  return isExposedUdpListenAddress(listenAddress);
}
