/**
 * Which address or CIDR entries a stream's lists take, as the dashboard
 * asks it before a write: lorica-config's `Stream::validate` over the
 * source lists (`validate_source_cidrs`, Story 12.6 D-c) and the PROXY
 * trust list (`validate_proxy_protocol`). The nginx import (Story 12.17)
 * asks it of each `allow`, `deny` and `set_real_ip_from` entry, so an
 * entry the server would refuse is reported on its line instead of
 * failing the whole stream at apply.
 *
 * This module's reading is held to the Rust one by `STREAM_CIDR_VECTORS`
 * in `stream-vocabulary.generated.ts`, which `stream-cidrs.test.ts`
 * replays.
 *
 * @module stream-cidrs
 * @author Romain G.
 * @license Apache-2.0
 */

import { isIpv4Mapped, parseIpNetwork, type IpNetwork } from './ip-parse';

/** Why an entry is not read as an address or CIDR. */
const UNREADABLE =
  'Lorica reads no address or CIDR in it (an IPv4 octet takes no leading zero, a prefix no more digits or bits than the address has)';

/**
 * `entry` as the server takes it in `source_allow_cidrs` or
 * `source_deny_cidrs`, or why it refuses it, as a clause: an entry it
 * cannot read, a `/0`, or an IPv4-mapped IPv6 network (a client is
 * judged on its canonical address, so it would never match).
 */
export function readSourceCidr(entry: string): IpNetwork | string {
  const network = parseIpNetwork(entry);
  if (!network) return UNREADABLE;
  if (network.prefix === 0) return 'Lorica refuses a /0 entry';
  if ('v6' in network.address && isIpv4Mapped(network.address.v6)) {
    return 'Lorica refuses an IPv4-mapped IPv6 network there; give the IPv4 network itself';
  }
  return network;
}

/**
 * Why the server refuses `entry` in `proxy_protocol_trusted_cidrs`, as a
 * clause, or null when it takes it: an entry it cannot read, or a `/0`,
 * which would trust every address to name its own client.
 */
export function trustedCidrRefusal(entry: string): string | null {
  const network = parseIpNetwork(entry);
  if (!network) return UNREADABLE;
  if (network.prefix === 0) return 'Lorica refuses a /0 entry, which would trust every address';
  return null;
}

/** The address of `network` as one number, and its width in bits. */
function addressBits(network: IpNetwork): [bigint, number] {
  const [parts, width] = 'v4' in network.address ? [network.address.v4, 8] : [network.address.v6, 16];
  const value = parts.reduce((acc, part) => (acc << BigInt(width)) | BigInt(part), 0n);
  return [value, parts.length * width];
}

/** Whether two networks share an address. Networks of two families share none. */
export function networksOverlap(a: IpNetwork, b: IpNetwork): boolean {
  if ('v4' in a.address !== 'v4' in b.address) return false;
  const [left, bits] = addressBits(a);
  const [right] = addressBits(b);
  const shift = BigInt(bits - Math.min(a.prefix, b.prefix));
  return left >> shift === right >> shift;
}
