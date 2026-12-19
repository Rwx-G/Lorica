import { describe, expect, it } from 'vitest';
import { canonicalIp, parseIpNetwork, readIp } from './ip-parse';
import { STREAM_CIDR_VECTORS } from './stream-vocabulary.generated';

describe('parseIpNetwork, replayed from parse_cidr', () => {
  it('has vectors to replay', () => {
    expect(STREAM_CIDR_VECTORS.length).toBeGreaterThan(0);
  });

  // Rust writes the network it read; reading that text back gives the
  // same network as reading the entry, or both read none.
  for (const { entry, network } of STREAM_CIDR_VECTORS) {
    it(`reads ${JSON.stringify(entry)} as ${network ?? 'no network'}`, () => {
      const read = parseIpNetwork(entry);
      if (network === null) {
        expect(read).toBeNull();
      } else {
        expect(read).not.toBeNull();
        expect(read).toEqual(parseIpNetwork(network));
      }
    });
  }
});

describe('readIp and canonicalIp', () => {
  it('keeps the family an address is written in, and canonicalIp unmaps', () => {
    expect(readIp('::ffff:192.0.2.10')).toEqual({ v6: [0, 0, 0, 0, 0, 0xffff, 0xc000, 0x020a] });
    expect(canonicalIp('::ffff:192.0.2.10')).toEqual({ v4: [192, 0, 2, 10] });
    expect(canonicalIp('2001:db8::1')).toEqual({ v6: [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1] });
  });
});
