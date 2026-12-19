import { describe, expect, it } from 'vitest';
import { canonicalIp, parseIpNetwork, readIp, readIpOrRefusal } from './ip-parse';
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

describe('readIpOrRefusal', () => {
  // An entry with no prefix and no surrounding space is read by
  // parse_cidr as an `IpAddr`, so its network says whether Rust reads it.
  const addresses = STREAM_CIDR_VECTORS.filter(({ entry }) => entry === entry.trim() && !entry.includes('/'));

  it('reads an address exactly when Rust does', () => {
    expect(addresses.length).toBeGreaterThan(0);
    for (const { entry, network } of addresses) {
      expect(typeof readIpOrRefusal(entry) === 'object', entry).toBe(network !== null);
    }
  });

  it('names the rule a refused address breaks', () => {
    expect(readIpOrRefusal('010.0.0.1')).toBe('leading_zero');
    expect(readIpOrRefusal('10.0.0.01')).toBe('leading_zero');
    expect(readIpOrRefusal('::ffff:010.0.0.1')).toBe('leading_zero');
    expect(readIpOrRefusal('1::2:3:4:5:6:7:8')).toBe('empty_compression');
    expect(readIpOrRefusal('1::2::3')).toBe('not_an_address');
    expect(readIpOrRefusal('256.0.0.1')).toBe('not_an_address');
    expect(readIpOrRefusal('backend.example.com')).toBe('not_an_address');
  });
});

describe('readIp and canonicalIp', () => {
  it('keeps the family an address is written in, and canonicalIp unmaps', () => {
    expect(readIp('::ffff:192.0.2.10')).toEqual({ v6: [0, 0, 0, 0, 0, 0xffff, 0xc000, 0x020a] });
    expect(canonicalIp('::ffff:192.0.2.10')).toEqual({ v4: [192, 0, 2, 10] });
    expect(canonicalIp('2001:db8::1')).toEqual({ v6: [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1] });
  });
});
