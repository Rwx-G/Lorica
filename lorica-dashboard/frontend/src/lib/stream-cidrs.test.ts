import { describe, expect, it } from 'vitest';
import { parseIpNetwork } from './ip-parse';
import { canonicalNetwork, networkCoveredBy, networksOverlap, readSourceCidr, trustedCidrRefusal } from './stream-cidrs';
import { STREAM_CIDR_VECTORS } from './stream-vocabulary.generated';

describe('stream CIDR entries, replayed from Stream::validate', () => {
  for (const { entry, refused_as_source, refused_as_trusted } of STREAM_CIDR_VECTORS) {
    it(`${JSON.stringify(entry)}: source list ${refused_as_source ? 'refuses' : 'takes'}, trust list ${refused_as_trusted ? 'refuses' : 'takes'}`, () => {
      expect(typeof readSourceCidr(entry) === 'string').toBe(refused_as_source);
      expect(trustedCidrRefusal(entry) !== null).toBe(refused_as_trusted);
    });
  }
});

describe('networksOverlap', () => {
  const overlap = (a: string, b: string) => networksOverlap(parseIpNetwork(a)!, parseIpNetwork(b)!);

  it('compares on the shorter prefix, host bits of the longer one included', () => {
    expect(overlap('10.0.0.1', '10.0.0.0/8')).toBe(true);
    expect(overlap('10.0.0.0/8', '10.0.0.1')).toBe(true);
    expect(overlap('192.0.2.10/24', '192.0.2.200')).toBe(true);
    expect(overlap('192.0.2.0/25', '192.0.2.128/25')).toBe(false);
    expect(overlap('2001:db8::/32', '2001:db8:1::1')).toBe(true);
    expect(overlap('2001:db8::/32', '2001:db9::1')).toBe(false);
  });

  it('never across families, an IPv4-mapped network included', () => {
    expect(overlap('192.0.2.0/24', '::ffff:192.0.2.10')).toBe(false);
  });
});

describe('canonicalNetwork', () => {
  const canonical = (text: string) => canonicalNetwork(parseIpNetwork(text)!);

  it('reads an IPv4-mapped network as the IPv4 network a client of it is judged in', () => {
    expect(canonical('::ffff:192.0.2.10')).toEqual(parseIpNetwork('192.0.2.10'));
    expect(canonical('::ffff:192.0.2.0/120')).toEqual(parseIpNetwork('192.0.2.0/24'));
    expect(canonical('::ffff:0.0.0.0/96')).toEqual(parseIpNetwork('0.0.0.0/0'));
  });

  it('keeps any other network, and has none for a mapped network wider than the mapped range', () => {
    expect(canonical('2001:db8::/32')).toEqual(parseIpNetwork('2001:db8::/32'));
    expect(canonical('192.0.2.0/24')).toEqual(parseIpNetwork('192.0.2.0/24'));
    expect(canonical('::ffff:0:0/95')).toBeNull();
  });
});

describe('networkCoveredBy', () => {
  const covered = (target: string, cover: string[]) =>
    networkCoveredBy(
      parseIpNetwork(target)!,
      cover.map((c) => parseIpNetwork(c)!),
    );

  it('takes one network that holds it, or several that hold it together', () => {
    expect(covered('192.0.2.10', ['192.0.2.0/24'])).toBe(true);
    expect(covered('192.0.2.0/24', ['192.0.2.0/25', '192.0.2.128/25'])).toBe(true);
    expect(covered('0.0.0.0/0', ['128.0.0.0/1', '0.0.0.0/1'])).toBe(true);
    expect(covered('2001:db8::/32', ['2001:db8::/33', '2001:db8:8000::/33'])).toBe(true);
  });

  it('refuses a gap, a part, another family and an empty list', () => {
    expect(covered('192.0.2.0/24', ['192.0.2.0/25', '192.0.2.192/26'])).toBe(false);
    expect(covered('192.0.2.0/24', ['192.0.2.10'])).toBe(false);
    expect(covered('192.0.2.10', ['::ffff:192.0.2.10'])).toBe(false);
    expect(covered('192.0.2.10', [])).toBe(false);
  });
});
