import { describe, it, expect } from 'vitest';

import type { RouteResponse, StreamResponse } from './api';
import {
  acmeAutoRenews,
  acmeRenewable,
  certificateUsers,
  daysLeftTier,
  streamCertificateIds,
  usageSummary,
  validCertificateDomain,
} from './cert-usage';

function stream(id: string, served: string[], presented: string | null): StreamResponse {
  return {
    id,
    name: `stream-${id}`,
    tls_terminate: served.length > 0 ? { certificate_ids: served } : null,
    upstream_tls: presented ? { client_certificate_id: presented } : null,
  } as StreamResponse;
}

function route(id: string, certificateId: string | null): RouteResponse {
  return { id, certificate_id: certificateId, hostname: `${id}.example.com`, path_prefix: '/' } as RouteResponse;
}

describe('certificate usage', () => {
  it('counts the certificates a stream serves and the one it presents', () => {
    expect(streamCertificateIds(stream('s1', ['a', 'b'], 'c'))).toEqual(['a', 'b', 'c']);
    expect(streamCertificateIds(stream('s2', ['a'], 'a'))).toEqual(['a']);
    expect(streamCertificateIds(stream('s3', [], null))).toEqual([]);
  });

  it('finds the routes and the streams naming a certificate (L4)', () => {
    const users = certificateUsers(
      'c1',
      [route('r1', 'c1'), route('r2', 'c2')],
      [stream('s1', ['c1'], null), stream('s2', [], 'c1'), stream('s3', ['c2'], null)],
    );
    expect(users.routes.map((r) => r.id)).toEqual(['r1']);
    expect(users.streams.map((s) => s.id)).toEqual(['s1', 's2']);
    expect(usageSummary(users)).toBe('1 route, 2 streams');
    expect(usageSummary(certificateUsers('c9', [], []))).toBeNull();
    expect(usageSummary(certificateUsers('c1', [], [stream('s1', ['c1'], null)]))).toBe('1 stream');
  });
});

describe('ACME renewal', () => {
  it('shows a DNS-01 certificate as renewing only when it names a DNS provider (M2)', () => {
    expect(acmeAutoRenews({ acme_auto_renew: true, acme_method: 'dns01-cloudflare' })).toBe(false);
    expect(
      acmeAutoRenews({ acme_auto_renew: true, acme_method: 'dns01-cloudflare', acme_dns_provider_id: 'p1' }),
    ).toBe(true);
    expect(acmeAutoRenews({ acme_auto_renew: true, acme_method: 'http01' })).toBe(true);
    expect(acmeAutoRenews({ acme_auto_renew: true })).toBe(true);
    expect(acmeAutoRenews({ acme_auto_renew: true, acme_method: 'dns01-manual' })).toBe(false);
    expect(acmeAutoRenews({ acme_auto_renew: false, acme_method: 'http01' })).toBe(false);
  });

  it('routes a manual DNS-01 certificate away from the renew endpoint (L5)', () => {
    expect(acmeRenewable({ is_acme: true, acme_method: 'dns01-manual' })).toBe(false);
    expect(acmeRenewable({ is_acme: true, acme_method: 'dns01-ovh' })).toBe(true);
    expect(acmeRenewable({ is_acme: false })).toBe(false);
  });
});

describe('days-left tier (M5)', () => {
  it('follows the configured thresholds, with the expiry badge bounds', () => {
    expect(daysLeftTier(10, 60, 14)).toBe('critical');
    expect(daysLeftTier(14, 60, 14)).toBe('critical');
    expect(daysLeftTier(40, 60, 14)).toBe('warning');
    expect(daysLeftTier(61, 60, 14)).toBe('ok');
    // With the old fixed 7 and 30 days, 10 days read as orange.
    expect(daysLeftTier(10, 30, 7)).toBe('warning');
  });
});

describe('certificate domain', () => {
  it('accepts names, wildcards and IP addresses, IPv6 included, trimmed', () => {
    expect(validCertificateDomain(' shop.example.com ')).toBe(true);
    expect(validCertificateDomain('*.example.com')).toBe(true);
    expect(validCertificateDomain('192.0.2.10')).toBe(true);
    expect(validCertificateDomain('2001:db8::1')).toBe(true);
    expect(validCertificateDomain('')).toBe(false);
    expect(validCertificateDomain('bad domain')).toBe(false);
  });
});
