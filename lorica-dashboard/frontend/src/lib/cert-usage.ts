/**
 * What uses a certificate, and whether one renews by itself: the reads
 * the Certificates page, its list and its delete dialog share, so the
 * three cannot disagree with each other or with the server's delete
 * guard.
 */
import type { CertificateResponse, RouteResponse, StreamResponse } from './api';
import { hostShape } from './cert-san-match';

/**
 * The certificates a stream names: the ones it terminates with and the
 * client certificate it presents to its backends. The same two fields
 * the server's `Stream::certificate_references` reads, which is what
 * refuses a certificate delete with 409 and what the renewal loop
 * renews.
 */
export function streamCertificateIds(stream: Pick<StreamResponse, 'tls_terminate' | 'upstream_tls'>): string[] {
  const ids = [...(stream.tls_terminate?.certificate_ids ?? [])];
  const client = stream.upstream_tls?.client_certificate_id;
  if (client && !ids.includes(client)) ids.push(client);
  return ids;
}

/** The routes and the streams that use `certId`. */
export interface CertificateUsers {
  routes: RouteResponse[];
  streams: StreamResponse[];
}

export function certificateUsers(
  certId: string,
  routes: RouteResponse[],
  streams: StreamResponse[],
): CertificateUsers {
  return {
    routes: routes.filter((r) => r.certificate_id === certId),
    streams: streams.filter((s) => streamCertificateIds(s).includes(certId)),
  };
}

/** "2 routes, 1 stream", or `null` when nothing uses it. */
export function usageSummary(users: CertificateUsers): string | null {
  const parts: string[] = [];
  if (users.routes.length > 0) {
    parts.push(`${users.routes.length} route${users.routes.length > 1 ? 's' : ''}`);
  }
  if (users.streams.length > 0) {
    parts.push(`${users.streams.length} stream${users.streams.length > 1 ? 's' : ''}`);
  }
  return parts.length > 0 ? parts.join(', ') : null;
}

/**
 * Whether an ACME certificate is renewed by the background loop: opted
 * in, not a manual DNS-01 one, and, for an automated DNS-01 method,
 * naming the DNS provider renewal reads. The badge used to follow the
 * opt-in alone, and showed a certificate whose credentials were kept
 * nowhere as renewing.
 */
export function acmeAutoRenews(
  cert: Pick<CertificateResponse, 'acme_auto_renew' | 'acme_method' | 'acme_dns_provider_id'>,
): boolean {
  if (!cert.acme_auto_renew) return false;
  const method = cert.acme_method ?? 'http01';
  if (method === 'http01') return true;
  if (method === 'dns01-manual') return false;
  return Boolean(cert.acme_dns_provider_id);
}

/**
 * Whether "Renew" can be offered on an ACME certificate. A manual
 * DNS-01 certificate is renewed by running the manual flow again,
 * which the renew endpoint refuses with 400.
 */
export function acmeRenewable(cert: Pick<CertificateResponse, 'is_acme' | 'acme_method'>): boolean {
  return cert.is_acme && cert.acme_method !== 'dns01-manual';
}

/**
 * The colour tier of a certificate's days left, against the configured
 * thresholds rather than fixed numbers, with the bounds the expiry
 * badge beside it uses.
 */
export function daysLeftTier(daysLeft: number, warningDays: number, criticalDays: number): 'critical' | 'warning' | 'ok' {
  if (daysLeft <= criticalDays) return 'critical';
  if (daysLeft <= warningDays) return 'warning';
  return 'ok';
}

const DOMAIN_PATTERN = /^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$/;

/**
 * Whether `domain`, trimmed, can name a certificate: a DNS name, a
 * wildcard, or an IP address. An IPv6 address carries colons the name
 * pattern refuses; a certificate for one is served since issue #53.
 */
export function validCertificateDomain(domain: string): boolean {
  const trimmed = domain.trim();
  return DOMAIN_PATTERN.test(trimmed) || hostShape(trimmed).kind === 'ipv6';
}
