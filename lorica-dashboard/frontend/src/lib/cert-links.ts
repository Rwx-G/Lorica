/**
 * The link that opens the Certificates page on one certificate's
 * details, built and read in one place so the pages that link to a
 * certificate and the page that opens it cannot disagree on a
 * parameter name.
 */

const CERTIFICATE = 'cert';

/** `#/certificates` with the details of `certificateId` open. */
export function certificateHref(certificateId: string): string {
  return `#/certificates?${new URLSearchParams({ [CERTIFICATE]: certificateId })}`;
}

/** The certificate a Certificates link names, `''` for none. */
export function certificateOf(query: URLSearchParams): string {
  return query.get(CERTIFICATE) ?? '';
}
