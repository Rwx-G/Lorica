/**
 * A health-check template's bytes as the Backends page shows them, with
 * the bytes each probe draws afresh (`CheckTemplate.nonce`) marked as
 * such rather than shown as the zeros the catalogue holds in their place.
 *
 * @module template-bytes
 * @author Romain G.
 * @license Apache-2.0
 */

import type { CheckTemplate, TemplateBytes, TemplateExpectation } from './health-check-templates.generated';

/** What stands for one byte a probe draws afresh. */
export const DRAWN_BYTE = '\\x??';

/**
 * `bytes.shown` cut into one piece per byte, by the escapes the
 * generated file states for it (`\xNN`, `\r`, `\n`, `\t`, `\\`, or one
 * printable character).
 */
export function shownByteTokens(bytes: TemplateBytes): string[] {
  return bytes.shown.match(/\\x[0-9a-fA-F]{2}|\\[rnt\\]|[^\\]/g) ?? [];
}

function masked(bytes: TemplateBytes, nonce: NonNullable<CheckTemplate['nonce']>): string {
  const end = nonce.offset + nonce.length;
  return shownByteTokens(bytes)
    .map((token, index) => (index >= nonce.offset && index < end ? DRAWN_BYTE : token))
    .join('');
}

/** What `template` sends, its drawn bytes marked; `null` when it sends nothing. */
export function shownSend(template: CheckTemplate): string | null {
  if (!template.send) return null;
  return template.nonce ? masked(template.send, template.nonce) : template.send.shown;
}

/**
 * One answer `template` accepts. An answer anchored at the start carries
 * the drawn bytes back at the place the probe sent them, so they are
 * marked there too; one found anywhere has no place to mark.
 */
export function shownAnswer(template: CheckTemplate, answer: TemplateExpectation): string {
  return template.nonce && answer.match === 'prefix' ? masked(answer.bytes, template.nonce) : answer.bytes.shown;
}

/** What the mark means, for a template that draws bytes; `null` for one that draws none. */
export function drawnBytesLegend(template: CheckTemplate): string | null {
  if (!template.nonce) return null;
  const { length } = template.nonce;
  return `${DRAWN_BYTE} marks ${length === 1 ? 'the byte' : `the ${length} bytes`} each probe draws afresh, which an answer must carry back at the same place.`;
}
