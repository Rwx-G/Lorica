/**
 * The hue of a group's pill, from 0 to 359, derived from its name.
 *
 * FNV-1a over the name's UTF-16 code units: the operator never picks a
 * colour, the same name has the same colour on every page and in every
 * session, and different names spread over the wheel.
 */
export function groupHue(name: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < name.length; i++) {
    hash = (hash ^ name.charCodeAt(i)) >>> 0;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash % 360;
}
