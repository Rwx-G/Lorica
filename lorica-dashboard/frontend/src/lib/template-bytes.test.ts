import { describe, expect, it } from 'vitest';
import { TCP_CHECK_TEMPLATES, UDP_CHECK_TEMPLATES, type CheckTemplate, type TemplateBytes } from './health-check-templates.generated';
import { DRAWN_BYTE, drawnBytesLegend, shownAnswer, shownByteTokens, shownSend } from './template-bytes';

const TEMPLATES: readonly CheckTemplate[] = [...TCP_CHECK_TEMPLATES, ...UDP_CHECK_TEMPLATES];
const bytesOf = (template: CheckTemplate): TemplateBytes[] => [
  ...(template.send ? [template.send] : []),
  ...template.expect.map((answer) => answer.bytes),
];
const hexBytes = (bytes: TemplateBytes): string[] => bytes.hex.match(/../g) ?? [];

describe('shownByteTokens', () => {
  it.each(TEMPLATES.map((template) => [template.name, template] as const))('cuts every byte string of %s into one piece per byte', (_, template) => {
    for (const bytes of bytesOf(template)) {
      const tokens = shownByteTokens(bytes);
      expect(tokens.join('')).toBe(bytes.shown);
      expect(tokens).toHaveLength(hexBytes(bytes).length);
    }
  });
});

describe('drawn bytes', () => {
  const drawing = TEMPLATES.filter((template) => template.nonce !== null);

  it('the catalogue has a template that draws bytes, which it holds as zeros', () => {
    expect(drawing.length).toBeGreaterThan(0);
    for (const template of drawing) {
      const { offset, length } = template.nonce!;
      expect(hexBytes(template.send!).slice(offset, offset + length)).toEqual(Array(length).fill('00'));
    }
  });

  it.each(drawing.map((template) => [template.name, template] as const))('%s: marked where the nonce says, in what it sends and in every answer anchored at the start', (_, template) => {
    const { offset, length } = template.nonce!;
    const expectMarked = (shown: string, bytes: TemplateBytes) => {
      const tokens = shownByteTokens(bytes);
      const marked = tokens.map((token, index) => (index >= offset && index < offset + length ? DRAWN_BYTE : token));
      expect(shown).toBe(marked.join(''));
      expect(shown).not.toBe(bytes.shown);
    };
    expectMarked(shownSend(template)!, template.send!);
    for (const answer of template.expect) {
      if (answer.match === 'prefix') expectMarked(shownAnswer(template, answer), answer.bytes);
      else expect(shownAnswer(template, answer)).toBe(answer.bytes.shown);
    }
    expect(drawnBytesLegend(template)).toContain(DRAWN_BYTE);
  });

  it('a template that draws nothing is shown as the catalogue holds it', () => {
    for (const template of TEMPLATES.filter((t) => t.nonce === null)) {
      expect(shownSend(template)).toBe(template.send?.shown ?? null);
      for (const answer of template.expect) expect(shownAnswer(template, answer)).toBe(answer.bytes.shown);
      expect(drawnBytesLegend(template)).toBeNull();
    }
  });
});
