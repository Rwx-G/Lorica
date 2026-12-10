// @vitest-environment node
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';

import { SMTP_DEFAULT_PORT, type SmtpEncryption } from './smtp';

const EMAIL_RS = readFileSync(
  new URL('../../../../lorica-notify/src/channels/email.rs', import.meta.url),
  'utf8',
);

/** `default_port_for`'s match arms, keyed the way serde names the variants (`rename_all = "lowercase"`). */
function rustDefaultPorts(): Record<string, number> {
  const body = EMAIL_RS.slice(EMAIL_RS.indexOf('fn default_port_for'));
  const arms = body.slice(0, body.indexOf('\n}'));
  return Object.fromEntries(
    [...arms.matchAll(/SmtpEncryption::(\w+)\s*=>\s*(\d+)/g)].map(([, variant, port]) => [
      variant.toLowerCase(),
      Number(port),
    ]),
  );
}

describe('SMTP_DEFAULT_PORT', () => {
  it('is the notifier default for every encryption, and nothing else', () => {
    const rust = rustDefaultPorts();
    expect(Object.keys(rust).length).toBeGreaterThan(0);
    expect(SMTP_DEFAULT_PORT).toEqual(rust as Record<SmtpEncryption, number>);
  });
});
