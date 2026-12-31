import { describe, expect, it } from 'vitest';

const sources = import.meta.glob<string>('./**/*.svelte', { query: '?raw', import: 'default', eager: true });

/** Every input of the dashboard that is, or can be shown as, a password field, by file. */
const passwordInputs = Object.entries(sources).flatMap(([file, source]) =>
  (source.match(/<input\b(?:\{[^}]*\}|"[^"]*"|[^>"{])*>/g) ?? [])
    .filter((tag) => /\btype=("password"|\{[^}]*'password'[^}]*\})/.test(tag))
    .map((tag) => ({ file, tag })),
);

describe('password fields', () => {
  it('are found by this scan', () => {
    expect(passwordInputs.length).toBeGreaterThan(15);
  });

  // Without a hint the browser fills any of them with the saved dashboard
  // login (issue #83), which a save would then store as that secret.
  it('take the saved dashboard login only where the current password is asked', () => {
    const unhinted = passwordInputs.filter(({ tag }) => !/\bautocomplete="(new|current)-password"/.test(tag));
    expect(unhinted).toEqual([]);
    const current = passwordInputs.filter(({ tag }) => tag.includes('autocomplete="current-password"')).map(({ file }) => file);
    expect(current.sort()).toEqual(['./components/PasswordChangeForm.svelte', './routes/Login.svelte']);
  });
});
