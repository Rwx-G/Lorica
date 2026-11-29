import { describe, it, expect, vi, beforeEach } from 'vitest';

import { api, type UserPreferenceResponse } from './api';
import { THEME_PREFERENCE_KEY, loadTheme, saveTheme } from './theme';

function themeRow(value: string): UserPreferenceResponse {
  return {
    id: 'pref-theme-1',
    preference_key: THEME_PREFERENCE_KEY,
    value,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
}

beforeEach(() => {
  vi.restoreAllMocks();
  document.documentElement.removeAttribute('data-theme');
});

describe('saveTheme', () => {
  it('stores the first choice by key, which the preference PUT creates', async () => {
    // Nothing ever created the row before: a toggle that only updated
    // an existing row never stored anything, and every reload fell
    // back to light.
    const update = vi.spyOn(api, 'updatePreference').mockResolvedValue({ data: themeRow('never') });
    await saveTheme('dark', []);
    expect(update).toHaveBeenCalledWith(THEME_PREFERENCE_KEY, 'never');
  });

  it('updates the existing row by its id', async () => {
    const update = vi.spyOn(api, 'updatePreference').mockResolvedValue({ data: themeRow('always') });
    await saveTheme('light', [themeRow('never')]);
    expect(update).toHaveBeenCalledWith('pref-theme-1', 'always');
  });
});

describe('loadTheme', () => {
  it('shows the stored theme', async () => {
    vi.spyOn(api, 'listPreferences').mockResolvedValue({ data: { preferences: [themeRow('never')] } });
    await loadTheme();
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
  });

  it('shows the light theme when none is stored', async () => {
    vi.spyOn(api, 'listPreferences').mockResolvedValue({ data: { preferences: [] } });
    await loadTheme();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
  });
});
