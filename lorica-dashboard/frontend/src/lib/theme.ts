/**
 * The dashboard theme, stored on the server as the `theme` preference
 * so it follows the operator from one browser to the next.
 */

import { api, type ApiResponse, type UserPreferenceResponse } from './api';

export type Theme = 'light' | 'dark';

export const THEME_PREFERENCE_KEY = 'theme';

/**
 * The theme a stored preference value names. The preference reuses the
 * prompt vocabulary of the other preferences: `always` is light,
 * `never` is dark, and anything else names no theme.
 */
export function themeFromPreference(value: string): Theme | null {
  if (value === 'always') return 'light';
  if (value === 'never') return 'dark';
  return null;
}

/** The preference value that stores `theme`. */
export function preferenceForTheme(theme: Theme): 'always' | 'never' {
  return theme === 'light' ? 'always' : 'never';
}

export function themePreference(preferences: UserPreferenceResponse[]): UserPreferenceResponse | undefined {
  return preferences.find((p) => p.preference_key === THEME_PREFERENCE_KEY);
}

export function applyTheme(theme: Theme): void {
  document.documentElement.setAttribute('data-theme', theme);
}

/** The theme the document shows now. */
export function currentTheme(): Theme {
  return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
}

/** Show the stored theme, or the light one when none is stored. */
export async function loadTheme(): Promise<void> {
  const res = await api.listPreferences();
  const stored = res.data ? themePreference(res.data.preferences) : undefined;
  applyTheme((stored && themeFromPreference(stored.value)) ?? 'light');
}

/**
 * Store `theme`. The row is addressed by its id once it exists, and by
 * its key before: the preference PUT creates a preference it does not
 * find, which is how the first theme choice gets a row at all.
 */
export function saveTheme(
  theme: Theme,
  preferences: UserPreferenceResponse[],
): Promise<ApiResponse<UserPreferenceResponse>> {
  const row = themePreference(preferences);
  return api.updatePreference(row?.id ?? THEME_PREFERENCE_KEY, preferenceForTheme(theme));
}
