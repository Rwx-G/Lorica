/**
 * The collapsible sections of the Settings page: the link that opens the
 * page on one of them, and the open or closed state the operator chose
 * for each. Built and read in one place so the pages that link to a
 * section and the Settings page cannot disagree on a section's name.
 */

/** Every section the Settings page can open, by the key its state is stored under. */
export const SETTINGS_SECTIONS = [
  'appearance',
  'global',
  'network',
  'observability',
  'log_export',
  'cert_export',
  'presets',
  'ban_rules',
  'ai_crawlers',
  'dns_providers',
  'adcs_authority',
  'notifications',
  'history',
  'preferences',
  'export',
  'binary_upgrade',
  'automation_tokens',
  'route_protection_records',
  'users_access',
] as const;

export type SettingsSection = (typeof SETTINGS_SECTIONS)[number];

const SECTION = 'section';
const STATES_KEY = 'lorica_settings_sections';

/** `#/settings` opened on `section`, expanded and brought into view. */
export function settingsSectionHref(section: SettingsSection): string {
  return `#/settings?${new URLSearchParams({ [SECTION]: section })}`;
}

/** The section a Settings link names; `null` for none, or for a name the page does not have. */
export function settingsSectionOf(query: URLSearchParams): SettingsSection | null {
  const named = query.get(SECTION);
  return SETTINGS_SECTIONS.find((section) => section === named) ?? null;
}

/** What the operator toggled, as stored; an unreadable store reads as nothing toggled. */
function storedStates(storage: Storage): Record<string, boolean> {
  try {
    const saved = storage.getItem(STATES_KEY);
    return saved ? { ...JSON.parse(saved) } : {};
  } catch {
    return {};
  }
}

/** Whether each section is open: what the operator last chose, open where they never chose. */
export function sectionStates(storage: Storage): Record<string, boolean> {
  const open = Object.fromEntries(SETTINGS_SECTIONS.map((section) => [section, true]));
  return { ...open, ...storedStates(storage) };
}

/**
 * Store the operator's choice for one section, and only that one. A
 * section a link opened is open on screen and not in the store, so the
 * next toggle elsewhere does not turn that visit into a preference.
 */
export function rememberSectionState(storage: Storage, section: string, open: boolean): void {
  try {
    storage.setItem(STATES_KEY, JSON.stringify({ ...storedStates(storage), [section]: open }));
  } catch {
    // Storage refused: the section stays as toggled for this visit.
  }
}

/** The class `app.css` pulses an element with, or outlines it under reduced motion. */
const FLASH = 'field-flash';

/**
 * Bring a section a link opened into view: scroll to it, move focus to
 * its header so a screen reader announces where the link led, and flash
 * it. Under reduced motion the scroll jumps and the flash is an outline,
 * which stays until focus leaves the section.
 */
export function revealSettingsSection(anchor: HTMLElement, reducedMotion: boolean): void {
  anchor.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
  anchor.querySelector<HTMLElement>('.settings-collapsible-header')?.focus({ preventScroll: true });
  anchor.classList.remove(FLASH);
  // Restart the pulse when the same section is revealed twice.
  void anchor.offsetWidth;
  anchor.classList.add(FLASH);
  anchor.addEventListener('focusout', () => anchor.classList.remove(FLASH), { once: true });
}
