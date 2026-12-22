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

/** How long a revealed section is kept in place while the page settles. */
const SETTLE_MS = 5_000;

/** What says the operator took the page over: it is theirs to scroll. */
const TAKEOVER_EVENTS = ['wheel', 'touchstart', 'pointerdown', 'keydown'] as const;

/**
 * Keep `anchor` where `scroll` put it while the sections of `page` load
 * what they show: each grows on its own answer, and one above the anchor
 * pushes it away from where a single scroll was aimed. Ends at the first
 * thing the operator does, after `SETTLE_MS`, or when called.
 */
function holdInView(page: HTMLElement, scroll: () => void): () => void {
  let height = page.offsetHeight;
  const observer = new ResizeObserver(() => {
    if (page.offsetHeight === height) return;
    height = page.offsetHeight;
    scroll();
  });
  const release = () => {
    observer.disconnect();
    clearTimeout(timer);
    for (const event of TAKEOVER_EVENTS) window.removeEventListener(event, release);
  };
  const timer = setTimeout(release, SETTLE_MS);
  for (const event of TAKEOVER_EVENTS) window.addEventListener(event, release, { passive: true });
  observer.observe(page);
  return release;
}

/**
 * Bring a section of `page` a link opened into view: scroll to it and
 * hold it there while the page settles, move focus to its header so a
 * screen reader announces where the link led, and flash it. Under reduced
 * motion the scroll jumps and the flash is an outline, which stays until
 * focus leaves the section. Answers what stops holding it.
 */
export function revealSettingsSection(page: HTMLElement, anchor: HTMLElement, reducedMotion: boolean): () => void {
  const scroll = () => anchor.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
  scroll();
  anchor.querySelector<HTMLElement>('.settings-collapsible-header')?.focus({ preventScroll: true });
  anchor.classList.remove(FLASH);
  // Restart the pulse when the same section is revealed twice.
  void anchor.offsetWidth;
  anchor.classList.add(FLASH);
  anchor.addEventListener('focusout', () => anchor.classList.remove(FLASH), { once: true });
  return holdInView(page, scroll);
}
