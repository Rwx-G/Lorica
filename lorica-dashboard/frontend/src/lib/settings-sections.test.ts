import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from 'vitest';

import { splitHash } from './router';
import {
  SETTINGS_SECTIONS,
  rememberSectionState,
  revealSettingsSection,
  sectionStates,
  settingsSectionHref,
  settingsSectionOf,
} from './settings-sections';

const STATES_KEY = 'lorica_settings_sections';

describe('settings section links', () => {
  for (const section of SETTINGS_SECTIONS) {
    it(`opens the Settings page on ${section}`, () => {
      const { path, query } = splitHash(settingsSectionHref(section).replace(/^#/, ''));
      expect(path).toBe('/settings');
      expect(settingsSectionOf(query)).toBe(section);
    });
  }

  it('names no section on a plain link', () => {
    expect(settingsSectionOf(splitHash('/settings').query)).toBeNull();
  });

  it('ignores a section the page does not have', () => {
    expect(settingsSectionOf(splitHash('/settings?section=nope').query)).toBeNull();
    expect(settingsSectionOf(splitHash('/settings?section=').query)).toBeNull();
    expect(settingsSectionOf(splitHash('/settings?section=toString').query)).toBeNull();
  });
});

describe('section states', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('opens every section the operator never toggled', () => {
    const states = sectionStates(localStorage);
    for (const section of SETTINGS_SECTIONS) expect(states[section]).toBe(true);
  });

  it('keeps the sections the operator closed closed', () => {
    localStorage.setItem(STATES_KEY, JSON.stringify({ history: false }));
    const states = sectionStates(localStorage);
    expect(states.history).toBe(false);
    expect(states.notifications).toBe(true);
  });

  it('reads an unreadable store as nothing toggled', () => {
    localStorage.setItem(STATES_KEY, '{not json');
    expect(sectionStates(localStorage).history).toBe(true);
  });

  it('stores the one section toggled and keeps the earlier choices', () => {
    localStorage.setItem(STATES_KEY, JSON.stringify({ history: false }));
    rememberSectionState(localStorage, 'global', false);
    expect(JSON.parse(localStorage.getItem(STATES_KEY) ?? '{}')).toEqual({ history: false, global: false });
  });
});

describe('revealSettingsSection', () => {
  /** What the page's observer was given, called as the browser calls it. */
  let resized: (() => void) | null = null;
  class FakeResizeObserver {
    constructor(callback: () => void) {
      resized = callback;
    }
    observe() {}
    disconnect() {
      resized = null;
    }
  }

  /** Lay `document.body` out `height` pixels tall, and say so if watched. */
  function grow(height: number) {
    Object.defineProperty(document.body, 'offsetHeight', { value: height, configurable: true });
    resized?.();
  }
  function anchor(): { anchor: HTMLElement; header: HTMLButtonElement; scrolled: Mock<(arg?: boolean | ScrollIntoViewOptions) => void> } {
    const element = document.createElement('div');
    element.innerHTML = '<section><button class="settings-collapsible-header">History</button><input /></section>';
    document.body.append(element);
    // jsdom lays nothing out and has no scrollIntoView.
    const scrolled = vi.fn<(arg?: boolean | ScrollIntoViewOptions) => void>();
    element.scrollIntoView = scrolled;
    const header = element.querySelector('button') as HTMLButtonElement;
    return { anchor: element, header, scrolled };
  }

  beforeEach(() => {
    document.body.innerHTML = '';
    vi.useFakeTimers();
    vi.stubGlobal('ResizeObserver', FakeResizeObserver);
    grow(1000);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('comes back to the section each time the page changes height', () => {
    const { anchor: section, scrolled } = anchor();
    revealSettingsSection(document.body, section, false);
    // The observer's first call reports the height it started from.
    grow(1000);
    expect(scrolled).toHaveBeenCalledTimes(1);
    grow(1400);
    grow(1900);
    expect(scrolled).toHaveBeenCalledTimes(3);
    expect(scrolled).toHaveBeenLastCalledWith({ behavior: 'smooth', block: 'start' });
  });

  it.each(['wheel', 'touchstart', 'pointerdown', 'keydown'])('leaves the page to the operator from the first %s', (event) => {
    const { anchor: section, scrolled } = anchor();
    revealSettingsSection(document.body, section, false);
    window.dispatchEvent(new Event(event));
    grow(1400);
    expect(scrolled).toHaveBeenCalledTimes(1);
  });

  it('stops holding the section after a while, and when told to', () => {
    const { anchor: section, scrolled } = anchor();
    revealSettingsSection(document.body, section, false);
    vi.advanceTimersByTime(60_000);
    grow(1400);
    expect(scrolled).toHaveBeenCalledTimes(1);

    revealSettingsSection(document.body, section, false)();
    grow(1900);
    expect(scrolled).toHaveBeenCalledTimes(2);
  });

  it('scrolls to the section, focuses its header and flashes it', () => {
    const { anchor: section, header, scrolled } = anchor();
    revealSettingsSection(document.body, section, false);
    expect(scrolled).toHaveBeenCalledWith({ behavior: 'smooth', block: 'start' });
    expect(document.activeElement).toBe(header);
    expect(section.classList.contains('field-flash')).toBe(true);
  });

  it('jumps instead of scrolling under reduced motion', () => {
    const { anchor: section, scrolled } = anchor();
    revealSettingsSection(document.body, section, true);
    expect(scrolled).toHaveBeenCalledWith({ behavior: 'auto', block: 'start' });
    expect(section.classList.contains('field-flash')).toBe(true);
  });

  it('stops flashing once focus moves on', () => {
    const { anchor: section, header } = anchor();
    revealSettingsSection(document.body, section, true);
    header.dispatchEvent(new FocusEvent('focusout', { bubbles: true }));
    expect(section.classList.contains('field-flash')).toBe(false);
  });
});
