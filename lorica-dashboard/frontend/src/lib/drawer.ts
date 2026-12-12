/**
 * What the editor drawers (routes and streams) share beyond their shell
 * (`components/Drawer.svelte`): the header chips' shape and the jump to
 * the field an error names.
 */

/** The palette a header chip draws from, the subsection accents' colours. */
export type ChipTone = 'blue' | 'cyan' | 'purple' | 'red' | 'orange' | 'slate' | 'teal' | 'pink' | 'green';

/** One derived fact about the edited item, shown in the drawer header. */
export interface DrawerChip {
  label: string;
  tone: ChipTone;
}

/** One tab of a drawer. */
export interface DrawerTab {
  id: string;
  label: string;
  /** The tab holds the field an error names: drawn red. */
  error?: boolean;
  /** Set: the tab shows a dot, and this says what the dot means. */
  dot?: string;
}

/** Why a drawer opened read-only has every control disabled; `items` is what it edits, `routes` or `streams`. */
export function readOnlyHint(items: string): string {
  return `Read-only: your role, or this node being a fleet follower, does not allow editing ${items} here.`;
}

/**
 * Bring the field an error names into view once its tab has rendered:
 * scroll to it, focus it and flash its form group. `fieldId` is the
 * control's id; without one, or when it is not on the page, the first
 * `.field-error` or `.invalid` in `container` stands in, since a row of a
 * list has no id of its own.
 */
export function revealField(container: HTMLElement, fieldId: string | null): void {
  requestAnimationFrame(() => {
    const byId = fieldId ? document.getElementById(fieldId) : null;
    const named = byId && container.contains(byId) ? byId : null;
    const shown = container.querySelector<HTMLElement>('.field-error, .invalid');
    const input = named ?? (shown?.classList.contains('field-error')
      ? (shown.previousElementSibling as HTMLElement | null)
      : shown);
    const target = input ?? shown;
    if (!target) return;
    target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    input?.focus({ preventScroll: true });
    flash(target.closest<HTMLElement>('.form-group') ?? target);
  });
}

function flash(element: HTMLElement) {
  element.classList.remove('field-flash');
  // Restart the animation when the same field is shown twice.
  void element.offsetWidth;
  element.classList.add('field-flash');
  // The pulse ends by itself; the outline drawn instead under reduced
  // motion stays until the user moves on from the field.
  element.addEventListener('focusout', () => element.classList.remove('field-flash'), { once: true });
}
