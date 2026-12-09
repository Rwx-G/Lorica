import { render } from '@testing-library/svelte';
import { describe, it, expect } from 'vitest';
import Icon from './Icon.svelte';
import { ICONS, type IconName } from '../lib/icons';

const NAMES = Object.keys(ICONS) as IconName[];

describe('Icon', () => {
  it.each(NAMES)('draws every shape of %s', (name) => {
    const { container } = render(Icon, { props: { name } });
    const drawn = container.querySelectorAll('svg > *');
    expect(drawn).toHaveLength(ICONS[name].length);
    drawn.forEach((el, i) => expect(el.tagName).toBe(ICONS[name][i].tag));
  });

  it('is hidden from assistive technology', () => {
    const { container } = render(Icon, { props: { name: NAMES[0] } });
    expect(container.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
  });

  it('takes its size and stroke from props', () => {
    const { container } = render(Icon, { props: { name: NAMES[0], size: 20, strokeWidth: 3 } });
    const svg = container.querySelector('svg');
    expect(svg).toHaveAttribute('width', '20');
    expect(svg).toHaveAttribute('height', '20');
    expect(svg).toHaveAttribute('stroke-width', '3');
  });
});
