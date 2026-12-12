import { render, screen } from '@testing-library/svelte';
import { describe, it, expect } from 'vitest';
import { groupHue } from '../lib/group-hue';
import GroupPill from './GroupPill.svelte';

describe('GroupPill', () => {
  it('shows the group with its name in the tooltip, coloured by its name', () => {
    render(GroupPill, { props: { name: 'infra' } });
    const pill = screen.getByTitle('Group: infra');
    expect(pill).toHaveTextContent('infra');
    expect(pill.style.getPropertyValue('--pill-hue')).toBe(String(groupHue('infra')));
  });
});
