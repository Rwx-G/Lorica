<script lang="ts">
  import { groupHue } from '../lib/group-hue';

  interface Props {
    /** The group's name, shown in the pill and coloured by it. */
    name: string;
  }

  let { name }: Props = $props();
</script>

<span class="group-pill" style="--pill-hue: {groupHue(name)}" title="Group: {name}">{name}</span>

<style>
  .group-pill {
    display: inline-block;
    padding: 0.125rem 0.5rem;
    margin-left: var(--space-2);
    border-radius: var(--radius-full);
    background: hsl(var(--pill-hue) 55% 35% / 0.18);
    color: hsl(var(--pill-hue) 60% 45%);
    border: 1px solid hsl(var(--pill-hue) 55% 35% / 0.35);
    font-size: var(--text-xs);
    font-weight: 600;
    cursor: help;
  }
</style>
