<script lang="ts">
  import { canWrite } from '../../lib/auth';
  import { operatorReadOnlyReason } from '../../lib/settings-access';

  interface Props {
    theme: 'dark' | 'light';
    expanded: boolean;
    toggleSection: () => void;
    onToggleTheme: () => void | Promise<void>;
  }

  let { theme, expanded, toggleSection, onToggleTheme }: Props = $props();
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Appearance</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <p class="settings-hint">Current theme: {theme}.</p>
      {#if $operatorReadOnlyReason}
        <p class="settings-readonly-note" role="note">{$operatorReadOnlyReason}</p>
      {/if}
      {#if $canWrite}
        <div class="settings-dialog-actions">
          <button class="btn btn-secondary" onclick={onToggleTheme}>
            {theme === 'dark' ? 'Switch to Light' : 'Switch to Dark'}
          </button>
        </div>
      {/if}
    </div>
  {/if}
</section>
