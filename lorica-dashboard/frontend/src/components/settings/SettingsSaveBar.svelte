<script lang="ts">
  import { isSuperAdmin } from '../../lib/auth';

  /**
   * The Save row every settings-form section ends with: the server's
   * refusal for this section, if its last save was refused, and the
   * button, which saves this section's changed fields and nothing else.
   */
  interface Props {
    saving: boolean;
    /** The server's refusal of this section's last save, or ''. */
    error: string;
    /** Whether this section has a change to save. */
    dirty: boolean;
    /** Whether a field of this section fails its own check. */
    blocked: boolean;
    onSave: () => void | Promise<void>;
  }

  let { saving, error, dirty, blocked, onSave }: Props = $props();
</script>

{#if error}
  <div class="settings-form-error" role="alert">{error}</div>
{/if}
{#if $isSuperAdmin}
  <div class="settings-dialog-actions settings-save-row">
    {#if blocked}
      <span class="settings-save-note">Correct the fields marked above to save.</span>
    {:else if !dirty}
      <span class="settings-save-note">No unsaved changes.</span>
    {/if}
    <button class="btn btn-primary" onclick={onSave} disabled={saving || blocked || !dirty}>
      {saving ? 'Saving...' : 'Save changes'}
    </button>
  </div>
{/if}
