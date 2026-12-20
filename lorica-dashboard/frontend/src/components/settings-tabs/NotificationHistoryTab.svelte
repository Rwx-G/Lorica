<script lang="ts">
  import { alertLabel, alertTone } from '../../lib/alert-types';
  import type { NotificationAcknowledgement, NotificationHistoryEvent } from '../../lib/api';
  import { formatDateTime } from '../../lib/format';

  interface Props {
    notifHistory: NotificationHistoryEvent[];
    /** The acknowledgement of the problem alerts, `null` before the first. */
    acknowledgement?: NotificationAcknowledgement | null;
    /** Why the history could not be read, or ''; shown instead of an empty list. */
    loadError?: string;
    expanded: boolean;
    toggleSection: () => void;
  }

  let { notifHistory, acknowledgement = null, loadError = '', expanded, toggleSection }: Props = $props();
</script>

<section class="settings-section">
  <button class="settings-collapsible-header" class:open={expanded} aria-expanded={expanded} onclick={toggleSection}>
    <h2>Notification history</h2>
    <span class="settings-chevron" class:expanded></span>
  </button>
  {#if expanded}
    <div class="settings-section-body">
      <p class="settings-hint">Recent alert events dispatched by Lorica (last 100).</p>
      {#if acknowledgement}
        <p class="settings-hint">
          Problem alerts acknowledged up to {formatDateTime(acknowledgement.up_to, '-')}{#if acknowledgement.acknowledged_by}, by {acknowledgement.acknowledged_by}{/if}
          on {formatDateTime(acknowledgement.acknowledged_at, '-')}.
        </p>
      {/if}

      {#if loadError}
        <div class="settings-form-error" role="alert">The notification history could not be loaded: {loadError}</div>
      {:else if notifHistory.length === 0}
        <p class="settings-empty-text">No notification events yet.</p>
      {:else}
        <div class="settings-table-wrap notif-history-scroll">
          <table class="settings-table settings-table-wide">
            <thead>
              <tr>
                <th>Time</th>
                <th>Type</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {#each notifHistory as ev, i (i)}
                <tr class:acknowledged={ev.acknowledged}>
                  <td class="mono">{formatDateTime(ev.timestamp, '-')}</td>
                  <td>
                    <span class="badge badge-{alertTone(ev.alert_type)}" title={ev.alert_type}>{alertLabel(ev.alert_type)}</span>
                    {#if ev.acknowledged}
                      <span class="ack-marker">acknowledged</span>
                    {/if}
                  </td>
                  <td>{ev.summary}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  {/if}
</section>

<style>
  .notif-history-scroll {
    max-height: 400px;
    overflow-y: auto;
  }

  tr.acknowledged td {
    color: var(--color-text-muted);
  }

  tr.acknowledged .badge {
    opacity: 0.6;
  }

  .ack-marker {
    margin-left: var(--space-2);
    font-size: var(--text-sm);
    color: var(--color-text-muted);
  }
</style>
