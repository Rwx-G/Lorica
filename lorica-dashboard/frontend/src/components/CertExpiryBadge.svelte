<script lang="ts">
  import { certExpiryTier, daysLeft } from '../lib/cert-tiers';

  interface Props {
    notAfter: string;
    warningDays?: number;
    criticalDays?: number;
  }

  let { notAfter, warningDays = 30, criticalDays = 7 }: Props = $props();

  const tier = $derived(certExpiryTier(notAfter, { warningDays, criticalDays }));
  const label = $derived.by(() => {
    if (tier === 'expired') return 'Expired';
    if (tier === 'valid') return 'Valid';
    return `${daysLeft(notAfter)}d left`;
  });
</script>

<span class="badge {tier}">
  <span class="dot"></span>
  {label}
</span>

<style>
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 0.375rem;
    padding: 0.125rem 0.5rem;
    border-radius: 9999px;
    font-size: 0.75rem;
    font-weight: 500;
    white-space: nowrap;
  }

  .dot {
    width: 0.5rem;
    height: 0.5rem;
    border-radius: 50%;
  }

  .valid {
    background: rgba(34, 197, 94, 0.1);
    color: var(--color-green-text);
  }
  .valid .dot { background: var(--color-green); }

  .warning {
    background: rgba(245, 158, 11, 0.1);
    color: var(--color-orange-text);
  }
  .warning .dot { background: var(--color-orange); }

  .critical {
    background: rgba(239, 68, 68, 0.1);
    color: var(--color-red-text);
  }
  .critical .dot { background: var(--color-red); }

  .expired {
    background: rgba(239, 68, 68, 0.15);
    color: var(--color-red-text);
  }
  .expired .dot { background: var(--color-red); }
</style>
