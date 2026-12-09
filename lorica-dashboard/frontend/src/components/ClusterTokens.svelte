<script lang="ts">
  import ConfirmDialog from './ConfirmDialog.svelte';
  import { api } from '../lib/api';
  import { tokenIsLive, type JoinTokenResponse } from '../lib/cluster';
  import { showToast } from '../lib/toast';
  import Icon from './Icon.svelte';

  interface Props {
    /** Bumped by the page after it mints a token, so the list re-reads. */
    version: number;
  }

  let { version }: Props = $props();

  let tokens = $state<JoinTokenResponse[]>([]);
  let loadError = $state<string | null>(null);
  let withdrawing = $state<JoinTokenResponse | null>(null);

  async function load() {
    const res = await api.listClusterTokens();
    if (res.error) {
      loadError = res.error.message;
      return;
    }
    loadError = null;
    tokens = res.data ?? [];
  }

  $effect(() => {
    void version;
    void load();
  });

  /** What a token is now; an unused token past its expiry is dead too. */
  function stateOf(token: JoinTokenResponse): 'live' | 'expired' | 'burned' | 'withdrawn' {
    if (token.state === 'burned') return 'burned';
    if (token.state === 'revoked') return 'withdrawn';
    return tokenIsLive(token) ? 'live' : 'expired';
  }

  const STATE_BADGE: Record<ReturnType<typeof stateOf>, string> = {
    live: 'badge-orange',
    expired: 'badge-gray',
    burned: 'badge-green',
    withdrawn: 'badge-gray',
  };

  const live = $derived(tokens.filter((t) => tokenIsLive(t)));

  async function confirmWithdraw() {
    const token = withdrawing;
    withdrawing = null;
    if (!token) return;
    const res = await api.revokeClusterToken(token.public_id);
    if (res.error) {
      showToast(res.error.message, 'error');
      await load();
      return;
    }
    showToast(`Token for ${token.bound_node_name ?? token.public_id} withdrawn`);
    await load();
  }
</script>

<section class="tokens" aria-label="Join tokens">
  <header class="section-header">
    <h2>Join tokens</h2>
    <button class="btn btn-cancel" onclick={() => void load()}>Refresh</button>
  </header>
  <p class="muted">
    The enrollment listener accepts connections while a live token exists. A
    token is shown once when minted and cannot be shown again; withdraw one that
    was never used, or that leaked, to close the window early.
  </p>
  {#if live.length > 0}
    <p class="warn-text">
      {live.length} live token{live.length === 1 ? '' : 's'}: the enrollment window
      is open.
    </p>
  {/if}

  {#if loadError}
    <p class="error-text">{loadError}</p>
  {:else if tokens.length === 0}
    <p class="muted">No token has been minted.</p>
  {:else}
    <table class="data-table">
      <thead>
        <tr>
          <th>Token</th>
          <th>Node</th>
          <th>Source</th>
          <th>Minted by</th>
          <th>Expires</th>
          <th>State</th>
          <th class="col-actions">Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each tokens as token (token.public_id)}
          {@const tokenState = stateOf(token)}
          <tr>
            <td class="mono">{token.public_id}</td>
            <td>{token.bound_node_name ?? '-'}</td>
            <td class="mono">{token.bound_source_cidr ?? 'any'}</td>
            <td>{token.created_by}</td>
            <td class="mono">{token.expires_at}</td>
            <td><span class="badge {STATE_BADGE[tokenState]}">{tokenState}</span></td>
            <td class="col-actions">
              <div class="row-actions">
                {#if tokenState === 'live'}
                  <button class="btn-icon btn-icon-danger" title="Withdraw" aria-label="Withdraw {token.public_id}" onclick={() => (withdrawing = token)}><Icon name="slash" /></button>
                {/if}
              </div>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
</section>

{#if withdrawing}
  <ConfirmDialog
    title="Withdraw Join Token"
    message="A node holding {withdrawing.public_id} can no longer join with it. The enrollment window closes once no live token is left."
    confirmLabel="Withdraw"
    onconfirm={() => void confirmWithdraw()}
    oncancel={() => (withdrawing = null)}
  />
{/if}

<style>
  .tokens {
    margin-top: 1.5rem;
  }
  .section-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
  }
  h2 {
    font-size: 1.05rem;
    margin: 0 0 0.5rem;
  }
  .muted {
    color: var(--color-text-muted);
    margin: 0 0 0.5rem;
  }
  .warn-text {
    color: var(--color-orange);
  }
  .error-text {
    color: var(--color-red);
  }
  .data-table {
    width: 100%;
    border-collapse: collapse;
  }
  .data-table th,
  .data-table td {
    text-align: left;
    padding: 0.55rem 0.65rem;
    border-bottom: 1px solid var(--color-border);
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.85rem;
  }
</style>
