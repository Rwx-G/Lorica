<script lang="ts">
  import { currentPath, navigate } from '../lib/router';
  import { api } from '../lib/api';
  import { auth, canWriteRole } from '../lib/auth';
  import { clusterStatus, isClustered } from '../lib/cluster';
  import { modalFocus } from '../lib/modal-focus';
  import { showToast } from '../lib/toast';
  import PasswordChangeForm from './PasswordChangeForm.svelte';
  import Icon from './Icon.svelte';
  import type { IconName } from '../lib/icons';

  // `cluster: true` hides the entry on a standalone install: an
  // operator who never clustered must not see fleet navigation.
  // `operator: true` hides the entry from a Viewer: every read on that
  // page sits at the Operator floor, so a Viewer would open a page of
  // 403s.
  type NavItem =
    | { path: string; label: string; icon: IconName; cluster?: boolean; operator?: boolean }
    | { section: string; cluster?: boolean };

  const navItems: NavItem[] = [
    { path: '/', label: 'Overview', icon: 'grid' },
    { section: 'Infrastructure' },
    { path: '/backends', label: 'Backends', icon: 'server' },
    { path: '/certificates', label: 'Certificates', icon: 'lock' },
    { path: '/routes', label: 'Routes', icon: 'route' },
    { path: '/streams', label: 'Streams', icon: 'stream' },
    { section: 'Security' },
    { path: '/security', label: 'Security', icon: 'shield' },
    { path: '/probes', label: 'Probes', icon: 'radio' },
    { section: 'Monitoring' },
    { path: '/sla', label: 'SLA', icon: 'activity' },
    { path: '/logs', label: 'Logs', icon: 'list' },
    { path: '/capture', label: 'Capture', icon: 'aperture', operator: true },
    { path: '/loadtest', label: 'Load Test', icon: 'zap' },
    { section: 'Fleet', cluster: true },
    { path: '/cluster', label: 'Cluster', icon: 'cluster', cluster: true },
    { section: 'System' },
    { path: '/system', label: 'System', icon: 'cpu' },
    { path: '/settings', label: 'Settings', icon: 'settings' },
  ];

  let path = $state('/');
  const clustered = $derived(isClustered($clusterStatus));
  // Fleet entries need a cluster AND an Operator: every fleet read
  // sits at that floor since the Epic 9 close, so a Viewer would open
  // a page of 403s.
  const visibleItems = $derived(
    navItems.filter(
      (i) =>
        (!i.cluster || (clustered && $canWriteRole)) &&
        (!('operator' in i) || !i.operator || $canWriteRole),
    ),
  );

  currentPath.subscribe((v) => {
    path = v;
  });

  async function handleLogout() {
    await api.logout();
    auth.set({ status: 'unauthenticated' });
  }

  /** The build this node runs, from the fleet status every role reads. */
  const version = $derived($clusterStatus?.build_version ?? null);
  const username = $derived($auth.status === 'authenticated' ? $auth.username : null);

  // Self-service password change (every role: the server's floor on
  // `PUT /auth/password` is Viewer). The server rotates the session
  // cookie on success, so the dialog closes on a live session.
  let changingPassword = $state(false);
  function passwordChanged() {
    changingPassword = false;
    showToast('Password changed');
  }
</script>

<nav class="sidebar">
  <div class="sidebar-header">
    <img src="/logo.png" alt="Lorica" class="sidebar-logo" />
    <span class="sidebar-title">Lorica</span>
    {#if version}
      <span class="sidebar-version" title="The version this node runs">v{version}</span>
    {/if}
  </div>

  <ul class="nav-list">
    {#each visibleItems as item, i (i)}
      {#if 'section' in item}
        <li class="nav-section">{item.section}</li>
      {:else}
        <li>
          <button
            class="nav-item"
            class:active={path === item.path}
            onclick={() => navigate(item.path)}
          >
            <span class="nav-icon"><Icon name={item.icon} size={18} /></span>
            <span>{item.label}</span>
          </button>
        </li>
      {/if}
    {/each}
  </ul>

  <div class="sidebar-footer">
    {#if username}
      <p class="signed-in" title="Signed in as {username}">{username}</p>
      <button class="nav-item" onclick={() => (changingPassword = true)}>
        <span class="nav-icon"><Icon name="lock" size={18} /></span>
        <span>Change password</span>
      </button>
    {/if}
    <button class="nav-item logout-btn" onclick={handleLogout}>
      <span class="nav-icon"><Icon name="log-out" size={18} /></span>
      <span>Sign out</span>
    </button>
  </div>
</nav>

{#if changingPassword}
  <div
    class="overlay"
    role="dialog"
    aria-modal="true"
    aria-labelledby="change-password-title"
    tabindex="-1"
    onkeydown={(e) => { if (e.key === 'Escape') changingPassword = false; }}
    {@attach modalFocus}
  >
    <div class="modal" role="document">
      <h2 id="change-password-title">Change your password</h2>
      <PasswordChangeForm
        idPrefix="self"
        onchanged={passwordChanged}
        oncancel={() => (changingPassword = false)}
      />
    </div>
  </div>
{/if}

<style>
  .sidebar {
    width: 230px;
    height: 100vh;
    position: sticky;
    top: 0;
    background: var(--color-bg-nav);
    border-right: 1px solid var(--color-border);
    display: flex;
    flex-direction: column;
    flex-shrink: 0;
    overflow-y: auto;
  }

  .sidebar-header {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    padding: var(--space-5) var(--space-4);
    border-bottom: 1px solid var(--color-border);
  }

  .sidebar-logo {
    width: 28px;
    height: 28px;
    object-fit: contain;
  }

  .sidebar-title {
    font-size: 1.25rem;
    font-weight: 700;
    color: var(--color-text-heading);
    letter-spacing: -0.02em;
  }

  .nav-list {
    list-style: none;
    margin: 0;
    padding: var(--space-2) var(--space-2);
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .nav-section {
    font-size: var(--text-xs);
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--color-text-muted);
    padding: var(--space-4) var(--space-4) var(--space-1);
    margin-top: var(--space-2);
    list-style: none;
  }

  .nav-item {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    width: 100%;
    padding: 0.5rem 0.75rem;
    background: none;
    border: none;
    border-left: 3px solid transparent;
    border-radius: var(--radius-md);
    color: var(--color-text-muted);
    font-size: var(--text-md);
    font-weight: 450;
    text-align: left;
    transition: background-color var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
    cursor: pointer;
  }

  .nav-item:hover {
    background: var(--color-bg-hover);
    color: var(--color-text);
  }

  .nav-item:focus-visible {
    outline: 2px solid var(--color-primary);
    outline-offset: -2px;
  }

  .nav-item.active {
    background: var(--color-primary-subtle);
    color: var(--color-primary);
    border-left-color: var(--color-primary);
    font-weight: 600;
  }

  .nav-icon {
    display: flex;
    align-items: center;
    flex-shrink: 0;
    opacity: 0.7;
  }

  .nav-item.active .nav-icon,
  .nav-item:hover .nav-icon {
    opacity: 1;
  }

  .sidebar-version {
    margin-left: auto;
    font-size: var(--text-xs);
    color: var(--color-text-muted);
    font-variant-numeric: tabular-nums;
  }

  .sidebar-footer {
    border-top: 1px solid var(--color-border);
    padding: var(--space-2);
  }

  .signed-in {
    margin: var(--space-1) var(--space-3) var(--space-2);
    font-size: var(--text-xs);
    color: var(--color-text-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .logout-btn:hover {
    color: var(--color-red);
  }
</style>
