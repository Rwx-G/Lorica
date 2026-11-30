<script lang="ts">
  import { onMount } from 'svelte';
  import { auth, type AuthState } from './lib/auth';
  import { api } from './lib/api';
  import { loadTheme } from './lib/theme';
  import Login from './routes/Login.svelte';
  import PasswordChange from './routes/PasswordChange.svelte';
  import Dashboard from './routes/Dashboard.svelte';
  import Toast from './components/Toast.svelte';

  // Named `authState` (not `state`) to avoid colliding with the
  // Svelte 5 `$state` rune - svelte-check treats `$state` as an
  // auto-subscription to a variable called `state` in Svelte 4 compat
  // mode and trips over the reserved rune name otherwise.
  let authState: AuthState = $state({ status: 'unauthenticated' });
  let checking = $state(true);

  auth.subscribe((v) => {
    authState = v;
  });

  // The stored theme is read once per signed-in session: on a reload
  // with a live session cookie, and after a sign-in, which a reload does
  // not follow.
  let themeLoadedFor: string | null = null;
  async function ensureTheme(username: string): Promise<void> {
    if (themeLoadedFor === username) return;
    themeLoadedFor = username;
    await loadTheme();
  }

  $effect(() => {
    if (authState.status === 'authenticated') {
      void ensureTheme(authState.username);
    } else if (authState.status === 'unauthenticated') {
      themeLoadedFor = null;
    }
  });

  onMount(async () => {
    // Check if we already have a valid session cookie (survives F5).
    // /auth/me also restores the username + role the RBAC-aware UI
    // needs (Story 8.3).
    try {
      const res = await api.getMe();
      if (res.data) {
        auth.set({
          status: 'authenticated',
          username: res.data.username,
          role: res.data.role,
        });
        await ensureTheme(res.data.username);
      }
    } catch {
      // Backend unreachable - stay on login screen
    }
    checking = false;
  });
</script>

{#if checking}
  <div class="boot-check"><p class="loading">Loading...</p></div>
{:else if authState.status === 'unauthenticated'}
  <Login />
{:else if authState.status === 'must_change_password'}
  <PasswordChange />
{:else}
  <Dashboard />
{/if}

<Toast />

<style>
  .boot-check {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
  }
</style>
