<script lang="ts">
  import { api } from '../lib/api';
  import { auth } from '../lib/auth';
  import PasswordChangeForm from '../components/PasswordChangeForm.svelte';
  import ShieldIcon from '../components/ShieldIcon.svelte';

  // The server admits nothing but the change on this session, so the
  // identity and role for the RBAC-aware UI are read once it is made.
  async function changed() {
    const me = await api.getMe();
    if (me.data) {
      auth.set({
        status: 'authenticated',
        username: me.data.username,
        role: me.data.role,
      });
    } else {
      auth.set({ status: 'unauthenticated' });
    }
  }

  async function signOut() {
    await api.logout();
    auth.set({ status: 'unauthenticated' });
  }
</script>

<div class="change-container">
  <div class="change-card">
    <div class="change-header">
      <ShieldIcon size={40} />
      <h1>Change Password</h1>
    </div>
    <p class="change-subtitle">You must change your password before continuing.</p>

    <PasswordChangeForm onchanged={changed} idPrefix="forced" />

    <button type="button" class="sign-out" onclick={() => void signOut()}>
      Sign out instead
    </button>
  </div>
</div>

<style>
  .change-container {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    width: 100%;
    padding: 1rem;
  }

  .change-card {
    background: var(--color-bg-card);
    border: 1px solid var(--color-border);
    border-radius: 0.75rem;
    padding: 2rem;
    width: 100%;
    max-width: 380px;
  }

  .change-header {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    justify-content: center;
    margin-bottom: 0.25rem;
  }

  .change-header h1 {
    margin: 0;
    font-size: 1.5rem;
  }

  .change-subtitle {
    text-align: center;
    color: var(--color-text-muted);
    margin-bottom: 1.5rem;
  }

  .sign-out {
    display: block;
    margin: 1rem auto 0;
    background: none;
    border: none;
    color: var(--color-text-muted);
    cursor: pointer;
    font-size: 0.875rem;
    text-decoration: underline;
  }

  .sign-out:hover {
    color: var(--color-text);
  }
</style>
