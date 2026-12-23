<script lang="ts">
  import '../app.css';
  import type { Snippet } from 'svelte';
  import { page } from '$app/state';
  import { apiJSON, type MeResponse } from '$lib/api';

  let { children }: { children: Snippet } = $props();

  let me = $state<MeResponse | null>(null);
  let loadingMe = $state(true);
  let devEmail = $state('admin@localhost');
  let devErr = $state('');

  async function loadMe() {
    loadingMe = true;
    try {
      me = await apiJSON<MeResponse>('/api/me');
    } catch {
      me = { authenticated: false };
    } finally {
      loadingMe = false;
    }
  }

  $effect(() => {
    void loadMe();
  });

  async function doDevLogin(e: SubmitEvent) {
    e.preventDefault();
    devErr = '';
    try {
      await apiJSON('/auth/dev/login', {
        method: 'POST',
        body: JSON.stringify({ email: devEmail })
      });
      await loadMe();
    } catch (err) {
      devErr = err instanceof Error ? err.message : 'Dev login failed';
    }
  }

  function isActive(href: string): boolean {
    const p = page.url.pathname;
    if (href === '/') return p === '/';
    return p.startsWith(href);
  }
</script>

<div class="shell">
  <header class="topbar">
    <a href="/" class="brand">
      <span class="brand-mark" aria-hidden="true">GW</span>
      <span>MCP Gateway</span>
    </a>

    {#if me?.authenticated}
      <nav class="nav" aria-label="Main navigation">
        <a href="/" class:active={isActive('/')}>Apps</a>
        <a href="/tools" class:active={isActive('/tools')}>Tools &amp; UI Apps</a>
        <a href="/activity" class:active={isActive('/activity')}>Activity &amp; SSO</a>
        <a href="/settings" class:active={isActive('/settings')}>Settings</a>
      </nav>

      <div class="user-pill">
        <span>{me.user?.email}</span>
        {#if me.user?.role === 'admin'}
          <span class="pill pill-accent">Admin</span>
        {/if}
      </div>
    {/if}
  </header>

  {#if loadingMe}
    <div class="card"><p class="help">Checking session…</p></div>
  {:else if !me?.authenticated}
    <main class="card" style="max-width:460px;margin:40px auto;">
      <h1 style="margin:0 0 8px;font-size:22px;">Sign in to MCP Gateway</h1>
      <p class="help" style="margin:0 0 20px;font-size:14px;">
        Connect Gemini, Claude, or Antigravity once and route per-user tool calls and interactive
        <code>ui://</code> MCP Apps to all of your apps with Google as the central identity authority.
      </p>
      <a
        href={'/auth/google/start?next=' + encodeURIComponent(page.url.pathname + page.url.search)}
        class="btn btn-primary"
        style="width:100%;"
      >
        Sign in with Google
      </a>

      {#if me?.dev_login}
        <hr style="margin:20px 0;border:none;border-top:1px solid var(--border-subtle);" />
        <form onsubmit={doDevLogin}>
          <div class="field">
            <label for="dev-email">Local Dev Sign-In (localhost only)</label>
            <input id="dev-email" class="input" bind:value={devEmail} type="email" required />
          </div>
          {#if devErr}
            <p class="help" style="color:var(--err-fg);">{devErr}</p>
          {/if}
          <button type="submit" class="btn" style="width:100%;">Dev Sign In</button>
        </form>
      {/if}
    </main>
  {:else}
    {@render children()}
  {/if}
</div>
