<script lang="ts">
  import '../app.css';
  import type { Snippet } from 'svelte';
  import { page } from '$app/state';
  import { AppShell, SignInCard, themeStore, type NavItem, type SessionUser } from '@mwap/ui';
  import { apiJSON, type MeResponse } from '$lib/api';

  let { children }: { children: Snippet } = $props();

  let me = $state<MeResponse | null>(null);
  let loadingMe = $state(true);

  const navItems: NavItem[] = [
    { href: '/', label: 'Apps' },
    { href: '/tools', label: 'Tools & UI Apps' },
    { href: '/activity', label: 'Activity & SSO' },
    { href: '/settings', label: 'Settings' }
  ];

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
    const cleanupTheme = themeStore.init();
    void loadMe();

    if (typeof window !== 'undefined' && 'serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }

    const onProfileUpdated = (event: Event) => {
      const updated = (event as CustomEvent<SessionUser>).detail;
      if (updated && me) {
        me = { ...me, user: updated };
      }
    };
    window.addEventListener('mwap:profile-updated', onProfileUpdated);

    return () => {
      cleanupTheme();
      window.removeEventListener('mwap:profile-updated', onProfileUpdated);
    };
  });

  async function handleLogout() {
    await apiJSON('/auth/logout', { method: 'POST', body: '{}' });
    window.location.assign('/');
  }
</script>

{#if loadingMe}
  <div class="mwap-main" style="max-width:460px;margin:40px auto;">
    <div class="card"><p class="help" style="margin:0;">Checking session…</p></div>
  </div>
{:else if !me?.authenticated}
  <SignInCard
    appName="MCP Gateway"
    tagline="Connect Gemini, Claude, or Antigravity once and route per-user tool calls and interactive ui:// MCP Apps under your Google identity."
    logoSrc="/logo.svg"
    nextPath={page.url.pathname + page.url.search}
    devLogin={Boolean(me?.dev_login)}
    turnstileSiteKey={me?.turnstile_enabled ? (me?.turnstile_site_key ?? '') : ''}
    googleEnabled={me?.google_enabled}
    publicSignup={me?.public_signup_enabled}
    passwordAuthEnabled={me?.password_auth_enabled}
    passkeyEnabled={me?.passkey_enabled}
    emailOtpEnabled={me?.email_otp_enabled}
    smsOtpEnabled={me?.sms_otp_enabled}
    totpEnabled={me?.totp_enabled}
    onDevSignedIn={() => void loadMe()}
    onSignedIn={() => void loadMe()}
  />
{:else}
  <AppShell
    appName="MCP Gateway"
    logoSrc="/logo.svg"
    currentPath={page.url.pathname}
    {navItems}
    user={me.user ?? null}
    settingsHref="/settings"
    version={me.version}
    onLogout={handleLogout}
  >
    {@render children()}
  </AppShell>
{/if}
