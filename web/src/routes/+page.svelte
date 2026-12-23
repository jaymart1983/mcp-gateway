<script lang="ts">
  import { page } from '$app/state';
  import {
    apiJSON,
    copyText,
    handleDialogBackdropClick,
    type GatewayOverview,
    type PresetApp,
    type ServerView
  } from '$lib/api';

  let overview = $state<GatewayOverview | null>(null);
  const slugPattern = '^[a-z][a-z0-9_-]{0,31}$';
  let loading = $state(true);
  let syncingAll = $state(false);
  let syncingId = $state('');
  let copied = $state(false);
  let banner = $state<{ kind: 'ok' | 'err' | 'info'; text: string } | null>(null);

  // Add / Edit Server Dialog
  let serverDlg: HTMLDialogElement | null = null;
  let editingServer = $state<ServerView | null>(null);
  let formSlug = $state('');
  let formName = $state('');
  let formDesc = $state('');
  let formURL = $state('');
  let formAuthMode = $state<'gateway_jwt' | 'oauth2' | 'bearer'>('gateway_jwt');
  let formSharedAllowed = $state(false);
  let formBusy = $state(false);
  let formErr = $state('');

  // Bearer / PAT Token Dialog
  let bearerDlg: HTMLDialogElement | null = null;
  let bearerServer = $state<ServerView | null>(null);
  let bearerToken = $state('');
  let bearerShared = $state(false);
  let bearerBusy = $state(false);
  let bearerErr = $state('');

  async function loadOverview() {
    try {
      overview = await apiJSON<GatewayOverview>('/api/gateway/overview');
    } catch (err) {
      banner = { kind: 'err', text: err instanceof Error ? err.message : 'Failed to load gateway overview' };
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    const connected = page.url.searchParams.get('connected');
    const oauthErr = page.url.searchParams.get('oauth_error');
    if (connected) {
      banner = { kind: 'ok', text: `Connected ${connected} via 1-click OAuth and synced tools.` };
    } else if (oauthErr) {
      banner = { kind: 'err', text: `OAuth connection failed: ${oauthErr}` };
    }
    void loadOverview();
  });

  async function copyGatewayURL() {
    if (!overview) return;
    if (await copyText(overview.gateway_mcp_url)) {
      copied = true;
      setTimeout(() => (copied = false), 2000);
    }
  }

  function openAddDialog(preset?: PresetApp) {
    editingServer = null;
    formSlug = preset?.slug ?? '';
    formName = preset?.name ?? '';
    formDesc = preset?.description ?? '';
    formURL = preset?.mcp_url ?? '';
    formAuthMode = preset?.auth_mode ?? 'gateway_jwt';
    formSharedAllowed = false;
    formErr = '';
    serverDlg?.showModal();
  }

  function openEditDialog(srv: ServerView) {
    editingServer = srv;
    formSlug = srv.slug;
    formName = srv.name;
    formDesc = srv.description;
    formURL = srv.mcp_url;
    formAuthMode = srv.auth_mode;
    formSharedAllowed = srv.shared_credential_allowed;
    formErr = '';
    serverDlg?.showModal();
  }

  async function submitServer(e: SubmitEvent) {
    e.preventDefault();
    formBusy = true;
    formErr = '';
    try {
      if (editingServer) {
        await apiJSON(`/api/gateway/servers/${editingServer.id}`, {
          method: 'PATCH',
          body: JSON.stringify({
            name: formName,
            description: formDesc,
            mcp_url: formURL,
            auth_mode: formAuthMode,
            shared_credential_allowed: formSharedAllowed
          })
        });
        banner = { kind: 'ok', text: `Updated ${formName}.` };
      } else {
        const res = await apiJSON<{ sync_error?: string }>('/api/gateway/servers', {
          method: 'POST',
          body: JSON.stringify({
            slug: formSlug,
            name: formName,
            description: formDesc,
            mcp_url: formURL,
            auth_mode: formAuthMode,
            shared_credential_allowed: formSharedAllowed
          })
        });
        if (res.sync_error) {
          banner = {
            kind: 'info',
            text: `Added ${formName}. Initial sync note: ${res.sync_error}`
          };
        } else {
          banner = { kind: 'ok', text: `Added ${formName} to MCP Gateway.` };
        }
      }
      serverDlg?.close();
      await loadOverview();
    } catch (err) {
      formErr = err instanceof Error ? err.message : 'Save failed';
    } finally {
      formBusy = false;
    }
  }

  async function deleteServer(srv: ServerView) {
    try {
      await apiJSON(`/api/gateway/servers/${srv.id}`, { method: 'DELETE' });
      serverDlg?.close();
      banner = { kind: 'ok', text: `Removed ${srv.name}.` };
      await loadOverview();
    } catch (err) {
      formErr = err instanceof Error ? err.message : 'Delete failed';
    }
  }

  async function syncAll() {
    syncingAll = true;
    try {
      await apiJSON('/api/gateway/sync-all', { method: 'POST', body: '{}' });
      await loadOverview();
      banner = { kind: 'ok', text: 'Refreshed tool & ui:// MCP App catalogs across connected apps.' };
    } catch (err) {
      banner = { kind: 'err', text: err instanceof Error ? err.message : 'Sync failed' };
    } finally {
      syncingAll = false;
    }
  }

  async function syncServer(srv: ServerView) {
    syncingId = srv.id;
    try {
      const res = await apiJSON<{ ok: boolean; error?: string; tool_count?: number }>(
        `/api/gateway/servers/${srv.id}/sync`,
        { method: 'POST', body: '{}' }
      );
      await loadOverview();
      if (res.ok) {
        banner = { kind: 'ok', text: `Synced ${srv.name} (${res.tool_count ?? 0} tools).` };
      } else {
        banner = { kind: 'err', text: `${srv.name} sync error: ${res.error ?? 'unreachable'}` };
      }
    } catch (err) {
      banner = { kind: 'err', text: err instanceof Error ? err.message : 'Sync failed' };
    } finally {
      syncingId = '';
    }
  }

  async function startOAuth(srv: ServerView) {
    try {
      const res = await apiJSON<{ authorize_url: string }>(
        `/api/gateway/servers/${srv.id}/oauth/start`,
        { method: 'POST', body: JSON.stringify({ is_shared: false }) }
      );
      window.location.assign(res.authorize_url);
    } catch (err) {
      banner = { kind: 'err', text: err instanceof Error ? err.message : 'Could not start OAuth flow' };
    }
  }

  function openBearerDialog(srv: ServerView) {
    bearerServer = srv;
    bearerToken = '';
    bearerShared = false;
    bearerErr = '';
    bearerDlg?.showModal();
  }

  async function submitBearer(e: SubmitEvent) {
    e.preventDefault();
    if (!bearerServer) return;
    bearerBusy = true;
    bearerErr = '';
    try {
      const res = await apiJSON<{ ok: boolean; sync_error?: string }>(
        `/api/gateway/servers/${bearerServer.id}/bearer`,
        {
          method: 'POST',
          body: JSON.stringify({ token: bearerToken, is_shared: bearerShared })
        }
      );
      bearerDlg?.close();
      await loadOverview();
      banner = res.ok
        ? { kind: 'ok', text: `Connected ${bearerServer.name} and synced tools.` }
        : { kind: 'info', text: `Saved token for ${bearerServer.name}, but sync reported: ${res.sync_error}` };
    } catch (err) {
      bearerErr = err instanceof Error ? err.message : 'Failed to save token';
    } finally {
      bearerBusy = false;
    }
  }

  async function disconnectServer(srv: ServerView) {
    try {
      await apiJSON(`/api/gateway/servers/${srv.id}/connection`, { method: 'DELETE' });
      await loadOverview();
      banner = { kind: 'info', text: `Disconnected your credentials for ${srv.name}.` };
    } catch (err) {
      banner = { kind: 'err', text: err instanceof Error ? err.message : 'Disconnect failed' };
    }
  }

  async function toggleUserEnabled(srv: ServerView) {
    try {
      await apiJSON(`/api/gateway/servers/${srv.id}/overrides`, {
        method: 'PUT',
        body: JSON.stringify({ tool_name: '*', enabled: !srv.user_enabled })
      });
      await loadOverview();
    } catch (err) {
      banner = { kind: 'err', text: err instanceof Error ? err.message : 'Toggle failed' };
    }
  }

  function authLabel(mode: ServerView['auth_mode']): string {
    if (mode === 'gateway_jwt') return 'Google SSO (JWKS)';
    if (mode === 'oauth2') return 'Per-User OAuth 2.1';
    return 'Personal Access Token';
  }
</script>

<main>
  {#if banner}
    <div class="banner banner-{banner.kind}" role="status">
      <span>{banner.text}</span>
      <button type="button" class="btn btn-sm" onclick={() => (banner = null)}>Dismiss</button>
    </div>
  {/if}

  {#if loading || !overview}
    <div class="card"><p class="help">Loading MCP Gateway…</p></div>
  {:else}
    <!-- Hero Connection Card -->
    <section class="card" style="margin-bottom:20px;">
      <div class="row-between" style="margin-bottom:12px;">
        <div>
          <h1 style="margin:0;font-size:22px;">One MCP Endpoint for Every App</h1>
          <p class="help" style="margin:4px 0 0;font-size:14px;">
            Connect Gemini, Claude, or Antigravity once below. All connected apps' tools and interactive
            <code>ui://</code> MCP Apps pass through automatically under your Google identity.
          </p>
        </div>
        <div class="row">
          <button type="button" class="btn" disabled={syncingAll} onclick={syncAll}>
            {syncingAll ? 'Syncing…' : 'Sync All Apps'}
          </button>
          <button type="button" class="btn btn-primary" onclick={() => openAddDialog()}>
            + Add MCP Server
          </button>
        </div>
      </div>

      <div class="code-bar">
        <span class="pill pill-accent">Gemini MCP URL</span>
        <code>{overview.gateway_mcp_url}</code>
        <button type="button" class="btn btn-sm" onclick={copyGatewayURL}>
          {copied ? 'Copied!' : 'Copy URL'}
        </button>
      </div>
    </section>

    <!-- Stats Row -->
    <section class="grid-stats" aria-label="Gateway summary">
      <div class="stat-card">
        <div class="stat-label">Connected Apps</div>
        <div class="stat-value">
          {overview.stats.connected_servers} / {overview.stats.total_servers}
        </div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Exposed Tools</div>
        <div class="stat-value">{overview.stats.exposed_tools}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">ui:// MCP Apps</div>
        <div class="stat-value">{overview.stats.ui_apps}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">SSO Signing Key</div>
        <div class="stat-value" style="font-size:15px;font-family:var(--font-mono);margin-top:10px;">
          {overview.signing_kid}
        </div>
      </div>
    </section>

    <!-- Upstream Servers Grid -->
    <section style="margin-bottom:24px;">
      <div class="row-between" style="margin-bottom:12px;">
        <h2 style="margin:0;font-size:18px;">Upstream Apps</h2>
        <a href="/tools" class="help" style="font-size:13px;font-weight:600;">
          Browse &amp; toggle all {overview.stats.exposed_tools} tools →
        </a>
      </div>

      {#if overview.servers.length === 0}
        <div class="card">
          <p style="margin:0 0 8px;font-weight:600;">No upstream apps registered yet.</p>
          <p class="help" style="margin:0;">
            Click any household app preset below or use <strong>+ Add MCP Server</strong> to connect your first app.
          </p>
        </div>
      {:else}
        <div class="grid-cards">
          {#each overview.servers as srv (srv.id)}
            <article class="card" style="display:flex;flex-direction:column;gap:12px;">
              <div class="row-between">
                <div>
                  <strong style="font-size:16px;">{srv.name}</strong>
                  <span class="help" style="margin-left:6px;font-family:var(--font-mono);">
                    {srv.slug}__*
                  </span>
                </div>
                {#if !srv.user_enabled}
                  <span class="pill">Paused</span>
                {:else if srv.connection_status === 'connected'}
                  <span class="pill pill-ok">Connected</span>
                {:else if srv.connection_status === 'error'}
                  <span class="pill pill-err">Error</span>
                {:else}
                  <span class="pill pill-warn">Needs Connect</span>
                {/if}
              </div>

              {#if srv.description}
                <p class="help" style="margin:0;font-size:13px;">{srv.description}</p>
              {/if}

              <div class="help" style="font-family:var(--font-mono);overflow-wrap:anywhere;">
                {srv.mcp_url}
              </div>

              <div class="row">
                <span class="pill pill-info">{authLabel(srv.auth_mode)}</span>
                <span class="pill">{srv.enabled_tool_count} / {srv.tool_count} tools</span>
                {#if srv.has_ui_apps}
                  <span class="pill pill-accent">ui:// MCP App</span>
                {/if}
                {#if srv.connection_shared}
                  <span class="pill">Shared</span>
                {/if}
              </div>

              {#if srv.last_error}
                <p class="help" style="margin:0;color:var(--err-fg);overflow-wrap:anywhere;">
                  {srv.last_error}
                </p>
              {/if}

              <div class="row" style="margin-top:auto;padding-top:6px;">
                {#if srv.auth_mode === 'oauth2'}
                  <button type="button" class="btn btn-primary btn-sm" onclick={() => startOAuth(srv)}>
                    {srv.has_credentials ? 'Reconnect OAuth' : 'Connect (1-Click)'}
                  </button>
                {:else if srv.auth_mode === 'bearer'}
                  <button type="button" class="btn btn-primary btn-sm" onclick={() => openBearerDialog(srv)}>
                    {srv.has_credentials ? 'Update Token' : 'Set PAT Token'}
                  </button>
                {/if}

                <button
                  type="button"
                  class="btn btn-sm"
                  disabled={syncingId === srv.id}
                  onclick={() => syncServer(srv)}
                >
                  {syncingId === srv.id ? 'Syncing…' : 'Sync'}
                </button>

                <button type="button" class="btn btn-sm" onclick={() => toggleUserEnabled(srv)}>
                  {srv.user_enabled ? 'Pause' : 'Enable'}
                </button>

                <button type="button" class="btn btn-sm" onclick={() => openEditDialog(srv)}>
                  Edit
                </button>

                {#if srv.auth_mode !== 'gateway_jwt' && srv.has_credentials && !srv.connection_shared}
                  <button type="button" class="btn btn-sm" onclick={() => disconnectServer(srv)}>
                    Disconnect
                  </button>
                {/if}
              </div>
            </article>
          {/each}
        </div>
      {/if}
    </section>

    <!-- Quick-Add Household Presets -->
    {#if overview.presets.length > 0}
      <section class="card">
        <h2 style="margin:0 0 6px;font-size:17px;">Quick-Add Household Apps</h2>
        <p class="help" style="margin:0 0 14px;font-size:13px;">
          URLs are automatically derived from this gateway's domain. Choose <strong>Google SSO (JWKS)</strong>
          for apps running <code>mwap v0.5.0+</code> with <code>MCP_GATEWAY_ISSUER</code>, or switch to
          <strong>Per-User OAuth 2.1</strong> / <strong>PAT</strong> to connect any existing app immediately.
        </p>
        <div class="row">
          {#each overview.presets as preset (preset.slug)}
            <button type="button" class="btn btn-sm" onclick={() => openAddDialog(preset)}>
              + {preset.name} ({preset.slug})
            </button>
          {/each}
        </div>
      </section>
    {/if}
  {/if}
</main>

<!-- Add / Edit Server Native Dialog -->
<dialog
  bind:this={serverDlg}
  class="mwap-dlg"
  closedby="any"
  aria-labelledby="srv-dlg-title"
  onclick={(e) => handleDialogBackdropClick(serverDlg, e)}
>
  <div class="dlg-body">
    <div class="dlg-head">
      <h2 id="srv-dlg-title">{editingServer ? `Edit ${editingServer.name}` : 'Add Upstream MCP Server'}</h2>
      <button type="button" class="btn btn-sm" onclick={() => serverDlg?.close()}>Close</button>
    </div>

    <form onsubmit={submitServer}>
      <div class="field">
        <label for="srv-slug">Namespace Slug</label>
        <input
          id="srv-slug"
          class="input"
          bind:value={formSlug}
          disabled={Boolean(editingServer)}
          placeholder="boxes"
          pattern={slugPattern}
          required
        />
        <span class="help">Tools will be exposed as <code>{formSlug || 'app'}__&lt;tool&gt;</code>.</span>
      </div>

      <div class="field">
        <label for="srv-name">Display Name</label>
        <input id="srv-name" class="input" bind:value={formName} placeholder="Boxes" required />
      </div>

      <div class="field">
        <label for="srv-url">Upstream MCP Endpoint URL</label>
        <input
          id="srv-url"
          class="input"
          type="url"
          bind:value={formURL}
          placeholder="https://boxes.example.com/mcp"
          required
        />
      </div>

      <div class="field">
        <label for="srv-auth">Upstream Auth Mode (Per-User)</label>
        <select id="srv-auth" class="select" bind:value={formAuthMode}>
          <option value="gateway_jwt">Google SSO (Ed25519 JWKS) — Zero-click for mwap v0.5.0+ apps</option>
          <option value="oauth2">Per-User 1-Click OAuth 2.1 (DCR + PKCE) — Works immediately with existing apps</option>
          <option value="bearer">Personal Access Token (PAT / Bearer) — For Homes or static-token servers</option>
        </select>
      </div>

      <div class="field">
        <label for="srv-desc">Description (optional)</label>
        <input id="srv-desc" class="input" bind:value={formDesc} placeholder="Short summary shown to Gemini" />
      </div>

      <label class="row" style="margin-bottom:16px;font-size:13px;cursor:pointer;">
        <input type="checkbox" bind:checked={formSharedAllowed} />
        <span>Allow admin-configured shared fallback credential for household members</span>
      </label>

      {#if formErr}
        <p class="help" style="color:var(--err-fg);margin-bottom:12px;">{formErr}</p>
      {/if}

      <div class="row-between">
        {#if editingServer}
          <button
            type="button"
            class="btn btn-danger btn-sm"
            onclick={() => editingServer && deleteServer(editingServer)}
          >
            Delete Server
          </button>
        {:else}
          <span></span>
        {/if}
        <div class="row">
          <button type="button" class="btn" onclick={() => serverDlg?.close()}>Cancel</button>
          <button type="submit" class="btn btn-primary" disabled={formBusy}>
            {formBusy ? 'Saving…' : editingServer ? 'Save Changes' : 'Add Server'}
          </button>
        </div>
      </div>
    </form>
  </div>
</dialog>

<!-- Set Bearer / PAT Token Native Dialog -->
<dialog
  bind:this={bearerDlg}
  class="mwap-dlg"
  closedby="any"
  aria-labelledby="pat-dlg-title"
  onclick={(e) => handleDialogBackdropClick(bearerDlg, e)}
>
  <div class="dlg-body">
    <div class="dlg-head">
      <h2 id="pat-dlg-title">Connect {bearerServer?.name} via Personal Access Token</h2>
      <button type="button" class="btn btn-sm" onclick={() => bearerDlg?.close()}>Close</button>
    </div>

    <form onsubmit={submitBearer}>
      <p class="help" style="margin:0 0 12px;font-size:13px;">
        Your token is encrypted at rest with AES-256-GCM in schema <code>auth</code> and used only for your MCP tool calls.
      </p>
      <div class="field">
        <label for="pat-val">Bearer Token / PAT</label>
        <input
          id="pat-val"
          class="input"
          type="password"
          autocomplete="off"
          bind:value={bearerToken}
          placeholder="Paste app Personal Access Token"
          required
        />
      </div>
      {#if bearerServer?.shared_credential_allowed}
        <label class="row" style="margin-bottom:14px;font-size:13px;cursor:pointer;">
          <input type="checkbox" bind:checked={bearerShared} />
          <span>Save as shared household fallback token (admins only)</span>
        </label>
      {/if}
      {#if bearerErr}
        <p class="help" style="color:var(--err-fg);margin-bottom:12px;">{bearerErr}</p>
      {/if}
      <div class="row" style="justify-content:flex-end;">
        <button type="button" class="btn" onclick={() => bearerDlg?.close()}>Cancel</button>
        <button type="submit" class="btn btn-primary" disabled={bearerBusy}>
          {bearerBusy ? 'Connecting…' : 'Save & Sync Tools'}
        </button>
      </div>
    </form>
  </div>
</dialog>
