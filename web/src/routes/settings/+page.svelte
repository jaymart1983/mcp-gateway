<script lang="ts">
  import { apiJSON, copyText, type McpSettingsOverview } from '$lib/api';

  let mcp = $state<McpSettingsOverview | null>(null);
  let loading = $state(true);
  let copiedUrl = $state(false);
  let patName = $state('');
  let patScope = $state<'read' | 'read write'>('read write');
  let patExpiryDays = $state(90);
  let newlyCreatedToken = $state('');
  let copiedToken = $state(false);
  let statusMsg = $state('');

  let scheme = $state<'light dark' | 'light' | 'dark'>('light dark');
  let accent = $state('teal');
  const accents = ['teal', 'blue', 'violet', 'emerald', 'amber', 'rose'];

  async function loadSettings() {
    loading = true;
    try {
      mcp = await apiJSON<McpSettingsOverview>('/api/settings/mcp');
    } catch (err) {
      statusMsg = err instanceof Error ? err.message : 'Failed to load settings';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    try {
      const savedScheme = localStorage.getItem('color-scheme');
      if (savedScheme === 'light' || savedScheme === 'dark') scheme = savedScheme;
      const savedAccent = localStorage.getItem('mwap-accent');
      if (savedAccent && accents.includes(savedAccent)) accent = savedAccent;
    } catch {
      // ignore storage errors
    }
    void loadSettings();
  });

  function applyScheme(next: 'light dark' | 'light' | 'dark') {
    scheme = next;
    const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
    if (meta) meta.content = next;
    try {
      if (next === 'light dark') localStorage.removeItem('color-scheme');
      else localStorage.setItem('color-scheme', next);
    } catch {
      // ignore
    }
  }

  function applyAccent(next: string) {
    accent = next;
    document.documentElement.dataset.accent = next;
    try {
      localStorage.setItem('mwap-accent', next);
    } catch {
      // ignore
    }
  }

  async function copyMcpUrl() {
    if (!mcp) return;
    if (await copyText(mcp.mcp_url)) {
      copiedUrl = true;
      setTimeout(() => (copiedUrl = false), 2000);
    }
  }

  async function revokeClient(id: string) {
    await apiJSON(`/api/settings/mcp/clients/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadSettings();
  }

  async function createPat(e: SubmitEvent) {
    e.preventDefault();
    newlyCreatedToken = '';
    const scopes = patScope === 'read write' ? ['read', 'write'] : ['read'];
    const res = await apiJSON<{ token: string }>('/api/settings/mcp/pats', {
      method: 'POST',
      body: JSON.stringify({ name: patName, scopes, expiry_days: patExpiryDays })
    });
    newlyCreatedToken = res.token;
    patName = '';
    await loadSettings();
  }

  async function revokePat(id: string) {
    await apiJSON(`/api/settings/mcp/pats/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadSettings();
  }

  async function logout(allDevices: boolean) {
    await apiJSON(allDevices ? '/auth/logout-all' : '/auth/logout', { method: 'POST', body: '{}' });
    window.location.assign('/');
  }
</script>

<main>
  <h1 style="margin:0 0 16px;font-size:22px;">Settings &amp; Connected AI Clients</h1>

  {#if statusMsg}
    <div class="banner banner-err">{statusMsg}</div>
  {/if}

  {#if loading || !mcp}
    <div class="card"><p class="help">Loading settings…</p></div>
  {:else}
    <!-- Gemini / AI Connector URL -->
    <section class="card" style="margin-bottom:20px;">
      <h2 style="margin:0 0 6px;font-size:17px;">Connect Gemini, Claude, or Antigravity</h2>
      <p class="help" style="margin:0 0 12px;font-size:13px;">
        Paste this single Streamable HTTP MCP URL into Gemini or Claude. It supports 1-click OAuth 2.1 + PKCE
        with pending-until-approved Dynamic Client Registration.
      </p>
      <div class="code-bar">
        <code>{mcp.mcp_url}</code>
        <button type="button" class="btn btn-sm" onclick={copyMcpUrl}>
          {copiedUrl ? 'Copied!' : 'Copy MCP URL'}
        </button>
      </div>
    </section>

    <!-- Connected OAuth Clients -->
    <section class="card" style="margin-bottom:20px;">
      <h2 style="margin:0 0 12px;font-size:17px;">Connected OAuth Clients ({mcp.clients.length})</h2>
      {#if mcp.clients.length === 0}
        <p class="help" style="margin:0;">No active OAuth clients connected yet.</p>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Client</th>
                <th>Mode</th>
                <th>Last Used</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {#each mcp.clients as c (c.client_id)}
                <tr>
                  <td><strong>{c.client_name}</strong></td>
                  <td><span class="pill">{c.registration_mode}</span></td>
                  <td style="font-size:13px;color:var(--text-muted);">
                    {c.last_used_at ? new Date(c.last_used_at).toLocaleString() : 'Never'}
                  </td>
                  <td>
                    <button type="button" class="btn btn-danger btn-sm" onclick={() => revokeClient(c.client_id)}>
                      Revoke
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    <!-- Personal Access Tokens -->
    <section class="card" style="margin-bottom:20px;">
      <h2 style="margin:0 0 8px;font-size:17px;">Personal Access Tokens (CLI / Antigravity)</h2>
      <form onsubmit={createPat} class="row" style="margin-bottom:14px;">
        <div style="flex:2 1 200px;">
          <input class="input" bind:value={patName} placeholder="Token name (e.g. Antigravity)" required />
        </div>
        <div style="flex:1 1 140px;">
          <select class="select" bind:value={patScope} aria-label="Token scope">
            <option value="read write">Read + Write</option>
            <option value="read">Read only</option>
          </select>
        </div>
        <div style="flex:0 1 120px;">
          <select class="select" bind:value={patExpiryDays} aria-label="Token expiry">
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
            <option value={365}>365 days</option>
            <option value={0}>No expiry</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary">Mint PAT</button>
      </form>

      {#if newlyCreatedToken}
        <div class="banner banner-ok" style="flex-wrap:wrap;">
          <div style="flex:1 1 260px;">
            <strong>Copy your new PAT now — it will not be shown again:</strong>
            <div style="font-family:var(--font-mono);margin-top:4px;overflow-wrap:anywhere;">
              {newlyCreatedToken}
            </div>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            onclick={async () => {
              if (await copyText(newlyCreatedToken)) {
                copiedToken = true;
                setTimeout(() => (copiedToken = false), 2000);
              }
            }}
          >
            {copiedToken ? 'Copied!' : 'Copy Token'}
          </button>
        </div>
      {/if}

      {#if mcp.pats.length > 0}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Prefix</th>
                <th>Scopes</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {#each mcp.pats as pat (pat.id)}
                <tr>
                  <td><strong>{pat.name}</strong></td>
                  <td style="font-family:var(--font-mono);font-size:13px;">{pat.display_prefix}</td>
                  <td>{pat.scopes.join(', ')}</td>
                  <td>
                    <button type="button" class="btn btn-danger btn-sm" onclick={() => revokePat(pat.id)}>
                      Revoke
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>

    <!-- Appearance & Session -->
    <section class="card">
      <h2 style="margin:0 0 12px;font-size:17px;">Appearance &amp; Session</h2>
      <div class="row" style="margin-bottom:14px;">
        <button type="button" class={scheme === 'light dark' ? 'btn btn-primary btn-sm' : 'btn btn-sm'} onclick={() => applyScheme('light dark')}>System</button>
        <button type="button" class={scheme === 'light' ? 'btn btn-primary btn-sm' : 'btn btn-sm'} onclick={() => applyScheme('light')}>Light</button>
        <button type="button" class={scheme === 'dark' ? 'btn btn-primary btn-sm' : 'btn btn-sm'} onclick={() => applyScheme('dark')}>Dark</button>
      </div>
      <div class="row" style="margin-bottom:20px;">
        {#each accents as a (a)}
          <button
            type="button"
            class={accent === a ? 'btn btn-primary btn-sm' : 'btn btn-sm'}
            onclick={() => applyAccent(a)}
            style="text-transform:capitalize;"
          >
            {a}
          </button>
        {/each}
      </div>
      <div class="row">
        <button type="button" class="btn btn-sm" onclick={() => logout(false)}>Sign Out</button>
        <button type="button" class="btn btn-danger btn-sm" onclick={() => logout(true)}>Sign Out All Devices</button>
      </div>
    </section>
  {/if}
</main>
