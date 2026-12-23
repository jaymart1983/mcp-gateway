<script lang="ts">
  import { apiJSON, copyText, type ActivityResponse } from '$lib/api';

  let data = $state<ActivityResponse | null>(null);
  let loading = $state(true);
  let copiedEnv = $state(false);
  let errMsg = $state('');

  async function loadActivity() {
    loading = true;
    errMsg = '';
    try {
      data = await apiJSON<ActivityResponse>('/api/gateway/activity?limit=100');
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to load activity';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadActivity();
  });

  async function copyEnvSnippet() {
    if (!data) return;
    if (await copyText(`MCP_GATEWAY_ISSUER=${data.gateway_issuer}`)) {
      copiedEnv = true;
      setTimeout(() => (copiedEnv = false), 2000);
    }
  }
</script>

<main>
  <div class="row-between" style="margin-bottom:16px;">
    <div>
      <h1 style="margin:0;font-size:22px;">Activity &amp; Trusted Google-sub SSO</h1>
      <p class="help" style="margin:4px 0 0;font-size:14px;">
        Inspect proxied tool latency and configure downstream <code>mwap v0.5.0+</code> apps for zero-click Ed25519 JWKS SSO.
      </p>
    </div>
    <button type="button" class="btn btn-sm" onclick={loadActivity}>Refresh</button>
  </div>

  {#if errMsg}
    <div class="banner banner-err">{errMsg}</div>
  {/if}

  {#if loading || !data}
    <div class="card"><p class="help">Loading telemetry &amp; JWKS…</p></div>
  {:else}
    <section class="card" style="margin-bottom:20px;">
      <h2 style="margin:0 0 8px;font-size:17px;">Enable Zero-Click SSO on Any Downstream App</h2>
      <p class="help" style="margin:0 0 12px;font-size:13px;">
        Add this single environment variable to any <code>modular-web-app-platform v0.5.0+</code> app
        (or <code>&lt;APP&gt;_MCP_GATEWAY_ISSUER</code> in its host <code>.env</code>). The app will verify
        60-second Ed25519 JWT assertions against this gateway's public JWKS and map callers to their
        immutable Google <code>sub</code> while enforcing its own email allowlist.
      </p>

      <div class="code-bar" style="margin-bottom:12px;">
        <code>MCP_GATEWAY_ISSUER={data.gateway_issuer}</code>
        <button type="button" class="btn btn-sm" onclick={copyEnvSnippet}>
          {copiedEnv ? 'Copied!' : 'Copy'}
        </button>
      </div>

      <p class="help" style="margin:0 0 8px;">
        Public JWKS endpoint: <code>{data.gateway_jwks_url}</code>
      </p>
      <pre class="pre-box">{JSON.stringify(data.jwks, null, 2)}</pre>
    </section>

    <section>
      <h2 style="margin:0 0 12px;font-size:17px;">Recent Proxied Tool Calls</h2>
      {#if data.logs.length === 0}
        <div class="card">
          <p class="help" style="margin:0;">No proxied tool calls recorded yet.</p>
        </div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>App</th>
                <th>Tool</th>
                <th>Auth</th>
                <th>Latency</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {#each data.logs as log (log.id)}
                <tr>
                  <td style="font-size:12px;white-space:nowrap;">
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                  <td><span class="pill">{log.server_slug}</span></td>
                  <td style="font-family:var(--font-mono);font-size:13px;">{log.tool_name}</td>
                  <td style="font-size:12px;color:var(--text-muted);">{log.auth_mode}</td>
                  <td style="font-size:13px;">{log.latency_ms} ms</td>
                  <td>
                    {#if log.status === 'ok'}
                      <span class="pill pill-ok">OK</span>
                    {:else}
                      <span class="pill pill-err">Error</span>
                      {#if log.error_summary}
                        <div class="help" style="margin-top:4px;color:var(--err-fg);">{log.error_summary}</div>
                      {/if}
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </section>
  {/if}
</main>
