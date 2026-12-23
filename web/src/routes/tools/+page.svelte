<script lang="ts">
  import {
    apiJSON,
    handleDialogBackdropClick,
    type ResourceItem,
    type ToolItem
  } from '$lib/api';

  let tools = $state<ToolItem[]>([]);
  let resources = $state<ResourceItem[]>([]);
  let loading = $state(true);
  let search = $state('');
  let filterSlug = $state('all');
  let uiOnly = $state(false);
  let errorMsg = $state('');

  // Live tool tester dialog
  let testDlg: HTMLDialogElement | null = null;
  let activeTool = $state<ToolItem | null>(null);
  let argsText = $state('{}');
  let testing = $state(false);
  let testOutput = $state('');

  async function loadCatalog() {
    loading = true;
    errorMsg = '';
    try {
      const data = await apiJSON<{ tools: ToolItem[]; resources: ResourceItem[] }>('/api/gateway/tools');
      tools = data.tools;
      resources = data.resources;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to load catalog';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    void loadCatalog();
  });

  const serverSlugs = $derived(
    Array.from(new Set(tools.map((t) => t.server_slug))).sort()
  );

  const filteredTools = $derived(
    tools.filter((t) => {
      if (filterSlug !== 'all' && t.server_slug !== filterSlug) return false;
      if (uiOnly && !t.ui_resource) return false;
      const q = search.trim().toLowerCase();
      if (!q) return true;
      return (
        t.exposed_name.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.server_name.toLowerCase().includes(q)
      );
    })
  );

  async function toggleTool(tool: ToolItem) {
    try {
      await apiJSON(`/api/gateway/servers/${tool.server_id}/overrides`, {
        method: 'PUT',
        body: JSON.stringify({ tool_name: tool.raw_name, enabled: !tool.enabled })
      });
      tool.enabled = !tool.enabled;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Failed to toggle tool';
    }
  }

  function openTester(tool: ToolItem) {
    activeTool = tool;
    argsText = '{}';
    testOutput = '';
    testDlg?.showModal();
  }

  async function runToolTest(e: SubmitEvent) {
    e.preventDefault();
    if (!activeTool) return;
    testing = true;
    testOutput = '';
    try {
      const parsed = JSON.parse(argsText || '{}');
      const res = await apiJSON<{ ok: boolean; result?: unknown; error?: string }>(
        '/api/gateway/tools/test',
        {
          method: 'POST',
          body: JSON.stringify({
            server_id: activeTool.server_id,
            tool_name: activeTool.raw_name,
            arguments: parsed
          })
        }
      );
      testOutput = JSON.stringify(res, null, 2);
    } catch (err) {
      testOutput = err instanceof Error ? err.message : 'Test failed';
    } finally {
      testing = false;
    }
  }
</script>

<main>
  <div class="row-between" style="margin-bottom:16px;">
    <div>
      <h1 style="margin:0;font-size:22px;">Tools &amp; ui:// MCP Apps</h1>
      <p class="help" style="margin:4px 0 0;font-size:14px;">
        Toggle individual tools on or off for your Gemini session, inspect proxied <code>ui://</code> MCP Apps, and test live calls.
      </p>
    </div>
    <button type="button" class="btn btn-sm" onclick={loadCatalog}>Reload</button>
  </div>

  {#if errorMsg}
    <div class="banner banner-err">{errorMsg}</div>
  {/if}

  {#if resources.length > 0}
    <section class="card" style="margin-bottom:20px;">
      <h2 style="margin:0 0 10px;font-size:16px;">Proxied MCP Resources &amp; ui:// Apps ({resources.length})</h2>
      <div class="row">
        {#each resources as res (res.uri)}
          <span class={res.is_ui_app ? 'pill pill-accent' : 'pill'}>
            {res.server_name}: <code>{res.uri}</code>
          </span>
        {/each}
      </div>
    </section>
  {/if}

  <section class="card" style="margin-bottom:16px;">
    <div class="row">
      <div style="flex:2 1 240px;">
        <input
          class="input"
          type="search"
          bind:value={search}
          placeholder="Filter tools by name, app, or description…"
          aria-label="Filter tools"
        />
      </div>
      <div style="flex:1 1 160px;">
        <select class="select" bind:value={filterSlug} aria-label="Filter by app">
          <option value="all">All apps ({tools.length})</option>
          {#each serverSlugs as slug (slug)}
            <option value={slug}>{slug}</option>
          {/each}
        </select>
      </div>
      <label class="row" style="font-size:13px;cursor:pointer;min-height:44px;padding:0 8px;">
        <input type="checkbox" bind:checked={uiOnly} />
        <span>ui:// MCP Apps only</span>
      </label>
    </div>
  </section>

  {#if loading}
    <div class="card"><p class="help">Loading tool catalog…</p></div>
  {:else if filteredTools.length === 0}
    <div class="card">
      <p class="help" style="margin:0;">
        No tools match your filter. Connect and sync an upstream app from the <a href="/">Apps</a> tab first.
      </p>
    </div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Active</th>
            <th>Gateway Tool Name</th>
            <th>Description</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          {#each filteredTools as tool (tool.server_id + '::' + tool.raw_name)}
            <tr>
              <td>
                <input
                  type="checkbox"
                  checked={tool.enabled}
                  aria-label={`Enable ${tool.exposed_name}`}
                  onchange={() => toggleTool(tool)}
                  style="width:18px;height:18px;cursor:pointer;"
                />
              </td>
              <td>
                <div style="font-family:var(--font-mono);font-weight:600;font-size:13px;">
                  {tool.exposed_name}
                </div>
                <div class="row" style="margin-top:4px;">
                  <span class="pill">{tool.server_name}</span>
                  {#if tool.ui_resource}
                    <span class="pill pill-accent">{tool.ui_resource}</span>
                  {/if}
                </div>
              </td>
              <td style="font-size:13px;color:var(--text-muted);">{tool.description}</td>
              <td>
                <button type="button" class="btn btn-sm" onclick={() => openTester(tool)}>Test</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</main>

<dialog
  bind:this={testDlg}
  class="mwap-dlg"
  closedby="any"
  aria-labelledby="test-dlg-title"
  onclick={(e) => handleDialogBackdropClick(testDlg, e)}
>
  <div class="dlg-body">
    <div class="dlg-head">
      <h2 id="test-dlg-title">Test <code>{activeTool?.exposed_name}</code></h2>
      <button type="button" class="btn btn-sm" onclick={() => testDlg?.close()}>Close</button>
    </div>

    {#if activeTool}
      <p class="help" style="margin:0 0 12px;font-size:13px;">{activeTool.description}</p>
      <form onsubmit={runToolTest}>
        <div class="field">
          <label for="test-args">JSON Arguments</label>
          <textarea id="test-args" class="textarea" bind:value={argsText}></textarea>
        </div>
        <div class="row" style="justify-content:flex-end;margin-bottom:14px;">
          <button type="submit" class="btn btn-primary btn-sm" disabled={testing}>
            {testing ? 'Calling Upstream…' : 'Run Live Tool Call'}
          </button>
        </div>
      </form>

      {#if testOutput}
        <pre class="pre-box">{testOutput}</pre>
      {/if}
    {/if}
  </div>
</dialog>
