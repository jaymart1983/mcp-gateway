import type { MeResponse as PlatformMeResponse, SSOApp, SessionUser } from '@mwap/ui';

export type { SSOApp, SessionUser };

export interface MeResponse extends Partial<PlatformMeResponse> {
  authenticated: boolean;
  dev_login?: boolean;
  turnstile_enabled?: boolean;
  turnstile_site_key?: string;
  sso_enabled?: boolean;
  sso_apps?: SSOApp[];
  user?: SessionUser;
}

export interface ServerView {
  id: string;
  slug: string;
  name: string;
  description: string;
  mcp_url: string;
  auth_mode: 'gateway_jwt' | 'oauth2' | 'bearer';
  enabled: boolean;
  shared_credential_allowed: boolean;
  icon_url?: string;
  connection_status: 'connected' | 'needs_auth' | 'error' | 'disabled';
  connection_shared: boolean;
  has_credentials: boolean;
  user_enabled: boolean;
  tool_count: number;
  enabled_tool_count: number;
  resource_count: number;
  has_ui_apps: boolean;
  last_sync_at?: string;
  last_error?: string;
}

export interface PresetApp {
  slug: string;
  name: string;
  description: string;
  mcp_url: string;
  auth_mode: 'gateway_jwt' | 'oauth2' | 'bearer';
}

export interface GatewayOverview {
  gateway_mcp_url: string;
  gateway_issuer: string;
  gateway_jwks_url: string;
  signing_kid: string;
  stats: {
    total_servers: number;
    connected_servers: number;
    exposed_tools: number;
    ui_apps: number;
  };
  servers: ServerView[];
  presets: PresetApp[];
}

export interface ToolItem {
  server_id: string;
  server_slug: string;
  server_name: string;
  raw_name: string;
  exposed_name: string;
  title?: string;
  description: string;
  enabled: boolean;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  ui_resource?: string;
}

export interface ResourceItem {
  server_id: string;
  server_slug: string;
  server_name: string;
  uri: string;
  name: string;
  title?: string;
  description?: string;
  mimeType?: string;
  is_ui_app: boolean;
}

export interface ProxyCallLog {
  id: number;
  server_slug: string;
  tool_name: string;
  auth_mode: string;
  status: 'ok' | 'error';
  latency_ms: number;
  error_summary?: string;
  created_at: string;
}

export interface ActivityResponse {
  logs: ProxyCallLog[];
  jwks: Record<string, unknown>;
  gateway_issuer: string;
  gateway_jwks_url: string;
}

export interface McpSettingsOverview {
  mcp_url: string;
  clients: Array<{
    client_id: string;
    client_name: string;
    registration_mode: string;
    approved_at?: string;
    last_used_at?: string;
  }>;
  pats: Array<{
    id: string;
    name: string;
    display_prefix: string;
    scopes: string[];
    expires_at?: string;
    last_used_at?: string;
    created_at: string;
  }>;
}

export async function apiJSON<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {})
    },
    ...init
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * Light-dismiss fallback for Safari where HTMLDialogElement.prototype.closedBy is not yet supported.
 */
export function handleDialogBackdropClick(dialog: HTMLDialogElement | null, event: MouseEvent): void {
  if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return;
  if (event.target !== dialog) return;
  const rect = dialog.getBoundingClientRect();
  const inside =
    rect.top <= event.clientY &&
    event.clientY <= rect.top + rect.height &&
    rect.left <= event.clientX &&
    event.clientX <= rect.left + rect.width;
  if (!inside) {
    dialog.close();
  }
}
