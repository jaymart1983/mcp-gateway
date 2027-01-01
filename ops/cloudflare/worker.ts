import { Container, getContainer } from '@cloudflare/containers';

interface Env {
  APP_CONTAINER: DurableObjectNamespace<AppContainer>;
  APP_PUBLIC_ORIGIN: string;
  APP_SESSION_KEY: string;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
  AUTH_ALLOWED_EMAILS: string;
  AUTH_ADMIN_EMAILS?: string;
  AUTH_GOOGLE_ENABLED?: string;
  AUTH_PASSKEY_ENABLED?: string;
  AUTH_EMAIL_OTP_ENABLED?: string;
  AUTH_SMS_OTP_ENABLED?: string;
  AUTH_TOTP_ENABLED?: string;
  AUTH_POLICY_HUB_URL?: string;
  AUTH_POLICY_TOKEN?: string;
  AUTH_DEFAULT_ROLE?: string;
  AUTH_PROFILE_FIELDS?: string;
  AUTH_SSO_TRUSTED_ISSUERS?: string;
  AUTH_SSO_ALLOWED_TARGETS?: string;
  AUTH_SSO_APPS?: string;
  AUTH_SSO_ISSUER_ENABLED?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  DATABASE_URL: string;
  MEDIA_BACKEND?: string;
  S3_ENDPOINT?: string;
  S3_REGION?: string;
  S3_BUCKET?: string;
  S3_ACCESS_KEY_ID?: string;
  S3_SECRET_ACCESS_KEY?: string;
  JOB_CRON_SECRET?: string;
  GEMINI_API_KEY?: string;
}

export class AppContainer extends Container<Env> {
  defaultPort = 8080;
  sleepAfter = '10m';
  envVars = {
    APP_SLUG: 'mcp',
    APP_NAME: 'MCP Gateway',
    JOBS_DISABLE_INTERNAL_SCHEDULER: '1'
  };

  override onStart() {
    // Pass runtime secrets from Worker env into container env.
    this.envVars = {
      ...this.envVars,
      APP_PUBLIC_ORIGIN: this.env.APP_PUBLIC_ORIGIN,
      APP_SESSION_KEY: this.env.APP_SESSION_KEY,
      GOOGLE_CLIENT_ID: this.env.GOOGLE_CLIENT_ID,
      GOOGLE_CLIENT_SECRET: this.env.GOOGLE_CLIENT_SECRET,
      AUTH_ALLOWED_EMAILS: this.env.AUTH_ALLOWED_EMAILS,
      AUTH_ADMIN_EMAILS: this.env.AUTH_ADMIN_EMAILS || '',
      AUTH_ALLOW_PUBLIC_SIGNUP: 'false',
      AUTH_PASSWORD_ENABLED: 'false',
      AUTH_GOOGLE_ENABLED: this.env.AUTH_GOOGLE_ENABLED || '1',
      AUTH_PASSKEY_ENABLED: this.env.AUTH_PASSKEY_ENABLED || '1',
      AUTH_EMAIL_OTP_ENABLED: this.env.AUTH_EMAIL_OTP_ENABLED || '1',
      AUTH_SMS_OTP_ENABLED: this.env.AUTH_SMS_OTP_ENABLED || '0',
      AUTH_TOTP_ENABLED: this.env.AUTH_TOTP_ENABLED || '1',
      AUTH_POLICY_HUB_URL: this.env.AUTH_POLICY_HUB_URL || '',
      AUTH_POLICY_TOKEN: this.env.AUTH_POLICY_TOKEN || '',
      AUTH_DEFAULT_ROLE: this.env.AUTH_DEFAULT_ROLE || 'member',
      AUTH_PROFILE_FIELDS: this.env.AUTH_PROFILE_FIELDS || 'about_me,phone,address,timezone',
      AUTH_SSO_TRUSTED_ISSUERS: this.env.AUTH_SSO_TRUSTED_ISSUERS || '',
      AUTH_SSO_ALLOWED_TARGETS: this.env.AUTH_SSO_ALLOWED_TARGETS || '',
      AUTH_SSO_APPS: this.env.AUTH_SSO_APPS || '',
      AUTH_SSO_ISSUER_ENABLED: this.env.AUTH_SSO_ISSUER_ENABLED || '',
      TURNSTILE_SITE_KEY: this.env.TURNSTILE_SITE_KEY || '',
      TURNSTILE_SECRET_KEY: this.env.TURNSTILE_SECRET_KEY || '',
      DATABASE_URL: this.env.DATABASE_URL,
      MEDIA_BACKEND: this.env.MEDIA_BACKEND || 's3',
      S3_ENDPOINT: this.env.S3_ENDPOINT || '',
      S3_REGION: this.env.S3_REGION || 'auto',
      S3_BUCKET: this.env.S3_BUCKET || '',
      S3_ACCESS_KEY_ID: this.env.S3_ACCESS_KEY_ID || '',
      S3_SECRET_ACCESS_KEY: this.env.S3_SECRET_ACCESS_KEY || '',
      JOB_CRON_SECRET: this.env.JOB_CRON_SECRET || '',
      GEMINI_API_KEY: this.env.GEMINI_API_KEY || ''
    };
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const container = getContainer(env.APP_CONTAINER, 'primary');
    return container.fetch(request);
  },
  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    if (!env.JOB_CRON_SECRET) return;
    const container = getContainer(env.APP_CONTAINER, 'primary');
    await container.fetch(
      new Request('http://container/api/jobs/default/run', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + env.JOB_CRON_SECRET }
      })
    );
  }
};
