// Thin client for Latchkey's REST API, using the browser session.
// Every change sends the CSRF token from /me (the API refuses changes without it).

export type Problem = { title: string; detail?: string; status: number; errors?: { field: string; message: string }[] };

export class ApiError extends Error {
  constructor(public problem: Problem) {
    super(problem.detail ? `${problem.title}: ${problem.detail}` : problem.title);
  }
  /** Message for a form field, if the server named one. */
  field(name: string): string | undefined {
    return this.problem.errors?.find((e) => e.field === name || e.field.startsWith(name + '['))?.message;
  }
}

let csrf = '';
export function setCsrf(token: string) {
  csrf = token;
}
export function getCsrf() {
  return csrf;
}

/** Sends the browser to the sign-in page and back here afterwards. */
export function signIn() {
  location.assign('/login?rd=' + encodeURIComponent(location.pathname + location.search));
}

/** Uploads a file as the raw request body (profile pictures). */
export async function upload(path: string, file: Blob): Promise<void> {
  const res = await fetch('/api/v1' + path, { method: 'PUT', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrf }, body: file });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new ApiError({ status: res.status, title: data.title ?? `HTTP ${res.status}`, ...data });
  }
}

async function call<T>(method: string, path: string, body?: unknown, query?: Record<string, string>): Promise<T> {
  const qs = query ? '?' + new URLSearchParams(Object.entries(query).filter(([, v]) => v !== '')) : '';
  const res = await fetch('/api/v1' + path + qs, {
    method,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(method !== 'GET' ? { 'X-CSRF-Token': csrf } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  if (res.status === 401) {
    signIn();
    throw new ApiError({ title: 'Signed out', status: 401 });
  }
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError({ status: res.status, title: data.title ?? `HTTP ${res.status}`, ...data });
  return data as T;
}

export const api = {
  get: <T>(p: string, q?: Record<string, string>) => call<T>('GET', p, undefined, q),
  post: <T>(p: string, b?: unknown, q?: Record<string, string>) => call<T>('POST', p, b ?? {}, q),
  put: <T>(p: string, b?: unknown) => call<T>('PUT', p, b ?? {}),
  patch: <T>(p: string, b?: unknown) => call<T>('PATCH', p, b ?? {}),
  del: <T>(p: string) => call<T>('DELETE', p)
};

// ---- types (mirror api/openapi.yaml) ----
export type Me = { principal: string; user_id?: string; username?: string; display_name?: string; avatar_url?: string; csrf?: string; acr?: string };
export type User = {
  id: string; username: string; email: string | null; display_name: string; given_name: string; family_name: string;
  status: string; last_login_at: string | null; avatar_url: string | null; version: number; created_at: string;
};
export type Group = { id: string; slug: string; name: string; description: string; parent?: string; version: number };
export type Role = { slug: string; name: string; description: string; actions: string[]; default: boolean };
export type App = {
  id: string; slug: string; name: string; hosts?: string[]; launch_url: string; category: string;
  account_key: string; enabled: boolean; roles?: Role[]; description: string;
};
export type Zone = { slug: string; name: string; cidrs: string[]; version: number };
export type MatrixGrant = { id: string; roles: string[]; effect: string; conditions?: Record<string, unknown>; expires_at?: string };
export type MatrixRow = {
  id: string; name: string; display_name?: string; avatar_url?: string; members?: number; status?: string; groups?: string[];
  grants: Record<string, MatrixGrant[]>; access?: Record<string, string[]>;
};
export type Matrix = { apps: { slug: string; name: string }[]; groups: MatrixRow[]; users: MatrixRow[]; custom_policies: number };
export type Simulation = { gained: number; lost: number; changes: { username: string; app: string; before: string[]; after: string[] }[] | null };
export type AuditEvent = { seq: number; ts: string; actor: string; action: string; target_type: string; target_id: string; ip: string; data: Record<string, unknown> };
export type Credential = { id: string; type: string; label: string; last_used_at: string | null; created_at: string };
export type Page<T> = { data: T[]; next_cursor?: string };

// ---- small formatting helpers ----
export function ago(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} d ago`;
  return new Date(iso).toLocaleDateString();
}

const eventText: Record<string, string> = {
  'auth.login': 'signed in', 'auth.login_failed': 'failed to sign in', 'auth.mfa_failed': 'entered a wrong code',
  'auth.passkey_failed': 'passkey sign-in failed', 'auth.signed_out_everywhere': 'signed out everywhere',
  'auth.recovery_code_used': 'used a recovery code', 'user.created': 'added a person', 'user.updated': 'edited a person',
  'user.disabled': 'disabled an account', 'user.enabled': 'enabled an account', 'user.locked': 'locked an account', 'user.deleted': 'deleted a person',
  'group.created': 'created a group', 'group.deleted': 'deleted a group', 'group.member_added': 'added someone to a group',
  'group.member_removed': 'removed someone from a group', 'app.created': 'added a service', 'app.deleted': 'deleted a service',
  'app.hosts_changed': "changed a service's addresses", 'app.role_changed': 'changed a role', 'app.oidc_client_set': 'set up single sign-on',
  'app.oidc_secret_rotated': 'issued a new client secret', 'app.route_rules_changed': 'changed route rules',
  'grant.created': 'gave access', 'grant.deleted': 'removed access', 'policy.created': 'added a policy', 'policy.updated': 'changed a policy',
  'policy.deleted': 'deleted a policy', 'zone.created': 'added a network zone', 'zone.updated': 'changed a network zone',
  'api_key.created': 'created an API key', 'api_key.revoked': 'revoked an API key', 'credential.password_set': 'set a password',
  'credential.totp_added': 'turned on two-step verification', 'credential.recovery_codes_created': 'created recovery codes',
  'credential.passkey_added': 'added a passkey', 'user.avatar_set': 'changed a profile photo', 'user.avatar_removed': 'removed a profile photo',
'group.updated': 'edited a group', 'service_account.created': 'added a service account', 'credential.removed': 'removed a sign-in method', 'keys.rotated': 'rotated signing keys',
  'security.refresh_token_reuse': 'reused a refresh token (possible theft — sessions revoked)', 'security.passkey_clone_suspected': 'used a possibly cloned passkey'
};

/** Describes an audit event as a short sentence; names come from the map. */
export function describeEvent(e: AuditEvent, names: Record<string, string> = {}): string {
  const who = e.actor.startsWith('user:') ? (names[e.actor.slice(5)] ?? 'someone') : e.actor === 'cli' ? 'The CLI' : e.actor === 'system' ? 'Latchkey' : e.actor;
  const what = eventText[e.action] ?? e.action;
  const d = e.data ?? {};
  const detail = (d.username ?? d.slug ?? d.app ?? d.label ?? d.group ?? '') as string;
  return `${who} ${what}${detail ? ' · ' + detail : ''}`;
}

/** Human description of a grant's conditions and expiry. */
export function describeGrant(g: MatrixGrant): string {
  const parts: string[] = [];
  const c = g.conditions ?? {};
  const zone = c['network.zone'] as { in?: string[] } | undefined;
  if (zone?.in) parts.push('only from ' + zone.in.join(', '));
  if (c['auth.mfa']) parts.push('needs MFA');
  if (g.expires_at) parts.push('until ' + new Date(g.expires_at).toLocaleDateString());
  return parts.join(' · ');
}
