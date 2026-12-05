# 03: Domain model

## Entities (summary)
| Entity | Purpose |
|---|---|
| Realm | Tenant boundary. Only `default` exists in v1. |
| User | A human principal |
| Credential | A password hash, passkey, TOTP secret or recovery-code set belonging to a user |
| Group | A collection of users, nestable one level only |
| ServiceAccount | A machine principal that owns OAuth clients and API keys |
| Role (IAM role) | An assumable principal for token exchange or JIT elevation. *Different from App Role.* |
| App | A protected service, with protocol configs as child rows |
| AppRole | A named bundle of actions within an App, mapped to protocol values |
| AppAction | An action defined by an App (`jellyfin:access`, `jellyfin:stream`) |
| AppIdentity | A user's per-app persona (derived or overridden) |
| UsernameReservation | Tombstones and reserved names per App |
| Policy / Statement | The authorization IR |
| Grant | Simple-mode representation of access, which compiles to a Statement |
| AccessProfile | A named bundle of grant templates |
| Blueprint | An App template (shipped in YAML or user-defined) |
| InviteTemplate / Invite | An onboarding link with a profile and an expiry |
| NetworkZone | Named CIDR sets (LAN, tailnet, …) |
| Session | A browser session (SSO) |
| OAuthClient | The OIDC client config of an App or ServiceAccount |
| Token / AuthCode / RefreshToken | OAuth artifacts (stored hashed) |
| SigningKey | A JWK in the keyring with a state (next, active, retired) |
| ApiKey | A static scoped key for automation |
| AccessRequest | A JIT/self-service request with an approval state (P4) |
| AuditEvent | Hash-chained audit records |
| OutboxEvent | Domain events to be delivered |
| ScimTarget / ScimObjectState | Provisioning config and sync status per object |
| Webhook | Outbound event subscriptions |

## ERD (core)
```
Realm 1─* User 1─* Credential
User *─* Group (group_members)          Group 0..1─* Group (parent, depth ≤ 1)
App 1─* AppRole *─* AppAction
App 1─1 ProtocolConfig[fwdauth|oidc|ldap|saml|scim] (each optional)
User *─* App via AppIdentity (rows only when overridden or materialized)
Policy 1─* Statement ; Policy attached to: principal (user/group/role/service account) | App (resource policy) | realm (guardrail) | principal-as-boundary
Grant ──compiles──► Statement (grant.policy_id)
AccessProfile 1─* ProfileGrantTemplate ; applied → Grants (source_profile_id)
```

## Schema draft (Postgres dialect; ids are UUIDv7)
```sql
-- conventions: every table has realm_id (except realms), created_at, updated_at, version (optimistic lock),
--              managed_by text null ('gitops'|'profile:<id>'|null)

realms(id pk, slug unique, name)

users(id pk, realm_id fk, username citext, username_skeleton text, email citext null, email_verified bool,
      display_name, given_name, family_name, avatar_url, locale,
      status text check in ('invited','active','disabled','locked'),
      attributes jsonb default '{}', last_login_at, disabled_reason,
      unique(realm_id, username_skeleton), unique(realm_id, email))

credentials(id pk, realm_id, user_id fk, type text check in ('password','webauthn','totp','recovery','app_password'),
            label, secret_enc bytea null, public_data jsonb, app_id null /* app_password scoped */,
            last_used_at, created_at)

groups(id pk, realm_id, slug, name, description, parent_id fk null, unique(realm_id, slug))
group_members(group_id, user_id, added_by, expires_at null, source text, primary key(group_id,user_id))

service_accounts(id pk, realm_id, slug, name, description, disabled bool)
iam_roles(id pk, realm_id, slug, name, max_session_seconds int, trust_policy_id fk) -- who may assume

apps(id pk, realm_id, slug, name, icon, launch_url, description, category,
     hosts text[] /* fwd-auth host match */, blueprint_id null,
     identity_template jsonb /* username/email/display expressions */,
     account_key text check in ('username','stable_id','email'),
     allow_self_rename text check in ('off','on','approval') default 'on',
     enabled bool, unique(realm_id, slug))
app_actions(app_id, name, description, primary key(app_id,name))     -- '<slug>:access' always exists
app_roles(id pk, app_id, slug, name, description, actions text[], is_default bool,
          mappings jsonb /* {oidc:{claim:'groups',value:'admins'}, ldap:{memberOf:'cn=admins'}, saml:{...}, header:'admin'} */)

app_fwdauth(app_id pk, mode text check in ('host','wildcard'), headers jsonb, unauth_action text check in ('redirect','401'),
            token_auth bool)
app_route_rules(id pk, app_id fk, position int, name, paths text[], methods text[], match_headers jsonb,
                zones text[], mode text check in ('session','latchkey_token','app_native','public'),
                verifier text null check in ('upstream_introspect','passthrough','latchkey_app_password'),
                unmapped text default 'deny', unique(app_id, position))
app_native_auth(app_id pk, introspect_url, user_field, id_field null, cache_ttl_s int, negative_ttl_s int)
app_oidc(app_id pk, client_id unique, client_secret_hash, client_type text ('confidential','public'),
         redirect_uris text[], post_logout_uris text[], grant_types text[], scopes text[],
         token_ttls jsonb, pkce_required bool, consent text ('implicit','explicit'),
         subject_type text ('public','pairwise'), id_token_alg text, backchannel_logout_uri)
app_ldap(app_id pk, bind_secret_hash, base_dn, attribute_map jsonb, allow_app_passwords bool, mfa_policy text)
app_saml(app_id pk, entity_id, acs_urls text[], sp_cert pem null, nameid_format, sign_assertions bool,
         encrypt_assertions bool, attribute_map jsonb)
app_scim(app_id pk, base_url, auth jsonb /* enc */, sync_groups bool, deprovision text ('deactivate','delete'),
         schedule text, enabled bool)

app_identities(app_id, user_id, username text, username_skeleton text, email null, display_name null,
               attributes jsonb, source text ('derived','user','admin'), renamed_at, primary key(app_id,user_id),
               unique(app_id, username_skeleton))
username_reservations(realm_id, app_id null /* null = global */, skeleton text, reason text ('tombstone','reserved'),
                      held_for_user_id null, expires_at null, primary key(realm_id, coalesce(app_id,'0'), skeleton))

policies(id pk, realm_id, name, kind text ('identity','resource','boundary','guardrail'),
         attached_type text ('user','group','role','service_account','app','realm'), attached_id,
         document jsonb /* {statements:[...]} */, source text ('grant','profile','custom'), description)
grants(id pk, realm_id, principal_type, principal_id, app_id, role_ids uuid[], effect text ('allow','deny'),
       conditions jsonb, expires_at null, source_profile_id null, policy_id fk /* compiled */, created_by)

access_profiles(id pk, realm_id, slug, name, description, items jsonb /* [{app, roles, conditions, ttl}] */,
                groups uuid[] /* memberships to add */)
blueprints(id pk, realm_id null /* null = built-in */, slug, version, spec jsonb)
invite_templates(id pk, realm_id, slug, name, profile_id, groups uuid[], ttl_seconds, max_uses, require_mfa bool)
invites(id pk, realm_id, template_id, token_hash, email null, created_by, uses int, expires_at, revoked bool)

network_zones(id pk, realm_id, slug, name, cidrs cidr[], trusted_header null)

sessions(id pk, realm_id, user_id, token_hash unique, created_at, last_seen_at, expires_at, idle_expires_at,
         auth_time, amr text[], acr text, ip inet, user_agent, device_id null, revoked_at null)
oauth_codes(code_hash pk, client_id, session_id, user_id, redirect_uri, scopes, pkce_challenge, nonce, acr, expires_at)
oauth_refresh_tokens(id pk, token_hash unique, family_id, client_id, user_id, session_id null, scopes, expires_at,
                     rotated_from null, revoked_at null)       -- reuse detection via family
signing_keys(kid pk, alg, state text ('next','active','retired'), private_enc bytea, public_jwk jsonb,
             not_before, retire_after)
api_keys(id pk, realm_id, owner_type, owner_id, prefix, secret_hash, scopes text[], expires_at, last_used_at)

access_requests(id pk, realm_id, requester_id, app_id, role_ids, reason, duration_seconds,
                state ('pending','approved','denied','expired'), decided_by, decided_at)

audit_events(seq bigserial pk, realm_id, ts, actor_type, actor_id, action, target_type, target_id,
             ip, user_agent, data jsonb, prev_hash bytea, hash bytea)
outbox(id bigserial pk, realm_id, topic, payload jsonb, idempotency_key, attempts, next_attempt_at, state, last_error)
scim_object_state(app_id, object_type, local_id, remote_id, last_hash, last_synced_at, status, error)
webhooks(id pk, realm_id, url, secret_enc, topics text[], enabled)
```

## Implementation notes (P0, 2026-12-05)
- The P0 migration (`internal/store/migrations/00001_core.sql`) creates: realms, users, groups, group_members, service_accounts, apps, app_hosts, app_actions, app_roles, network_zones, policies, grants, audit_events and outbox. The remaining tables arrive with their phases (sessions and OAuth in P1, identities and profiles in P2, and so on).
- **Grants are not copied into `policies`.** They are compiled into identity policies when policies load (`internal/core/access`), so a grant and its policy can never drift apart. `grants.policy_id` was dropped.
- **Hosts** live in `app_hosts(realm_id, host)` with a primary key, so two apps can never claim the same host.
- Lists and maps are JSON columns on both engines.

## Invariants
- `users.username_skeleton` and `app_identities.username_skeleton` must not collide with active reservations. The service layer checks this inside the same transaction, together with the unique indexes.
- Group nesting depth is 1 or less, enforced by the service and checked on update.
- Every App always has the action `<slug>:access` and at least one role (`user`).
- Deleting an App cascades to its protocol configs, identities, grants and policies, and writes a tombstone for every per-app username.
