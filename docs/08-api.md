# 08: REST API

## Conventions
- Base path `/api/v1`. JSON only. `snake_case` fields. IDs are UUIDv7 strings. Many resources also accept a `slug` in the path (`/apps/jellyfin`).
- **Pagination:** cursor based, `?limit=50&cursor=…`, responding with `{data:[…], next_cursor}`.
- **Filtering and sorting:** `?q=`, `?filter[status]=active`, `?sort=-created_at`.
- **Concurrency:** updates send the `version` they read in the body; a mismatch returns `412` (see the ADR-0004 amendment).
- **Idempotency:** `Idempotency-Key` header on POST (stored for 24 h).
- **Errors:** RFC 9457 `application/problem+json` with `type`, `title`, `detail`, `errors[]` (field paths) and a `hint` that tells the user what to do next.
- **Dry run:** `?dry_run=true` on mutations of grants, policies, groups and apps returns the simulator diff without committing.
- **Versioning:** additive changes stay in v1, breaking changes go to v2, and deprecations come with `Sunset` headers.

## Authentication for the API
| Caller | Mechanism |
|---|---|
| Built-in dashboard | Session cookie plus a CSRF token header (same site) |
| External admin panel | OIDC authorization code with PKCE against Latchkey (it is just another App), using a bearer access token with `latchkey:*` actions granted through policy |
| Automation, CLI, Terraform | A service account with client credentials, or an API key (`lkk_<prefix>_<secret>`) |

Every endpoint maps to a `latchkey:<resource>.<verb>` action, and **`Decide` authorizes every call**. API keys and tokens can further narrow access with scopes, giving the intersection of scope and policy.

## Resources
```
/users                  CRUD, /users/{id}/disable|enable|unlock|reset-link|sessions|credentials|groups|apps|identities
/groups                 CRUD, /groups/{id}/members (add/remove bulk), /groups/{id}/apps
/apps                   CRUD, /apps/{id}/protocols/{fwdauth|oidc|ldap|saml|scim}, /apps/{id}/roles, /apps/{id}/actions,
                        /apps/{id}/identities (list/override), /apps/{id}/oidc/rotate-secret, /apps/{id}/ldap/rotate-secret,
                        /apps/{id}/scim/sync, /apps/{id}/scim/status, /apps/{id}/setup-snippet
/grants                 CRUD (+ dry_run)
/policies               CRUD (+ validate, dry_run)
/access/matrix          GET principals × apps (paged)
/access/explain         POST {subject, app, action?, context?} → trace
/access/simulate        POST {changes:[…]} → diff of affected pairs
/access-profiles        CRUD, /access-profiles/{id}/apply {principal}
/blueprints             list/get (built-in + custom), POST custom, /blueprints/{slug}/instantiate {inputs} → app
/invite-templates       CRUD ; /invites POST {template, email?} → link ; /invites/{id}/revoke
/network-zones          CRUD
/service-accounts       CRUD, /service-accounts/{id}/keys, /service-accounts/{id}/clients
/roles                  IAM roles CRUD (P4)
/access-requests        list/create/approve/deny (P4)
/sessions               list/revoke (admin)
/audit                  query (filters: actor, target, action, time), export NDJSON
/events/stream          SSE (dashboard live updates)
/webhooks               CRUD, /webhooks/{id}/test, deliveries
/settings               realm settings (session, password, mfa, branding, smtp)
/keys                   list signing keys, POST rotate
/discovery/docker       GET suggestions from docker labels
/config/export | /config/plan | /config/apply   GitOps over the API
/me                     self-service: profile, credentials, sessions, apps, identities (rename), recovery codes
/health, /ready, /version
```
The PDP endpoints are `/authz/v1/evaluation(s)`, AuthZEN-shaped, as described in [04](04-authorization.md).

## Events and webhooks
- **Topic naming:** `<resource>.<verb>`, for example `user.created`, `grant.deleted`, `app_identity.renamed`, `auth.login.succeeded`, `auth.login.failed`, `security.alert`.
- **Envelope:** CloudEvents 1.0 JSON.
- **Signature:** `X-Latchkey-Signature: t=<ts>,v1=<hmac-sha256>`.
- **Delivery:** at least once through the outbox, with a deliveries log and redelivery from the UI or API.

## OpenAPI workflow
`api/openapi.yaml` is linted with `redocly lint` or `spectral`. Server stubs are generated with `oapi-codegen` (strict server), and TS types with `openapi-typescript`. The docs are served at `/api/docs` (Scalar or Redoc, static) when the dashboard is enabled.
