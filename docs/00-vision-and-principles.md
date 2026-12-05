# 00: Vision and principles

## Problem
The home server (`server-configs`) uses Authentik in two ways:
- As a **Caddy forward-auth gate**: `caddy.import: authentik-auth` on 12 services, with the embedded outpost matching on the Host header.
- As an **OIDC provider** for Portainer, Grafana, Gitea, and Jellyfin (through the SSO plugin).

Pain points seen in practice:
- **Object sprawl.** Gating one service needs an Application, a Proxy Provider, an outpost attachment, an authorization flow, and user or group bindings.
- **Hidden traps.** "Forgetting to attach the app to the outpost is the #1 cause of 404."
- **Implicit precedence.** A domain-level provider and a single-app provider interact through "most specific host wins", and that rule is visible nowhere.
- **Dense UI.** Too many fields and controls on each screen make it hard to see what affects what.
- **No answer to "why".** Nothing explains why a user can or can't reach a service.
- **One username everywhere.** Apps can't receive a per-app username.

## Audience
The owner's homelab first: family, friends and guests, protected against anyone who reaches the domain. Latchkey will likely be open-sourced, so it must also make sense for whoever installs it. Defaults and docs stay general, with the homelab as the reference deployment. Latchkey is the **authoritative source of every identity** (ADR-0016).

## Vision
> A single, lightweight identity and access system for everything self-hosted. Adding a service and deciding who can use it should take under a minute. The same engine should scale up to AWS-IAM-style policies when needed.

## Goals
1. Get a new app gated with SSO in **3 steps or fewer** with a blueprint.
2. **One object per service** (App). Each protocol is a toggle on that App.
3. Grant access to **groups and access profiles**, not to individual users.
4. **Explainable** access: every decision has a human-readable trace.
5. **API-first.** Anything the UI does, the REST API does too.
6. **Declarative.** The whole configuration can be exported and applied as YAML, reviewed in git.
7. **Lightweight.** One binary, Postgres or SQLite, no Redis, 64 MB RAM or less at idle.
8. **Versatile.** forward-auth, OIDC/OAuth2, LDAP (read-only), SAML 2.0, SCIM push, and a policy decision API.
9. **Per-app identity.** The username, email and attributes an app sees can differ from app to app.

## Non-goals (v1)
- A visual flow or stage designer: the login pipeline is fixed but has switches.
- A multi-tenant UI. The schema is realm-ready ([ADR-0007](01-decisions/ADR-0007-realm-ready-schema.md)).
- LDAP writes, password changes over LDAP, and acting as a full directory service.
- Outposts and agents: forward-auth is built into the core.
- Clustering on day 1. Multiple nodes are supported later through Postgres.
- The external admin panel, which is a separate project consuming this API.

## UX principles
1. **One task per screen.** A screen answers one question, such as "who can use Jellyfin?"
2. **Progressive disclosure.** Sensible defaults come first. "Advanced" sections are collapsed and remember their state.
3. **Templates over forms.** Start from a blueprint or profile and adjust it.
4. **Show consequences.** Every grant or policy edit previews who gains or loses access before you save.
5. **No dead ends.** Errors say what to do next, for example "Redirect URI mismatch: expected X, got Y. Add Y?"
6. **Same model, two depths.** *Simple* mode (grants and matrix) and *Policy* mode (statements) edit the same data.

## Engineering principles
- Use certified, maintained libraries for protocols and cryptography. Never write protocol cryptography ourselves.
- Every enforcement point calls **one decision engine**.
- Deny by default, and an explicit deny always wins.
- Stable internal IDs. Usernames and emails are attributes, never keys.
- Every mutation produces an audit event and a domain event.
- Turning a feature off removes its runtime cost: no listener and no worker.

## Success criteria
- All 12 currently gated services and all the OIDC apps are migrated off Authentik.
- Adding a new forward-auth service takes 60 seconds or less from the UI and 1 YAML block in GitOps.
- The access explainer answers correctly for 100% of the authz test table.
- Idle RSS is 64 MB or less, a forward-auth check with a warm cache answers in under 5 ms at p99, and cold start takes under 1 s.
- The OIDC conformance suite passes on the Basic and Config profiles.
