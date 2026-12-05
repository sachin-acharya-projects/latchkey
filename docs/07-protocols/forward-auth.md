# Forward-auth

## Endpoints
| Endpoint | Proxy |
|---|---|
| `GET /fwd/verify` | Caddy `forward_auth`, Traefik `forwardAuth`, nginx `auth_request` |
| `GET /fwd/start?rd=` | Starts login and returns to `rd` after success (validated against the App hosts) |
| `GET /fwd/logout?rd=` | Clears the session |

## App resolution
1. `X-Forwarded-Host` is trusted only from the trusted proxy CIDRs. Otherwise the request gets `400`.
2. Exact host match against `apps.hosts`.
3. Wildcard match (`*.home.example`) as a catch-all App, which replaces Authentik's "domain-level provider". **There is no implicit precedence.** A catch-all App is explicit in the UI ("Default app for unmatched hosts"). A host matching both is always resolved to the exact App, and the UI says so.
4. When no App matches: `404` with a helpful page ("Host X is not registered. Add it?" for admins).

## Responses
| Case | Browser (`Accept: text/html`) | API client |
|---|---|---|
| No session | `302` → `/login?rd=…` | `401` with `WWW-Authenticate: Bearer` |
| Step-up needed | `302` → `/login/stepup?acr=…&rd=…` | `401` with `error="insufficient_user_authentication"` |
| Denied | `403` (friendly page with a request-access link) | `403` JSON |
| Allowed | `200` plus headers | same |

**Bypass:** see *Route rules* below. A `public` rule answers `200` with no identity headers, and is always visible on the App card with a warning badge.

## Identity headers (configurable names per App)
`Remote-User`, `Remote-User-Id`, `Remote-Email`, `Remote-Name`, `Remote-Groups` (comma-separated role or group mapping), `Remote-Roles`. Latchkey always **overwrites** these headers. The Caddy snippet strips incoming copies.

## Token mode (non-browser clients)
- If `token_auth: true`, the endpoint also accepts `Authorization: Bearer <access token or api key>`.
- The token must have the audience of the App, or a scope of `app:<slug>`.
- This solves the Docker registry case: a CI client uses a service-account key.

## Caddy snippet (server-configs)
```caddy
(latchkey-auth) {
	forward_auth latchkey:9000 {
		uri /fwd/verify
		copy_headers Remote-User Remote-User-Id Remote-Email Remote-Name Remote-Groups Remote-Roles
		header_up -Remote-*
	}
}
```
The login UI is served on `auth.${CUSTOM_DNS}`, which reverse-proxies to `latchkey:9000`. The cookie domain is `${CUSTOM_DNS}`.

## Route rules: CLIs, git, mobile apps and webhooks
**Problem (seen in practice with Authentik and Gitea):** `gt`/`tea auth login` and `git clone https://…` don't carry a browser session. The gate answers with a redirect to the login page, so the CLI breaks. Under Authentik, the workaround is a separate application or provider with unprotected paths, which is extra config and leaves those paths unprotected.

**Design:** each App has an ordered list of **route rules** inside the same App, so no second app is needed. The first matching rule wins, and the App's default rule is `session` (normal browser SSO).

| Mode | Behaviour | Typical use |
|---|---|---|
| `session` | Needs a Latchkey session. Browsers are redirected, everything else gets `401`. | Web UI (default) |
| `latchkey_token` | Needs a Latchkey bearer token or API key with the App audience | Your scripts, CI |
| `app_native` | The request must carry credentials **the app itself understands** (`Authorization: token …`, Basic auth, Bearer). Latchkey checks them using the App's `native_auth` verifier (below), maps them to a Latchkey user, and runs `Decide`. | `gt`/`tea`, `git` over HTTPS, Jellyfin mobile apps, the Docker registry |
| `public` | No identity at all. Network conditions still apply, and the request is still logged. | `/.well-known/*`, health checks, webhooks inbound **from a trusted zone** |

**Match fields:** `paths` (globs), `methods`, `headers` (for example `User-Agent` or `Authorization` present), and `zones` (network zone).

### Verifiers for `native_auth`
How Latchkey checks credentials it didn't issue, while staying secure:
1. **`upstream_introspect`** (default for app_native):
   - Latchkey forwards only the credential to a cheap, side-effect-free endpoint of the app, for example Gitea `GET /api/v1/user`.
   - It reads the username or id from the response, maps it back through **AppIdentity** to the Latchkey user, and runs `Decide(<app>:access)`.
   - Results are cached by a hash of the credential for 60 seconds by default, and negative results for 10 seconds.
   - This stops a token for a disabled user, a revoked grant, or the wrong network zone. A **token that the app knows but Latchkey can't map to a user** is denied unless the rule allows `unmapped: pass`.
2. **`passthrough`:** trust the app's own auth and only check the zone or CIDR. A Credential-presence check is required (the request must carry an `Authorization` header). This is the simplest option and safest when combined with `zones: [lan, tailnet]`.
3. **`latchkey_app_password`:** Basic auth where the password is a Latchkey **app password** scoped to the App. This suits git over HTTPS against apps that can't do the introspection above.

### Gitea example (shipped in the blueprint, so no manual setup)
```yaml
route_rules:
  - { name: well-known, paths: ["/.well-known/*"],                                    mode: public }
  - { name: oauth-cli,  paths: ["/login/oauth/access_token", "/login/oauth/keys"],    mode: public }   # token exchange of gt/tea's own OAuth login
  - { name: api,        paths: ["/api/*"],             require_header: Authorization, mode: app_native, verifier: upstream_introspect }
  - { name: git-http,   paths: ["/*/*.git/*", "/*/*/info/refs", "/*/*/git-upload-pack", "/*/*/git-receive-pack"],
                                                                                      mode: app_native, verifier: upstream_introspect }
  - { name: lfs,        paths: ["/*/*.git/info/lfs/*"],                               mode: app_native, verifier: upstream_introspect }
  # everything else → session (web UI)
native_auth:
  upstream_introspect: { url: "http://gitea:3000/api/v1/user", user_field: login, cache: 60s }
```
With this, `gt auth login` runs in the browser via SSO, the CLI exchanges its code at `/login/oauth/access_token` (public), and its later `/api/*` calls pass because the Gitea token is verified and mapped to you.

### Recommendation built into the wizard
If an app supports **OIDC and has its own API tokens** (Gitea, Grafana, Portainer), the wizard defaults to **OIDC-only, with no forward-auth gate**. The gate adds nothing when the app already authenticates users, and it breaks native clients. Forward-auth stays the default only for apps without auth. The choice is shown as a plain-language explanation, and it can be overridden.

### Diagnostics ("no dead ends")
- Every `401`/`403` from a request that is not from a browser is grouped in **Apps → <app> → Blocked clients**. Each entry shows the user agent, path pattern and count, for example "`gt/0.9` → `/api/v1/user` blocked 14×".
- A one-click **"Allow this client"** button proposes the matching route rule, with a preview and a security note.
- If a CLI-looking user agent gets a `302`, that is logged as a misconfiguration hint.
