# ADR-0015: Route rules for non-browser clients
**Context.** Gating Gitea with Authentik's forward-auth broke `gt auth login` and git over HTTPS, because CLI requests were redirected to the login page. The fix needed a second application with unprotected paths.

**Decision.** Each App carries ordered **route rules** with four modes: `session`, `latchkey_token`, `app_native` and `public`.
- `app_native` checks the app's *own* credentials through a verifier (upstream introspection, passthrough with network conditions, or a Latchkey app password). The result is mapped to a Latchkey user through AppIdentity, and `Decide` is still run.
- Blueprints ship the correct rules for known apps, for example the Gitea API, git-http, LFS and the OAuth-CLI routes.
- The wizard recommends OIDC-only, with no gate, for apps that have their own auth.
- A "Blocked clients" diagnostic proposes rules in one click.

**Consequences.** No extra App objects. CLIs, git and mobile apps work out of the box. Native credentials are still subject to grants and zones. Introspection adds one cached upstream call per token every 60 seconds.
