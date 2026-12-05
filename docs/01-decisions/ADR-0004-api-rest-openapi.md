# ADR-0004: The API is REST + OpenAPI 3, contract-first
**Decision.** `api/openapi.yaml` is the source of truth. Server stubs are generated with `oapi-codegen`, and the TS client for the dashboard and the future admin panel is generated with `openapi-typescript`. GraphQL is deferred, and would be added later as a read-only layer only if the admin panel really needs aggregated queries.

**Why.** REST is cacheable, simple to secure per endpoint with scopes, works with curl, a Terraform provider and the CLI, and the spec doubles as documentation.

**Consequences.** Every feature must land in the spec first. The OpenAPI linter runs in CI, and breaking changes need a version bump (`/api/v1`).

## Amendment (2026-12-05, during P0)
- **The spec is hand-written for now; server stubs are not generated yet.** `api/openapi.yaml` is still the contract, and `internal/api/openapi_test.go` fails the build if a route is in code but not in the spec, or the other way round. The handlers use the standard library router (`net/http` patterns). Switching to `oapi-codegen` stays possible once schemas stabilize in P1.
- **Concurrency token:** updates send `version` in the JSON body; a mismatch returns `412`. `ETag`/`If-Match` headers may be added later as an alternative.
- **Authorization:** every handler calls the policy engine with `latchkey:<collection>.<verb>` on `lk:latchkey/<collection>[/<id>]`. API-key scopes narrow this further, and the result is the intersection of the two.
