# ADR-0004: The API is REST + OpenAPI 3, contract-first
**Decision.** `api/openapi.yaml` is the source of truth. Server stubs are generated with `oapi-codegen`, and the TS client for the dashboard and the future admin panel is generated with `openapi-typescript`. GraphQL is deferred, and would be added later as a read-only layer only if the admin panel really needs aggregated queries.

**Why.** REST is cacheable, simple to secure per endpoint with scopes, works with curl, a Terraform provider and the CLI, and the spec doubles as documentation.

**Consequences.** Every feature must land in the spec first. The OpenAPI linter runs in CI, and breaking changes need a version bump (`/api/v1`).
