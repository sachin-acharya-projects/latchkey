# ADR-0009: AuthZEN-compatible decision API
**Decision.** Expose `POST /authz/v1/evaluation` and `/evaluations` (batch), following the OpenID **AuthZEN** request and response shapes (subject, action, resource, context → decision plus context.reasons). Apps and scripts can then ask for fine-grained decisions, similar to Keycloak Authorization Services.

**Consequences.** It is standards-aligned and the client libraries are thin. Callers authenticate with a client-credentials token that has the `authz:evaluate` scope.
