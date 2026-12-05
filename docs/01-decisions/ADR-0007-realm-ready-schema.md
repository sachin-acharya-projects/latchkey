# ADR-0007: Realm-ready schema
**Decision.** Every tenant-scoped table has `realm_id` (FK) in its primary or unique keys. v1 creates one realm, `default`, and hides realms in the UI. URLs reserve the prefix `/r/{realm}/…`, with `default` mapped to the root.

**Consequences.** Keycloak-style multi-realm support can be added later without a data migration. Queries always filter by realm, and a lint check enforces that.
