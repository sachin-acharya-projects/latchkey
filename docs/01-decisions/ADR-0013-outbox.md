# ADR-0013: Transactional outbox for side effects
**Decision.** Every mutation writes domain events to an `outbox` table **in the same transaction**. Workers consume them for audit fan-out, SCIM push, webhooks, cache invalidation and email. Delivery is at least once with idempotency keys, exponential backoff, and a dead-letter state that the UI shows.

**Consequences.** No lost provisioning and no dual-write bugs. Workers take a leader lock (a Postgres advisory lock) when multiple nodes run.
