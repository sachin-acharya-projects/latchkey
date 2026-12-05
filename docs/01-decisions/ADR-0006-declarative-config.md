# ADR-0006: Declarative YAML with plan/apply
**Decision.** The DB is the runtime source of truth. `latch export` writes YAML. `latch plan -f latchkey.yaml` shows a diff. `latch apply` reconciles. Objects created from YAML are tagged `managed_by: gitops`, and the UI shows a lock badge on them with a choice to "detach" or to edit in git. Secrets are referenced by file path or env var, never inlined.

**Consequences.** Setup is reproducible from the server-configs repo, which matches its `services.conf` philosophy. Applying is idempotent and is protected by a transaction and an optimistic version check.
