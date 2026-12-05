# ADR-0003: Storage is Postgres or SQLite, with no Redis
**Decision.** One DSN chooses the driver: `postgres://…` or `sqlite:///data/latchkey.db`. Postgres is recommended because the shared instance already exists in server-configs. SQLite runs in WAL mode for small or single-node setups.
- Queries are written once in portable SQL and generated with `sqlc` for both dialects. Engine-specific code lives in `store/postgres` and `store/sqlite`.
- Sessions, auth codes, refresh tokens and rate-limit counters live in the DB, with an in-process LRU and TTL cache in front of them.
- Cache invalidation across nodes (in the future) uses Postgres `LISTEN/NOTIFY`. On SQLite there is a single node, so no invalidation is needed.

**Consequences.** One less moving part than Authentik (no Redis). Multi-node setups require Postgres. Pruning expired rows is a scheduled job.

## Amendment (2026-12-05, during implementation)
- **No `sqlc`.** It cannot generate code for Postgres and SQLite from one query set. Testing showed both drivers accept the same `$1` placeholders, `ON CONFLICT`, `RETURNING`, timestamps and JSON-as-text, so queries are **hand-written once** in portable SQL (`internal/store`) using `database/sql`.
- **One migration source.** Files in `internal/store/migrations/` use type tokens (`{{JSON}}`, `{{TS}}`, `{{BOOL}}`, `{{BYTES}}`, `{{SERIAL_PK}}`) that are rendered per dialect before goose runs them.
- **Lists and maps are JSON columns** on both engines (no Postgres arrays), so one schema fits both.
- **All timestamps are stored in UTC, truncated to microseconds.** SQLite keeps times as text, so mixed time zones would break comparisons such as membership expiry. Tests cover this.
- **SQLite uses a single connection.** This serializes writers, which is fine at home scale, and keeps `:memory:` databases alive.
- **Both engines are tested.** The store test suite always runs on SQLite, and also on Postgres when `LATCH_TEST_POSTGRES_DSN` is set (CI does this).
