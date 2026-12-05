# SCIM 2.0 (outbound provisioning)

## Model
Latchkey is the **SCIM client** and the App is the SCIM service provider. For each App with SCIM enabled:
- **Desired users** are those with `Decide(<app>:access)` evaluated as `allow` under static conditions (network and time conditions ignored), rendered with AppIdentity.
- **Desired groups** (optional) come from the App Role mapping values, with members.

## Triggers
- **Events:** outbox topics `user.*`, `group.members.*`, `grant.*`, `app_identity.*` and `app.scim.*` enqueue a reconciliation for the affected (app, user) pairs.
- **Full reconcile:** on a schedule (daily by default) and on demand through "Sync now".

## Operations
| Situation | Call |
|---|---|
| New desired user | `POST /Users` (then store remote id); if `409` → lookup by `userName`/`externalId` and adopt only if `externalId` matches or admin confirms |
| Changed attrs/rename | `PATCH /Users/{id}` (fallback `PUT`) |
| No longer desired | `PATCH active=false` (default) or `DELETE` per App setting |
| Group membership | `PATCH /Groups/{id}` add/remove members |

- `externalId` holds Latchkey's pairwise id. **Adopting existing accounts by username alone is blocked by default**, which matches the anti-hijack stance.
- Each object's status is stored in `scim_object_state` and shown in the UI as synced, pending, error or conflict, with the error text and a retry button.
- Auth: a bearer token or OAuth client credentials, encrypted at rest.
- Retry policy: exponential backoff, a maximum of 10 attempts, then dead-lettered.

## Compatibility notes
Per-app quirks, such as Gitea or Grafana supporting only part of SCIM, live in the blueprint as `scim.quirks` (patch style, case sensitivity). Apps without SCIM use just-in-time provisioning through OIDC, and Latchkey does nothing extra.
