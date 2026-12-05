# 04: Authorization

## Concepts
| Term | Meaning |
|---|---|
| **Principal** | `user:<id>`, `group:<slug>`, `sa:<slug>` (service account), `role:<slug>` (assumed IAM role) |
| **Action** | `<app>:<verb>`, for example `jellyfin:access`, `gitea:repo.write` or `latchkey:users.write`. Wildcards are allowed: `gitea:*`. |
| **Resource** | `lk:<app>[/<path>]`, for example `lk:jellyfin`, `lk:jellyfin/library/kids` or `lk:latchkey/groups/family`. Glob wildcards are allowed. |
| **Condition** | A predicate over the request context |
| **Statement** | `{sid, effect, principals?, actions, resources, conditions?}` |
| **Policy** | A named set of statements attached somewhere |

`principals` is implicit (the attached principal) for identity policies, and explicit for resource policies and guardrails.

## Policy layers
| Kind | Attached to | Purpose | AWS analogue |
|---|---|---|---|
| identity | user, group, service account, role | What this principal may do. **Grants compile to these.** | Identity-based policy |
| resource | App | Who may use this App and under which constraints, for example "tailnet only" | Resource-based policy |
| boundary | user, service account, role | The maximum permissions; it never grants anything | Permission boundary |
| guardrail | realm | A realm-wide cap, usually deny statements | SCP |

## Evaluation algorithm
```
decide(req{subject, action, resource, context}):
  P  = effective principals(subject)            # user + groups (+ parent group) or SA or assumed role
  S  = statements from: identity(P) ∪ resource(app(resource)) ∪ guardrail(realm)
  S' = { s ∈ S | matches(s.action, req.action) ∧ matches(s.resource, req.resource)
                ∧ principalMatches(s, P) ∧ conditionsHold(s, context) }
  1. if any s ∈ S' with effect=deny                         → DENY (explicit)   [reason: s]
  2. guardrails: if guardrails exist and none allows req    → DENY (guardrail)  [only if guardrail has allow-list semantics]
  3. if boundary(P) exists and no boundary stmt allows req  → DENY (boundary)
  4. if any s ∈ S' with effect=allow (identity or resource) → ALLOW             [reasons: matching allows]
  5. otherwise                                              → DENY (implicit)
  roles(req) = ∪ app roles whose actions ⊇ matched allow actions (for claim mapping)
```
- Conditions that could not be evaluated (missing context) count as **false** for allow statements and **true** for deny statements, so failure is safe.
- **Step-up signal.** If an allow would match except for an `mfa`, `acr` or `auth_age` condition, the result is `DENY` with `obligation: step_up{acr, max_age}`. Enforcement points turn this into a re-authentication redirect instead of a 403.

## Conditions (built-in)
| Key | Example | Notes |
|---|---|---|
| `network.zone` | `in: [lan, tailnet]` | Resolved from the client IP (trusted proxy aware) |
| `network.cidr` | `in: [10.0.0.0/8]` | |
| `auth.mfa` | `true` | Session `amr` includes otp/hwk/passkey |
| `auth.method` | `in: [passkey]` | |
| `auth.age` | `lte: 3600` | Seconds since `auth_time` |
| `auth.acr` | `gte: silver` | Ordered levels: bronze (password), silver (MFA), gold (passkey or hardware) |
| `time.window` | `{days:[mon-fri], from:"08:00", to:"22:00", tz:"Asia/Kathmandu"}` | |
| `time.before` / `time.after` | ISO timestamps | Grant expiry compiles to this |
| `device.registered` | `true` | P4 |
| `client.cert` | `{issuer: "..."} ` | mTLS posture (P6) |
| `protocol` | `in: [fwdauth, oidc]` | For example, block LDAP for an app |
| `cel` | `'request.ip.startsWith("192.168.") && user.attributes.age >= 18'` | Advanced (P6) |

## Grants: simple-mode compilation
A grant row:
```yaml
principal: group:family
app: jellyfin
roles: [viewer]
conditions: { network.zone: { in: [lan, tailnet] } }
expires_at: null
```
compiles to the identity policy attached to `group:family`:
```json
{"statements":[{"sid":"grant:<id>","effect":"allow",
  "actions":["jellyfin:access","jellyfin:stream"],          // union of role actions
  "resources":["lk:jellyfin","lk:jellyfin/*"],
  "conditions":{"network.zone":{"in":["lan","tailnet"]}}}]}
```
- A **deny grant** compiles to `effect: deny` with `actions: ["jellyfin:*"]`.
- **Round-trip rule:** a policy is "simple-representable" if it has `source=grant` and was not edited by hand. Policy-mode edits change it to `source=custom`, and the matrix then shows a "custom" chip.

## Resource policies on the App (Simple mode: the "Access rules" card)
Common app-level toggles compile to resource policies:
- "Only from zones: X" becomes `deny *` with `network.zone not in X`.
- "Require MFA for this app" becomes a deny when `auth.mfa != true`, with a step-up obligation.
- "Admins require passkey" becomes a deny on `<app>:admin*` when `auth.method != passkey`.

## Delegated administration
Latchkey is itself the App `latchkey`, with the actions `latchkey:users.read|write`, `groups.*`, `apps.*`, `grants.*`, `policies.*`, `audit.read`, `settings.*`, and with resources like `lk:latchkey/groups/family`.

Built-in roles:
- `owner`: everything, including keys and guardrails
- `admin`: everything except guardrails and keys
- `helpdesk`: users.read, password reset, unlock
- `viewer`

Scoped delegation example: allow `latchkey:groups.members.write` on `lk:latchkey/groups/family`.

The API and dashboard call `Decide` for every admin operation, so there is no separate RBAC code path.

## Explainer and simulator
`decide` returns a trace:
```json
{"decision":"deny","reason":"explicit_deny",
 "matched":[{"policy":"app:jellyfin/resource","sid":"zone-lock","effect":"deny",
             "why":"network.zone=internet not in [lan,tailnet]"}],
 "considered":[{"policy":"group:family/grant:01H..","effect":"allow","matched":true}],
 "obligations":[]}
```
- **Explainer UI:** "Can **Alice** access **Jellyfin**?". Pick a user and an app, with optional context overrides (zone, MFA). The answer is a sentence plus the trace.
- **Simulator:** before a grant or policy is saved, the diff shows "+3 users gain access, −1 loses access". It is computed by evaluating the affected (principal × app) pairs with and without the change.
- **Access matrix data:** it is computed in batches with the same engine, and cached.

## PDP API (AuthZEN-shaped)
```http
POST /authz/v1/evaluation
Authorization: Bearer <client-credentials token with authz:evaluate>
{"subject":{"type":"user","id":"sachin"},
 "action":{"name":"gitea:repo.write"},
 "resource":{"type":"app","id":"gitea","properties":{"path":"repos/home/server-configs"}},
 "context":{"ip":"100.64.0.7"}}
→ {"decision":true,"context":{"reason_admin":{"sid":"grant:01H.."}}}
```
- Batch evaluation is `POST /authz/v1/evaluations`.
- Subject ids accept a Latchkey id, a global username, or `{app, username}` for the per-app username.

## Caching and invalidation
- The decision cache key is `(subject_ver, app_id, action, resource, ctx_bucket)`. Here `ctx_bucket` contains the zone, MFA flag and acr level, not the raw IP.
- Any change to a policy, grant, group membership, user status or app bumps a version counter. A user status change bumps the per-user counter, and a policy change bumps the global counter. Cached decisions with a stale version are discarded.

## Performance
- Policies are pre-indexed by `app` and by action prefix, so a typical evaluation touches fewer than 20 statements.
- CEL programs are compiled once when saved, and cached.
- Target: `decide` under 50 µs at p99 in memory.
