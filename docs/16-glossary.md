# 16: Glossary
| Term | Definition |
|---|---|
| **App** | A protected service. The single object that replaces Authentik's Application, Provider and Outpost. |
| **App Role** | A named bundle of App actions (viewer, admin), mapped to protocol values (claims, LDAP groups, headers) |
| **IAM Role** | An assumable principal for token exchange or JIT elevation. Not the same as an App Role. |
| **Action** | `<app>:<verb>`, the operation being authorized |
| **Resource** | `lk:<app>[/path]`, the thing being accessed |
| **Statement / Policy** | The authorization IR: effect, principals, actions, resources, conditions |
| **Grant** | The simple-mode form of an allow (or deny) statement for a principal on an App |
| **Access Profile** | A reusable bundle of grants and group memberships |
| **Blueprint** | An App template with defaults and setup instructions |
| **Boundary** | A policy that caps what a principal can ever do |
| **Guardrail** | A realm-wide policy, usually deny rules |
| **Network Zone** | A named set of CIDRs (LAN, tailnet), used in conditions |
| **AppIdentity** | A user's per-app persona (username, email, attributes) |
| **Skeleton** | The confusable-normalized form of a username (UTS #39), used for uniqueness |
| **Tombstone** | A temporary reservation on a released username |
| **PDP / PEP** | Policy Decision Point (the authz engine) and Policy Enforcement Point (forward-auth, OIDC, LDAP, SAML, apps calling the PDP) |
| **Step-up** | Re-authenticating with a stronger method or more recently, because a condition demands it |
| **acr / amr** | Authentication context class (bronze, silver, gold) and the methods used |
| **Outbox** | A table of domain events written transactionally and delivered by workers |
| **Realm** | A tenant boundary. Only `default` exists in v1. |
| **Forward-auth** | The reverse proxy asks Latchkey to approve each request |
| **Pairwise subject** | A per-app stable user identifier that can't be correlated across apps |
