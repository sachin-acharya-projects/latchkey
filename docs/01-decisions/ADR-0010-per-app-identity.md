# ADR-0010: Per-app identity with anti-hijack rules
**Decision.** Each (user, app) pair has an **AppIdentity** that is derived from the App's identity template and can be overridden by the user or an admin. Every protocol emits it. Uniqueness is enforced per App on a confusable-skeleton normalized form, along with global-username reservation, 90-day tombstones, and step-up plus cooldown for apps keyed on usernames. Stable IDs (`sub`, `entryUUID`, `Remote-User-Id`) are always sent too. Details are in [05](../05-identity-and-per-app-identity.md).

**Consequences.** Users get the per-app names they want without any risk of account takeover. The App blueprint must declare `account_key: username|stable_id|email`.
