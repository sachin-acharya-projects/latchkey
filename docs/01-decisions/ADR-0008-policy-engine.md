# ADR-0008: Statement-based policy engine with simple sugar
**Context.** Simple grants (user → app → role) are enough to replace Authentik, but cannot express AWS-IAM features: boundaries, resource policies, guardrails, and fine-grained actions. Retrofitting those later would mean a redesign.

**Decision.** The core is a **policy IR** of statements: `{effect, principals, actions, resources, conditions}`. Grants, access profiles, App-level rules and guardrails all **compile into statements**. The UI defaults to the simple representation. See [04-authorization](../04-authorization.md).

**Consequences.** One evaluator, one explainer, one test table. The UI must be able to "round-trip" simple grants and show compiled policies that are not simple as "custom" chips.
