# ADR-0014: Fixed login pipeline instead of a flow designer
**Decision.** Authentication is one fixed state machine: identify → authenticate (passkey | password | magic link) → MFA if required → enrollment if required → consent if required → done. Behavior is controlled by settings and by policy conditions (step-up, MFA requirement), not by user-built flows.

**Consequences.** Much simpler UX and a much smaller attack surface. Exotic flows are out of scope, and federation hooks (upstream IdPs) plug into the "authenticate" step.
