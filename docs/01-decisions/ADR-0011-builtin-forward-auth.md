# ADR-0011: Built-in forward-auth, no outposts
**Decision.** Forward-auth is an HTTP endpoint on the core (`/fwd/verify`) used by Caddy, Traefik or nginx. The App is resolved by the `X-Forwarded-Host` header. There is no outpost object and no attachment step.

**Consequences.** The whole class of "forgot the outpost" errors goes away. The proxy must reach Latchkey on the internal Docker network, and the trusted proxy CIDRs must be configured.
