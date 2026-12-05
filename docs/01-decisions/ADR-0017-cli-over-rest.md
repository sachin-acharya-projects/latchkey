# ADR-0017: One execution engine; the CLI is a client of the REST API
**Context.** The owner asked whether having both a CLI and an API means maintaining two "frontends for execution", and whether a shared command engine, GraphQL or protobuf would help.

**Decision.**
- **There is one execution engine: `internal/core`.** Validation, authorization, audit, events and policy reloads live only there. API handlers are thin: parse, authorize, call core, render.
- **The CLI is a client of the REST API** (`cmd/latch/client.go`), with no business logic of its own. The future console and admin panel use the same API.
- **No GraphQL or protobuf/gRPC.** They would swap the transport but not remove the per-interface presentation work (CLI flags and tables, console forms), which every interface needs anyway. They would add schema compilers and code generation, and make debugging with `curl` harder. JSON over REST is fast enough at this scale, and OpenAPI already gives the admin panel a generated client.
- **Parity is enforced, not remembered.** Every operation in `api/openapi.yaml` carries `x-cli: "<command>"`. `cmd/latch/parity_test.go` fails the build if an operation lacks one or names a command that doesn't exist (`cliSubcommands`). `cmd/latch/cli_test.go` drives the CLI against a real server.

**Consequences.** A new API feature isn't done until its CLI command exists. The check first found `groups set`, which was missing. If presentation code grows large, the next step is generating a typed Go client from the OpenAPI spec to replace the hand-written request paths. It is not needed yet.
