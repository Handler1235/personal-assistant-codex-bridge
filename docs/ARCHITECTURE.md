# Architecture

```mermaid
flowchart LR
    Client["Assistant connector"] --> Host["MCP Host"]
    Host --> Rules["Project registry and write-scope checks"]
    Host --> Controller["Session and task controller"]
    Controller --> Transport["Framed App Server transport"]
    Controller --> Journal["Request and task ledger"]
    Journal --> Host
    Journal -. "isolated research" .-> Notification["Notification projection"]
```

| Directory or module | Responsibility |
| --- | --- |
| `candidate/host-mcp.mjs`, `host-runtime.mjs`, `serve.mjs` | MCP control and read-only tool boundary, framing, quiescence and orderly shutdown |
| `candidate/transport.mjs`, `native-channel.mjs`, `shared-channel.mjs` | Codex App Server requests, responses, notifications and transport lifecycle |
| `candidate/controller.mjs`, `sessions.mjs`, `request-readback.mjs` | Session ownership, task admission, cancellation, persisted status and result readback |
| `candidate/project-registry.mjs`, `write-policy.mjs`, `hub-authorization.mjs` | Approved project revisions, writable roots, reparse and identity checks, and request authorization |
| `candidate/generation-store.mjs`, `handoff-*.mjs`, `release-trust.mjs` | Single-writer handoff, durable intents, bounded recovery, and refusal when no exact authority exists |
| `windows/` | Identity-bound startup, fixed-file lease and verified handoff design, including the bridge-side witness for the separate file service |
| `notification-adapter/` and `research/notifications/` | Separate notification-adapter source and experimental event projection, delivery and correlation |
| `research/p01/overlay/` | The unadopted local historical status projection and its Host integration delta |
| `tests/retained/` | Source for regression and acceptance harnesses |

The controller ties the active writer to a process and generation. It persists admission intent separately from a confirmed dispatch or outcome. Requests with ambiguous dispatch or response cannot be replayed automatically and stay `UNKNOWN_NO_REPLAY`. Readback retains the original request identity. Access to a historical record confers no authority to send an operation.

Project authorization is bound to an approved revision, canonical working directory and exact writable roots. The code preserves sandbox and approval boundaries between the connector, Host and native App Server. The configuration example uses invented values and exercises only the input shape.
