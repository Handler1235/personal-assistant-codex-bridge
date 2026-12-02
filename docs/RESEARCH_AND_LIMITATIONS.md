# Research decisions and known failures

The R1.2 continuity revision focused on one sender and writer per generation, resuming a managed thread only under the same approved project, and keeping request readback independent of dispatch. Lifecycle and transaction fixtures exercised the source offline. The field acceptance observed a read-only Host result through the original connector. End-to-end business acceptance did not pass.

P01 selected historical terminal-state projection after exact thread and turn matching. It reports explicit completed, failed or interrupted native records within the authorized project scope. Independent history cannot establish the current truth of a live task without an authorized connection to its original App Server. Stale in-progress history, missing provenance, and ownership ambiguity remain unknown. Live approvals, input waits, and live task ownership were not proven in the field.

| Research item | Archival status |
| --- | --- |
| R1.2 original connector | Read-only Host status passed |
| Original Dot business workflow | End-to-end acceptance did not pass |
| P01 historical status projection | Limited isolated acceptance passed. Live original-Dot acceptance and formal adoption were not performed. |
| P02 | Not started |
| Restart and logon autostart | Field acceptance not performed |
| Notification research | Isolated and field-preflight source retained. Business delivery acceptance is unproven. |

## Known failures

- A fixed Windows PowerShell file was accessible through the system and servicing hard links. The generic path guard rejected it before the Scheduler query. The final startup revision holds the original fixed-file lease, verifies the exact identities and pin, and bounds use of that lease to the query. The generic hard-link rejection stays in place.
- An earlier preflight compared two different shapes of a historical boot-event record. Recovery required a separately bound successor and a verified forward and inverse transaction. Prior rejection and reverse records stayed terminal.
- A separate App Server reading history cannot substitute for the original live owner. In particular, historical normalization of a stale in-progress turn is not proof of a live cancellation or failure.
- Ambiguous Host handoff, acknowledgement, or request ownership leaves the action in `UNKNOWN_NO_REPLAY`. The archive does not authorize replay.

The design records preserve the continuity and P01 decisions as research material. Machine-specific checksums and identifiers in the public source are fixtures.
