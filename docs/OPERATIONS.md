# Operations

## Running on personal boxes

Any node can act as a relay or directory: bookmark it, give it a reachable
`listen`/`advertiseHost`, and (for a directory) start with `directoryGossip`.
Run one process per state directory (enforced by `.dtn-node.lock`). If a node
was killed, remove a stale lock only after confirming the PID is gone.

## State and backups

State lives in the state directory: `identity.json` (encrypted by the
passphrase), `contacts.json`, `groups`, directory and queue/inbox files. Back up
the whole directory while the node is stopped. Losing the identity file loses
the identity; there is no recovery or rotation.

## Passphrase

Supply `identityPassphrase` from a secret store or environment, never source
control. A wrong passphrase fails at start.

## Capacity

Outbox/inbox default to 10,000 entries and 256 MiB; sends fail clearly when full.
Delivered messages stay in the outbox until pruned.

## Carbon

Routes carry a carbon metric (g/MB) used for route selection; it is advisory
and operator-supplied.
