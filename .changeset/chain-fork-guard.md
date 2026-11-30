---
"@vorionsys/proof-plane": minor
---

Stop the proof chain forking when several writers share one database.

- `CockroachEventStore` creates unique indexes `uq_proof_events_previous_hash` and `uq_proof_events_genesis`. A second event with the same `previousHash` (or a second first event) is rejected with the new `CHAIN_CONFLICT` error code. CockroachDB retry errors (SQLSTATE 40001) map to the same code.
- `ProofEventEmitter` retries a `CHAIN_CONFLICT` up to 10 attempts, rebuilding and re-signing the event on the new head.
- `getLatestHash()` now finds the head by its links instead of the highest `seq`.

Before upgrading:

- **A database that already holds forks refuses appends** with `ChainForkError`, which lists them. Reads still work and no event is changed. After reviewing them, pass their `previousHash` values as `acknowledgedForks` to keep that history and guard new events. Call `migrate()` or `findChainForks()` at deploy time to find out early.
- **A `CockroachEventStore` used as the `readStore` of `KafkaEventStore` or `KafkaConsumerPool` needs `chainGuard: false`**, otherwise forked events are rejected during materialization and never reach the read store.
- With `autoMigrate: false`, create the two indexes yourself, under those names.
- Upgrade every writer. An older writer that loses the race gets a `DUPLICATE_EVENT` error and does not retry.

Not covered: `getChain()` still orders by `seq`, which CockroachDB does not guarantee to follow insert order across nodes. `InMemoryEventStore`, `KafkaEventStore` and `ClickHouseEventStore` have no chain guard.
