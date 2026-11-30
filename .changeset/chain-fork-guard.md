---
"@vorionsys/proof-plane": minor
---

Stop the proof chain forking when several writers share one database.

- `CockroachEventStore` creates unique indexes `uq_proof_events_previous_hash` and `uq_proof_events_genesis`. A second event with the same `previousHash` (or a second first event) is rejected with the new `CHAIN_CONFLICT` error code. CockroachDB retry errors (SQLSTATE 40001) map to the same code.
- `ProofEventEmitter` retries a `CHAIN_CONFLICT` up to 30 attempts, rebuilding and re-signing the event on the new head. The random waits between attempts add up to about 23 s at most; after that the error reaches the caller. Later events from the same emitter queue behind the one being retried.
- An append waits until both indexes are enforced. On CockroachDB, `CREATE UNIQUE INDEX IF NOT EXISTS` returns to a second writer while the first writer's index is still being built, and the unfinished index rejects nothing. A writer that has waited 60 s on another's build fails that append with `STORAGE_ERROR`, and its next append checks again.
- Schema statements that CockroachDB aborts with SQLSTATE 40001, as it does when several writers create the schema at once, are retried.
- `getLatestHash()` now finds the head by its links instead of the highest `seq`. It searches the 100 events with the highest `seq` first, and the whole table only if the head is not among them.
- `getChain()` returns events in link order when `seq` disagrees with the links, as CockroachDB does not guarantee that `seq` follows insert order across nodes. No rows are updated. Such a read loads the whole table; a chain with a fork or a gap is still returned in `seq` order and fails verification.

Before upgrading:

- **A database that already holds forks refuses appends** with `ChainForkError`, which lists them. Reads still work and no event is changed. After reviewing them, pass their `previousHash` values as `acknowledgedForks` to keep that history and guard new events. Call `migrate()` or `findChainForks()` at deploy time to find out early.
- **A `CockroachEventStore` used as the `readStore` of `KafkaEventStore` or `KafkaConsumerPool` needs `chainGuard: false`**, otherwise forked events are rejected during materialization and never reach the read store.
- With `autoMigrate: false`, create the two indexes yourself, under those names, and let both builds finish before writers start.
- On a large table an index build can take longer than 60 s. Run `migrate()` at deploy time so that appends do not wait on it or fail while it runs.
- Upgrade every writer. An older writer that loses the race gets a `DUPLICATE_EVENT` error and does not retry.

Not covered: `getLatest()`, `query()` and `getSummaries()` still order by `seq`. `InMemoryEventStore`, `KafkaEventStore` and `ClickHouseEventStore` have no chain guard. `KafkaEventStore` forks even with a single writer when its read store lags behind the producer.
