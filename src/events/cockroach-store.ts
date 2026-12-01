/**
 * CockroachDB Event Store - Production implementation of ProofEventStore
 *
 * Uses CockroachDB (PostgreSQL wire-compatible) for durable, serializable
 * storage of proof events. Designed for the immutable audit trail where
 * events are append-only and form a hash chain.
 *
 * Features:
 * - Unique indexes that keep the chain from forking across writers
 * - Parameterized queries (SQL injection safe)
 * - Shadow mode filtering for sandbox/testnet events
 * - Efficient pagination with COUNT(*) OVER()
 * - Connection pooling via pg.Pool
 */

import type { Pool } from 'pg';
import type {
  ProofEvent,
  ProofEventFilter,
  ProofEventSummary,
  ProofEventType,
  ProofEventPayload,
  ShadowModeStatus,
} from '@vorionsys/contracts';
import {
  type ProofEventStore,
  type EventQueryOptions,
  type EventQueryResult,
  type EventStats,
  EventStoreError,
  EventStoreErrorCode,
} from './event-store.js';

// =============================================================================
// SQL CONSTANTS
// =============================================================================

const TABLE = 'proof_events';

const CREATE_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS ${TABLE} (
  event_id         TEXT PRIMARY KEY,
  event_type       TEXT NOT NULL,
  correlation_id   TEXT NOT NULL,
  agent_id         TEXT,
  payload          JSONB NOT NULL,
  previous_hash    TEXT,
  event_hash       TEXT NOT NULL,
  event_hash3      TEXT,
  occurred_at      TIMESTAMPTZ NOT NULL,
  recorded_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  signed_by        TEXT,
  signature        TEXT,
  shadow_mode      TEXT DEFAULT 'production',
  verification_id  TEXT,
  verified_at      TIMESTAMPTZ,
  seq              BIGSERIAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proof_events_correlation ON ${TABLE} (correlation_id);
CREATE INDEX IF NOT EXISTS idx_proof_events_agent ON ${TABLE} (agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_proof_events_type ON ${TABLE} (event_type);
CREATE INDEX IF NOT EXISTS idx_proof_events_occurred ON ${TABLE} (occurred_at);
CREATE INDEX IF NOT EXISTS idx_proof_events_shadow ON ${TABLE} (shadow_mode) WHERE shadow_mode != 'production';
CREATE INDEX IF NOT EXISTS idx_proof_events_seq ON ${TABLE} (seq);
`;

// Chain guard: one successor per event and one first event. The second index is
// needed because a unique index lets any number of NULLs through.
const PREVIOUS_HASH_INDEX = 'uq_proof_events_previous_hash';
const GENESIS_INDEX = 'uq_proof_events_genesis';

const CREATE_GENESIS_INDEX_SQL = `
CREATE UNIQUE INDEX IF NOT EXISTS ${GENESIS_INDEX}
ON ${TABLE} ((previous_hash IS NULL)) WHERE previous_hash IS NULL
`;

// A row means the unique index is built and rejecting duplicates.
const INDEX_IN_FORCE_SQL = `
SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE i.indrelid = '${TABLE}'::regclass AND c.relname = $1
  AND i.indisunique AND i.indisvalid
`;

// How long an append waits for another writer's index build before it is refused
const INDEX_WAIT_MS = 60_000;

// Serves the head queries when the unique index is absent or does not cover every row.
const CREATE_LOOKUP_INDEX_SQL =
  `CREATE INDEX IF NOT EXISTS idx_proof_events_previous_hash ON ${TABLE} (previous_hash)`;

// The head is the event that no other event links to. seq alone cannot tell:
// CockroachDB does not guarantee that SERIAL values follow insert order.
const headHashSql = (candidates: string) => `
SELECT e.event_hash FROM ${candidates} AS e
WHERE NOT EXISTS (SELECT 1 FROM ${TABLE} c WHERE c.previous_hash = e.event_hash)
ORDER BY e.seq DESC
LIMIT 1
`;

// seq is rarely far out, so the newest events are searched first. CockroachDB reads
// only those for this query, but scans the whole table twice for the other one.
// When the first finds an event, the second would pick the same one.
const NEWEST_HEAD_HASH_SQL = headHashSql(
  `(SELECT event_hash, seq FROM ${TABLE} ORDER BY seq DESC LIMIT 100)`,
);
const ANY_HEAD_HASH_SQL = headHashSql(TABLE);

const FIND_FORKS_SQL = `
SELECT previous_hash, array_agg(event_id ORDER BY seq) AS event_ids
FROM ${TABLE}
GROUP BY previous_hash
HAVING COUNT(*) > 1
ORDER BY MIN(seq)
`;

const INSERT_SQL = `
INSERT INTO ${TABLE} (
  event_id, event_type, correlation_id, agent_id, payload,
  previous_hash, event_hash, event_hash3,
  occurred_at, recorded_at, signed_by, signature,
  shadow_mode, verification_id, verified_at
) VALUES (
  $1, $2, $3, $4, $5,
  $6, $7, $8,
  $9, $10, $11, $12,
  $13, $14, $15
)
RETURNING *
`;

// =============================================================================
// HELPERS
// =============================================================================

/** Map a database row to a ProofEvent domain object. */
function rowToEvent(row: Record<string, unknown>): ProofEvent {
  return {
    eventId: row.event_id as string,
    eventType: row.event_type as ProofEventType,
    correlationId: row.correlation_id as string,
    agentId: (row.agent_id as string) ?? undefined,
    payload: row.payload as ProofEventPayload,
    previousHash: (row.previous_hash as string) ?? null,
    eventHash: row.event_hash as string,
    eventHash3: (row.event_hash3 as string) ?? undefined,
    occurredAt: new Date(row.occurred_at as string),
    recordedAt: new Date(row.recorded_at as string),
    signedBy: (row.signed_by as string) ?? undefined,
    signature: (row.signature as string) ?? undefined,
    shadowMode: (row.shadow_mode as ShadowModeStatus) ?? undefined,
    verificationId: (row.verification_id as string) ?? undefined,
    verifiedAt: row.verified_at ? new Date(row.verified_at as string) : undefined,
  };
}

/** Whether each event links to the one before it. */
function isLinkedRun(events: ProofEvent[]): boolean {
  return events.every((e, i) => i === 0 || e.previousHash === events[i - 1].eventHash);
}

/** The events as one unbroken line from the first event, or null if they do not form one. */
function orderByLinks(events: ProofEvent[]): ProofEvent[] | null {
  const byPrevious = new Map(events.map((e) => [e.previousHash, e]));
  const line: ProofEvent[] = [];
  let next = byPrevious.get(null);
  while (next && line.length < events.length) {
    line.push(next);
    next = byPrevious.get(next.eventHash);
  }
  // Each event exactly once: a fork, gap or loop falls short of that
  return new Set(line).size === events.length ? line : null;
}

/** Build WHERE clauses and params from a ProofEventFilter + EventQueryOptions. */
function buildWhereClause(
  filter?: ProofEventFilter,
  options?: EventQueryOptions,
): { where: string; params: unknown[] } {
  const conditions: string[] = [];
  const params: unknown[] = [];
  let idx = 1;

  if (filter?.correlationId) {
    conditions.push(`correlation_id = $${idx++}`);
    params.push(filter.correlationId);
  }
  if (filter?.agentId) {
    conditions.push(`agent_id = $${idx++}`);
    params.push(filter.agentId);
  }
  if (filter?.eventTypes && filter.eventTypes.length > 0) {
    conditions.push(`event_type = ANY($${idx++})`);
    params.push(filter.eventTypes);
  }
  if (filter?.from) {
    conditions.push(`occurred_at >= $${idx++}`);
    params.push(filter.from);
  }
  if (filter?.to) {
    conditions.push(`occurred_at <= $${idx++}`);
    params.push(filter.to);
  }

  // Shadow mode filtering from EventQueryOptions
  if (options?.shadowModeOnly && options.shadowModeOnly.length > 0) {
    conditions.push(`shadow_mode = ANY($${idx++})`);
    params.push(options.shadowModeOnly);
  }
  if (options?.excludeShadow) {
    conditions.push(`(shadow_mode IS NULL OR shadow_mode = 'production')`);
  }

  const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  return { where, params };
}

// =============================================================================
// COCKROACH EVENT STORE
// =============================================================================

export interface CockroachEventStoreOptions {
  /** pg.Pool instance — caller owns lifecycle */
  pool: Pool;
  /** Auto-create table on first use (default: true) */
  autoMigrate?: boolean;
  /**
   * Create the unique indexes that stop the chain forking (default: true).
   * Turn off only for a read store that must keep every event it is given,
   * such as one fed by KafkaEventStore. Does not drop indexes already there.
   */
  chainGuard?: boolean;
  /**
   * Forks already in the table that you have reviewed and accept, by their
   * previousHash (null = several first events). Their rows stay as they are and
   * the chain guard covers every other value. Read when the indexes are created.
   */
  acknowledgedForks?: Array<string | null>;
}

/** Events that share one previousHash, so the chain splits there. */
export interface ChainFork {
  /** The shared value; null means several first events */
  previousHash: string | null;
  /** IDs of the events that share it */
  eventIds: string[];
}

/** The table already holds forks, so the chain guard cannot be created. */
export class ChainForkError extends EventStoreError {
  constructor(public readonly forks: ChainFork[]) {
    const shown = forks
      .slice(0, 10)
      .map((f) => `  previousHash ${f.previousHash ?? 'null'}: events ${f.eventIds.join(', ')}`);
    if (forks.length > shown.length) {
      shown.push(`  ... and ${forks.length - shown.length} more (see the forks property)`);
    }
    super(
      `${TABLE} already holds ${forks.length} chain fork(s), so the chain guard cannot be ` +
      'created and appends are refused. No event was changed or removed.\n' +
      `${shown.join('\n')}\n` +
      'Review them, then pass their previousHash values as acknowledgedForks to keep ' +
      'that history and guard new events.',
      EventStoreErrorCode.CHAIN_INTEGRITY,
    );
    this.name = 'ChainForkError';
  }
}

export class CockroachEventStore implements ProofEventStore {
  readonly persistent = true as const;
  readonly storeType = 'cockroachdb' as const;

  private readonly pool: Pool;
  private readonly autoMigrate: boolean;
  private readonly chainGuard: boolean;
  private readonly acknowledgedForks: Array<string | null>;
  /** The schema run, under way or done. Cleared if it fails. */
  private schema?: Promise<void>;
  /** The same for the chain guard, except that a fork report is kept. */
  private guard?: Promise<void>;

  constructor(options: CockroachEventStoreOptions) {
    this.pool = options.pool;
    this.autoMigrate = options.autoMigrate ?? true;
    this.chainGuard = options.chainGuard ?? true;
    this.acknowledgedForks = options.acknowledgedForks ?? [];
  }

  // ── Schema bootstrap ──────────────────────────────────────────────────

  /**
   * Ensure the table, indexes and chain guard exist. Idempotent.
   * Throws ChainForkError if the table holds forks that are not acknowledged.
   */
  async migrate(): Promise<void> {
    await this.createSchema();
    if (!this.chainGuard) return;
    this.guard ??= this.createChainGuard().catch((err: unknown) => {
      // Keeping the report spares each later append another index build
      if (!(err instanceof ChainForkError)) this.guard = undefined;
      throw err;
    });
    await this.guard;
  }

  /** List the places where the stored chain splits. Changes no events. */
  async findChainForks(): Promise<ChainFork[]> {
    await this.ensureSchema();
    const result = await this.pool.query(FIND_FORKS_SQL);
    return result.rows.map((row) => ({
      previousHash: (row.previous_hash as string) ?? null,
      eventIds: row.event_ids as string[],
    }));
  }

  /** Concurrent callers share one run. */
  private createSchema(): Promise<void> {
    this.schema ??= this.runSchema().catch((err: unknown) => {
      this.schema = undefined;
      throw err;
    });
    return this.schema;
  }

  private async runSchema(): Promise<void> {
    await this.changeSchema(CREATE_TABLE_SQL);
    if (!this.chainGuard || this.acknowledgedForks.length > 0) {
      await this.changeSchema(CREATE_LOOKUP_INDEX_SQL);
    }
  }

  /**
   * Run idempotent DDL. CockroachDB aborts a schema change that races another
   * writer's (SQLSTATE 40001) and expects the client to try again.
   */
  private async changeSchema(sql: string): Promise<void> {
    const maxAttempts = 10;

    for (let attempt = 1; ; attempt++) {
      try {
        await this.pool.query(sql);
        return;
      } catch (err) {
        if ((err as { code?: string }).code !== '40001' || attempt === maxAttempts) throw err;
        const delayMs = Math.random() * Math.min(50 * 2 ** attempt, 2000);
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
  }

  private async createChainGuard(): Promise<void> {
    const accepted = this.acknowledgedForks;
    const hashes = accepted.filter((hash): hash is string => hash !== null);
    // An index predicate cannot take query parameters, so check before inlining
    const unsafe = hashes.find((hash) => !/^[A-Za-z0-9_-]+$/.test(hash));
    if (unsafe !== undefined) {
      throw new EventStoreError(
        `acknowledgedForks holds a value that is not a hash: ${JSON.stringify(unsafe)}`,
        EventStoreErrorCode.CHAIN_INTEGRITY,
      );
    }
    const except = hashes.length > 0
      ? `WHERE previous_hash NOT IN (${hashes.map((hash) => `'${hash}'`).join(', ')})`
      : '';

    try {
      // One statement per query: CockroachDB advises against batching schema changes
      await this.createUniqueIndex(
        PREVIOUS_HASH_INDEX,
        `CREATE UNIQUE INDEX IF NOT EXISTS ${PREVIOUS_HASH_INDEX} ` +
        `ON ${TABLE} (previous_hash) ${except}`,
      );
      if (!accepted.includes(null)) {
        await this.createUniqueIndex(GENESIS_INDEX, CREATE_GENESIS_INDEX_SQL);
      }
    } catch (err) {
      const forks = (await this.findChainForks())
        .filter((fork) => !accepted.includes(fork.previousHash));
      if (forks.length === 0) throw err;
      throw new ChainForkError(forks);
    }
  }

  /**
   * Create a unique index and return only once it is enforced. On CockroachDB,
   * IF NOT EXISTS returns while another writer is still building the index, which
   * then rejects nothing. Running it again each time also brings out the error if
   * that build fails.
   */
  private async createUniqueIndex(name: string, sql: string): Promise<void> {
    const deadline = Date.now() + INDEX_WAIT_MS;

    for (;;) {
      await this.changeSchema(sql);
      const inForce = await this.pool.query(INDEX_IN_FORCE_SQL, [name]);
      if (inForce.rows.length > 0) return;
      if (Date.now() >= deadline) {
        throw new EventStoreError(
          `Unique index ${name} is still not in force after ${INDEX_WAIT_MS / 1000} s, ` +
          'so appends are refused. A later append checks again.',
          EventStoreErrorCode.STORAGE_ERROR,
        );
      }
      await new Promise((r) => setTimeout(r, 250));
    }
  }

  /** Reads need the table only, so a forked chain can still be inspected. */
  private async ensureSchema(): Promise<void> {
    if (this.autoMigrate) {
      await this.createSchema();
    }
  }

  // ── ProofEventStore interface ─────────────────────────────────────────

  async append(event: ProofEvent): Promise<ProofEvent> {
    if (this.autoMigrate) {
      await this.migrate();
    }
    const recordedAt = event.recordedAt ?? new Date();

    try {
      const result = await this.pool.query(INSERT_SQL, [
        event.eventId,
        event.eventType,
        event.correlationId,
        event.agentId ?? null,
        JSON.stringify(event.payload),
        event.previousHash ?? null,
        event.eventHash,
        event.eventHash3 ?? null,
        event.occurredAt,
        recordedAt,
        event.signedBy ?? null,
        event.signature ?? null,
        event.shadowMode ?? 'production',
        event.verificationId ?? null,
        event.verifiedAt ?? null,
      ]);
      return rowToEvent(result.rows[0]);
    } catch (err: unknown) {
      const pgErr = err as { code?: string; constraint?: string; message?: string };
      const brokeGuard = pgErr.code === '23505' && [PREVIOUS_HASH_INDEX, GENESIS_INDEX].some(
        (name) => pgErr.constraint === name || pgErr.message?.includes(`"${name}"`),
      );
      // 40001: CockroachDB rolled the transaction back and asks for a retry.
      // A replayed event can break the guard too, so rule out a known event ID.
      if (pgErr.code === '40001' || (brokeGuard && !(await this.exists(event.eventId)))) {
        throw new EventStoreError(
          `Event ${event.eventId} lost the chain head to another writer: ${pgErr.message}`,
          EventStoreErrorCode.CHAIN_CONFLICT,
          event.eventId,
        );
      }
      if (pgErr.code === '23505') {
        // Unique violation — duplicate event_id
        throw new EventStoreError(
          `Event ${event.eventId} already exists`,
          EventStoreErrorCode.DUPLICATE_EVENT,
          event.eventId,
        );
      }
      throw new EventStoreError(
        `Failed to append event: ${(err as Error).message}`,
        EventStoreErrorCode.STORAGE_ERROR,
        event.eventId,
      );
    }
  }

  async get(eventId: string): Promise<ProofEvent | null> {
    await this.ensureSchema();
    const result = await this.pool.query(
      `SELECT * FROM ${TABLE} WHERE event_id = $1`,
      [eventId],
    );
    return result.rows.length > 0 ? rowToEvent(result.rows[0]) : null;
  }

  async getLatest(): Promise<ProofEvent | null> {
    await this.ensureSchema();
    const result = await this.pool.query(
      `SELECT * FROM ${TABLE} ORDER BY seq DESC LIMIT 1`,
    );
    return result.rows.length > 0 ? rowToEvent(result.rows[0]) : null;
  }

  async getLatestHash(): Promise<string | null> {
    await this.ensureSchema();
    let result = await this.pool.query(NEWEST_HEAD_HASH_SQL);
    if (result.rows.length === 0) {
      result = await this.pool.query(ANY_HEAD_HASH_SQL);
    }
    return result.rows.length > 0 ? (result.rows[0].event_hash as string) : null;
  }

  async query(
    filter?: ProofEventFilter,
    options?: EventQueryOptions,
  ): Promise<EventQueryResult> {
    await this.ensureSchema();
    const { where, params } = buildWhereClause(filter, options);
    const order = options?.order === 'desc' ? 'DESC' : 'ASC';
    const limit = options?.limit ?? 100;
    const offset = options?.offset ?? 0;

    // Single query: COUNT(*) OVER() gives total without a second round-trip
    const selectCols = options?.includePayload === false
      ? `event_id, event_type, correlation_id, agent_id,
         '{"type":"stripped"}'::jsonb AS payload,
         previous_hash, event_hash, event_hash3,
         occurred_at, recorded_at, signed_by, signature,
         shadow_mode, verification_id, verified_at, seq`
      : '*';

    const sql = `
      SELECT ${selectCols}, COUNT(*) OVER() AS total_count
      FROM ${TABLE}
      ${where}
      ORDER BY seq ${order}
      LIMIT $${params.length + 1} OFFSET $${params.length + 2}
    `;
    params.push(limit, offset);

    const result = await this.pool.query(sql, params);
    const totalCount = result.rows.length > 0
      ? Number(result.rows[0].total_count)
      : 0;

    return {
      events: result.rows.map(rowToEvent),
      totalCount,
      hasMore: offset + limit < totalCount,
    };
  }

  async getByCorrelationId(
    correlationId: string,
    options?: EventQueryOptions,
  ): Promise<ProofEvent[]> {
    const result = await this.query({ correlationId }, options);
    return result.events;
  }

  async getByAgentId(
    agentId: string,
    options?: EventQueryOptions,
  ): Promise<ProofEvent[]> {
    const result = await this.query({ agentId }, options);
    return result.events;
  }

  async getByTimeRange(
    from: Date,
    to: Date,
    options?: EventQueryOptions,
  ): Promise<ProofEvent[]> {
    const result = await this.query({ from, to }, options);
    return result.events;
  }

  async getByType(
    eventType: ProofEventType,
    options?: EventQueryOptions,
  ): Promise<ProofEvent[]> {
    const result = await this.query({ eventTypes: [eventType] }, options);
    return result.events;
  }

  async getSummaries(
    filter?: ProofEventFilter,
    options?: EventQueryOptions,
  ): Promise<ProofEventSummary[]> {
    await this.ensureSchema();
    const { where, params } = buildWhereClause(filter, options);
    const order = options?.order === 'desc' ? 'DESC' : 'ASC';
    const limit = options?.limit ?? 100;
    const offset = options?.offset ?? 0;

    const sql = `
      SELECT event_id, event_type, correlation_id, agent_id, occurred_at, recorded_at
      FROM ${TABLE}
      ${where}
      ORDER BY seq ${order}
      LIMIT $${params.length + 1} OFFSET $${params.length + 2}
    `;
    params.push(limit, offset);

    const result = await this.pool.query(sql, params);
    return result.rows.map((row) => ({
      eventId: row.event_id as string,
      eventType: row.event_type as ProofEventType,
      correlationId: row.correlation_id as string,
      agentId: (row.agent_id as string) ?? undefined,
      occurredAt: new Date(row.occurred_at as string),
      recordedAt: new Date(row.recorded_at as string),
    }));
  }

  /**
   * Events in chain order. seq picks the rows. Where it disagrees with the links
   * (CockroachDB does not guarantee that SERIAL values follow insert order), the
   * whole table is read and ordered by links. If the table is not one unbroken
   * line, the rows come back in seq order, so verification still sees the break.
   */
  async getChain(fromEventId?: string, limit?: number): Promise<ProofEvent[]> {
    await this.ensureSchema();
    const bySeq = await this.selectBySeq(fromEventId, limit);
    if (bySeq.length === 0 || (await this.isChainSlice(bySeq, fromEventId, limit))) {
      return bySeq;
    }

    const all = fromEventId || limit ? await this.selectBySeq() : bySeq;
    const line = orderByLinks(all);
    if (!line) return bySeq;
    const start = fromEventId ? line.findIndex((e) => e.eventId === fromEventId) : 0;
    return line.slice(start, limit ? start + limit : undefined);
  }

  /** Whether rows picked by seq are already the part of the chain asked for. */
  private async isChainSlice(
    rows: ProofEvent[],
    fromEventId?: string,
    limit?: number,
  ): Promise<boolean> {
    if (!isLinkedRun(rows)) return false;
    if (!fromEventId) return rows[0].previousHash === null;
    if (rows[0].eventId !== fromEventId) return false;
    if (rows.length === limit) return true;
    // A shorter run must end at the head, or a follower numbered before the start is missing
    const follower = await this.pool.query(
      `SELECT 1 FROM ${TABLE} WHERE previous_hash = $1 LIMIT 1`,
      [rows[rows.length - 1].eventHash],
    );
    return follower.rows.length === 0;
  }

  private async selectBySeq(fromEventId?: string, limit?: number): Promise<ProofEvent[]> {
    if (fromEventId) {
      // Get the seq of the starting event, then fetch from there
      const startResult = await this.pool.query(
        `SELECT seq FROM ${TABLE} WHERE event_id = $1`,
        [fromEventId],
      );
      if (startResult.rows.length === 0) return [];

      const startSeq = startResult.rows[0].seq;
      const sql = limit
        ? `SELECT * FROM ${TABLE} WHERE seq >= $1 ORDER BY seq ASC LIMIT $2`
        : `SELECT * FROM ${TABLE} WHERE seq >= $1 ORDER BY seq ASC`;
      const params = limit ? [startSeq, limit] : [startSeq];

      const result = await this.pool.query(sql, params);
      return result.rows.map(rowToEvent);
    }

    const sql = limit
      ? `SELECT * FROM ${TABLE} ORDER BY seq ASC LIMIT $1`
      : `SELECT * FROM ${TABLE} ORDER BY seq ASC`;
    const params = limit ? [limit] : [];

    const result = await this.pool.query(sql, params);
    return result.rows.map(rowToEvent);
  }

  async count(filter?: ProofEventFilter): Promise<number> {
    await this.ensureSchema();
    const { where, params } = buildWhereClause(filter);
    const result = await this.pool.query(
      `SELECT COUNT(*) AS cnt FROM ${TABLE} ${where}`,
      params,
    );
    return Number(result.rows[0].cnt);
  }

  async getStats(): Promise<EventStats> {
    await this.ensureSchema();

    // Single query with aggregation CTEs to avoid multiple round-trips
    const sql = `
      WITH
        totals AS (
          SELECT COUNT(*) AS total FROM ${TABLE}
        ),
        by_type AS (
          SELECT event_type, COUNT(*) AS cnt FROM ${TABLE} GROUP BY event_type
        ),
        by_agent AS (
          SELECT agent_id, COUNT(*) AS cnt FROM ${TABLE}
          WHERE agent_id IS NOT NULL GROUP BY agent_id
        ),
        time_range AS (
          SELECT MIN(occurred_at) AS oldest, MAX(occurred_at) AS newest FROM ${TABLE}
        ),
        by_shadow AS (
          SELECT COALESCE(shadow_mode, 'production') AS mode, COUNT(*) AS cnt
          FROM ${TABLE} GROUP BY COALESCE(shadow_mode, 'production')
        )
      SELECT
        (SELECT total FROM totals) AS total_events,
        (SELECT json_object_agg(event_type, cnt) FROM by_type) AS by_type,
        (SELECT json_object_agg(agent_id, cnt) FROM by_agent) AS by_agent,
        (SELECT oldest FROM time_range) AS oldest_event,
        (SELECT newest FROM time_range) AS newest_event,
        (SELECT json_object_agg(mode, cnt) FROM by_shadow) AS by_shadow
    `;

    const result = await this.pool.query(sql);
    const row = result.rows[0];

    return {
      totalEvents: Number(row.total_events),
      byType: (row.by_type as Record<string, number>) ?? {},
      byAgent: (row.by_agent as Record<string, number>) ?? {},
      oldestEvent: row.oldest_event ? new Date(row.oldest_event as string) : undefined,
      newestEvent: row.newest_event ? new Date(row.newest_event as string) : undefined,
      byShadowMode: (row.by_shadow as Record<ShadowModeStatus | 'production', number>) ?? undefined,
    };
  }

  async exists(eventId: string): Promise<boolean> {
    await this.ensureSchema();
    const result = await this.pool.query(
      `SELECT 1 FROM ${TABLE} WHERE event_id = $1 LIMIT 1`,
      [eventId],
    );
    return result.rows.length > 0;
  }

  async clear(): Promise<void> {
    await this.ensureSchema();
    await this.pool.query(`DELETE FROM ${TABLE}`);
  }
}

/**
 * Create a CockroachDB-backed event store.
 *
 * The caller owns the Pool lifecycle (connect before, end after).
 */
export function createCockroachEventStore(
  pool: Pool,
  options?: Omit<CockroachEventStoreOptions, 'pool'>,
): CockroachEventStore {
  return new CockroachEventStore({ pool, ...options });
}
