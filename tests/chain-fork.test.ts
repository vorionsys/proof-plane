/**
 * Chain fork tests — several writers sharing one database.
 *
 * Runs CockroachEventStore against pglite (in-process Postgres) by default. pglite
 * is not CockroachDB: it covers the SQL, the unique-index behaviour and the
 * emitter retry, not CockroachDB's isolation, schema changes or SERIAL values.
 * See helpers/test-database.ts to run these against a real server.
 */

import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from 'vitest';
import { ProofEventType, type ProofEvent } from '@vorionsys/contracts';
import {
  ProofPlane,
  ChainForkError,
  EventStoreError,
  EventStoreErrorCode,
  createCockroachEventStore,
  createEventEmitter,
  createInMemoryEventStore,
  createSigningService,
  generateSigningKeyPair,
  type CockroachEventStore,
} from '../src/index.js';
import { openTestDatabase, type TestDatabase } from './helpers/test-database.js';

// ─── Helpers ────────────────────────────────────────────────────────────────

async function signedPlanes(
  store: CockroachEventStore,
  count: number,
  key?: Awaited<ReturnType<typeof generateSigningKeyPair>>,
): Promise<ProofPlane[]> {
  key ??= await generateSigningKeyPair('writer');
  const signingService = createSigningService({
    serviceId: 'writer',
    privateKey: key.privateKey,
    trustedKeys: [{ owner: 'writer', publicKey: key.publicKey, keyId: key.keyId }],
  });
  return Array.from(
    { length: count },
    () => new ProofPlane({ store, signedBy: 'writer', signingService }),
  );
}

function log(plane: ProofPlane, action = 'read') {
  return plane.logEvent(ProofEventType.INTENT_RECEIVED, 'corr-1', {
    type: 'intent_received',
    intentId: 'intent-1',
    action,
    actionType: 'read',
    resourceScope: ['test'],
  });
}

/** Have two writers link to the same head, as they can on an unguarded store. */
async function logOnSameHead(store: CockroachEventStore, a: ProofPlane, b: ProofPlane) {
  const head = await store.getLatestHash();
  const read = vi.spyOn(store, 'getLatestHash');
  read.mockResolvedValueOnce(head).mockResolvedValueOnce(head);
  await Promise.all([log(a), log(b)]);
  read.mockRestore();
}

async function expectOneSignedChain(plane: ProofPlane, length: number) {
  const result = await plane.verifyChainAndSignatures();
  expect(result.chain).toMatchObject({ valid: true, totalEvents: length });
  expect(result.signatures).toMatchObject({ validCount: length, invalidCount: 0 });
}

// ─── Tests ──────────────────────────────────────────────────────────────────

// One database for the file, because starting pglite is slow
let db: TestDatabase;

beforeAll(async () => {
  db = await openTestDatabase();
}, 60_000);

beforeEach(async () => {
  await db.query('DROP TABLE IF EXISTS proof_events');
});

afterAll(async () => {
  await db.close();
});

describe('several writers on one database', () => {
  let store: CockroachEventStore;

  beforeEach(() => {
    store = createCockroachEventStore(db.pool);
  });

  it('chains concurrent first events from two ProofPlane instances', async () => {
    const [a, b] = await signedPlanes(store, 2);

    await Promise.all([log(a), log(b)]);

    await expectOneSignedChain(a, 2);
  });

  it('chains concurrent events onto an existing head', async () => {
    const [a, b] = await signedPlanes(store, 2);
    await log(a);

    await Promise.all([log(a), log(b)]);

    await expectOneSignedChain(a, 3);
  });

  it('keeps one chain while eight writers contend', async () => {
    const planes = await signedPlanes(store, 8);

    await Promise.all(planes.flatMap((p) => [log(p, 'first'), log(p, 'second'), log(p, 'third')]));

    await expectOneSignedChain(planes[0], 24);
  });

  it('keeps one chain when sixteen separate stores start on an empty database', async () => {
    // As separate processes would: each store creates the schema and guard itself.
    // They share one signing key, as instances of one service would; verifyChain
    // checks signatures against that key.
    const key = await generateSigningKeyPair('writer');
    const planes = await Promise.all(
      Array.from({ length: 16 }, async () => {
        const [plane] = await signedPlanes(createCockroachEventStore(db.pool), 1, key);
        return plane;
      }),
    );

    const results = await Promise.allSettled(planes.map((p) => log(p)));

    expect(await store.findChainForks()).toEqual([]);
    const stored = results.filter((r) => r.status === 'fulfilled').length;
    expect(results.filter((r) => r.status === 'rejected')).toEqual([]);
    expect((await planes[0].verifyChain())).toMatchObject({ valid: true, totalEvents: stored });
  });

  it('notifies listeners once per stored event, however many attempts it took', async () => {
    const [a, b] = await signedPlanes(store, 2);
    const seen: string[] = [];
    a.subscribe((e) => void seen.push(e.eventId));
    b.subscribe((e) => void seen.push(e.eventId));

    const results = await Promise.all([log(a), log(b), log(a), log(b)]);

    expect(seen.sort()).toEqual(results.map((r) => r.event.eventId).sort());
    expect(results.filter((r) => r.isGenesis)).toHaveLength(1);
  });

  it('refuses a second successor of the same event', async () => {
    const [plane] = await signedPlanes(store, 1);
    await log(plane);
    const { event } = await log(plane);

    await expect(
      store.append({ ...event, eventId: 'other-event', eventHash: 'other-hash' }),
    ).rejects.toMatchObject({ code: EventStoreErrorCode.CHAIN_CONFLICT });
    expect(await store.count()).toBe(2);
  });

  it('refuses a second first event', async () => {
    const [plane] = await signedPlanes(store, 1);
    const { event } = await log(plane);

    await expect(
      store.append({ ...event, eventId: 'other-event', eventHash: 'other-hash' }),
    ).rejects.toMatchObject({ code: EventStoreErrorCode.CHAIN_CONFLICT });
    expect(await store.count()).toBe(1);
  });

  it('still reports a replayed event as a duplicate', async () => {
    const [plane] = await signedPlanes(store, 1);
    const first = await log(plane);
    const second = await log(plane);

    for (const { event } of [first, second]) {
      await expect(store.append(event)).rejects.toMatchObject({
        code: EventStoreErrorCode.DUPLICATE_EVENT,
      });
    }
  });

  it('finds the head by its links when seq is out of order', async () => {
    const [plane] = await signedPlanes(store, 1);
    await log(plane);
    const head = await log(plane);
    // What a lagging node clock can do to CockroachDB's SERIAL values
    await db.query('UPDATE proof_events SET seq = 0 WHERE event_id = $1', [head.event.eventId]);

    expect(await store.getLatestHash()).toBe(head.event.eventHash);
    const next = await log(plane);

    expect(next.previousHash).toBe(head.event.eventHash);
  });

  it('finds the head even when many events are numbered after it', async () => {
    await store.count(); // creates the table
    await db.query(
      `INSERT INTO proof_events
         (event_id, event_type, correlation_id, payload, previous_hash, event_hash, occurred_at)
       SELECT 'e' || i::TEXT, 'intent_received', 'c', '{}'::JSONB,
              CASE WHEN i = 1 THEN NULL ELSE 'h' || (i - 1)::TEXT END, 'h' || i::TEXT, now()
       FROM generate_series(1, 150) AS i`,
    );
    await db.query("UPDATE proof_events SET seq = 0 WHERE event_id = 'e150'");

    expect(await store.getLatestHash()).toBe('h150');
  });
});

describe('reading the chain back when seq disagrees with the links', () => {
  let store: CockroachEventStore;
  let plane: ProofPlane;
  let events: ProofEvent[];

  beforeEach(async () => {
    store = createCockroachEventStore(db.pool);
    [plane] = await signedPlanes(store, 1);
    events = [];
    for (let i = 0; i < 5; i++) events.push((await log(plane)).event);
  });

  /** Give the events, in chain order, these seq values, as skewed node clocks could. */
  async function renumber(seqs: number[]) {
    for (const [i, seq] of seqs.entries()) {
      await db.query('UPDATE proof_events SET seq = $1 WHERE event_id = $2', [
        seq,
        events[i].eventId,
      ]);
    }
  }

  const ids = (list: ProofEvent[]) => list.map((e) => e.eventId);

  it('verifies an honest chain', async () => {
    await renumber([2, 1, 3, 5, 4]);

    await expectOneSignedChain(plane, 5);
  });

  it('returns the whole chain in link order', async () => {
    await renumber([5, 4, 3, 2, 1]);

    expect(ids(await store.getChain())).toEqual(ids(events));
  });

  it('returns the first events of the chain for a limit', async () => {
    await renumber([1, 4, 2, 3, 5]);

    expect(ids(await store.getChain(undefined, 3))).toEqual(ids(events.slice(0, 3)));
  });

  it('returns the events that follow a starting event', async () => {
    await renumber([1, 2, 4, 3, 5]);

    expect(ids(await store.getChain(events[2].eventId))).toEqual(ids(events.slice(2)));
    expect(ids(await store.getChain(events[2].eventId, 2))).toEqual(ids(events.slice(2, 4)));
  });

  it('finds followers that are all numbered before the starting event', async () => {
    await renumber([1, 2, 5, 3, 4]);

    expect(ids(await store.getChain(events[2].eventId))).toEqual(ids(events.slice(2)));
  });

  it('still reports a chain with a missing event as broken, dropping nothing', async () => {
    await renumber([1, 2, 3, 5, 4]);
    await db.query('DELETE FROM proof_events WHERE event_id = $1', [events[2].eventId]);

    expect(await plane.verifyChain()).toMatchObject({ valid: false, totalEvents: 4 });
  });
});

describe('a database that already holds forks', () => {
  /** Fork the chain the way two unguarded writers would: at the start and after it. */
  async function forkedDatabase() {
    const unguarded = createCockroachEventStore(db.pool, { chainGuard: false });
    const [a, b] = await signedPlanes(unguarded, 2);
    await logOnSameHead(unguarded, a, b);
    await logOnSameHead(unguarded, a, b);
    return unguarded;
  }

  const allRows = async () =>
    (await db.query('SELECT * FROM proof_events ORDER BY event_id')).rows;

  const guardIndexes = async () =>
    (
      await db.query<{ indexname: string }>(
        "SELECT indexname FROM pg_indexes WHERE indexname LIKE 'uq_proof_events%' ORDER BY 1",
      )
    ).rows.map((r) => r.indexname);

  async function reportFrom(store: CockroachEventStore): Promise<ChainForkError> {
    const error = await store.migrate().then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(ChainForkError);
    return error as ChainForkError;
  }

  it('leaves a forked chain unguarded when chainGuard is off', async () => {
    const unguarded = await forkedDatabase();

    expect(await guardIndexes()).toEqual([]);
    expect(await unguarded.findChainForks()).toHaveLength(2);
  });

  it('reports every fork and changes no rows', async () => {
    await forkedDatabase();
    const before = await allRows();
    const store = createCockroachEventStore(db.pool);

    const report = await reportFrom(store);

    expect(report.code).toBe(EventStoreErrorCode.CHAIN_INTEGRITY);
    expect(report.forks.map((f) => f.previousHash === null).sort()).toEqual([false, true]);
    for (const fork of report.forks) {
      expect(fork.eventIds).toHaveLength(2);
      for (const id of fork.eventIds) expect(report.message).toContain(id);
    }
    expect(await allRows()).toEqual(before);
    expect(await guardIndexes()).toEqual([]);
  });

  it('refuses appends with that report but still serves reads', async () => {
    await forkedDatabase();
    const store = createCockroachEventStore(db.pool);
    const [plane] = await signedPlanes(store, 1);

    await expect(log(plane)).rejects.toBeInstanceOf(ChainForkError);
    await expect(log(plane)).rejects.toBeInstanceOf(ChainForkError);

    expect(await store.count()).toBe(4);
    expect((await plane.verifyChain()).valid).toBe(false);
  });

  it('reports a forked first event when nothing else forks', async () => {
    const unguarded = createCockroachEventStore(db.pool, { chainGuard: false });
    const [a, b] = await signedPlanes(unguarded, 2);
    await logOnSameHead(unguarded, a, b);

    const report = await reportFrom(createCockroachEventStore(db.pool));

    expect(report.forks).toEqual([{ previousHash: null, eventIds: expect.any(Array) }]);
  });

  it('guards new events once the forks are acknowledged, keeping history', async () => {
    await forkedDatabase();
    const before = await allRows();
    const { forks } = await reportFrom(createCockroachEventStore(db.pool));
    const store = createCockroachEventStore(db.pool, {
      acknowledgedForks: forks.map((f) => f.previousHash),
    });
    const planes = await signedPlanes(store, 3);

    const added = await Promise.all(planes.map((p) => log(p)));

    // The new events form a single line on one of the old branches
    const links = added.map((r) => r.previousHash);
    expect(new Set(links).size).toBe(3);
    const newHashes = added.map((r) => r.event.eventHash);
    expect(links.filter((hash) => !newHashes.includes(hash!))).toHaveLength(1);
    expect(await store.findChainForks()).toHaveLength(2);
    const after = await allRows();
    expect(after).toHaveLength(7);
    expect(after).toEqual(expect.arrayContaining(before));

    await expect(
      store.append({ ...added[0].event, eventId: 'other-event', eventHash: 'other-hash' }),
    ).rejects.toMatchObject({ code: EventStoreErrorCode.CHAIN_CONFLICT });
  });

  it('reports only the forks that are not acknowledged', async () => {
    await forkedDatabase();
    const store = createCockroachEventStore(db.pool, { acknowledgedForks: [null] });

    const report = await reportFrom(store);

    expect(report.forks).toHaveLength(1);
    expect(report.forks[0].previousHash).not.toBeNull();
  });

  it('rejects an acknowledged value that cannot be a hash', async () => {
    const store = createCockroachEventStore(db.pool, {
      acknowledgedForks: ["x') OR true --"],
    });

    await expect(store.migrate()).rejects.toMatchObject({
      code: EventStoreErrorCode.CHAIN_INTEGRITY,
    });
    expect(await guardIndexes()).toEqual([]);
  });
});

describe('emitter retry', () => {
  function storeThatRejects(code: EventStoreErrorCode) {
    const store = createInMemoryEventStore();
    const append = vi
      .spyOn(store, 'append')
      .mockRejectedValue(new EventStoreError('rejected', code));
    return { store, append };
  }

  const request = {
    eventType: ProofEventType.INTENT_RECEIVED,
    correlationId: 'corr-1',
    payload: {
      type: 'intent_received' as const,
      intentId: 'intent-1',
      action: 'read',
      actionType: 'read',
      resourceScope: ['test'],
    },
  };

  it('gives up after thirty chain conflicts', async () => {
    const { store, append } = storeThatRejects(EventStoreErrorCode.CHAIN_CONFLICT);
    // No backoff wait
    const random = vi.spyOn(Math, 'random').mockReturnValue(0);

    await expect(createEventEmitter({ store }).emit(request)).rejects.toMatchObject({
      code: EventStoreErrorCode.CHAIN_CONFLICT,
    });

    expect(append).toHaveBeenCalledTimes(30);
    random.mockRestore();
  });

  it('does not retry other store errors', async () => {
    const { store, append } = storeThatRejects(EventStoreErrorCode.STORAGE_ERROR);

    await expect(createEventEmitter({ store }).emit(request)).rejects.toMatchObject({
      code: EventStoreErrorCode.STORAGE_ERROR,
    });

    expect(append).toHaveBeenCalledTimes(1);
  });
});
