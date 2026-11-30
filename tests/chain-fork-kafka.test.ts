/**
 * Chain forks through KafkaEventStore.
 *
 * append() returns once the event is published, but getLatestHash() reads the
 * read store, which the consumer fills later. The broker here is a stand-in that
 * delivers messages only when told to, which makes that lag deterministic.
 */

import { describe, it, expect, beforeAll, beforeEach, afterAll, afterEach, vi } from 'vitest';
import { ProofEventType } from '@vorionsys/contracts';
import {
  ProofPlane,
  createCockroachEventStore,
  createInMemoryEventStore,
  type ProofEventStore,
} from '../src/index.js';
import { createKafkaEventStore } from '../src/events/kafka-store.js';
import { openTestDatabase, type TestDatabase } from './helpers/test-database.js';

type EachMessage = (payload: { message: { value: Buffer } }) => Promise<void>;

/** One writer on a KafkaEventStore that materializes into the given read store. */
async function writerOn(readStore: ProofEventStore) {
  const waiting: Buffer[] = [];
  let consume: EachMessage | undefined;
  const connection = { connect: async () => {}, disconnect: async () => {} };

  const store = createKafkaEventStore({ brokers: ['unused:9092'], readStore });
  Object.assign(store, {
    kafka: {
      producer: () => ({
        ...connection,
        send: async ({ messages }: { messages: Array<{ value: string }> }) => {
          for (const m of messages) waiting.push(Buffer.from(m.value));
        },
      }),
      consumer: () => ({
        ...connection,
        subscribe: async () => {},
        run: async (options: { eachMessage: EachMessage }) => {
          consume = options.eachMessage;
        },
      }),
    },
  });
  await store.connectProducer();
  await store.startConsumer();

  const plane = new ProofPlane({ store, enableSignatures: false });
  return {
    plane,
    log: () =>
      plane.logEvent(ProofEventType.INTENT_RECEIVED, 'corr-1', {
        type: 'intent_received',
        intentId: 'intent-1',
        action: 'read',
        actionType: 'read',
        resourceScope: ['test'],
      }),
    /** Let the consumer catch up, oldest message first. */
    deliver: async () => {
      while (waiting.length > 0) await consume!({ message: { value: waiting.shift()! } });
    },
  };
}

describe('KafkaEventStore chain', () => {
  it('stays whole when the read store catches up between writes', async () => {
    const { plane, log, deliver } = await writerOn(createInMemoryEventStore());

    await log();
    await deliver();
    await log();
    await deliver();

    expect(await plane.verifyChain()).toMatchObject({ valid: true, totalEvents: 2 });
  });

  // KNOWN BUG, not fixed. `it.fails` turns red once the chain stays whole.
  it.fails('stays whole when the read store lags behind a single writer', async () => {
    const { plane, log, deliver } = await writerOn(createInMemoryEventStore());

    await log();
    await log();
    await deliver();

    expect(await plane.verifyChain()).toMatchObject({ valid: true, totalEvents: 2 });
  });
});

describe('KafkaEventStore with a CockroachEventStore read store', () => {
  let db: TestDatabase;

  beforeAll(async () => {
    db = await openTestDatabase();
  }, 60_000);

  beforeEach(async () => {
    await db.query('DROP TABLE IF EXISTS proof_events');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  afterAll(async () => {
    await db.close();
  });

  async function twoWritesBeforeDelivery(options: { chainGuard: boolean }) {
    const readStore = createCockroachEventStore(db.pool, options);
    const { log, deliver } = await writerOn(readStore);
    await log();
    await log();
    await deliver();
    return readStore;
  }

  it('never stores a forked event when the chain guard is on', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {});

    const readStore = await twoWritesBeforeDelivery({ chainGuard: true });

    expect(await readStore.count()).toBe(1);
    expect(logged).toHaveBeenCalledWith(
      expect.stringContaining('Failed to materialize'),
      expect.objectContaining({ code: 'CHAIN_CONFLICT' }),
    );
  });

  it('keeps every event with chainGuard off', async () => {
    const readStore = await twoWritesBeforeDelivery({ chainGuard: false });

    expect(await readStore.count()).toBe(2);
  });
});
