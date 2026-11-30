/**
 * The database behind the CockroachEventStore tests.
 *
 * Default: pglite, an in-process Postgres. To run the same tests against a real
 * server, point them at an EMPTY, THROWAWAY database (they drop proof_events):
 *
 *   PROOF_TEST_DATABASE_URL=postgresql://root@127.0.0.1:26257/proof_test?sslmode=disable \
 *   npx vitest run chain-fork --no-file-parallelism --testTimeout=60000 --hookTimeout=60000
 */

import { PGlite } from '@electric-sql/pglite';
import type { Pool } from 'pg';

export interface TestDatabase {
  /** What CockroachEventStore is given */
  pool: Pool;
  /** For the tests' own SQL: one statement */
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<{ rows: T[] }>;
  close(): Promise<void>;
}

export async function openTestDatabase(): Promise<TestDatabase> {
  const url = process.env.PROOF_TEST_DATABASE_URL;
  if (url) {
    const { default: pg } = await import('pg');
    const pool = new pg.Pool({ connectionString: url });
    return {
      pool,
      query: async <T>(sql: string, params?: unknown[]) =>
        ({ rows: (await pool.query(sql, params)).rows as T[] }),
      close: () => pool.end(),
    };
  }

  const db = new PGlite();
  await db.waitReady;
  return {
    pool: {
      async query(sql: string, params?: unknown[]) {
        if (params && params.length > 0) return db.query(sql, params);
        // pg runs a query without parameters as a script, which may hold several statements
        const results = await db.exec(sql);
        return results[results.length - 1];
      },
    } as unknown as Pool,
    query: <T>(sql: string, params?: unknown[]) => db.query<T>(sql, params),
    close: () => db.close(),
  };
}
