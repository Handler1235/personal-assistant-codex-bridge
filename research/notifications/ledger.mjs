import { DatabaseSync } from 'node:sqlite';

const SCHEMA = 1;
const LOCK_TIMEOUT = 0;
const initial = () => ({ schema: SCHEMA, subscriptions: {} });

// Retain the earlier B outbox's snapshot/transaction boundary. SQLite holds the
// owner lock on an independent database, releasing it on process exit or crash.
export function openLedger(file, { beforeCommit = () => {}, onFailure = () => {} } = {}) {
  const options = { timeout: LOCK_TIMEOUT };
  const lease = new DatabaseSync(file + '.owner', options);
  let db;
  let stopped = false;
  let closed = false;
  let state;

  try {
    lease.exec('BEGIN EXCLUSIVE');
    db = new DatabaseSync(file, options);
    db.exec(`PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = EXTRA;
      CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id = 1), snapshot TEXT NOT NULL)`);
    const row = db.prepare('SELECT snapshot FROM state WHERE id = 1').get();
    state = row ? JSON.parse(row.snapshot) : initial();
    if (state?.schema !== SCHEMA || !state.subscriptions || Array.isArray(state.subscriptions)) {
      throw new Error('LEDGER_SCHEMA');
    }
  } catch (error) {
    db?.close();
    lease.close();
    throw error;
  }
  const write = db.prepare(`INSERT INTO state (id, snapshot) VALUES (1, ?)
    ON CONFLICT(id) DO UPDATE SET snapshot = excluded.snapshot`);

  function check() {
    if (closed || stopped) throw new Error('LEDGER_UNAVAILABLE');
  }

  return {
    read() {
      check();
      return structuredClone(state);
    },
    change(stage, mutate) {
      check();
      const next = structuredClone(state);
      const result = mutate(next);
      try {
        db.exec('BEGIN IMMEDIATE');
        write.run(JSON.stringify(next));
        beforeCommit(stage);
        db.exec('COMMIT');
      } catch (error) {
        try { db.exec('ROLLBACK'); } catch { /* Commit outcome can be unknown. */ }
        stopped = true;
        onFailure({ code: 'LEDGER_WRITE_FAILED', stage, native_code: error.code ?? null });
        throw Object.assign(new Error('LEDGER_WRITE_FAILED', { cause: error }), { stage });
      }
      state = next;
      return result;
    },
    close() {
      if (closed) return;
      closed = true;
      try { db.close(); } finally { lease.close(); }
    },
  };
}
