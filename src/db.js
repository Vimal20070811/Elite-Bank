import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { computeAuditHash } from './crypto.js';

export const GENESIS_AUDIT_HASH = '0'.repeat(64);

export function openDatabase(dbPath) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA synchronous = NORMAL;');
  migrateSchema(db);
  return db;
}

export function migrateSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      full_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'admin')),
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'frozen')),
      password_hash TEXT NOT NULL,
      phone_masked TEXT NOT NULL DEFAULT '',
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      totp_secret_enc TEXT,
      totp_pending_enc TEXT,
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER,
      last_login_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS recovery_codes (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL,
      used_at INTEGER,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      csrf_token TEXT NOT NULL,
      mfa_verified INTEGER NOT NULL DEFAULT 1,
      ip TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      last_active_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE RESTRICT,
      system_code TEXT UNIQUE,
      nickname TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('checking', 'savings', 'system')),
      currency TEXT NOT NULL DEFAULT 'USD',
      routing_number TEXT NOT NULL,
      account_number_enc TEXT NOT NULL,
      account_number_last4 TEXT NOT NULL,
      account_number_hash TEXT NOT NULL UNIQUE,
      apy_bps INTEGER NOT NULL DEFAULT 0,
      daily_limit_cents INTEGER NOT NULL DEFAULT 1000000,
      balance_cents INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'frozen', 'closed')),
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      CHECK (kind = 'system' OR balance_cents >= 0)
    );
    CREATE INDEX IF NOT EXISTS idx_accounts_user ON accounts(user_id);

    CREATE TABLE IF NOT EXISTS journal_transactions (
      id TEXT PRIMARY KEY,
      reference TEXT NOT NULL UNIQUE,
      kind TEXT NOT NULL CHECK (kind IN ('transfer', 'deposit', 'withdrawal', 'bill_pay', 'goal_contribution', 'goal_withdrawal', 'seed', 'interest')),
      description TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'Transfer',
      initiated_by_user_id TEXT REFERENCES users(id),
      status TEXT NOT NULL DEFAULT 'posted' CHECK (status IN ('posted', 'reversed')),
      metadata_json TEXT NOT NULL DEFAULT '{}',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ledger_entries (
      id TEXT PRIMARY KEY,
      journal_id TEXT NOT NULL REFERENCES journal_transactions(id) ON DELETE RESTRICT,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
      amount_cents INTEGER NOT NULL CHECK (amount_cents != 0),
      balance_after_cents INTEGER NOT NULL,
      memo TEXT NOT NULL,
      counterparty TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_ledger_account_time ON ledger_entries(account_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_ledger_journal ON ledger_entries(journal_id);

    CREATE TABLE IF NOT EXISTS idempotency_keys (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      idem_key TEXT NOT NULL,
      route TEXT NOT NULL,
      request_hash TEXT NOT NULL,
      status_code INTEGER NOT NULL,
      response_json TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, idem_key)
    );

    CREATE TABLE IF NOT EXISTS virtual_cards (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      label TEXT NOT NULL,
      brand TEXT NOT NULL DEFAULT 'VISA',
      pan_enc TEXT NOT NULL,
      cvv_enc TEXT NOT NULL,
      last4 TEXT NOT NULL,
      exp_month INTEGER NOT NULL,
      exp_year INTEGER NOT NULL,
      card_limit_cents INTEGER NOT NULL DEFAULT 250000,
      contactless_enabled INTEGER NOT NULL DEFAULT 1,
      online_enabled INTEGER NOT NULL DEFAULT 1,
      international_enabled INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'frozen', 'replaced')),
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_cards_user ON virtual_cards(user_id);

    CREATE TABLE IF NOT EXISTS beneficiaries (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      display_name TEXT NOT NULL,
      bank_name TEXT NOT NULL DEFAULT 'Meridian Bank',
      recipient_email TEXT NOT NULL,
      account_last4 TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      UNIQUE (user_id, recipient_email)
    );

    CREATE TABLE IF NOT EXISTS savings_goals (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      linked_account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
      title TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'Savings',
      target_cents INTEGER NOT NULL CHECK (target_cents > 0),
      saved_cents INTEGER NOT NULL DEFAULT 0 CHECK (saved_cents >= 0),
      target_date TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_goals_user ON savings_goals(user_id);

    CREATE TABLE IF NOT EXISTS audit_logs (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      id TEXT NOT NULL UNIQUE,
      created_at INTEGER NOT NULL,
      actor_user_id TEXT,
      action TEXT NOT NULL,
      target_type TEXT,
      target_id TEXT,
      outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure', 'info')),
      ip TEXT NOT NULL DEFAULT '',
      metadata_json TEXT NOT NULL DEFAULT '{}',
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL UNIQUE
    );
    CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(actor_user_id, seq DESC);
  `);
}

/**
 * Append a tamper-evident entry to the SHA-256 chained audit log.
 */
export function appendAuditLog(db, { actorUserId = null, action, targetType = null, targetId = null, outcome = 'info', ip = '', metadata = {} }) {
  const createdAt = Date.now();
  const metadataJson = JSON.stringify(metadata ?? {});
  const lastRow = db.prepare('SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1').get();
  const nextSeq = lastRow ? lastRow.seq + 1 : 1;
  const prevHash = lastRow ? lastRow.entry_hash : GENESIS_AUDIT_HASH;
  const id = `aud_${nextSeq}_${createdAt}`;
  const entryHash = computeAuditHash({
    prevHash,
    seq: nextSeq,
    createdAt,
    actorUserId,
    action,
    targetType,
    targetId,
    outcome,
    ip,
    metadataJson,
  });

  db.prepare(`
    INSERT INTO audit_logs (id, created_at, actor_user_id, action, target_type, target_id, outcome, ip, metadata_json, prev_hash, entry_hash)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, createdAt, actorUserId, action, targetType, targetId, outcome, ip, metadataJson, prevHash, entryHash);

  return { seq: nextSeq, id, prevHash, entryHash };
}

/**
 * Cryptographically verify the entire audit log hash chain from genesis to head.
 */
export function verifyAuditChain(db) {
  const rows = db.prepare(`
    SELECT seq, created_at, actor_user_id, action, target_type, target_id, outcome, ip, metadata_json, prev_hash, entry_hash
    FROM audit_logs
    ORDER BY seq ASC
  `).all();

  let expectedPrev = GENESIS_AUDIT_HASH;
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, totalEntries: rows.length, brokenAtSeq: row.seq, reason: 'Previous hash link mismatch' };
    }
    const recomputed = computeAuditHash({
      prevHash: row.prev_hash,
      seq: row.seq,
      createdAt: row.created_at,
      actorUserId: row.actor_user_id,
      action: row.action,
      targetType: row.target_type,
      targetId: row.target_id,
      outcome: row.outcome,
      ip: row.ip,
      metadataJson: row.metadata_json,
    });
    if (recomputed !== row.entry_hash) {
      return { valid: false, totalEntries: rows.length, brokenAtSeq: row.seq, reason: 'Entry hash tampered' };
    }
    expectedPrev = row.entry_hash;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    headHash: rows.length ? rows[rows.length - 1].entry_hash : GENESIS_AUDIT_HASH,
    brokenAtSeq: null,
  };
}

/**
 * Run a synchronous callback inside an atomic BEGIN IMMEDIATE SQLite transaction.
 */
export function withImmediateTransaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback error if transaction already aborted
    }
    throw err;
  }
}
