import crypto from 'node:crypto';
import { appendAuditLog, withImmediateTransaction } from './db.js';

export class LedgerError extends Error {
  constructor(message, status = 400, code = 'LEDGER_ERROR') {
    super(message);
    this.name = 'LedgerError';
    this.status = status;
    this.code = code;
  }
}

export function generateReference(prefix = 'MRD') {
  const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  const rand = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `${prefix}-${stamp}-${rand}`;
}

export function getSystemAccountId(db, systemCode) {
  const row = db.prepare('SELECT id FROM accounts WHERE system_code = ?').get(systemCode);
  if (!row) {
    throw new LedgerError(`System account ${systemCode} is missing.`, 500, 'SYSTEM_ACCOUNT_MISSING');
  }
  return row.id;
}

/**
 * Check outbound transfers executed from an account in the past 24 hours.
 */
export function getRecentOutboundCents(db, accountId, nowMs = Date.now()) {
  const cutoff = nowMs - 24 * 60 * 60 * 1000;
  const row = db.prepare(`
    SELECT COALESCE(SUM(-le.amount_cents), 0) AS total_out
    FROM ledger_entries le
    JOIN journal_transactions jt ON jt.id = le.journal_id
    WHERE le.account_id = ?
      AND le.amount_cents < 0
      AND jt.kind IN ('transfer', 'withdrawal', 'bill_pay')
      AND le.created_at >= ?
  `).get(accountId, cutoff);
  return Number(row?.total_out ?? 0);
}

/**
 * Core atomic double-entry posting engine.
 * Guarantees SUM(postings.amountCents) === 0 and non-negative customer balances.
 */
export function postJournalEntry(db, {
  kind,
  description,
  category = 'Transfer',
  initiatedByUserId = null,
  metadata = {},
  createdAt = Date.now(),
  postings,
  audit = null,
  reference = null,
  enforceDailyLimit = false,
}) {
  if (!Array.isArray(postings) || postings.length < 2) {
    throw new LedgerError('A double-entry journal requires at least two postings.', 500);
  }

  const netSum = postings.reduce((acc, p) => acc + p.amountCents, 0);
  if (netSum !== 0) {
    throw new LedgerError(`Unbalanced journal entry rejected (net=${netSum}).`, 500, 'UNBALANCED_JOURNAL');
  }
  for (const p of postings) {
    if (!Number.isSafeInteger(p.amountCents) || p.amountCents === 0) {
      throw new LedgerError('Each posting must be a non-zero integer cent amount.', 500);
    }
  }

  return withImmediateTransaction(db, () => {
    const journalId = `jrn_${crypto.randomUUID()}`;
    const ref = reference ?? generateReference('MRD');

    // Lock / validate & apply balance changes atomically in deterministic ID order
    const ordered = [...postings].sort((a, b) => a.accountId.localeCompare(b.accountId));
    const updatedBalances = new Map();

    for (const p of ordered) {
      const acct = db.prepare('SELECT id, kind, status, balance_cents, daily_limit_cents, nickname FROM accounts WHERE id = ?').get(p.accountId);
      if (!acct) throw new LedgerError('Account not found.', 404, 'ACCOUNT_NOT_FOUND');

      if (acct.kind !== 'system') {
        if (acct.status !== 'active') {
          throw new LedgerError(`Account "${acct.nickname}" is ${acct.status} and cannot process transactions.`, 403, 'ACCOUNT_NOT_ACTIVE');
        }
        if (p.amountCents < 0) {
          const debit = -p.amountCents;
          if (enforceDailyLimit) {
            const recentOut = getRecentOutboundCents(db, acct.id, createdAt);
            if (recentOut + debit > acct.daily_limit_cents) {
              throw new LedgerError(
                `Daily outbound limit of $${(acct.daily_limit_cents / 100).toLocaleString('en-US', { minimumFractionDigits: 2 })} exceeded.`,
                400,
                'DAILY_LIMIT_EXCEEDED',
              );
            }
          }

          const update = db.prepare(`
            UPDATE accounts
            SET balance_cents = balance_cents - ?, updated_at = ?
            WHERE id = ? AND status = 'active' AND balance_cents >= ?
          `).run(debit, createdAt, acct.id, debit);

          if (update.changes !== 1) {
            throw new LedgerError('Insufficient available funds.', 409, 'INSUFFICIENT_FUNDS');
          }
        } else {
          db.prepare(`
            UPDATE accounts
            SET balance_cents = balance_cents + ?, updated_at = ?
            WHERE id = ? AND status = 'active'
          `).run(p.amountCents, createdAt, acct.id);
        }
      } else {
        db.prepare(`
          UPDATE accounts
          SET balance_cents = balance_cents + ?, updated_at = ?
          WHERE id = ?
        `).run(p.amountCents, createdAt, acct.id);
      }

      const fresh = db.prepare('SELECT balance_cents FROM accounts WHERE id = ?').get(acct.id);
      updatedBalances.set(acct.id, Number(fresh.balance_cents));
    }

    db.prepare(`
      INSERT INTO journal_transactions (id, reference, kind, description, category, initiated_by_user_id, status, metadata_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 'posted', ?, ?)
    `).run(journalId, ref, kind, description, category, initiatedByUserId, JSON.stringify(metadata ?? {}), createdAt);

    const insertEntry = db.prepare(`
      INSERT INTO ledger_entries (id, journal_id, account_id, amount_cents, balance_after_cents, memo, counterparty, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (const p of postings) {
      const entryId = `le_${crypto.randomUUID()}`;
      insertEntry.run(
        entryId,
        journalId,
        p.accountId,
        p.amountCents,
        updatedBalances.get(p.accountId),
        p.memo ?? description,
        p.counterparty ?? '',
        createdAt,
      );
    }

    if (audit) {
      appendAuditLog(db, {
        ...audit,
        metadata: {
          ...(audit.metadata ?? {}),
          journalId,
          reference: ref,
        },
      });
    }

    return {
      journalId,
      reference: ref,
      createdAt,
      balances: Object.fromEntries(updatedBalances.entries()),
    };
  });
}

/**
 * Verify global double-entry ledger invariant:
 * 1) Total sum of all ledger_entries === 0
 * 2) Every account's stored balance_cents equals SUM(ledger_entries.amount_cents)
 * 3) Zero negative customer balances
 */
export function verifyLedgerIntegrity(db) {
  const sumRow = db.prepare('SELECT COALESCE(SUM(amount_cents), 0) AS total FROM ledger_entries').get();
  const globalSumCents = Number(sumRow?.total ?? 0);

  const unbalancedJournals = db.prepare(`
    SELECT journal_id, SUM(amount_cents) AS net
    FROM ledger_entries
    GROUP BY journal_id
    HAVING SUM(amount_cents) != 0
  `).all();

  const driftAccounts = db.prepare(`
    SELECT a.id, a.nickname, a.balance_cents, COALESCE(SUM(le.amount_cents), 0) AS computed_cents
    FROM accounts a
    LEFT JOIN ledger_entries le ON le.account_id = a.id
    GROUP BY a.id
    HAVING a.balance_cents != COALESCE(SUM(le.amount_cents), 0)
  `).all();

  const negativeCustomerAccounts = db.prepare(`
    SELECT id, nickname, balance_cents
    FROM accounts
    WHERE kind != 'system' AND balance_cents < 0
  `).all();

  const entryCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM ledger_entries').get();
  const journalCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM journal_transactions').get();

  const valid =
    globalSumCents === 0 &&
    unbalancedJournals.length === 0 &&
    driftAccounts.length === 0 &&
    negativeCustomerAccounts.length === 0;

  return {
    valid,
    globalSumCents,
    journalCount: Number(journalCountRow?.cnt ?? 0),
    entryCount: Number(entryCountRow?.cnt ?? 0),
    unbalancedJournals: unbalancedJournals.length,
    driftAccounts: driftAccounts.length,
    negativeCustomerAccounts: negativeCustomerAccounts.length,
  };
}
