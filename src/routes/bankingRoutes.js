import crypto from 'node:crypto';
import { requireAuth } from '../auth.js';
import {
  decryptField,
  encryptField,
  generateAccountNumber,
  generateCvv,
  generateVirtualCardNumber,
  maskTail,
  sha256Hex,
  verifySecret,
} from '../crypto.js';
import { appendAuditLog, withImmediateTransaction } from '../db.js';
import { getClientIp, readJsonBody, sendError, sendJson } from '../http.js';
import { getRecentOutboundCents, getSystemAccountId, postJournalEntry } from '../ledger.js';
import {
  ValidationError,
  assertPlainObject,
  cleanString,
  csvEscape,
  parseAmountToCents,
  sanitizeIdempotencyKey,
  validateEmail,
  validateEnum,
} from '../validator.js';

function mapAccount(db, row) {
  return {
    id: row.id,
    nickname: row.nickname,
    kind: row.kind,
    currency: row.currency,
    routingNumber: row.routing_number,
    accountNumberMasked: maskTail(row.account_number_last4, 4),
    accountLast4: row.account_number_last4,
    apyBps: Number(row.apy_bps),
    apyLabel: `${(Number(row.apy_bps) / 100).toFixed(2)}%`,
    dailyLimitCents: Number(row.daily_limit_cents),
    dailyUsedCents: getRecentOutboundCents(db, row.id),
    balanceCents: Number(row.balance_cents),
    status: row.status,
    createdAt: row.created_at,
  };
}

function mapCard(row) {
  return {
    id: row.id,
    accountId: row.account_id,
    label: row.label,
    brand: row.brand,
    panMasked: `•••• •••• •••• ${row.last4}`,
    last4: row.last4,
    expMonth: String(row.exp_month).padStart(2, '0'),
    expYear: row.exp_year,
    cardLimitCents: Number(row.card_limit_cents),
    contactlessEnabled: Boolean(row.contactless_enabled),
    onlineEnabled: Boolean(row.online_enabled),
    internationalEnabled: Boolean(row.international_enabled),
    status: row.status,
    updatedAt: row.updated_at,
  };
}

function runIdempotent(db, userId, route, req, payloadForHash, fn) {
  const idemKey = sanitizeIdempotencyKey(req.headers['idempotency-key']);
  if (!idemKey) return fn();

  const requestHash = sha256Hex(JSON.stringify(payloadForHash));
  const existing = db.prepare('SELECT request_hash, status_code, response_json FROM idempotency_keys WHERE user_id = ? AND idem_key = ?').get(userId, idemKey);
  if (existing) {
    if (existing.request_hash !== requestHash) {
      return { status: 409, body: { error: { message: 'Idempotency-Key already used with a different request payload.', code: 'IDEMPOTENCY_CONFLICT' } } };
    }
    return { status: existing.status_code, body: JSON.parse(existing.response_json), replayed: true };
  }

  const result = fn();
  if (result.status >= 200 && result.status < 300) {
    db.prepare(`
      INSERT INTO idempotency_keys (user_id, idem_key, route, request_hash, status_code, response_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(userId, idemKey, route, requestHash, result.status, JSON.stringify(result.body), Date.now());
  }
  return result;
}

function queryUserTransactions(db, userId, searchParams) {
  const accountId = searchParams.get('accountId') || '';
  const kind = searchParams.get('kind') || '';
  const category = searchParams.get('category') || '';
  const q = (searchParams.get('search') || '').trim().toLowerCase();
  const limit = Math.min(200, Math.max(1, Number(searchParams.get('limit') || 50)));
  const offset = Math.max(0, Number(searchParams.get('offset') || 0));

  const conditions = ['a.user_id = ?'];
  const params = [userId];

  if (accountId) {
    conditions.push('le.account_id = ?');
    params.push(accountId);
  }
  if (kind && ['transfer', 'deposit', 'withdrawal', 'bill_pay', 'goal_contribution', 'goal_withdrawal', 'interest'].includes(kind)) {
    conditions.push('jt.kind = ?');
    params.push(kind);
  }
  if (category) {
    conditions.push('LOWER(jt.category) = ?');
    params.push(category.toLowerCase());
  }
  if (q) {
    conditions.push('(LOWER(le.memo) LIKE ? OR LOWER(le.counterparty) LIKE ? OR LOWER(jt.reference) LIKE ? OR LOWER(jt.category) LIKE ?)');
    const pattern = `%${q}%`;
    params.push(pattern, pattern, pattern, pattern);
  }

  const where = conditions.join(' AND ');
  const rows = db.prepare(`
    SELECT
      le.id,
      le.journal_id,
      le.account_id,
      a.nickname AS account_nickname,
      a.account_number_last4 AS account_last4,
      jt.reference,
      jt.kind,
      jt.description,
      jt.category,
      jt.status,
      le.amount_cents,
      le.balance_after_cents,
      le.memo,
      le.counterparty,
      le.created_at
    FROM ledger_entries le
    JOIN journal_transactions jt ON jt.id = le.journal_id
    JOIN accounts a ON a.id = le.account_id
    WHERE ${where}
    ORDER BY le.created_at DESC, le.id DESC
    LIMIT ? OFFSET ?
  `).all(...params, limit, offset);

  const countRow = db.prepare(`
    SELECT COUNT(*) AS total
    FROM ledger_entries le
    JOIN journal_transactions jt ON jt.id = le.journal_id
    JOIN accounts a ON a.id = le.account_id
    WHERE ${where}
  `).get(...params);

  return {
    total: Number(countRow?.total ?? 0),
    transactions: rows.map((r) => ({
      id: r.id,
      journalId: r.journal_id,
      accountId: r.account_id,
      accountNickname: r.account_nickname,
      accountLast4: r.account_last4,
      reference: r.reference,
      kind: r.kind,
      description: r.description,
      category: r.category,
      status: r.status,
      amountCents: Number(r.amount_cents),
      balanceAfterCents: Number(r.balance_after_cents),
      memo: r.memo,
      counterparty: r.counterparty,
      createdAt: r.created_at,
    })),
  };
}

export async function handleBankingRoutes(ctx) {
  const { req, res, db, config, url, limiter } = ctx;
  const { pathname, searchParams } = url;
  const method = req.method;
  const ip = getClientIp(req);

  // GET /api/dashboard
  if (method === 'GET' && pathname === '/api/dashboard') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const accountRows = db.prepare(`
      SELECT * FROM accounts WHERE user_id = ? AND kind != 'system' ORDER BY created_at ASC
    `).all(session.userId);
    const accounts = accountRows.map((r) => mapAccount(db, r));
    const totalBalanceCents = accounts.reduce((sum, a) => sum + a.balanceCents, 0);

    const monthAgo = Date.now() - 30 * 24 * 60 * 60 * 1000;
    const cashflow = db.prepare(`
      SELECT
        COALESCE(SUM(CASE WHEN le.amount_cents > 0 THEN le.amount_cents ELSE 0 END), 0) AS inflow_cents,
        COALESCE(SUM(CASE WHEN le.amount_cents < 0 THEN -le.amount_cents ELSE 0 END), 0) AS outflow_cents
      FROM ledger_entries le
      JOIN accounts a ON a.id = le.account_id
      JOIN journal_transactions jt ON jt.id = le.journal_id
      WHERE a.user_id = ? AND le.created_at >= ? AND jt.kind IN ('deposit', 'interest', 'bill_pay', 'withdrawal')
    `).get(session.userId, monthAgo);

    const spendingByCategory = db.prepare(`
      SELECT jt.category, SUM(-le.amount_cents) AS total_cents
      FROM ledger_entries le
      JOIN accounts a ON a.id = le.account_id
      JOIN journal_transactions jt ON jt.id = le.journal_id
      WHERE a.user_id = ? AND le.amount_cents < 0 AND jt.kind IN ('bill_pay', 'withdrawal', 'transfer') AND le.created_at >= ?
      GROUP BY jt.category
      ORDER BY total_cents DESC
      LIMIT 6
    `).all(session.userId, monthAgo);

    const recent = queryUserTransactions(db, session.userId, new URLSearchParams({ limit: '8' }));
    const goals = db.prepare('SELECT * FROM savings_goals WHERE user_id = ? ORDER BY created_at ASC').all(session.userId);
    const cardCount = db.prepare("SELECT COUNT(*) AS cnt FROM virtual_cards WHERE user_id = ? AND status != 'replaced'").get(session.userId);

    return sendJson(res, 200, {
      user: session.user,
      summary: {
        totalBalanceCents,
        inflow30dCents: Number(cashflow?.inflow_cents ?? 0),
        outflow30dCents: Number(cashflow?.outflow_cents ?? 0),
        activeCards: Number(cardCount?.cnt ?? 0),
        accountCount: accounts.length,
      },
      accounts,
      spendingByCategory: spendingByCategory.map((s) => ({ category: s.category, totalCents: Number(s.total_cents) })),
      recentTransactions: recent.transactions,
      goals: goals.map((g) => ({
        id: g.id,
        linkedAccountId: g.linked_account_id,
        title: g.title,
        category: g.category,
        targetCents: Number(g.target_cents),
        savedCents: Number(g.saved_cents),
        targetDate: g.target_date,
      })),
    });
  }

  // GET /api/accounts
  if (method === 'GET' && pathname === '/api/accounts') {
    const session = requireAuth(ctx);
    if (!session) return true;
    const rows = db.prepare("SELECT * FROM accounts WHERE user_id = ? AND kind != 'system' ORDER BY created_at ASC").all(session.userId);
    return sendJson(res, 200, { accounts: rows.map((r) => mapAccount(db, r)) });
  }

  // POST /api/accounts
  if (method === 'POST' && pathname === '/api/accounts') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const existing = db.prepare("SELECT COUNT(*) AS cnt FROM accounts WHERE user_id = ? AND kind != 'system'").get(session.userId);
    if (Number(existing?.cnt ?? 0) >= 6) {
      return sendError(res, 400, 'Maximum of 6 deposit accounts per profile reached.', 'ACCOUNT_LIMIT');
    }

    const body = assertPlainObject(await readJsonBody(req));
    const nickname = cleanString(body.nickname, { field: 'Account nickname', min: 2, max: 60, required: true });
    const kind = validateEnum(body.kind, ['checking', 'savings'], 'Account type');
    const now = Date.now();
    const id = `acct_${crypto.randomUUID()}`;

    let accountNumber;
    let accountHash;
    do {
      accountNumber = generateAccountNumber();
      accountHash = sha256Hex(`acct:${accountNumber}`);
    } while (db.prepare('SELECT 1 FROM accounts WHERE account_number_hash = ?').get(accountHash));

    db.prepare(`
      INSERT INTO accounts (
        id, user_id, system_code, nickname, kind, currency, routing_number,
        account_number_enc, account_number_last4, account_number_hash,
        apy_bps, daily_limit_cents, balance_cents, status, created_at, updated_at
      )
      VALUES (?, ?, NULL, ?, ?, 'USD', ?, ?, ?, ?, ?, ?, 0, 'active', ?, ?)
    `).run(
      id,
      session.userId,
      nickname,
      kind,
      config.routingNumber,
      encryptField(accountNumber, config.masterKey),
      accountNumber.slice(-4),
      accountHash,
      kind === 'savings' ? 465 : 45,
      config.dailyTransferLimitCents,
      now,
      now,
    );

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'ACCOUNT_CREATED',
      targetType: 'account',
      targetId: id,
      outcome: 'success',
      ip,
      metadata: { kind, nickname },
    });

    const created = db.prepare('SELECT * FROM accounts WHERE id = ?').get(id);
    return sendJson(res, 201, { account: mapAccount(db, created) });
  }

  // POST /api/accounts/:id/reveal (Step-up password verification required)
  const acctRevealMatch = pathname.match(/^\/api\/accounts\/([^/]+)\/reveal$/);
  if (method === 'POST' && acctRevealMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;

    const accountId = acctRevealMatch[1];
    const body = assertPlainObject(await readJsonBody(req));
    const password = cleanString(body.password, { field: 'Password', required: true, trim: false, max: 128 });

    const acct = db.prepare("SELECT * FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(accountId, session.userId);
    if (!acct) return sendError(res, 404, 'Account not found.', 'NOT_FOUND');

    const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(session.userId);
    if (!(await verifySecret(password, user.password_hash))) {
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'ACCOUNT_NUMBER_REVEAL_DENIED',
        targetType: 'account',
        targetId: accountId,
        outcome: 'denied',
        ip,
      });
      return sendError(res, 401, 'Password verification failed.', 'INVALID_PASSWORD', 'password');
    }

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'ACCOUNT_NUMBER_REVEALED',
      targetType: 'account',
      targetId: accountId,
      outcome: 'success',
      ip,
    });

    return sendJson(res, 200, {
      accountId,
      routingNumber: acct.routing_number,
      accountNumber: decryptField(acct.account_number_enc, config.masterKey),
    });
  }

  // PATCH /api/accounts/:id/limit
  const acctLimitMatch = pathname.match(/^\/api\/accounts\/([^/]+)\/limit$/);
  if (method === 'PATCH' && acctLimitMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;
    const accountId = acctLimitMatch[1];
    const acct = db.prepare("SELECT * FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(accountId, session.userId);
    if (!acct) return sendError(res, 404, 'Account not found.', 'NOT_FOUND');

    const body = assertPlainObject(await readJsonBody(req));
    const limitCents = parseAmountToCents(body.dailyLimit, {
      field: 'Daily limit',
      minCents: 10000,
      maxCents: config.maxSingleTransferCents,
    });

    db.prepare('UPDATE accounts SET daily_limit_cents = ?, updated_at = ? WHERE id = ?').run(limitCents, Date.now(), accountId);
    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'ACCOUNT_LIMIT_UPDATED',
      targetType: 'account',
      targetId: accountId,
      outcome: 'success',
      ip,
      metadata: { dailyLimitCents: limitCents },
    });

    const updated = db.prepare('SELECT * FROM accounts WHERE id = ?').get(accountId);
    return sendJson(res, 200, { account: mapAccount(db, updated) });
  }

  // GET /api/transactions
  if (method === 'GET' && pathname === '/api/transactions') {
    const session = requireAuth(ctx);
    if (!session) return true;
    return sendJson(res, 200, queryUserTransactions(db, session.userId, searchParams));
  }

  // GET /api/transactions/export (Safe CSV)
  if (method === 'GET' && pathname === '/api/transactions/export') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const params = new URLSearchParams(searchParams);
    params.set('limit', '200');
    const data = queryUserTransactions(db, session.userId, params);

    const header = ['Date', 'Reference', 'Account', 'Type', 'Category', 'Counterparty', 'Memo', 'Amount (USD)', 'Balance After (USD)'];
    const lines = [header.map(csvEscape).join(',')];
    for (const tx of data.transactions) {
      lines.push(
        [
          new Date(tx.createdAt).toISOString(),
          tx.reference,
          `${tx.accountNickname} (****${tx.accountLast4})`,
          tx.kind,
          tx.category,
          tx.counterparty,
          tx.memo,
          (tx.amountCents / 100).toFixed(2),
          (tx.balanceAfterCents / 100).toFixed(2),
        ]
          .map(csvEscape)
          .join(','),
      );
    }

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'STATEMENT_EXPORTED_CSV',
      outcome: 'success',
      ip,
      metadata: { rows: data.transactions.length },
    });

    const csv = lines.join('\r\n');
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="meridian-statement.csv"');
    res.end(csv);
    return true;
  }

  // POST /api/transfers
  if (method === 'POST' && pathname === '/api/transfers') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const rl = limiter.check(`tx:${session.userId}`, { max: 30, windowMs: 60_000 });
    if (!rl.allowed) return sendError(res, 429, 'Transfer rate limit reached. Please wait a moment.', 'RATE_LIMITED');

    const body = assertPlainObject(await readJsonBody(req));
    const fromAccountId = cleanString(body.fromAccountId, { field: 'Source account', required: true, max: 80 });
    const mode = validateEnum(body.mode ?? 'peer', ['own', 'peer'], 'Transfer mode');
    const amountCents = parseAmountToCents(body.amount, { field: 'Transfer amount', maxCents: config.maxSingleTransferCents });
    const memo = cleanString(body.memo, { field: 'Memo', max: 140 }) || 'Funds transfer';
    const saveBeneficiary = Boolean(body.saveBeneficiary);

    const payloadHash = { fromAccountId, mode, toAccountId: body.toAccountId, recipientEmail: body.recipientEmail, amountCents, memo };
    const result = runIdempotent(db, session.userId, '/api/transfers', req, payloadHash, () => {
      const source = db.prepare("SELECT * FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(fromAccountId, session.userId);
      if (!source) {
        return { status: 404, body: { error: { message: 'Source account not found.', code: 'NOT_FOUND' } } };
      }

      let dest;
      let counterpartyOut;
      let counterpartyIn = session.user.fullName;

      if (mode === 'own') {
        const toAccountId = cleanString(body.toAccountId, { field: 'Destination account', required: true, max: 80 });
        if (toAccountId === fromAccountId) {
          throw new ValidationError('Source and destination accounts must be different.', 'toAccountId');
        }
        dest = db.prepare("SELECT * FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(toAccountId, session.userId);
        if (!dest) {
          return { status: 404, body: { error: { message: 'Destination account not found.', code: 'NOT_FOUND' } } };
        }
        counterpartyOut = dest.nickname;
        counterpartyIn = source.nickname;
      } else {
        const recipientEmail = validateEmail(body.recipientEmail);
        const recipientUser = db.prepare('SELECT id, full_name, email, status FROM users WHERE email = ?').get(recipientEmail);
        if (!recipientUser || recipientUser.status !== 'active') {
          return { status: 404, body: { error: { message: 'Active Meridian recipient not found for that email.', code: 'RECIPIENT_NOT_FOUND', field: 'recipientEmail' } } };
        }
        if (recipientUser.id === session.userId) {
          throw new ValidationError('Use "Between my accounts" for internal transfers.', 'recipientEmail');
        }
        dest = db.prepare(`
          SELECT * FROM accounts WHERE user_id = ? AND kind = 'checking' AND status = 'active' ORDER BY created_at ASC LIMIT 1
        `).get(recipientUser.id);
        if (!dest) {
          return { status: 400, body: { error: { message: 'Recipient does not have an active checking account.', code: 'RECIPIENT_UNAVAILABLE' } } };
        }
        counterpartyOut = recipientUser.full_name;

        if (saveBeneficiary) {
          db.prepare(`
            INSERT OR IGNORE INTO beneficiaries (id, user_id, display_name, bank_name, recipient_email, account_last4, created_at)
            VALUES (?, ?, ?, 'Meridian Bank', ?, ?, ?)
          `).run(`ben_${crypto.randomUUID()}`, session.userId, recipientUser.full_name, recipientUser.email, dest.account_number_last4, Date.now());
        }
      }

      const posted = postJournalEntry(db, {
        kind: 'transfer',
        description: memo,
        category: mode === 'own' ? 'Savings' : 'Transfer',
        initiatedByUserId: session.userId,
        enforceDailyLimit: mode === 'peer',
        metadata: { mode, fromAccountId: source.id, toAccountId: dest.id },
        postings: [
          { accountId: source.id, amountCents: -amountCents, memo, counterparty: counterpartyOut },
          { accountId: dest.id, amountCents, memo, counterparty: counterpartyIn },
        ],
        audit: {
          actorUserId: session.userId,
          action: mode === 'own' ? 'INTERNAL_TRANSFER_COMPLETED' : 'PEER_TRANSFER_COMPLETED',
          targetType: 'account',
          targetId: dest.id,
          outcome: 'success',
          ip,
          metadata: { fromAccountId: source.id, amountCents, mode },
        },
      });

      return {
        status: 201,
        body: {
          transfer: {
            reference: posted.reference,
            journalId: posted.journalId,
            amountCents,
            mode,
            recipient: counterpartyOut,
            memo,
            createdAt: posted.createdAt,
            newSourceBalanceCents: posted.balances[source.id],
          },
        },
      };
    });

    return sendJson(res, result.status, result.body);
  }

  // POST /api/deposits (Simulated ACH Deposit)
  if (method === 'POST' && pathname === '/api/deposits') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const body = assertPlainObject(await readJsonBody(req));
    const accountId = cleanString(body.accountId, { field: 'Account', required: true, max: 80 });
    const amountCents = parseAmountToCents(body.amount, { field: 'Deposit amount', maxCents: 1_000_000 });
    const sourceLabel = cleanString(body.source, { field: 'Funding source', max: 80 }) || 'External Bank ACH';

    const result = runIdempotent(db, session.userId, '/api/deposits', req, { accountId, amountCents, sourceLabel }, () => {
      const acct = db.prepare("SELECT * FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(accountId, session.userId);
      if (!acct) return { status: 404, body: { error: { message: 'Account not found.', code: 'NOT_FOUND' } } };
      const treasuryId = getSystemAccountId(db, 'SYS_TREASURY');

      const posted = postJournalEntry(db, {
        kind: 'deposit',
        description: `ACH Deposit — ${sourceLabel}`,
        category: 'Income',
        initiatedByUserId: session.userId,
        postings: [
          { accountId: treasuryId, amountCents: -amountCents, memo: 'ACH funding clearing', counterparty: session.user.fullName },
          { accountId: acct.id, amountCents, memo: `ACH Deposit — ${sourceLabel}`, counterparty: sourceLabel },
        ],
        audit: {
          actorUserId: session.userId,
          action: 'DEPOSIT_COMPLETED',
          targetType: 'account',
          targetId: acct.id,
          outcome: 'success',
          ip,
          metadata: { amountCents, sourceLabel },
        },
      });

      return {
        status: 201,
        body: { reference: posted.reference, newBalanceCents: posted.balances[acct.id], amountCents },
      };
    });

    return sendJson(res, result.status, result.body);
  }

  // POST /api/withdrawals
  if (method === 'POST' && pathname === '/api/withdrawals') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const body = assertPlainObject(await readJsonBody(req));
    const accountId = cleanString(body.accountId, { field: 'Account', required: true, max: 80 });
    const amountCents = parseAmountToCents(body.amount, { field: 'Withdrawal amount', maxCents: 500_000 });
    const memo = cleanString(body.memo, { field: 'Note', max: 120 }) || 'External ACH Withdrawal';

    const result = runIdempotent(db, session.userId, '/api/withdrawals', req, { accountId, amountCents, memo }, () => {
      const acct = db.prepare("SELECT * FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(accountId, session.userId);
      if (!acct) return { status: 404, body: { error: { message: 'Account not found.', code: 'NOT_FOUND' } } };
      const treasuryId = getSystemAccountId(db, 'SYS_TREASURY');

      const posted = postJournalEntry(db, {
        kind: 'withdrawal',
        description: memo,
        category: 'Cash',
        initiatedByUserId: session.userId,
        enforceDailyLimit: true,
        postings: [
          { accountId: acct.id, amountCents: -amountCents, memo, counterparty: 'External Withdrawal' },
          { accountId: treasuryId, amountCents, memo: 'Withdrawal clearing', counterparty: session.user.fullName },
        ],
        audit: {
          actorUserId: session.userId,
          action: 'WITHDRAWAL_COMPLETED',
          targetType: 'account',
          targetId: acct.id,
          outcome: 'success',
          ip,
          metadata: { amountCents },
        },
      });

      return {
        status: 201,
        body: { reference: posted.reference, newBalanceCents: posted.balances[acct.id], amountCents },
      };
    });

    return sendJson(res, result.status, result.body);
  }

  // POST /api/bill-pay
  if (method === 'POST' && pathname === '/api/bill-pay') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const body = assertPlainObject(await readJsonBody(req));
    const accountId = cleanString(body.accountId, { field: 'Account', required: true, max: 80 });
    const payee = cleanString(body.payee, { field: 'Payee', min: 2, max: 80, required: true });
    const category = validateEnum(body.category ?? 'Utilities', ['Housing', 'Utilities', 'Groceries', 'Dining', 'Software', 'Wellness', 'Insurance', 'Other'], 'Category');
    const amountCents = parseAmountToCents(body.amount, { field: 'Payment amount', maxCents: config.maxSingleTransferCents });
    const memo = cleanString(body.memo, { field: 'Memo', max: 120 }) || `${payee} bill payment`;

    const result = runIdempotent(db, session.userId, '/api/bill-pay', req, { accountId, payee, category, amountCents, memo }, () => {
      const acct = db.prepare("SELECT * FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(accountId, session.userId);
      if (!acct) return { status: 404, body: { error: { message: 'Account not found.', code: 'NOT_FOUND' } } };
      const billerId = getSystemAccountId(db, 'SYS_BILLER');

      const posted = postJournalEntry(db, {
        kind: 'bill_pay',
        description: memo,
        category,
        initiatedByUserId: session.userId,
        enforceDailyLimit: true,
        postings: [
          { accountId: acct.id, amountCents: -amountCents, memo, counterparty: payee },
          { accountId: billerId, amountCents, memo: `Biller settlement: ${payee}`, counterparty: session.user.fullName },
        ],
        audit: {
          actorUserId: session.userId,
          action: 'BILL_PAY_COMPLETED',
          targetType: 'account',
          targetId: acct.id,
          outcome: 'success',
          ip,
          metadata: { payee, category, amountCents },
        },
      });

      return {
        status: 201,
        body: { reference: posted.reference, newBalanceCents: posted.balances[acct.id], amountCents, payee },
      };
    });

    return sendJson(res, result.status, result.body);
  }

  // Beneficiaries
  if (method === 'GET' && pathname === '/api/beneficiaries') {
    const session = requireAuth(ctx);
    if (!session) return true;
    const rows = db.prepare('SELECT id, display_name, bank_name, recipient_email, account_last4, created_at FROM beneficiaries WHERE user_id = ? ORDER BY created_at DESC').all(session.userId);
    return sendJson(res, 200, {
      beneficiaries: rows.map((r) => ({
        id: r.id,
        displayName: r.display_name,
        bankName: r.bank_name,
        recipientEmail: r.recipient_email,
        accountLast4: r.account_last4,
        createdAt: r.created_at,
      })),
    });
  }

  if (method === 'POST' && pathname === '/api/beneficiaries') {
    const session = requireAuth(ctx);
    if (!session) return true;
    const body = assertPlainObject(await readJsonBody(req));
    const recipientEmail = validateEmail(body.recipientEmail);
    const displayName = cleanString(body.displayName, { field: 'Display name', min: 2, max: 80, required: true });

    const recipientUser = db.prepare("SELECT id, full_name FROM users WHERE email = ? AND status = 'active'").get(recipientEmail);
    if (!recipientUser) return sendError(res, 404, 'No active Meridian customer found with that email.', 'RECIPIENT_NOT_FOUND', 'recipientEmail');
    if (recipientUser.id === session.userId) return sendError(res, 400, 'You cannot add yourself as a beneficiary.');

    const acct = db.prepare("SELECT account_number_last4 FROM accounts WHERE user_id = ? AND kind = 'checking' ORDER BY created_at ASC LIMIT 1").get(recipientUser.id);
    const id = `ben_${crypto.randomUUID()}`;
    try {
      db.prepare(`
        INSERT INTO beneficiaries (id, user_id, display_name, bank_name, recipient_email, account_last4, created_at)
        VALUES (?, ?, ?, 'Meridian Bank', ?, ?, ?)
      `).run(id, session.userId, displayName, recipientEmail, acct?.account_number_last4 ?? '', Date.now());
    } catch {
      return sendError(res, 409, 'Beneficiary already saved.', 'DUPLICATE_BENEFICIARY');
    }

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'BENEFICIARY_ADDED',
      targetType: 'beneficiary',
      targetId: id,
      outcome: 'success',
      ip,
      metadata: { recipientEmail },
    });

    return sendJson(res, 201, {
      beneficiary: { id, displayName, bankName: 'Meridian Bank', recipientEmail, accountLast4: acct?.account_number_last4 ?? '' },
    });
  }

  const benMatch = pathname.match(/^\/api\/beneficiaries\/([^/]+)$/);
  if (method === 'DELETE' && benMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;
    const info = db.prepare('DELETE FROM beneficiaries WHERE id = ? AND user_id = ?').run(benMatch[1], session.userId);
    if (info.changes === 0) return sendError(res, 404, 'Beneficiary not found.', 'NOT_FOUND');
    return sendJson(res, 200, { ok: true });
  }

  // Savings Goals
  if (method === 'GET' && pathname === '/api/goals') {
    const session = requireAuth(ctx);
    if (!session) return true;
    const rows = db.prepare('SELECT * FROM savings_goals WHERE user_id = ? ORDER BY created_at ASC').all(session.userId);
    return sendJson(res, 200, {
      goals: rows.map((g) => ({
        id: g.id,
        linkedAccountId: g.linked_account_id,
        title: g.title,
        category: g.category,
        targetCents: Number(g.target_cents),
        savedCents: Number(g.saved_cents),
        targetDate: g.target_date,
      })),
    });
  }

  if (method === 'POST' && pathname === '/api/goals') {
    const session = requireAuth(ctx);
    if (!session) return true;
    const body = assertPlainObject(await readJsonBody(req));
    const title = cleanString(body.title, { field: 'Goal title', min: 2, max: 70, required: true });
    const category = validateEnum(body.category ?? 'Savings', ['Safety', 'Travel', 'Home', 'Education', 'Equipment', 'Savings'], 'Category');
    const targetCents = parseAmountToCents(body.targetAmount, { field: 'Target amount', minCents: 1000, maxCents: 100_000_000 });
    const targetDate = cleanString(body.targetDate ?? '', { field: 'Target date', max: 20 });
    const linkedAccountId = cleanString(body.linkedAccountId, { field: 'Linked account', required: true, max: 80 });

    const acct = db.prepare("SELECT id FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(linkedAccountId, session.userId);
    if (!acct) return sendError(res, 404, 'Linked account not found.', 'NOT_FOUND');

    const id = `gol_${crypto.randomUUID()}`;
    const now = Date.now();
    db.prepare(`
      INSERT INTO savings_goals (id, user_id, linked_account_id, title, category, target_cents, saved_cents, target_date, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
    `).run(id, session.userId, linkedAccountId, title, category, targetCents, targetDate, now, now);

    return sendJson(res, 201, {
      goal: { id, linkedAccountId, title, category, targetCents, savedCents: 0, targetDate },
    });
  }

  const goalContribMatch = pathname.match(/^\/api\/goals\/([^/]+)\/contribute$/);
  if (method === 'POST' && goalContribMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;
    const goalId = goalContribMatch[1];
    const body = assertPlainObject(await readJsonBody(req));
    const amountCents = parseAmountToCents(body.amount, { field: 'Contribution', maxCents: config.maxSingleTransferCents });
    const fromAccountId = cleanString(body.fromAccountId, { field: 'Source account', required: true, max: 80 });

    const goal = db.prepare('SELECT * FROM savings_goals WHERE id = ? AND user_id = ?').get(goalId, session.userId);
    if (!goal) return sendError(res, 404, 'Savings goal not found.', 'NOT_FOUND');

    const source = db.prepare("SELECT * FROM accounts WHERE id = ? AND user_id = ? AND kind != 'system'").get(fromAccountId, session.userId);
    if (!source) return sendError(res, 404, 'Source account not found.', 'NOT_FOUND');

    if (source.id !== goal.linked_account_id) {
      postJournalEntry(db, {
        kind: 'goal_contribution',
        description: `Goal contribution — ${goal.title}`,
        category: 'Savings',
        initiatedByUserId: session.userId,
        postings: [
          { accountId: source.id, amountCents: -amountCents, memo: `Saved toward: ${goal.title}`, counterparty: goal.title },
          { accountId: goal.linked_account_id, amountCents, memo: `Goal allocation: ${goal.title}`, counterparty: source.nickname },
        ],
      });
    } else if (source.balance_cents < amountCents) {
      return sendError(res, 409, 'Insufficient balance in linked account to allocate this amount.', 'INSUFFICIENT_FUNDS');
    }

    db.prepare('UPDATE savings_goals SET saved_cents = saved_cents + ?, updated_at = ? WHERE id = ?').run(amountCents, Date.now(), goalId);
    const updated = db.prepare('SELECT * FROM savings_goals WHERE id = ?').get(goalId);
    return sendJson(res, 200, {
      goal: {
        id: updated.id,
        linkedAccountId: updated.linked_account_id,
        title: updated.title,
        category: updated.category,
        targetCents: Number(updated.target_cents),
        savedCents: Number(updated.saved_cents),
        targetDate: updated.target_date,
      },
    });
  }

  const goalDelMatch = pathname.match(/^\/api\/goals\/([^/]+)$/);
  if (method === 'DELETE' && goalDelMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;
    const info = db.prepare('DELETE FROM savings_goals WHERE id = ? AND user_id = ?').run(goalDelMatch[1], session.userId);
    if (info.changes === 0) return sendError(res, 404, 'Savings goal not found.', 'NOT_FOUND');
    return sendJson(res, 200, { ok: true });
  }

  // Virtual Cards
  if (method === 'GET' && pathname === '/api/cards') {
    const session = requireAuth(ctx);
    if (!session) return true;
    const rows = db.prepare("SELECT * FROM virtual_cards WHERE user_id = ? AND status != 'replaced' ORDER BY created_at ASC").all(session.userId);
    return sendJson(res, 200, { cards: rows.map(mapCard) });
  }

  const cardUpdateMatch = pathname.match(/^\/api\/cards\/([^/]+)$/);
  if (method === 'PATCH' && cardUpdateMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;
    const cardId = cardUpdateMatch[1];
    const card = db.prepare("SELECT * FROM virtual_cards WHERE id = ? AND user_id = ? AND status != 'replaced'").get(cardId, session.userId);
    if (!card) return sendError(res, 404, 'Card not found.', 'NOT_FOUND');

    const body = assertPlainObject(await readJsonBody(req));
    const status = body.status !== undefined ? validateEnum(body.status, ['active', 'frozen'], 'Card status') : card.status;
    const contactless = body.contactlessEnabled !== undefined ? (body.contactlessEnabled ? 1 : 0) : card.contactless_enabled;
    const online = body.onlineEnabled !== undefined ? (body.onlineEnabled ? 1 : 0) : card.online_enabled;
    const international = body.internationalEnabled !== undefined ? (body.internationalEnabled ? 1 : 0) : card.international_enabled;
    const limitCents =
      body.cardLimit !== undefined
        ? parseAmountToCents(body.cardLimit, { field: 'Card limit', minCents: 10000, maxCents: 1_500_000 })
        : card.card_limit_cents;

    db.prepare(`
      UPDATE virtual_cards
      SET status = ?, contactless_enabled = ?, online_enabled = ?, international_enabled = ?, card_limit_cents = ?, updated_at = ?
      WHERE id = ?
    `).run(status, contactless, online, international, limitCents, Date.now(), cardId);

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: status !== card.status ? (status === 'frozen' ? 'CARD_FROZEN' : 'CARD_UNFROZEN') : 'CARD_CONTROLS_UPDATED',
      targetType: 'card',
      targetId: cardId,
      outcome: 'success',
      ip,
      metadata: { status, cardLimitCents: limitCents, online: Boolean(online), international: Boolean(international) },
    });

    const updated = db.prepare('SELECT * FROM virtual_cards WHERE id = ?').get(cardId);
    return sendJson(res, 200, { card: mapCard(updated) });
  }

  const cardRevealMatch = pathname.match(/^\/api\/cards\/([^/]+)\/reveal$/);
  if (method === 'POST' && cardRevealMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;
    const cardId = cardRevealMatch[1];
    const card = db.prepare("SELECT * FROM virtual_cards WHERE id = ? AND user_id = ? AND status != 'replaced'").get(cardId, session.userId);
    if (!card) return sendError(res, 404, 'Card not found.', 'NOT_FOUND');

    const body = assertPlainObject(await readJsonBody(req));
    const password = cleanString(body.password, { field: 'Password', required: true, trim: false, max: 128 });
    const user = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(session.userId);
    if (!(await verifySecret(password, user.password_hash))) {
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'CARD_DETAILS_REVEAL_DENIED',
        targetType: 'card',
        targetId: cardId,
        outcome: 'denied',
        ip,
      });
      return sendError(res, 401, 'Password verification failed.', 'INVALID_PASSWORD', 'password');
    }

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'CARD_DETAILS_REVEALED',
      targetType: 'card',
      targetId: cardId,
      outcome: 'success',
      ip,
    });

    return sendJson(res, 200, {
      cardId,
      pan: decryptField(card.pan_enc, config.masterKey),
      cvv: decryptField(card.cvv_enc, config.masterKey),
      expMonth: String(card.exp_month).padStart(2, '0'),
      expYear: card.exp_year,
    });
  }

  const cardReplaceMatch = pathname.match(/^\/api\/cards\/([^/]+)\/replace$/);
  if (method === 'POST' && cardReplaceMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;
    const cardId = cardReplaceMatch[1];
    const oldCard = db.prepare("SELECT * FROM virtual_cards WHERE id = ? AND user_id = ? AND status != 'replaced'").get(cardId, session.userId);
    if (!oldCard) return sendError(res, 404, 'Card not found.', 'NOT_FOUND');

    const now = Date.now();
    const pan = generateVirtualCardNumber();
    const cvv = generateCvv();
    const expYear = new Date(now).getUTCFullYear() + 4;
    const expMonth = ((new Date(now).getUTCMonth() + 6) % 12) + 1;
    const newId = `crd_${crypto.randomUUID()}`;

    withImmediateTransaction(db, () => {
      db.prepare("UPDATE virtual_cards SET status = 'replaced', updated_at = ? WHERE id = ?").run(now, cardId);
      db.prepare(`
        INSERT INTO virtual_cards (
          id, user_id, account_id, label, brand, pan_enc, cvv_enc, last4,
          exp_month, exp_year, card_limit_cents, contactless_enabled, online_enabled,
          international_enabled, status, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, 'VISA', ?, ?, ?, ?, ?, ?, 1, 1, 0, 'active', ?, ?)
      `).run(
        newId,
        session.userId,
        oldCard.account_id,
        oldCard.label,
        encryptField(pan, config.masterKey),
        encryptField(cvv, config.masterKey),
        pan.slice(-4),
        expMonth,
        expYear,
        oldCard.card_limit_cents,
        now,
        now,
      );
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'CARD_REPLACED',
        targetType: 'card',
        targetId: newId,
        outcome: 'success',
        ip,
        metadata: { replacedCardId: cardId, newLast4: pan.slice(-4) },
      });
    });

    const created = db.prepare('SELECT * FROM virtual_cards WHERE id = ?').get(newId);
    return sendJson(res, 201, { card: mapCard(created) });
  }

  return false;
}
