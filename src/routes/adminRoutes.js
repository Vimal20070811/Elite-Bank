import { requireAdmin, revokeAllUserSessions } from '../auth.js';
import { maskTail } from '../crypto.js';
import { appendAuditLog, verifyAuditChain } from '../db.js';
import { getClientIp, readJsonBody, sendError, sendJson } from '../http.js';
import { verifyLedgerIntegrity } from '../ledger.js';
import { assertPlainObject, validateEnum } from '../validator.js';

export async function handleAdminRoutes(ctx) {
  const { req, res, db, url } = ctx;
  const { pathname } = url;
  const method = req.method;
  const ip = getClientIp(req);

  if (!pathname.startsWith('/api/admin/')) return false;

  const session = requireAdmin(ctx);
  if (!session) return true;

  // GET /api/admin/overview
  if (method === 'GET' && pathname === '/api/admin/overview') {
    const userStats = db.prepare(`
      SELECT
        COUNT(*) AS total_users,
        SUM(CASE WHEN status = 'frozen' THEN 1 ELSE 0 END) AS frozen_users,
        SUM(CASE WHEN totp_enabled = 1 THEN 1 ELSE 0 END) AS mfa_users
      FROM users
    `).get();
    const depositRow = db.prepare("SELECT COALESCE(SUM(balance_cents), 0) AS total_deposits FROM accounts WHERE kind != 'system'").get();
    const dayAgo = Date.now() - 24 * 60 * 60 * 1000;
    const securityAlerts = db.prepare(`
      SELECT COUNT(*) AS cnt FROM audit_logs
      WHERE outcome IN ('denied', 'failure') AND created_at >= ?
    `).get(dayAgo);

    return sendJson(res, 200, {
      metrics: {
        totalUsers: Number(userStats?.total_users ?? 0),
        frozenUsers: Number(userStats?.frozen_users ?? 0),
        mfaUsers: Number(userStats?.mfa_users ?? 0),
        totalDepositsCents: Number(depositRow?.total_deposits ?? 0),
        securityAlerts24h: Number(securityAlerts?.cnt ?? 0),
      },
      ledgerIntegrity: verifyLedgerIntegrity(db),
      auditIntegrity: verifyAuditChain(db),
    });
  }

  // GET /api/admin/users
  if (method === 'GET' && pathname === '/api/admin/users') {
    const users = db.prepare(`
      SELECT id, email, full_name, role, status, totp_enabled, failed_login_attempts, locked_until, last_login_at, created_at
      FROM users ORDER BY created_at ASC
    `).all();
    const accounts = db.prepare(`
      SELECT id, user_id, nickname, kind, account_number_last4, balance_cents, status
      FROM accounts WHERE kind != 'system' ORDER BY created_at ASC
    `).all();

    const byUser = new Map();
    for (const a of accounts) {
      if (!byUser.has(a.user_id)) byUser.set(a.user_id, []);
      byUser.get(a.user_id).push({
        id: a.id,
        nickname: a.nickname,
        kind: a.kind,
        accountNumberMasked: maskTail(a.account_number_last4, 4),
        balanceCents: Number(a.balance_cents),
        status: a.status,
      });
    }

    return sendJson(res, 200, {
      users: users.map((u) => ({
        id: u.id,
        email: u.email,
        fullName: u.full_name,
        role: u.role,
        status: u.status,
        totpEnabled: Boolean(u.totp_enabled),
        failedLoginAttempts: Number(u.failed_login_attempts),
        locked: Boolean(u.locked_until && u.locked_until > Date.now()),
        lastLoginAt: u.last_login_at,
        createdAt: u.created_at,
        accounts: byUser.get(u.id) ?? [],
      })),
    });
  }

  // PATCH /api/admin/users/:id/status
  const userStatusMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)\/status$/);
  if (method === 'PATCH' && userStatusMatch) {
    const targetId = userStatusMatch[1];
    if (targetId === session.userId) {
      return sendError(res, 400, 'Administrators cannot freeze their own active account.', 'SELF_FREEZE_DENIED');
    }
    const target = db.prepare('SELECT id, email, status FROM users WHERE id = ?').get(targetId);
    if (!target) return sendError(res, 404, 'User not found.', 'NOT_FOUND');

    const body = assertPlainObject(await readJsonBody(req));
    const status = validateEnum(body.status, ['active', 'frozen'], 'User status');

    db.prepare('UPDATE users SET status = ?, failed_login_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?').run(
      status,
      Date.now(),
      targetId,
    );
    if (status === 'frozen') {
      revokeAllUserSessions(db, targetId);
    }

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: status === 'frozen' ? 'ADMIN_FREEZE_USER' : 'ADMIN_UNFREEZE_USER',
      targetType: 'user',
      targetId,
      outcome: 'success',
      ip,
      metadata: { targetEmail: target.email },
    });

    return sendJson(res, 200, { ok: true, userId: targetId, status });
  }

  // PATCH /api/admin/accounts/:id/status
  const acctStatusMatch = pathname.match(/^\/api\/admin\/accounts\/([^/]+)\/status$/);
  if (method === 'PATCH' && acctStatusMatch) {
    const acctId = acctStatusMatch[1];
    const acct = db.prepare("SELECT id, nickname, status FROM accounts WHERE id = ? AND kind != 'system'").get(acctId);
    if (!acct) return sendError(res, 404, 'Account not found.', 'NOT_FOUND');

    const body = assertPlainObject(await readJsonBody(req));
    const status = validateEnum(body.status, ['active', 'frozen'], 'Account status');

    db.prepare('UPDATE accounts SET status = ?, updated_at = ? WHERE id = ?').run(status, Date.now(), acctId);
    appendAuditLog(db, {
      actorUserId: session.userId,
      action: status === 'frozen' ? 'ADMIN_FREEZE_ACCOUNT' : 'ADMIN_UNFREEZE_ACCOUNT',
      targetType: 'account',
      targetId: acctId,
      outcome: 'success',
      ip,
      metadata: { nickname: acct.nickname },
    });

    return sendJson(res, 200, { ok: true, accountId: acctId, status });
  }

  // GET /api/admin/audit
  if (method === 'GET' && pathname === '/api/admin/audit') {
    const rows = db.prepare(`
      SELECT a.seq, a.created_at, a.actor_user_id, u.email AS actor_email, a.action, a.target_type, a.target_id, a.outcome, a.ip, a.metadata_json, a.prev_hash, a.entry_hash
      FROM audit_logs a
      LEFT JOIN users u ON u.id = a.actor_user_id
      ORDER BY a.seq DESC
      LIMIT 100
    `).all();

    return sendJson(res, 200, {
      integrity: verifyAuditChain(db),
      events: rows.map((r) => ({
        seq: r.seq,
        createdAt: r.created_at,
        actorEmail: r.actor_email || 'system',
        action: r.action,
        targetType: r.target_type,
        targetId: r.target_id,
        outcome: r.outcome,
        ip: r.ip,
        metadata: JSON.parse(r.metadata_json || '{}'),
        prevHashPreview: r.prev_hash.slice(0, 10),
        entryHashPreview: r.entry_hash.slice(0, 10),
      })),
    });
  }

  return false;
}
