import crypto from 'node:crypto';
import { randomToken, safeEqualStrings, sha256Hex } from './crypto.js';
import { appendAuditLog } from './db.js';
import { clearCookie, getClientIp, parseCookies, sendError, setCookieHeader, verifySameOrigin } from './http.js';

export const SESSION_COOKIE_NAME = 'meridian_sid';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function createSession(db, config, res, req, { userId, mfaVerified = true }) {
  const rawToken = randomToken(32);
  const tokenHash = sha256Hex(rawToken);
  const csrfToken = randomToken(24);
  const now = Date.now();
  const expiresAt = now + config.sessionMaxMs;
  const sessionId = `ses_${crypto.randomUUID()}`;
  const ip = getClientIp(req);
  const userAgent = String(req.headers['user-agent'] ?? '').slice(0, 200);

  db.prepare(`
    INSERT INTO sessions (id, user_id, token_hash, csrf_token, mfa_verified, ip, user_agent, created_at, last_active_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(sessionId, userId, tokenHash, csrfToken, mfaVerified ? 1 : 0, ip, userAgent, now, now, expiresAt);

  setCookieHeader(res, SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    sameSite: 'Strict',
    secure: config.cookieSecure,
    maxAgeSec: Math.floor(config.sessionMaxMs / 1000),
  });

  return { sessionId, csrfToken, expiresAt };
}

export function revokeSessionById(db, sessionId) {
  db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL').run(Date.now(), sessionId);
}

export function revokeAllUserSessions(db, userId, exceptSessionId = null) {
  if (exceptSessionId) {
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL').run(
      Date.now(),
      userId,
      exceptSessionId,
    );
  } else {
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL').run(Date.now(), userId);
  }
}

export function loadActiveSession(db, config, req) {
  const cookies = parseCookies(req);
  const rawToken = cookies[SESSION_COOKIE_NAME];
  if (!rawToken || rawToken.length < 20) return null;

  const tokenHash = sha256Hex(rawToken);
  const now = Date.now();

  const row = db.prepare(`
    SELECT
      s.id AS session_id,
      s.user_id,
      s.csrf_token,
      s.mfa_verified,
      s.created_at AS session_created_at,
      s.last_active_at,
      s.expires_at,
      s.revoked_at,
      u.email,
      u.full_name,
      u.role,
      u.status AS user_status,
      u.phone_masked,
      u.totp_enabled,
      u.last_login_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(tokenHash);

  if (!row) return null;
  if (row.revoked_at) return null;
  if (now > row.expires_at) return null;
  if (now - row.last_active_at > config.sessionIdleMs) {
    revokeSessionById(db, row.session_id);
    return null;
  }
  if (row.user_status !== 'active') {
    return null;
  }

  db.prepare('UPDATE sessions SET last_active_at = ? WHERE id = ?').run(now, row.session_id);

  return {
    sessionId: row.session_id,
    userId: row.user_id,
    csrfToken: row.csrf_token,
    mfaVerified: Boolean(row.mfa_verified),
    user: {
      id: row.user_id,
      email: row.email,
      fullName: row.full_name,
      role: row.role,
      status: row.user_status,
      phoneMasked: row.phone_masked,
      totpEnabled: Boolean(row.totp_enabled),
      lastLoginAt: row.last_login_at,
    },
  };
}

export function requireAuth(ctx, { allowPendingMfa = false, requireCsrf = true } = {}) {
  const { req, res, db, config } = ctx;
  const session = loadActiveSession(db, config, req);
  if (!session) {
    clearCookie(res, SESSION_COOKIE_NAME, config.cookieSecure);
    sendError(res, 401, 'Authentication required. Please sign in.', 'UNAUTHORIZED');
    return null;
  }

  if (!allowPendingMfa && !session.mfaVerified) {
    sendError(res, 403, 'Multi-factor authentication verification required.', 'MFA_REQUIRED');
    return null;
  }

  if (requireCsrf && !SAFE_METHODS.has(req.method)) {
    if (!verifySameOrigin(req)) {
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'CSRF_ORIGIN_BLOCKED',
        outcome: 'denied',
        ip: getClientIp(req),
        metadata: { path: ctx.url.pathname, origin: req.headers.origin ?? null },
      });
      sendError(res, 403, 'Cross-origin request denied.', 'CSRF_INVALID_ORIGIN');
      return null;
    }

    const headerToken = String(req.headers['x-csrf-token'] ?? '');
    if (!safeEqualStrings(headerToken, session.csrfToken)) {
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'CSRF_TOKEN_INVALID',
        outcome: 'denied',
        ip: getClientIp(req),
        metadata: { path: ctx.url.pathname },
      });
      sendError(res, 403, 'Invalid or missing CSRF security token.', 'CSRF_INVALID');
      return null;
    }
  }

  return session;
}

export function requireAdmin(ctx) {
  const session = requireAuth(ctx);
  if (!session) return null;
  if (session.user.role !== 'admin') {
    appendAuditLog(ctx.db, {
      actorUserId: session.userId,
      action: 'ADMIN_ACCESS_DENIED',
      targetType: 'route',
      targetId: ctx.url.pathname,
      outcome: 'denied',
      ip: getClientIp(ctx.req),
    });
    sendError(ctx.res, 403, 'Administrator privileges required.', 'FORBIDDEN');
    return null;
  }
  return session;
}
