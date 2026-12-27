import crypto from 'node:crypto';
import {
  SESSION_COOKIE_NAME,
  createSession,
  loadActiveSession,
  requireAuth,
  revokeAllUserSessions,
  revokeSessionById,
} from '../auth.js';
import {
  decryptField,
  encryptField,
  generateAccountNumber,
  generateCvv,
  generateRecoveryCodes,
  generateTotpSecret,
  generateVirtualCardNumber,
  hashSecret,
  performDummyPasswordCheck,
  sha256Hex,
  verifySecret,
  verifyTotpCode,
} from '../crypto.js';
import { appendAuditLog, withImmediateTransaction } from '../db.js';
import { clearCookie, getClientIp, readJsonBody, sendError, sendJson, verifySameOrigin } from '../http.js';
import { assertPlainObject, cleanString, validateEmail, validatePassword } from '../validator.js';

async function consumeRecoveryCode(db, userId, candidate) {
  const normalized = String(candidate ?? '').trim().toUpperCase();
  if (!/^[A-F0-9]{5}-[A-F0-9]{5}$/.test(normalized)) return false;

  const codes = db.prepare('SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL').all(userId);
  for (const row of codes) {
    const ok = await verifySecret(normalized, row.code_hash);
    if (ok) {
      db.prepare('UPDATE recovery_codes SET used_at = ? WHERE id = ?').run(Date.now(), row.id);
      return true;
    }
  }
  return false;
}

export async function handleAuthRoutes(ctx) {
  const { req, res, db, config, url, limiter } = ctx;
  const { pathname } = url;
  const method = req.method;
  const ip = getClientIp(req);

  // GET /api/auth/me
  if (method === 'GET' && pathname === '/api/auth/me') {
    const session = loadActiveSession(db, config, req);
    if (!session) {
      return sendJson(res, 200, { authenticated: false, user: null });
    }
    return sendJson(res, 200, {
      authenticated: true,
      mfaRequired: !session.mfaVerified,
      csrfToken: session.csrfToken,
      user: session.user,
    });
  }

  // POST /api/auth/register
  if (method === 'POST' && pathname === '/api/auth/register') {
    if (!verifySameOrigin(req)) {
      return sendError(res, 403, 'Cross-origin registration denied.', 'CSRF_INVALID_ORIGIN');
    }
    const rl = limiter.check(`reg:${ip}`, { max: 10, windowMs: 60 * 60 * 1000 });
    if (!rl.allowed) {
      res.setHeader('Retry-After', String(rl.retryAfterSec));
      return sendError(res, 429, 'Too many registration attempts. Please try again later.', 'RATE_LIMITED');
    }

    const body = assertPlainObject(await readJsonBody(req));
    const fullName = cleanString(body.fullName, { field: 'Full name', min: 2, max: 100, required: true });
    const email = validateEmail(body.email);
    const password = validatePassword(body.password);

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return sendError(res, 409, 'An account with this email already exists.', 'EMAIL_EXISTS', 'email');
    }

    const passwordHash = await hashSecret(password);
    const now = Date.now();
    const userId = `usr_${crypto.randomUUID()}`;
    const acctId = `acct_${crypto.randomUUID()}`;

    let accountNumber;
    let accountHash;
    do {
      accountNumber = generateAccountNumber();
      accountHash = sha256Hex(`acct:${accountNumber}`);
    } while (db.prepare('SELECT 1 FROM accounts WHERE account_number_hash = ?').get(accountHash));

    const pan = generateVirtualCardNumber();
    const cvv = generateCvv();
    const expYear = new Date(now).getUTCFullYear() + 4;
    const expMonth = ((new Date(now).getUTCMonth() + 6) % 12) + 1;

    withImmediateTransaction(db, () => {
      db.prepare(`
        INSERT INTO users (id, email, full_name, role, status, password_hash, phone_masked, totp_enabled, created_at, updated_at)
        VALUES (?, ?, ?, 'customer', 'active', ?, '', 0, ?, ?)
      `).run(userId, email, fullName, passwordHash, now, now);

      db.prepare(`
        INSERT INTO accounts (
          id, user_id, system_code, nickname, kind, currency, routing_number,
          account_number_enc, account_number_last4, account_number_hash,
          apy_bps, daily_limit_cents, balance_cents, status, created_at, updated_at
        )
        VALUES (?, ?, NULL, 'Everyday Checking', 'checking', 'USD', ?, ?, ?, ?, 45, ?, 0, 'active', ?, ?)
      `).run(
        acctId,
        userId,
        config.routingNumber,
        encryptField(accountNumber, config.masterKey),
        accountNumber.slice(-4),
        accountHash,
        config.dailyTransferLimitCents,
        now,
        now,
      );

      db.prepare(`
        INSERT INTO virtual_cards (
          id, user_id, account_id, label, brand, pan_enc, cvv_enc, last4,
          exp_month, exp_year, card_limit_cents, contactless_enabled, online_enabled,
          international_enabled, status, created_at, updated_at
        )
        VALUES (?, ?, ?, 'Everyday Debit', 'VISA', ?, ?, ?, ?, ?, 250000, 1, 1, 0, 'active', ?, ?)
      `).run(
        `crd_${crypto.randomUUID()}`,
        userId,
        acctId,
        encryptField(pan, config.masterKey),
        encryptField(cvv, config.masterKey),
        pan.slice(-4),
        expMonth,
        expYear,
        now,
        now,
      );

      appendAuditLog(db, {
        actorUserId: userId,
        action: 'USER_REGISTERED',
        targetType: 'user',
        targetId: userId,
        outcome: 'success',
        ip,
        metadata: { email },
      });
    });

    const { csrfToken } = createSession(db, config, res, req, { userId, mfaVerified: true });
    return sendJson(res, 201, {
      authenticated: true,
      mfaRequired: false,
      csrfToken,
      user: {
        id: userId,
        email,
        fullName,
        role: 'customer',
        status: 'active',
        phoneMasked: '',
        totpEnabled: false,
      },
    });
  }

  // POST /api/auth/login
  if (method === 'POST' && pathname === '/api/auth/login') {
    if (!verifySameOrigin(req)) {
      return sendError(res, 403, 'Cross-origin sign-in denied.', 'CSRF_INVALID_ORIGIN');
    }
    const ipLimit = limiter.check(`login-ip:${ip}`, { max: 30, windowMs: 15 * 60 * 1000 });
    if (!ipLimit.allowed) {
      res.setHeader('Retry-After', String(ipLimit.retryAfterSec));
      return sendError(res, 429, 'Too many sign-in attempts. Please wait and try again.', 'RATE_LIMITED');
    }

    const body = assertPlainObject(await readJsonBody(req));
    const email = validateEmail(body.email);
    const password = cleanString(body.password, { field: 'Password', required: true, trim: false, max: 128 });

    const user = db.prepare(`
      SELECT id, email, full_name, role, status, password_hash, phone_masked, totp_enabled, failed_login_attempts, locked_until, last_login_at
      FROM users WHERE email = ?
    `).get(email);

    const now = Date.now();
    if (!user) {
      await performDummyPasswordCheck(password);
      appendAuditLog(db, {
        actorUserId: null,
        action: 'LOGIN_FAILED',
        targetType: 'email',
        targetId: email,
        outcome: 'failure',
        ip,
        metadata: { reason: 'unknown_account' },
      });
      return sendError(res, 401, 'Invalid email or password.', 'INVALID_CREDENTIALS');
    }

    if (user.locked_until && now < user.locked_until) {
      const waitMin = Math.max(1, Math.ceil((user.locked_until - now) / 60_000));
      appendAuditLog(db, {
        actorUserId: user.id,
        action: 'LOGIN_BLOCKED_LOCKOUT',
        targetType: 'user',
        targetId: user.id,
        outcome: 'denied',
        ip,
        metadata: { waitMin },
      });
      return sendError(
        res,
        423,
        `Account temporarily locked due to repeated failed attempts. Try again in ${waitMin} minute(s).`,
        'ACCOUNT_LOCKED',
      );
    }

    const ok = await verifySecret(password, user.password_hash);
    if (!ok) {
      const attempts = Number(user.failed_login_attempts) + 1;
      const shouldLock = attempts >= config.maxFailedLogins;
      const lockedUntil = shouldLock ? now + config.lockoutMs : null;

      db.prepare('UPDATE users SET failed_login_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?').run(
        attempts,
        lockedUntil,
        now,
        user.id,
      );

      appendAuditLog(db, {
        actorUserId: user.id,
        action: shouldLock ? 'ACCOUNT_LOCKED' : 'LOGIN_FAILED',
        targetType: 'user',
        targetId: user.id,
        outcome: 'failure',
        ip,
        metadata: { attempts, locked: shouldLock },
      });

      if (shouldLock) {
        return sendError(
          res,
          423,
          `Account temporarily locked after ${config.maxFailedLogins} failed attempts. Try again in ${Math.round(config.lockoutMs / 60_000)} minutes.`,
          'ACCOUNT_LOCKED',
        );
      }
      return sendError(res, 401, 'Invalid email or password.', 'INVALID_CREDENTIALS');
    }

    if (user.status !== 'active') {
      appendAuditLog(db, {
        actorUserId: user.id,
        action: 'LOGIN_BLOCKED_FROZEN',
        targetType: 'user',
        targetId: user.id,
        outcome: 'denied',
        ip,
      });
      return sendError(res, 403, 'This account is frozen. Please contact Meridian Compliance.', 'ACCOUNT_FROZEN');
    }

    // Rotate any existing session cookie on login (session fixation protection)
    const existingSession = loadActiveSession(db, config, req);
    if (existingSession) revokeSessionById(db, existingSession.sessionId);

    db.prepare('UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?').run(
      now,
      now,
      user.id,
    );

    const mfaRequired = Boolean(user.totp_enabled);
    const { csrfToken } = createSession(db, config, res, req, { userId: user.id, mfaVerified: !mfaRequired });

    appendAuditLog(db, {
      actorUserId: user.id,
      action: mfaRequired ? 'LOGIN_MFA_CHALLENGE' : 'LOGIN_SUCCESS',
      targetType: 'user',
      targetId: user.id,
      outcome: 'success',
      ip,
    });

    return sendJson(res, 200, {
      authenticated: true,
      mfaRequired,
      csrfToken,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.full_name,
        role: user.role,
        status: user.status,
        phoneMasked: user.phone_masked,
        totpEnabled: Boolean(user.totp_enabled),
        lastLoginAt: now,
      },
    });
  }

  // POST /api/auth/mfa/verify
  if (method === 'POST' && pathname === '/api/auth/mfa/verify') {
    const session = requireAuth(ctx, { allowPendingMfa: true, requireCsrf: true });
    if (!session) return true;

    const rl = limiter.check(`mfa:${session.userId}`, { max: 10, windowMs: 10 * 60 * 1000 });
    if (!rl.allowed) {
      return sendError(res, 429, 'Too many verification attempts. Try again later.', 'RATE_LIMITED');
    }

    const body = assertPlainObject(await readJsonBody(req));
    const code = cleanString(body.code, { field: 'Verification code', required: true, max: 20 });

    const row = db.prepare('SELECT totp_secret_enc FROM users WHERE id = ?').get(session.userId);
    if (!row?.totp_secret_enc) {
      return sendError(res, 400, 'Two-factor authentication is not enabled.', 'MFA_NOT_ENABLED');
    }

    const secret = decryptField(row.totp_secret_enc, config.masterKey);
    let verified = verifyTotpCode(secret, code);
    let usedRecovery = false;
    if (!verified) {
      verified = await consumeRecoveryCode(db, session.userId, code);
      usedRecovery = verified;
    }

    if (!verified) {
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'MFA_VERIFY_FAILED',
        targetType: 'user',
        targetId: session.userId,
        outcome: 'failure',
        ip,
      });
      return sendError(res, 401, 'Invalid 6-digit authenticator code or recovery code.', 'INVALID_MFA_CODE');
    }

    // Rotate session upon MFA elevation
    revokeSessionById(db, session.sessionId);
    const { csrfToken } = createSession(db, config, res, req, { userId: session.userId, mfaVerified: true });

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'MFA_VERIFY_SUCCESS',
      targetType: 'user',
      targetId: session.userId,
      outcome: 'success',
      ip,
      metadata: { usedRecovery },
    });

    return sendJson(res, 200, {
      authenticated: true,
      mfaRequired: false,
      csrfToken,
      user: session.user,
      usedRecovery,
    });
  }

  // POST /api/auth/logout
  if (method === 'POST' && pathname === '/api/auth/logout') {
    const session = requireAuth(ctx, { allowPendingMfa: true, requireCsrf: true });
    if (!session) return true;
    revokeSessionById(db, session.sessionId);
    clearCookie(res, SESSION_COOKIE_NAME, config.cookieSecure);
    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'LOGOUT',
      targetType: 'user',
      targetId: session.userId,
      outcome: 'success',
      ip,
    });
    return sendJson(res, 200, { ok: true });
  }

  // POST /api/auth/logout-all
  if (method === 'POST' && pathname === '/api/auth/logout-all') {
    const session = requireAuth(ctx);
    if (!session) return true;
    revokeAllUserSessions(db, session.userId);
    clearCookie(res, SESSION_COOKIE_NAME, config.cookieSecure);
    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'LOGOUT_ALL_SESSIONS',
      targetType: 'user',
      targetId: session.userId,
      outcome: 'success',
      ip,
    });
    return sendJson(res, 200, { ok: true });
  }

  // POST /api/auth/password
  if (method === 'POST' && pathname === '/api/auth/password') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const body = assertPlainObject(await readJsonBody(req));
    const currentPassword = cleanString(body.currentPassword, { field: 'Current password', required: true, trim: false, max: 128 });
    const newPassword = validatePassword(body.newPassword, { field: 'New password' });

    const row = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(session.userId);
    const valid = await verifySecret(currentPassword, row.password_hash);
    if (!valid) {
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'PASSWORD_CHANGE_FAILED',
        outcome: 'failure',
        ip,
      });
      return sendError(res, 401, 'Current password is incorrect.', 'INVALID_PASSWORD', 'currentPassword');
    }

    const newHash = await hashSecret(newPassword);
    db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(newHash, Date.now(), session.userId);

    // Revoke all other sessions and rotate current
    revokeAllUserSessions(db, session.userId);
    const { csrfToken } = createSession(db, config, res, req, { userId: session.userId, mfaVerified: true });

    appendAuditLog(db, {
      actorUserId: session.userId,
      action: 'PASSWORD_CHANGED',
      targetType: 'user',
      targetId: session.userId,
      outcome: 'success',
      ip,
    });

    return sendJson(res, 200, { ok: true, csrfToken });
  }

  // POST /api/auth/mfa/setup
  if (method === 'POST' && pathname === '/api/auth/mfa/setup') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const secret = generateTotpSecret();
    db.prepare('UPDATE users SET totp_pending_enc = ?, updated_at = ? WHERE id = ?').run(
      encryptField(secret, config.masterKey),
      Date.now(),
      session.userId,
    );

    const issuer = encodeURIComponent(config.bankName);
    const label = encodeURIComponent(`${config.bankName}:${session.user.email}`);
    const otpauthUri = `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;

    return sendJson(res, 200, { secret, otpauthUri });
  }

  // POST /api/auth/mfa/enable
  if (method === 'POST' && pathname === '/api/auth/mfa/enable') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const body = assertPlainObject(await readJsonBody(req));
    const code = cleanString(body.code, { field: 'Authenticator code', required: true, max: 12 });

    const row = db.prepare('SELECT totp_pending_enc FROM users WHERE id = ?').get(session.userId);
    if (!row?.totp_pending_enc) {
      return sendError(res, 400, 'Start two-factor setup before verifying.', 'MFA_SETUP_REQUIRED');
    }

    const secret = decryptField(row.totp_pending_enc, config.masterKey);
    if (!verifyTotpCode(secret, code)) {
      return sendError(res, 400, 'Code did not match. Verify your authenticator clock and retry.', 'INVALID_MFA_CODE', 'code');
    }

    const recoveryCodes = generateRecoveryCodes(6);
    const hashedCodes = await Promise.all(recoveryCodes.map((c) => hashSecret(c)));
    const now = Date.now();

    withImmediateTransaction(db, () => {
      db.prepare('UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, totp_pending_enc = NULL, updated_at = ? WHERE id = ?').run(
        encryptField(secret, config.masterKey),
        now,
        session.userId,
      );
      db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(session.userId);
      const ins = db.prepare('INSERT INTO recovery_codes (id, user_id, code_hash, created_at) VALUES (?, ?, ?, ?)');
      for (const h of hashedCodes) {
        ins.run(`rc_${crypto.randomUUID()}`, session.userId, h, now);
      }
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'MFA_ENABLED',
        targetType: 'user',
        targetId: session.userId,
        outcome: 'success',
        ip,
      });
    });

    return sendJson(res, 200, { enabled: true, recoveryCodes });
  }

  // POST /api/auth/mfa/disable
  if (method === 'POST' && pathname === '/api/auth/mfa/disable') {
    const session = requireAuth(ctx);
    if (!session) return true;

    const body = assertPlainObject(await readJsonBody(req));
    const password = cleanString(body.password, { field: 'Password', required: true, trim: false, max: 128 });
    const code = cleanString(body.code, { field: 'Verification code', required: true, max: 20 });

    const row = db.prepare('SELECT password_hash, totp_enabled, totp_secret_enc FROM users WHERE id = ?').get(session.userId);
    if (!row?.totp_enabled || !row.totp_secret_enc) {
      return sendError(res, 400, 'Two-factor authentication is not currently enabled.');
    }

    const passOk = await verifySecret(password, row.password_hash);
    if (!passOk) {
      return sendError(res, 401, 'Password is incorrect.', 'INVALID_PASSWORD', 'password');
    }

    const secret = decryptField(row.totp_secret_enc, config.masterKey);
    const codeOk = verifyTotpCode(secret, code) || (await consumeRecoveryCode(db, session.userId, code));
    if (!codeOk) {
      return sendError(res, 401, 'Invalid authenticator or recovery code.', 'INVALID_MFA_CODE', 'code');
    }

    withImmediateTransaction(db, () => {
      db.prepare('UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_pending_enc = NULL, updated_at = ? WHERE id = ?').run(
        Date.now(),
        session.userId,
      );
      db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(session.userId);
      appendAuditLog(db, {
        actorUserId: session.userId,
        action: 'MFA_DISABLED',
        targetType: 'user',
        targetId: session.userId,
        outcome: 'success',
        ip,
      });
    });

    return sendJson(res, 200, { enabled: false });
  }

  return false;
}
