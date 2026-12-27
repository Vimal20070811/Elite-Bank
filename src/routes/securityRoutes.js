import { requireAuth, revokeSessionById } from '../auth.js';
import { sendError, sendJson } from '../http.js';

export async function handleSecurityRoutes(ctx) {
  const { req, res, db, url } = ctx;
  const { pathname } = url;
  const method = req.method;

  // GET /api/security/sessions
  if (method === 'GET' && pathname === '/api/security/sessions') {
    const session = requireAuth(ctx);
    if (!session) return true;
    const now = Date.now();
    const rows = db.prepare(`
      SELECT id, ip, user_agent, created_at, last_active_at, expires_at
      FROM sessions
      WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
      ORDER BY last_active_at DESC
    `).all(session.userId, now);

    return sendJson(res, 200, {
      sessions: rows.map((r) => ({
        id: r.id,
        ip: r.ip,
        userAgent: r.user_agent || 'Unknown device',
        createdAt: r.created_at,
        lastActiveAt: r.last_active_at,
        expiresAt: r.expires_at,
        current: r.id === session.sessionId,
      })),
    });
  }

  // DELETE /api/security/sessions/:id
  const sesDelMatch = pathname.match(/^\/api\/security\/sessions\/([^/]+)$/);
  if (method === 'DELETE' && sesDelMatch) {
    const session = requireAuth(ctx);
    if (!session) return true;
    const targetId = sesDelMatch[1];
    const row = db.prepare('SELECT id FROM sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL').get(targetId, session.userId);
    if (!row) return sendError(res, 404, 'Session not found.', 'NOT_FOUND');
    revokeSessionById(db, targetId);
    return sendJson(res, 200, { ok: true, revokedCurrent: targetId === session.sessionId });
  }

  // GET /api/security/audit
  if (method === 'GET' && pathname === '/api/security/audit') {
    const session = requireAuth(ctx);
    if (!session) return true;
    const rows = db.prepare(`
      SELECT seq, action, target_type, outcome, ip, metadata_json, created_at, entry_hash
      FROM audit_logs
      WHERE actor_user_id = ?
      ORDER BY seq DESC
      LIMIT 40
    `).all(session.userId);

    return sendJson(res, 200, {
      events: rows.map((r) => ({
        seq: r.seq,
        action: r.action,
        targetType: r.target_type,
        outcome: r.outcome,
        ip: r.ip,
        metadata: JSON.parse(r.metadata_json || '{}'),
        createdAt: r.created_at,
        hashPreview: r.entry_hash.slice(0, 12),
      })),
    });
  }

  return false;
}
