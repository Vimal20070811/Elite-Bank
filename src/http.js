import fs from 'node:fs';
import path from 'node:path';
import { ValidationError } from './validator.js';

const MAX_BODY_BYTES = 64 * 1024; // 64 KB cap

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

export function applySecurityHeaders(res, config, { isApi = false } = {}) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'",
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (config.cookieSecure) {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
  }
}

export function getClientIp(req) {
  return String(req.socket?.remoteAddress ?? '127.0.0.1');
}

export function parseCookies(req) {
  const header = req.headers.cookie;
  const out = Object.create(null);
  if (!header) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

export function setCookieHeader(res, name, value, { httpOnly = true, sameSite = 'Strict', secure = false, maxAgeSec = 43200, path: cookiePath = '/' } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${cookiePath}`, `SameSite=${sameSite}`];
  if (httpOnly) parts.push('HttpOnly');
  if (secure) parts.push('Secure');
  if (typeof maxAgeSec === 'number') parts.push(`Max-Age=${maxAgeSec}`);
  const prev = res.getHeader('Set-Cookie');
  const serialized = parts.join('; ');
  if (!prev) {
    res.setHeader('Set-Cookie', serialized);
  } else if (Array.isArray(prev)) {
    res.setHeader('Set-Cookie', [...prev, serialized]);
  } else {
    res.setHeader('Set-Cookie', [prev, serialized]);
  }
}

export function clearCookie(res, name, secure = false) {
  setCookieHeader(res, name, '', { httpOnly: true, sameSite: 'Strict', secure, maxAgeSec: 0, path: '/' });
}

export function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(body));
  res.end(body);
  return true;
}

export function sendError(res, status, message, code = 'ERROR', field = null) {
  const body = { error: { message, code } };
  if (field) body.error.field = field;
  return sendJson(res, status, body);
}

export async function readJsonBody(req) {
  const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
  if (contentType && !contentType.includes('application/json')) {
    throw new ValidationError('Content-Type must be application/json.', null, 'UNSUPPORTED_MEDIA_TYPE');
  }

  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];

    req.on('data', (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        req.destroy();
        const err = new ValidationError('Request body exceeds 64 KB limit.', null, 'PAYLOAD_TOO_LARGE');
        err.status = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        // Guard against prototype pollution keys during JSON parsing
        const parsed = JSON.parse(raw, (key, value) => {
          if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
            return undefined;
          }
          return value;
        });
        resolve(parsed);
      } catch {
        reject(new ValidationError('Malformed JSON payload.', null, 'INVALID_JSON'));
      }
    });

    req.on('error', () => {
      reject(new ValidationError('Failed to read request body.'));
    });
  });
}

export function verifySameOrigin(req) {
  const fetchSite = req.headers['sec-fetch-site'];
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
    return false;
  }
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (!origin) return true; // Non-browser clients / same-origin fetch without Origin
  try {
    const parsed = new URL(origin);
    return parsed.host === host;
  } catch {
    return false;
  }
}

export function serveStaticAsset(res, publicDir, pathname) {
  const requested = pathname === '/' ? '/index.html' : pathname;
  let decoded;
  try {
    decoded = decodeURIComponent(requested);
  } catch {
    res.statusCode = 400;
    res.end('Bad Request');
    return true;
  }
  if (decoded.includes('\0')) {
    res.statusCode = 400;
    res.end('Bad Request');
    return true;
  }

  const normalized = path.normalize(path.join(publicDir, decoded));
  if (!normalized.startsWith(publicDir + path.sep) && normalized !== path.join(publicDir, 'index.html')) {
    res.statusCode = 403;
    res.end('Forbidden');
    return true;
  }

  if (!fs.existsSync(normalized) || !fs.statSync(normalized).isFile()) {
    return false;
  }

  const ext = path.extname(normalized).toLowerCase();
  const mime = MIME_TYPES[ext] ?? 'application/octet-stream';
  res.statusCode = 200;
  res.setHeader('Content-Type', mime);
  res.setHeader('Cache-Control', ext === '.html' ? 'no-cache' : 'public, max-age=300');
  fs.createReadStream(normalized).pipe(res);
  return true;
}
