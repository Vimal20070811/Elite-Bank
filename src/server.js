import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { createConfig } from './config.js';
import { openDatabase } from './db.js';
import { applySecurityHeaders, getClientIp, sendError, sendJson, serveStaticAsset } from './http.js';
import { LedgerError } from './ledger.js';
import { RateLimiter } from './rateLimiter.js';
import { handleAdminRoutes } from './routes/adminRoutes.js';
import { handleAuthRoutes } from './routes/authRoutes.js';
import { handleBankingRoutes } from './routes/bankingRoutes.js';
import { handleSecurityRoutes } from './routes/securityRoutes.js';
import { DEMO_ACCOUNTS, ensureSeeded } from './seed.js';
import { ValidationError } from './validator.js';

export async function createApp(overrides = {}) {
  const config = createConfig(overrides);
  const db = openDatabase(config.dbPath);
  const limiter = new RateLimiter();

  await ensureSeeded(db, config);

  const server = http.createServer(async (req, res) => {
    let url;
    try {
      url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    } catch {
      res.statusCode = 400;
      res.end('Bad Request');
      return;
    }

    const isApi = url.pathname.startsWith('/api/');
    applySecurityHeaders(res, config, { isApi });

    try {
      if (isApi) {
        // Global API rate limit per IP
        const rl = limiter.check(`api:${getClientIp(req)}`, { max: config.isTest ? 1000 : 180, windowMs: 60_000 });
        if (!rl.allowed) {
          res.setHeader('Retry-After', String(rl.retryAfterSec));
          return sendError(res, 429, 'Too many requests. Please slow down.', 'RATE_LIMITED');
        }

        if (req.method === 'GET' && url.pathname === '/api/health') {
          return sendJson(res, 200, { status: 'ok', service: config.bankName, timestamp: Date.now() });
        }

        const ctx = { req, res, db, config, url, limiter };

        if (await handleAuthRoutes(ctx)) return;
        if (await handleBankingRoutes(ctx)) return;
        if (await handleSecurityRoutes(ctx)) return;
        if (await handleAdminRoutes(ctx)) return;

        return sendError(res, 404, 'API endpoint not found.', 'NOT_FOUND');
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.statusCode = 405;
        res.end('Method Not Allowed');
        return;
      }

      const served = serveStaticAsset(res, config.publicDir, url.pathname);
      if (!served) {
        // SPA fallback for client routes
        serveStaticAsset(res, config.publicDir, '/index.html');
      }
    } catch (err) {
      if (err instanceof ValidationError) {
        return sendError(res, err.status ?? 400, err.message, err.code ?? 'VALIDATION_ERROR', err.field);
      }
      if (err instanceof LedgerError) {
        return sendError(res, err.status ?? 400, err.message, err.code ?? 'LEDGER_ERROR');
      }
      console.error('[Meridian Error]', err);
      return sendError(res, 500, 'An unexpected server error occurred.', 'INTERNAL_ERROR');
    }
  });

  // Defensive timeouts against Slowloris
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  server.keepAliveTimeout = 5_000;

  return {
    server,
    db,
    config,
    close: () =>
      new Promise((resolve) => {
        server.close(() => {
          db.close();
          resolve();
        });
      }),
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const app = await createApp();
  app.server.listen(app.config.port, app.config.host, () => {
    console.log(`\n  ◆ ${app.config.bankName} is live at http://${app.config.host}:${app.config.port}`);
    console.log(`  Database: ${app.config.dbPath}`);
    console.log(`  Seeded Test Accounts:`);
    for (const acc of DEMO_ACCOUNTS) {
      console.log(`    • [${acc.role.padEnd(8)}] ${acc.email}  (password: ${acc.password})`);
    }
    console.log('');
  });

  const shutdown = async () => {
    console.log('\n  Shutting down Meridian Bank gracefully...');
    await app.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
