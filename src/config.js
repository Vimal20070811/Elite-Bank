import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const ROOT_DIR = path.resolve(__dirname, '..');

function loadDotEnv(filePath) {
  if (!fs.existsSync(filePath)) return;
  const content = fs.readFileSync(filePath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIndex = line.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = line.slice(0, eqIndex).trim();
    const val = line.slice(eqIndex + 1).trim().replace(/^['"]|['"]$/g, '');
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

loadDotEnv(path.join(ROOT_DIR, '.env'));

function resolveMasterKey(dataDir, providedHex) {
  if (providedHex) {
    const buf = Buffer.from(providedHex.trim(), 'hex');
    if (buf.length !== 32) {
      throw new Error('MASTER_KEY must be a 64-character hex string (32 bytes).');
    }
    return buf;
  }

  fs.mkdirSync(dataDir, { recursive: true });
  const keyFile = path.join(dataDir, 'master.key');
  if (fs.existsSync(keyFile)) {
    const hex = fs.readFileSync(keyFile, 'utf8').trim();
    const buf = Buffer.from(hex, 'hex');
    if (buf.length === 32) return buf;
  }

  const generated = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, generated.toString('hex'), { mode: 0o600 });
  return generated;
}

export function createConfig(overrides = {}) {
  const port = Number(overrides.port ?? process.env.PORT ?? 3000);
  const host = String(overrides.host ?? process.env.HOST ?? '127.0.0.1');
  const dbPath = path.resolve(
    ROOT_DIR,
    String(overrides.dbPath ?? process.env.DB_PATH ?? './data/meridian.sqlite'),
  );
  const isMemoryDb = overrides.dbPath === ':memory:';
  const dataDir = isMemoryDb ? path.join(ROOT_DIR, 'data') : path.dirname(dbPath);
  const masterKey = overrides.masterKey
    ? Buffer.isBuffer(overrides.masterKey)
      ? overrides.masterKey
      : Buffer.from(overrides.masterKey, 'hex')
    : isMemoryDb
      ? crypto.randomBytes(32)
      : resolveMasterKey(dataDir, process.env.MASTER_KEY);

  return Object.freeze({
    port,
    host,
    dbPath: isMemoryDb ? ':memory:' : dbPath,
    dataDir,
    masterKey,
    cookieSecure: String(overrides.cookieSecure ?? process.env.COOKIE_SECURE ?? 'false') === 'true',
    sessionIdleMs: Number(overrides.sessionIdleMinutes ?? process.env.SESSION_IDLE_MINUTES ?? 30) * 60 * 1000,
    sessionMaxMs: Number(overrides.sessionMaxHours ?? process.env.SESSION_MAX_HOURS ?? 12) * 60 * 60 * 1000,
    maxFailedLogins: Number(overrides.maxFailedLogins ?? process.env.MAX_FAILED_LOGINS ?? 5),
    lockoutMs: Number(overrides.lockoutMinutes ?? process.env.LOCKOUT_MINUTES ?? 15) * 60 * 1000,
    publicDir: path.join(__dirname, 'public'),
    isTest: Boolean(overrides.isTest ?? false),
    routingNumber: '021000021',
    bankName: 'Elite Bank',
    dailyTransferLimitCents: 1_000_000, // $10,000.00 default
    maxSingleTransferCents: 2_500_000, // $25,000.00 hard ceiling
  });
}
