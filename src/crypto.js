import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(crypto.scrypt);

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * Hash a password or recovery code using scrypt with a random 32-byte salt.
 * Output format: scrypt$N$r$p$<saltHex>$<hashHex>
 */
export async function hashSecret(plain) {
  const salt = crypto.randomBytes(32);
  const derived = await scryptAsync(String(plain), salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${derived.toString('hex')}`;
}

/**
 * Constant-time verification of a password or recovery code against a stored scrypt hash.
 */
export async function verifySecret(plain, stored) {
  if (typeof plain !== 'string' || typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;

  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = Buffer.from(parts[4], 'hex');
  const expected = Buffer.from(parts[5], 'hex');
  if (!salt.length || !expected.length || !Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p)) {
    return false;
  }

  try {
    const actual = await scryptAsync(plain, salt, expected.length, {
      N,
      r,
      p,
      maxmem: SCRYPT_MAXMEM,
    });
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function randomHex(bytes = 16) {
  return crypto.randomBytes(bytes).toString('hex');
}

export function safeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Encrypt sensitive fields at rest with AES-256-GCM.
 * Format: v1:<ivHex>:<authTagHex>:<ciphertextHex>
 */
export function encryptField(plaintext, masterKey) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypt AES-256-GCM encrypted fields.
 */
export function decryptField(payload, masterKey) {
  if (typeof payload !== 'string') throw new Error('Invalid encrypted field.');
  const [version, ivHex, tagHex, dataHex] = payload.split(':');
  if (version !== 'v1' || !ivHex || !tagHex || dataHex === undefined) {
    throw new Error('Unsupported encrypted field format.');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]);
  return decrypted.toString('utf8');
}

export function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

export function computeTotpCode(base32Secret, timestampMs = Date.now(), stepSeconds = 30, digits = 6) {
  const key = base32Decode(base32Secret);
  const counter = Math.floor(timestampMs / 1000 / stepSeconds);
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 10 ** digits).padStart(digits, '0');
}

/**
 * Verify a 6-digit TOTP code allowing ±1 time step (30s drift window).
 */
export function verifyTotpCode(base32Secret, inputCode, timestampMs = Date.now()) {
  const normalized = String(inputCode ?? '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) return false;
  for (const skew of [-1, 0, 1]) {
    const candidate = computeTotpCode(base32Secret, timestampMs + skew * 30_000);
    if (safeEqualStrings(candidate, normalized)) return true;
  }
  return false;
}

export function generateRecoveryCodes(count = 6) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
  }
  return codes;
}

/**
 * Generate a 12-digit synthetic bank account number using crypto randomness.
 */
export function generateAccountNumber() {
  let num = '4'; // Meridian prefix
  while (num.length < 12) {
    num += String(crypto.randomInt(0, 10));
  }
  return num;
}

/**
 * Generate a Luhn-valid synthetic virtual debit card number (BIN 400000 test range).
 */
export function generateVirtualCardNumber() {
  const digits = [4, 5, 3, 2, 0, 1];
  while (digits.length < 15) {
    digits.push(crypto.randomInt(0, 10));
  }
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits[digits.length - 1 - i];
    if (i % 2 === 0) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  const check = (10 - (sum % 10)) % 10;
  digits.push(check);
  return digits.join('');
}

export function generateCvv() {
  return String(crypto.randomInt(100, 1000));
}

export function maskTail(value, visible = 4) {
  const s = String(value ?? '');
  if (!s) return '••••';
  return `•••• ${s.slice(-visible)}`;
}

/**
 * Compute deterministic SHA-256 entry hash for tamper-evident audit log chain.
 */
export function computeAuditHash({ prevHash, seq, createdAt, actorUserId, action, targetType, targetId, outcome, ip, metadataJson }) {
  const canonical = JSON.stringify([
    prevHash,
    seq,
    createdAt,
    actorUserId ?? null,
    action,
    targetType ?? null,
    targetId ?? null,
    outcome,
    ip ?? null,
    metadataJson ?? '{}',
  ]);
  return sha256Hex(canonical);
}

/**
 * Constant-time dummy hash check to mitigate username enumeration timing side-channels.
 */
let dummyHashPromise = null;
export async function performDummyPasswordCheck(plain) {
  if (!dummyHashPromise) {
    dummyHashPromise = hashSecret('__meridian_timing_equalizer__');
  }
  const dummyHash = await dummyHashPromise;
  await verifySecret(String(plain ?? ''), dummyHash);
}
