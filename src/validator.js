const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export class ValidationError extends Error {
  constructor(message, field = null, code = 'VALIDATION_ERROR') {
    super(message);
    this.name = 'ValidationError';
    this.status = 400;
    this.field = field;
    this.code = code;
  }
}

export function assertPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new ValidationError('Request body must be a JSON object.');
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new ValidationError(`Disallowed key "${key}" in request payload.`, key);
    }
  }
  return value;
}

export function cleanString(value, { field, min = 0, max = 255, required = false, trim = true } = {}) {
  if (value === undefined || value === null) {
    if (required) throw new ValidationError(`${field} is required.`, field);
    return '';
  }
  if (typeof value !== 'string') {
    throw new ValidationError(`${field} must be text.`, field);
  }
  const result = trim ? value.trim() : value;
  if (required && result.length === 0) {
    throw new ValidationError(`${field} is required.`, field);
  }
  if (result.length < min) {
    throw new ValidationError(`${field} must be at least ${min} characters.`, field);
  }
  if (result.length > max) {
    throw new ValidationError(`${field} must be at most ${max} characters.`, field);
  }
  return result;
}

export function validateEmail(value) {
  const email = cleanString(value, { field: 'Email', required: true, max: 160 }).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    throw new ValidationError('Please enter a valid email address.', 'email');
  }
  return email;
}

export function validatePassword(value, { field = 'Password' } = {}) {
  const password = cleanString(value, { field, required: true, trim: false, max: 128 });
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  if (password.length < 12 || !hasUpper || !hasLower || !hasDigit || !hasSymbol) {
    throw new ValidationError(
      `${field} must be at least 12 characters and include uppercase, lowercase, a number, and a symbol.`,
      'password',
      'WEAK_PASSWORD',
    );
  }
  return password;
}

/**
 * Strictly parse monetary amount into positive integer cents.
 * Rejects floats with >2 decimal places, scientific notation, NaN, zero, or negative values.
 */
export function parseAmountToCents(value, { field = 'Amount', minCents = 1, maxCents = 2_500_000 } = {}) {
  let str;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new ValidationError(`${field} must be a valid number.`, field);
    str = value.toFixed(2);
  } else if (typeof value === 'string') {
    str = value.trim().replace(/^\$/, '').replace(/,/g, '');
  } else {
    throw new ValidationError(`${field} is required.`, field);
  }

  if (!/^\d+(\.\d{1,2})?$/.test(str)) {
    throw new ValidationError(`${field} must be a positive dollar amount with up to 2 decimals.`, field);
  }

  const [whole, frac = ''] = str.split('.');
  const cents = Number(whole) * 100 + Number(frac.padEnd(2, '0'));
  if (!Number.isSafeInteger(cents) || cents < minCents) {
    throw new ValidationError(`${field} must be at least $${(minCents / 100).toFixed(2)}.`, field);
  }
  if (cents > maxCents) {
    throw new ValidationError(`${field} cannot exceed $${(maxCents / 100).toLocaleString('en-US', { minimumFractionDigits: 2 })}.`, field);
  }
  return cents;
}

export function validateEnum(value, allowed, field) {
  const s = cleanString(value, { field, required: true, max: 64 });
  if (!allowed.includes(s)) {
    throw new ValidationError(`${field} must be one of: ${allowed.join(', ')}.`, field);
  }
  return s;
}

/**
 * Safe CSV cell serialization preventing spreadsheet formula injection (CWE-1236).
 */
export function csvEscape(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function sanitizeIdempotencyKey(raw) {
  if (!raw) return null;
  const key = String(raw).trim();
  if (key.length < 8 || key.length > 128 || !/^[A-Za-z0-9._:-]+$/.test(key)) {
    throw new ValidationError('Invalid Idempotency-Key header format.', 'idempotency-key');
  }
  return key;
}

export function formatCurrency(cents) {
  const sign = cents < 0 ? '-' : '';
  const abs = Math.abs(cents) / 100;
  return `${sign}$${abs.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}
