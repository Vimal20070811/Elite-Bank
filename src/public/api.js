let csrfToken = null;

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export function getCsrfToken() {
  return csrfToken;
}

export function newIdempotencyKey(prefix = 'op') {
  const rand = crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  return `${prefix}-${rand}`;
}

export class ApiError extends Error {
  constructor(message, status, code, field = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.field = field;
  }
}

export async function apiFetch(path, { method = 'GET', body = undefined, idempotencyKey = undefined } = {}) {
  const headers = {};
  const isMutating = method !== 'GET' && method !== 'HEAD';

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (isMutating && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }
  if (idempotencyKey) {
    headers['Idempotency-Key'] = idempotencyKey;
  }

  const res = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await res.json() : null;

  if (!res.ok) {
    const errObj = data?.error ?? {};
    throw new ApiError(errObj.message || `Request failed (${res.status})`, res.status, errObj.code || 'REQUEST_FAILED', errObj.field || null);
  }

  if (data && typeof data.csrfToken === 'string') {
    setCsrfToken(data.csrfToken);
  }

  return data;
}
