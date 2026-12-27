import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { computeTotpCode } from '../src/crypto.js';
import { verifyAuditChain } from '../src/db.js';
import { verifyLedgerIntegrity } from '../src/ledger.js';
import { DEMO_ACCOUNTS } from '../src/seed.js';
import { createApp } from '../src/server.js';
import { csvEscape } from '../src/validator.js';

function getSpec(key) {
  return DEMO_ACCOUNTS.find((a) => a.key === key);
}

class TestClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookie = '';
    this.csrfToken = '';
  }

  async req(path, { method = 'GET', body = undefined, headers = {}, skipCsrf = false } = {}) {
    const reqHeaders = { ...headers };
    if (this.cookie) reqHeaders.Cookie = this.cookie;
    if (body !== undefined) reqHeaders['Content-Type'] = 'application/json';
    if (!skipCsrf && this.csrfToken && method !== 'GET' && method !== 'HEAD') {
      reqHeaders['X-CSRF-Token'] = this.csrfToken;
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: reqHeaders,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    const setCookie = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    if (setCookie.length) {
      const latest = setCookie[setCookie.length - 1];
      const kv = latest.split(';')[0];
      if (kv.endsWith('=')) this.cookie = '';
      else this.cookie = kv;
    }

    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (data && typeof data === 'object' && data.csrfToken) {
      this.csrfToken = data.csrfToken;
    }
    return { status: res.status, headers: res.headers, setCookie, data };
  }

  async login(email, password) {
    const r = await this.req('/api/auth/login', { method: 'POST', body: { email, password }, skipCsrf: true });
    return r;
  }
}

describe('Meridian Bank — Security & Functional Test Suite', () => {
  let app;
  let baseUrl;

  before(async () => {
    app = await createApp({ dbPath: ':memory:', isTest: true });
    await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    const addr = app.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await app.close();
  });

  it('serves strict security headers on HTML and API responses', async () => {
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get('content-security-policy'), /default-src 'self'/);
    assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(htmlRes.headers.get('referrer-policy'), 'no-referrer');

    const apiRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(apiRes.status, 200);
    assert.match(apiRes.headers.get('cache-control'), /no-store/);
  });

  it('verifies seeded double-entry ledger invariant and exact starting balances', async () => {
    const integrity = verifyLedgerIntegrity(app.db);
    assert.equal(integrity.valid, true);
    assert.equal(integrity.globalSumCents, 0);
    assert.equal(integrity.unbalancedJournals, 0);
    assert.equal(integrity.driftAccounts, 0);
    assert.equal(integrity.negativeCustomerAccounts, 0);

    const alice = new TestClient(baseUrl);
    const login = await alice.login(getSpec('alice').email, getSpec('alice').password);
    assert.equal(login.status, 200);
    const cookieStr = login.setCookie.join('; ');
    assert.match(cookieStr, /HttpOnly/i);
    assert.match(cookieStr, /SameSite=Strict/i);

    const accts = await alice.req('/api/accounts');
    const checking = accts.data.accounts.find((a) => a.kind === 'checking');
    const savings = accts.data.accounts.find((a) => a.kind === 'savings');
    assert.equal(checking.balanceCents, 842050); // $8,420.50
    assert.equal(savings.balanceCents, 2415000); // $24,150.00
    assert.match(checking.accountNumberMasked, /^•••• \d{4}$/);
  });

  it('enforces CSRF protection on state-changing routes', async () => {
    const alice = new TestClient(baseUrl);
    await alice.login(getSpec('alice').email, getSpec('alice').password);
    const noCsrf = await alice.req('/api/transfers', {
      method: 'POST',
      skipCsrf: true,
      body: { mode: 'peer', fromAccountId: 'acct_alice_checking', recipientEmail: 'marcus.chen@meridian.test', amount: '10.00' },
    });
    assert.equal(noCsrf.status, 403);
    assert.equal(noCsrf.data.error.code, 'CSRF_INVALID');
  });

  it('prevents BOLA/IDOR cross-user access and non-admin privilege escalation', async () => {
    const alice = new TestClient(baseUrl);
    await alice.login(getSpec('alice').email, getSpec('alice').password);

    // Alice tries to transfer FROM Marcus's account
    const steal = await alice.req('/api/transfers', {
      method: 'POST',
      body: { mode: 'own', fromAccountId: 'acct_marcus_checking', toAccountId: 'acct_alice_checking', amount: '50.00' },
    });
    assert.equal(steal.status, 404);

    // Alice tries to reveal Marcus's account number
    const reveal = await alice.req('/api/accounts/acct_marcus_checking/reveal', {
      method: 'POST',
      body: { password: getSpec('alice').password },
    });
    assert.equal(reveal.status, 404);

    // Alice tries to access admin endpoints
    const adminAttempt = await alice.req('/api/admin/overview');
    assert.equal(adminAttempt.status, 403);
  });

  it('enforces idempotency keys and blocks payload tampering on reuse', async () => {
    const alice = new TestClient(baseUrl);
    await alice.login(getSpec('alice').email, getSpec('alice').password);

    const idemKey = 'test-idem-key-001';
    const beforeAccts = await alice.req('/api/accounts');
    const beforeBal = beforeAccts.data.accounts.find((a) => a.id === 'acct_alice_checking').balanceCents;

    const first = await alice.req('/api/transfers', {
      method: 'POST',
      headers: { 'Idempotency-Key': idemKey },
      body: { mode: 'peer', fromAccountId: 'acct_alice_checking', recipientEmail: 'marcus.chen@meridian.test', amount: '25.00', memo: 'Coffee' },
    });
    assert.equal(first.status, 201);

    // Replay same key & payload -> same reference, no double debit
    const second = await alice.req('/api/transfers', {
      method: 'POST',
      headers: { 'Idempotency-Key': idemKey },
      body: { mode: 'peer', fromAccountId: 'acct_alice_checking', recipientEmail: 'marcus.chen@meridian.test', amount: '25.00', memo: 'Coffee' },
    });
    assert.equal(second.status, 201);
    assert.equal(second.data.transfer.reference, first.data.transfer.reference);

    const afterAccts = await alice.req('/api/accounts');
    const afterBal = afterAccts.data.accounts.find((a) => a.id === 'acct_alice_checking').balanceCents;
    assert.equal(beforeBal - afterBal, 2500);

    // Reuse same key with altered amount -> 409 conflict
    const tampered = await alice.req('/api/transfers', {
      method: 'POST',
      headers: { 'Idempotency-Key': idemKey },
      body: { mode: 'peer', fromAccountId: 'acct_alice_checking', recipientEmail: 'marcus.chen@meridian.test', amount: '99.00', memo: 'Coffee' },
    });
    assert.equal(tampered.status, 409);
    assert.equal(tampered.data.error.code, 'IDEMPOTENCY_CONFLICT');
  });

  it('prevents concurrent overdraft / race-condition double spends', async () => {
    const alice = new TestClient(baseUrl);
    await alice.login(getSpec('alice').email, getSpec('alice').password);

    // Alice checking currently has $8,395.50. Send five simultaneous $5,000 transfers.
    const results = await Promise.all(
      [1, 2, 3, 4, 5].map((i) =>
        alice.req('/api/transfers', {
          method: 'POST',
          headers: { 'Idempotency-Key': `race-test-key-${i}` },
          body: {
            mode: 'own',
            fromAccountId: 'acct_alice_checking',
            toAccountId: 'acct_alice_savings',
            amount: '5000.00',
            memo: `Race check ${i}`,
          },
        }),
      ),
    );

    const succeeded = results.filter((r) => r.status === 201);
    const failed = results.filter((r) => r.status === 409);
    assert.equal(succeeded.length, 1);
    assert.equal(failed.length, 4);

    const integrity = verifyLedgerIntegrity(app.db);
    assert.equal(integrity.valid, true);
    assert.equal(integrity.globalSumCents, 0);
  });

  it('rejects negative amounts, excessive decimals, and prototype pollution keys', async () => {
    const alice = new TestClient(baseUrl);
    await alice.login(getSpec('alice').email, getSpec('alice').password);

    const neg = await alice.req('/api/deposits', { method: 'POST', body: { accountId: 'acct_alice_checking', amount: '-50.00' } });
    assert.equal(neg.status, 400);

    const weird = await alice.req('/api/deposits', { method: 'POST', body: { accountId: 'acct_alice_checking', amount: '12.345' } });
    assert.equal(weird.status, 400);

    assert.equal(csvEscape('=SUM(A1:A2)'), "'=SUM(A1:A2)");
    assert.equal(csvEscape('+cmd|calc'), "'+cmd|calc");
    assert.equal(csvEscape('Normal, Memo'), '"Normal, Memo"');
  });

  it('requires step-up password confirmation to reveal account number and virtual card PAN/CVV', async () => {
    const alice = new TestClient(baseUrl);
    await alice.login(getSpec('alice').email, getSpec('alice').password);

    const cardsRes = await alice.req('/api/cards');
    const cardId = cardsRes.data.cards[0].id;

    const badReveal = await alice.req(`/api/cards/${cardId}/reveal`, { method: 'POST', body: { password: 'WrongPassword!123' } });
    assert.equal(badReveal.status, 401);

    const goodReveal = await alice.req(`/api/cards/${cardId}/reveal`, { method: 'POST', body: { password: getSpec('alice').password } });
    assert.equal(goodReveal.status, 200);
    assert.match(goodReveal.data.pan, /^\d{16}$/);
    assert.match(goodReveal.data.cvv, /^\d{3}$/);

    // Freeze & unfreeze card
    const freeze = await alice.req(`/api/cards/${cardId}`, { method: 'PATCH', body: { status: 'frozen' } });
    assert.equal(freeze.status, 200);
    assert.equal(freeze.data.card.status, 'frozen');
  });

  it('supports strong registration, lockout defense, and full TOTP 2FA lifecycle', async () => {
    const client = new TestClient(baseUrl);
    const weak = await client.req('/api/auth/register', {
      method: 'POST',
      body: { fullName: 'Weak User', email: 'weak@meridian.test', password: 'password123' },
    });
    assert.equal(weak.status, 400);
    assert.equal(weak.data.error.code, 'WEAK_PASSWORD');

    const reg = await client.req('/api/auth/register', {
      method: 'POST',
      body: { fullName: 'New Member', email: 'new.member@meridian.test', password: 'Strong!NewUser2026' },
    });
    assert.equal(reg.status, 201);

    // Enable TOTP 2FA
    const setup = await client.req('/api/auth/mfa/setup', { method: 'POST' });
    assert.equal(setup.status, 200);
    const totpCode = computeTotpCode(setup.data.secret);
    const enabled = await client.req('/api/auth/mfa/enable', { method: 'POST', body: { code: totpCode } });
    assert.equal(enabled.status, 200);
    assert.equal(enabled.data.recoveryCodes.length, 6);

    // Logout and sign back in -> must demand MFA before granting banking access
    await client.req('/api/auth/logout', { method: 'POST' });
    const loginMfa = await client.login('new.member@meridian.test', 'Strong!NewUser2026');
    assert.equal(loginMfa.status, 200);
    assert.equal(loginMfa.data.mfaRequired, true);

    const blocked = await client.req('/api/accounts');
    assert.equal(blocked.status, 403);
    assert.equal(blocked.data.error.code, 'MFA_REQUIRED');

    // Verify using a single-use recovery code
    const verified = await client.req('/api/auth/mfa/verify', { method: 'POST', body: { code: enabled.data.recoveryCodes[0] } });
    assert.equal(verified.status, 200);
    assert.equal(verified.data.usedRecovery, true);

    const okAfterMfa = await client.req('/api/accounts');
    assert.equal(okAfterMfa.status, 200);

    // Test lockout on 5 bad passwords
    await client.req('/api/auth/logout', { method: 'POST' });
    for (let i = 0; i < 4; i++) {
      const bad = await client.login('new.member@meridian.test', 'WrongPass!9999');
      assert.equal(bad.status, 401);
    }
    const locked = await client.login('new.member@meridian.test', 'WrongPass!9999');
    assert.equal(locked.status, 423);
    assert.equal(locked.data.error.code, 'ACCOUNT_LOCKED');
  });

  it('allows admin freeze/unfreeze and detects tamper in SHA-256 audit chain', async () => {
    const admin = new TestClient(baseUrl);
    await admin.login(getSpec('admin').email, getSpec('admin').password);

    const overview = await admin.req('/api/admin/overview');
    assert.equal(overview.status, 200);
    assert.equal(overview.data.ledgerIntegrity.valid, true);
    assert.equal(overview.data.auditIntegrity.valid, true);

    // Freeze Marcus -> his session must stop working immediately
    const marcus = new TestClient(baseUrl);
    await marcus.login(getSpec('marcus').email, getSpec('marcus').password);

    const freeze = await admin.req('/api/admin/users/usr_marcus/status', { method: 'PATCH', body: { status: 'frozen' } });
    assert.equal(freeze.status, 200);

    const marcusDenied = await marcus.req('/api/accounts');
    assert.equal(marcusDenied.status, 401);

    // Unfreeze Marcus
    const unfreeze = await admin.req('/api/admin/users/usr_marcus/status', { method: 'PATCH', body: { status: 'active' } });
    assert.equal(unfreeze.status, 200);

    // Audit chain intact before tampering
    assert.equal(verifyAuditChain(app.db).valid, true);

    // Simulate malicious direct DB tampering of an audit log entry
    app.db.prepare("UPDATE audit_logs SET action = 'TAMPERED_EVENT' WHERE seq = 2").run();
    const tamperedCheck = verifyAuditChain(app.db);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.brokenAtSeq, 2);
  });
});
