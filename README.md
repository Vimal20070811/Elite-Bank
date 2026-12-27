# ◆ Elite Bank Application

A full, working, security-hardened **modern banking application model** built with **zero external runtime dependencies** on **Node.js 24 built-ins** (`node:sqlite`, `node:crypto`, `node:http`, `node:test`) and a responsive modern HTML5/CSS3/ES2024 web interface.

> **Educational & local demo model.** All account numbers, routing numbers, virtual card PANs, CVVs, and dollar balances are synthetic.

---

## Test Accounts

| Role | Name | Email | Password | Seeded Balances |
| :--- | :--- | :--- | :--- | :--- |
| **Customer** | Alice Vance | `alice.vance@meridian.test` | `Meridian!Alice2026` | Checking `$8,420.50` · Savings `$24,150.00` |
| **Customer** | Marcus Chen | `marcus.chen@meridian.test` | `Meridian!Marcus2026` | Checking `$3,190.75` · Savings `$11,800.00` |
| **Admin** | Elena Rostova | `admin.elena@meridian.test` | `Meridian!Admin2026#` | Executive Checking `$5,500.00` + Admin Console |

---

## Quick Start

```powershell
cd "e:\New folder\meridian-bank"
npm start
```

Open **http://127.0.0.1:3000** in your browser.

To run the automated security & ledger test suite:

```powershell
npm test
```

---

## Modern Tech Stack

- **Runtime:** Node.js 24 (ES Modules, zero `node_modules` supply-chain surface)
- **Database:** Built-in SQLite (`node:sqlite` `DatabaseSync`) with WAL mode, foreign keys, `busy_timeout`, parameterized queries, and atomic `BEGIN IMMEDIATE` transactions
- **Core Accounting:** True **double-entry ledger** in integer cents (zero floating-point rounding bugs) where every journal sums to `0` and balances are invariant-checked
- **Frontend:** Semantic HTML5, responsive CSS3 with custom properties & Light/Dark themes, native `<dialog>` modals, tabular numerals (`tabular-nums`), strict DOM construction (zero untrusted `innerHTML`)
- **Testing:** Built-in `node:test` + `node:assert/strict`

---

## Security Architecture

1. **Password Security:** Memory-hard `scrypt` (N=16384, r=8, p=1, 32-byte random salt per user) with `crypto.timingSafeEqual` verification and timing-equalized dummy check for unknown emails.
2. **Hardened Sessions:** 256-bit CSPRNG opaque session tokens stored **SHA-256 hashed** in SQLite, sent via `HttpOnly; SameSite=Strict` cookies (`Secure` + HSTS when `COOKIE_SECURE=true`), idle & absolute expiration, session rotation on login/MFA/password change, and single/global revocation.
3. **CSRF Defense:** Session-bound CSPRNG `X-CSRF-Token` verification on all mutating endpoints plus `Origin` / `Sec-Fetch-Site` enforcement.
4. **Real TOTP 2FA (RFC 6238):** Authenticator app setup with AES-256-GCM encrypted secrets, ±1 step drift tolerance, and 6 single-use `scrypt`-hashed recovery codes.
5. **Rate Limiting & Lockout:** Sliding-window per-IP & per-account rate limiting plus automatic 15-minute lockout after 5 failed sign-ins.
6. **Field Encryption at Rest:** Full account numbers, virtual card PANs, CVVs, and TOTP secrets encrypted with **AES-256-GCM** (unique random 12-byte IV + auth tag). Master key loaded from `MASTER_KEY` env var or auto-generated in `data/master.key`.
7. **Step-Up Authentication:** Viewing unmasked account numbers or virtual card PAN/CVV requires re-entering the account password and emits an audit log event.
8. **Double-Spend & Replay Protection:** Atomic SQLite `UPDATE ... WHERE balance_cents >= ?` prevents race-condition overdrafts; `Idempotency-Key` headers prevent duplicate transfers/deposits/bill payments.
9. **BOLA / IDOR & RBAC:** Every banking resource checks `user_id` ownership; `/api/admin/*` strictly requires `role === 'admin'`.
10. **Strict HTTP Headers:** Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `COOP`, `CORP`, and `Cache-Control: no-store` on API routes.
11. **Tamper-Evident Audit Log:** Sequential SHA-256 hash-chained `audit_logs` table verifiable live in the Admin & Compliance Console.
12. **Safe Data Handling:** Strict schema validation, prototype-pollution guards, 64 KB JSON body cap, and CWE-1236 formula-injection escaping on CSV statement exports.
