import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { createConfig } from './config.js';
import {
  encryptField,
  generateAccountNumber,
  generateCvv,
  generateVirtualCardNumber,
  hashSecret,
  sha256Hex,
} from './crypto.js';
import { appendAuditLog, openDatabase } from './db.js';
import { getSystemAccountId, postJournalEntry } from './ledger.js';

export const DEMO_ACCOUNTS = Object.freeze([
  {
    key: 'alice',
    fullName: 'Alice Vance',
    email: 'alice.vance@meridian.test',
    password: process.env.SEED_ALICE_PASSWORD ?? 'Meridian!Alice2026',
    role: 'customer',
    phoneMasked: '(•••) •••-4812',
  },
  {
    key: 'marcus',
    fullName: 'Marcus Chen',
    email: 'marcus.chen@meridian.test',
    password: process.env.SEED_MARCUS_PASSWORD ?? 'Meridian!Marcus2026',
    role: 'customer',
    phoneMasked: '(•••) •••-7309',
  },
  {
    key: 'admin',
    fullName: 'Elena Rostova',
    email: 'admin.elena@meridian.test',
    password: process.env.SEED_ADMIN_PASSWORD ?? 'Meridian!Admin2026#',
    role: 'admin',
    phoneMasked: '(•••) •••-9001',
  },
]);

function createEncryptedAccount(db, config, { id, userId = null, systemCode = null, nickname, kind, apyBps = 0, dailyLimitCents = 1_000_000, createdAt }) {
  let accountNumber;
  let accountHash;
  if (systemCode) {
    accountNumber = systemCode === 'SYS_TREASURY' ? '000000000001' : '000000000002';
    accountHash = sha256Hex(`sys:${systemCode}`);
  } else {
    do {
      accountNumber = generateAccountNumber();
      accountHash = sha256Hex(`acct:${accountNumber}`);
    } while (db.prepare('SELECT 1 FROM accounts WHERE account_number_hash = ?').get(accountHash));
  }

  db.prepare(`
    INSERT INTO accounts (
      id, user_id, system_code, nickname, kind, currency, routing_number,
      account_number_enc, account_number_last4, account_number_hash,
      apy_bps, daily_limit_cents, balance_cents, status, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, ?, 'USD', ?, ?, ?, ?, ?, ?, 0, 'active', ?, ?)
  `).run(
    id,
    userId,
    systemCode,
    nickname,
    kind,
    config.routingNumber,
    encryptField(accountNumber, config.masterKey),
    accountNumber.slice(-4),
    accountHash,
    apyBps,
    dailyLimitCents,
    createdAt,
    createdAt,
  );

  return { id, accountNumber, last4: accountNumber.slice(-4) };
}

function createVirtualCard(db, config, { userId, accountId, label, limitCents, createdAt }) {
  const pan = generateVirtualCardNumber();
  const cvv = generateCvv();
  const expYear = new Date(createdAt).getUTCFullYear() + 4;
  const expMonth = ((new Date(createdAt).getUTCMonth() + 6) % 12) + 1;

  db.prepare(`
    INSERT INTO virtual_cards (
      id, user_id, account_id, label, brand, pan_enc, cvv_enc, last4,
      exp_month, exp_year, card_limit_cents, contactless_enabled, online_enabled,
      international_enabled, status, created_at, updated_at
    )
    VALUES (?, ?, ?, ?, 'VISA', ?, ?, ?, ?, ?, ?, 1, 1, 0, 'active', ?, ?)
  `).run(
    `crd_${crypto.randomUUID()}`,
    userId,
    accountId,
    label,
    encryptField(pan, config.masterKey),
    encryptField(cvv, config.masterKey),
    pan.slice(-4),
    expMonth,
    expYear,
    limitCents,
    createdAt,
    createdAt,
  );
}

export async function ensureSeeded(db, config) {
  const hasSystem = db.prepare('SELECT 1 FROM accounts WHERE system_code = ?').get('SYS_TREASURY');
  const now = Date.now();
  const day = 24 * 60 * 60 * 1000;

  if (!hasSystem) {
    createEncryptedAccount(db, config, {
      id: 'acct_sys_treasury',
      systemCode: 'SYS_TREASURY',
      nickname: 'Meridian Treasury Clearing',
      kind: 'system',
      createdAt: now - 120 * day,
    });
    createEncryptedAccount(db, config, {
      id: 'acct_sys_biller',
      systemCode: 'SYS_BILLER',
      nickname: 'Meridian Bill Pay Clearing',
      kind: 'system',
      createdAt: now - 120 * day,
    });
  }

  const existingUsers = db.prepare('SELECT COUNT(*) AS cnt FROM users').get();
  if (Number(existingUsers?.cnt ?? 0) > 0) {
    return { seeded: false };
  }

  const treasuryId = getSystemAccountId(db, 'SYS_TREASURY');
  const billerId = getSystemAccountId(db, 'SYS_BILLER');

  const userIds = {};
  for (const spec of DEMO_ACCOUNTS) {
    const id = `usr_${spec.key}`;
    userIds[spec.key] = id;
    const passwordHash = await hashSecret(spec.password);
    db.prepare(`
      INSERT INTO users (
        id, email, full_name, role, status, password_hash, phone_masked,
        totp_enabled, created_at, updated_at
      )
      VALUES (?, ?, ?, ?, 'active', ?, ?, 0, ?, ?)
    `).run(id, spec.email, spec.fullName, spec.role, passwordHash, spec.phoneMasked, now - 90 * day, now - 90 * day);
  }

  // Accounts for Alice
  const aliceChecking = createEncryptedAccount(db, config, {
    id: 'acct_alice_checking',
    userId: userIds.alice,
    nickname: 'Everyday Checking',
    kind: 'checking',
    apyBps: 45,
    dailyLimitCents: 1_000_000,
    createdAt: now - 85 * day,
  });
  const aliceSavings = createEncryptedAccount(db, config, {
    id: 'acct_alice_savings',
    userId: userIds.alice,
    nickname: 'High-Yield Savings',
    kind: 'savings',
    apyBps: 465,
    dailyLimitCents: 1_500_000,
    createdAt: now - 85 * day,
  });

  // Accounts for Marcus
  const marcusChecking = createEncryptedAccount(db, config, {
    id: 'acct_marcus_checking',
    userId: userIds.marcus,
    nickname: 'Premier Checking',
    kind: 'checking',
    apyBps: 45,
    dailyLimitCents: 1_000_000,
    createdAt: now - 80 * day,
  });
  const marcusSavings = createEncryptedAccount(db, config, {
    id: 'acct_marcus_savings',
    userId: userIds.marcus,
    nickname: 'Travel Reserve',
    kind: 'savings',
    apyBps: 465,
    dailyLimitCents: 1_500_000,
    createdAt: now - 80 * day,
  });

  // Account for Admin (Elena)
  const adminChecking = createEncryptedAccount(db, config, {
    id: 'acct_admin_checking',
    userId: userIds.admin,
    nickname: 'Executive Checking',
    kind: 'checking',
    apyBps: 60,
    dailyLimitCents: 2_000_000,
    createdAt: now - 90 * day,
  });

  // Seed realistic journal history for Alice Checking (final = $8,420.50 = 842050 cents)
  const seedPost = (opts) => postJournalEntry(db, { ...opts });

  seedPost({
    kind: 'deposit',
    description: 'Payroll Direct Deposit — Northstar Labs',
    category: 'Income',
    initiatedByUserId: userIds.alice,
    createdAt: now - 26 * day,
    postings: [
      { accountId: treasuryId, amountCents: -620000, memo: 'ACH payroll clearing', counterparty: 'Alice Vance' },
      { accountId: aliceChecking.id, amountCents: 620000, memo: 'Payroll Direct Deposit — Northstar Labs', counterparty: 'Northstar Labs Inc.' },
    ],
  });
  seedPost({
    kind: 'deposit',
    description: 'Payroll Direct Deposit — Northstar Labs',
    category: 'Income',
    initiatedByUserId: userIds.alice,
    createdAt: now - 12 * day,
    postings: [
      { accountId: treasuryId, amountCents: -620000, memo: 'ACH payroll clearing', counterparty: 'Alice Vance' },
      { accountId: aliceChecking.id, amountCents: 620000, memo: 'Payroll Direct Deposit — Northstar Labs', counterparty: 'Northstar Labs Inc.' },
    ],
  });
  seedPost({
    kind: 'bill_pay',
    description: 'Bayview Residences — Monthly Rent',
    category: 'Housing',
    initiatedByUserId: userIds.alice,
    createdAt: now - 21 * day,
    postings: [
      { accountId: aliceChecking.id, amountCents: -215000, memo: 'Bayview Residences — Monthly Rent', counterparty: 'Bayview Residences' },
      { accountId: billerId, amountCents: 215000, memo: 'Rent bill settlement', counterparty: 'Alice Vance' },
    ],
  });
  seedPost({
    kind: 'bill_pay',
    description: 'Pacific Grid Electric',
    category: 'Utilities',
    initiatedByUserId: userIds.alice,
    createdAt: now - 16 * day,
    postings: [
      { accountId: aliceChecking.id, amountCents: -12450, memo: 'Pacific Grid Electric', counterparty: 'Pacific Grid Electric' },
      { accountId: billerId, amountCents: 12450, memo: 'Utility settlement', counterparty: 'Alice Vance' },
    ],
  });
  seedPost({
    kind: 'bill_pay',
    description: 'Whole Harvest Market',
    category: 'Groceries',
    initiatedByUserId: userIds.alice,
    createdAt: now - 9 * day,
    postings: [
      { accountId: aliceChecking.id, amountCents: -18640, memo: 'Whole Harvest Market', counterparty: 'Whole Harvest Market' },
      { accountId: billerId, amountCents: 18640, memo: 'Card merchant settlement', counterparty: 'Alice Vance' },
    ],
  });
  seedPost({
    kind: 'bill_pay',
    description: 'Velo Fiber Internet',
    category: 'Utilities',
    initiatedByUserId: userIds.alice,
    createdAt: now - 7 * day,
    postings: [
      { accountId: aliceChecking.id, amountCents: -7900, memo: 'Velo Fiber Internet', counterparty: 'Velo Fiber' },
      { accountId: billerId, amountCents: 7900, memo: 'ISP settlement', counterparty: 'Alice Vance' },
    ],
  });
  seedPost({
    kind: 'bill_pay',
    description: 'Roast & Bloom Coffee Bar',
    category: 'Dining',
    initiatedByUserId: userIds.alice,
    createdAt: now - 4 * day,
    postings: [
      { accountId: aliceChecking.id, amountCents: -2460, memo: 'Roast & Bloom Coffee Bar', counterparty: 'Roast & Bloom' },
      { accountId: billerId, amountCents: 2460, memo: 'Merchant settlement', counterparty: 'Alice Vance' },
    ],
  });
  seedPost({
    kind: 'bill_pay',
    description: 'AeroFit Studio Membership',
    category: 'Wellness',
    initiatedByUserId: userIds.alice,
    createdAt: now - 2 * day,
    postings: [
      { accountId: aliceChecking.id, amountCents: -6500, memo: 'AeroFit Studio Membership', counterparty: 'AeroFit Studio' },
      { accountId: billerId, amountCents: 6500, memo: 'Membership settlement', counterparty: 'Alice Vance' },
    ],
  });
  // Transfer from Alice to Marcus ($350.00)
  seedPost({
    kind: 'transfer',
    description: 'Split dinner & concert tickets',
    category: 'Transfer',
    initiatedByUserId: userIds.alice,
    createdAt: now - 5 * day,
    postings: [
      { accountId: aliceChecking.id, amountCents: -35000, memo: 'Split dinner & concert tickets', counterparty: 'Marcus Chen' },
      { accountId: marcusChecking.id, amountCents: 35000, memo: 'Split dinner & concert tickets', counterparty: 'Alice Vance' },
    ],
  });
  // Transfer from Alice Checking to Savings ($1,000.00)
  seedPost({
    kind: 'transfer',
    description: 'Monthly automated savings transfer',
    category: 'Savings',
    initiatedByUserId: userIds.alice,
    createdAt: now - 10 * day,
    postings: [
      { accountId: aliceChecking.id, amountCents: -100000, memo: 'Transfer to High-Yield Savings', counterparty: 'High-Yield Savings' },
      { accountId: aliceSavings.id, amountCents: 100000, memo: 'Transfer from Everyday Checking', counterparty: 'Everyday Checking' },
    ],
  });
  // Additional Alice Savings opening deposit + interest (final = $24,150.00)
  seedPost({
    kind: 'deposit',
    description: 'Opening Reserve Deposit',
    category: 'Income',
    initiatedByUserId: userIds.alice,
    createdAt: now - 60 * day,
    postings: [
      { accountId: treasuryId, amountCents: -2306000, memo: 'ACH savings funding', counterparty: 'Alice Vance' },
      { accountId: aliceSavings.id, amountCents: 2306000, memo: 'Opening Reserve Deposit', counterparty: 'External Bank ACH' },
    ],
  });
  seedPost({
    kind: 'interest',
    description: 'Monthly APY Interest Credit (4.65%)',
    category: 'Income',
    initiatedByUserId: null,
    createdAt: now - 3 * day,
    postings: [
      { accountId: treasuryId, amountCents: -9000, memo: 'APY interest payout', counterparty: 'Alice Vance' },
      { accountId: aliceSavings.id, amountCents: 9000, memo: 'Monthly APY Interest Credit (4.65%)', counterparty: 'Meridian Bank' },
    ],
  });

  // Marcus Checking (has +$350 from Alice already; add payroll & bills so final = $3,190.75)
  seedPost({
    kind: 'deposit',
    description: 'Client Design Retainer — Studio K',
    category: 'Income',
    initiatedByUserId: userIds.marcus,
    createdAt: now - 18 * day,
    postings: [
      { accountId: treasuryId, amountCents: -420000, memo: 'ACH retainer', counterparty: 'Marcus Chen' },
      { accountId: marcusChecking.id, amountCents: 420000, memo: 'Client Design Retainer — Studio K', counterparty: 'Studio K LLC' },
    ],
  });
  seedPost({
    kind: 'bill_pay',
    description: 'CloudBox Pro Subscription',
    category: 'Software',
    initiatedByUserId: userIds.marcus,
    createdAt: now - 8 * day,
    postings: [
      { accountId: marcusChecking.id, amountCents: -925, memo: 'CloudBox Pro Subscription', counterparty: 'CloudBox Inc.' },
      { accountId: billerId, amountCents: 925, memo: 'Subscription settlement', counterparty: 'Marcus Chen' },
    ],
  });
  seedPost({
    kind: 'bill_pay',
    description: 'Harborview Apartments — Rent',
    category: 'Housing',
    initiatedByUserId: userIds.marcus,
    createdAt: now - 14 * day,
    postings: [
      { accountId: marcusChecking.id, amountCents: -135000, memo: 'Harborview Apartments — Rent', counterparty: 'Harborview Apts' },
      { accountId: billerId, amountCents: 135000, memo: 'Rent settlement', counterparty: 'Marcus Chen' },
    ],
  });
  // Marcus Savings ($11,800.00)
  seedPost({
    kind: 'deposit',
    description: 'Travel Fund Transfer',
    category: 'Income',
    initiatedByUserId: userIds.marcus,
    createdAt: now - 30 * day,
    postings: [
      { accountId: treasuryId, amountCents: -1180000, memo: 'ACH funding', counterparty: 'Marcus Chen' },
      { accountId: marcusSavings.id, amountCents: 1180000, memo: 'Initial Travel Reserve', counterparty: 'External Bank ACH' },
    ],
  });

  // Admin Executive Checking ($5,500.00)
  seedPost({
    kind: 'deposit',
    description: 'Meridian Payroll Deposit',
    category: 'Income',
    initiatedByUserId: userIds.admin,
    createdAt: now - 15 * day,
    postings: [
      { accountId: treasuryId, amountCents: -550000, memo: 'ACH payroll', counterparty: 'Elena Rostova' },
      { accountId: adminChecking.id, amountCents: 550000, memo: 'Meridian Payroll Deposit', counterparty: 'Meridian Bank HR' },
    ],
  });

  // Virtual cards
  createVirtualCard(db, config, {
    userId: userIds.alice,
    accountId: aliceChecking.id,
    label: 'Alice Everyday Debit',
    limitCents: 350000,
    createdAt: now - 85 * day,
  });
  createVirtualCard(db, config, {
    userId: userIds.marcus,
    accountId: marcusChecking.id,
    label: 'Marcus Studio Debit',
    limitCents: 250000,
    createdAt: now - 80 * day,
  });
  createVirtualCard(db, config, {
    userId: userIds.admin,
    accountId: adminChecking.id,
    label: 'Elena Executive Card',
    limitCents: 500000,
    createdAt: now - 90 * day,
  });

  // Beneficiaries
  db.prepare(`
    INSERT INTO beneficiaries (id, user_id, display_name, bank_name, recipient_email, account_last4, created_at)
    VALUES (?, ?, ?, 'Meridian Bank', ?, ?, ?)
  `).run(`ben_${crypto.randomUUID()}`, userIds.alice, 'Marcus Chen', 'marcus.chen@meridian.test', marcusChecking.last4, now - 40 * day);

  db.prepare(`
    INSERT INTO beneficiaries (id, user_id, display_name, bank_name, recipient_email, account_last4, created_at)
    VALUES (?, ?, ?, 'Meridian Bank', ?, ?, ?)
  `).run(`ben_${crypto.randomUUID()}`, userIds.marcus, 'Alice Vance', 'alice.vance@meridian.test', aliceChecking.last4, now - 35 * day);

  // Savings Goals
  db.prepare(`
    INSERT INTO savings_goals (id, user_id, linked_account_id, title, category, target_cents, saved_cents, target_date, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(`gol_${crypto.randomUUID()}`, userIds.alice, aliceSavings.id, 'Emergency Reserve (6 Months)', 'Safety', 2000000, 1450000, '2027-06-30', now - 70 * day, now - 5 * day);

  db.prepare(`
    INSERT INTO savings_goals (id, user_id, linked_account_id, title, category, target_cents, saved_cents, target_date, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(`gol_${crypto.randomUUID()}`, userIds.alice, aliceSavings.id, 'Kyoto Autumn Trip', 'Travel', 650000, 290000, '2027-10-15', now - 45 * day, now - 10 * day);

  db.prepare(`
    INSERT INTO savings_goals (id, user_id, linked_account_id, title, category, target_cents, saved_cents, target_date, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(`gol_${crypto.randomUUID()}`, userIds.marcus, marcusSavings.id, 'Studio Camera Upgrade', 'Equipment', 480000, 310000, '2027-04-01', now - 30 * day, now - 8 * day);

  appendAuditLog(db, {
    actorUserId: null,
    action: 'SYSTEM_SEEDED',
    targetType: 'system',
    targetId: 'meridian-core',
    outcome: 'success',
    ip: '127.0.0.1',
    metadata: { accountsSeeded: DEMO_ACCOUNTS.length },
  });

  return { seeded: true };
}

// Allow running directly via `npm run seed`
const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const config = createConfig();
  const db = openDatabase(config.dbPath);
  const res = await ensureSeeded(db, config);
  console.log(res.seeded ? 'Seeded Meridian Bank database with 3 demo accounts.' : 'Database already seeded.');
  for (const acc of DEMO_ACCOUNTS) {
    console.log(`  [${acc.role}] ${acc.fullName} — ${acc.email} / ${acc.password}`);
  }
  db.close();
}
