import { apiFetch, newIdempotencyKey, setCsrfToken } from './api.js';
import { initAuthEffects } from './authFx.js';

const state = {
  user: null,
  view: 'overview',
  dashboard: null,
  accounts: [],
  cards: [],
  goals: [],
  beneficiaries: [],
  transferTab: 'peer',
  pendingTransferMode: null,
  txFilters: { accountId: '', kind: '', category: '', search: '' },
};

const VIEW_META = {
  overview: ['Overview', 'Your balances, cashflow, and recent ledger activity'],
  accounts: ['Accounts', 'Manage checking, savings, limits, and masked account numbers'],
  transfers: ['Move Money', 'Atomic peer transfers, internal moves, bill pay, and ACH funding'],
  transactions: ['Activity', 'Search, filter, and export your verified double-entry ledger'],
  cards: ['Virtual Cards', 'Instant freeze controls, limits, step-up reveals, and card rotation'],
  goals: ['Savings Goals', 'Track milestones and allocate funds directly from your accounts'],
  security: ['Security Center', 'Two-factor authentication, password policy, sessions, and audit trail'],
  admin: ['Admin & Compliance', 'Customer controls, double-entry invariant check, and audit chain'],
};

/* ---------- Safe DOM Helpers (No innerHTML with untrusted data) ---------- */

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'className') {
      node.className = v;
    } else if (k === 'dataset') {
      Object.assign(node.dataset, v);
    } else if (k.startsWith('on') && typeof v === 'function') {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'required' || k === 'hidden') {
      node[k] = Boolean(v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function fmtMoney(cents, { signed = false } = {}) {
  const abs = Math.abs(Number(cents || 0)) / 100;
  const formatted = abs.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  if (signed) {
    if (cents > 0) return `+$${formatted}`;
    if (cents < 0) return `-$${formatted}`;
    return `$${formatted}`;
  }
  return cents < 0 ? `-$${formatted}` : `$${formatted}`;
}

function fmtDate(ms) {
  if (!ms) return '—';
  return new Date(ms).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

function fmtDateTime(ms) {
  if (!ms) return '—';
  return new Date(ms).toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

function initials(name) {
  return String(name || 'M')
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0].toUpperCase())
    .join('');
}

function toast(message, kind = 'ok') {
  const root = document.getElementById('toast-root');
  const node = el('div', { className: `toast${kind === 'error' ? ' error' : ''}` }, message);
  root.appendChild(node);
  setTimeout(() => {
    node.remove();
  }, 4200);
}

function showInlineError(node, message) {
  if (!message) {
    node.hidden = true;
    node.textContent = '';
    node.classList.remove('shake');
    return;
  }
  node.hidden = false;
  node.textContent = message;
  node.classList.remove('shake');
  void node.offsetWidth;
  node.classList.add('shake');
}

/* ---------- Modal Dialog Helper ---------- */

const dialog = document.getElementById('app-dialog');
const dialogTitle = document.getElementById('dialog-title');
const dialogBody = document.getElementById('dialog-body');

function openDialog(title, contentNode) {
  dialogTitle.textContent = title;
  clearNode(dialogBody);
  dialogBody.appendChild(contentNode);
  if (!dialog.open) dialog.showModal();
}

function closeDialog() {
  if (dialog.open) dialog.close();
}

document.getElementById('dialog-close').addEventListener('click', closeDialog);
dialog.addEventListener('click', (e) => {
  if (e.target === dialog) closeDialog();
});

function openStepUpPasswordModal({ title, description, onConfirm }) {
  const errBox = el('div', { className: 'form-error', hidden: true });
  const pwInput = el('input', { type: 'password', name: 'password', placeholder: 'Enter your account password', autocomplete: 'current-password', required: true });
  const submitBtn = el('button', { type: 'submit', className: 'btn btn-primary btn-block' }, 'Verify Identity');

  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        showInlineError(errBox, '');
        submitBtn.disabled = true;
        try {
          await onConfirm(pwInput.value);
        } catch (err) {
          showInlineError(errBox, err.message);
        } finally {
          submitBtn.disabled = false;
        }
      },
    },
    el('p', { className: 'muted' }, description),
    el('label', { className: 'field' }, el('span', {}, 'Confirm password'), pwInput),
    errBox,
    submitBtn,
  );
  openDialog(title, form);
  setTimeout(() => pwInput.focus(), 50);
}

/* ---------- Theme ---------- */

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem('meridian-theme', theme);
  } catch {
    // Ignore storage errors
  }
}

const savedTheme = (() => {
  try {
    return localStorage.getItem('meridian-theme');
  } catch {
    return null;
  }
})();
applyTheme(savedTheme || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));

document.getElementById('theme-toggle').addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  applyTheme(next);
});

/* ---------- Password Strength ---------- */

function evaluatePasswordStrength(pw) {
  let score = 0;
  if (pw.length >= 12) score += 25;
  else if (pw.length >= 8) score += 10;
  if (/[A-Z]/.test(pw)) score += 20;
  if (/[a-z]/.test(pw)) score += 15;
  if (/\d/.test(pw)) score += 20;
  if (/[^A-Za-z0-9]/.test(pw)) score += 20;

  if (score < 50) return { score, label: 'Weak — needs length & variety', color: '#dc2626' };
  if (score < 85) return { score, label: 'Fair — add missing character types', color: '#d97706' };
  return { score: 100, label: 'Strong password policy satisfied', color: '#10b981' };
}

function attachPasswordMeter(input, bar, hint) {
  input.addEventListener('input', () => {
    const val = input.value;
    if (!val) {
      bar.style.width = '0%';
      hint.textContent = 'Use 12+ characters with uppercase, lowercase, number, and symbol.';
      return;
    }
    const res = evaluatePasswordStrength(val);
    bar.style.width = `${res.score}%`;
    bar.style.background = res.color;
    hint.textContent = res.label;
  });
}

/* ---------- Auth UI ---------- */

const authScreen = document.getElementById('auth-screen');
const appShell = document.getElementById('app-shell');
const loginForm = document.getElementById('login-form');
const registerForm = document.getElementById('register-form');
const mfaForm = document.getElementById('mfa-form');

function setAuthMode(mode) {
  const tabsWrap = document.querySelector('.auth-tabs');
  if (tabsWrap) {
    tabsWrap.dataset.mode = mode === 'register' ? 'register' : 'login';
    tabsWrap.hidden = mode === 'mfa';
  }
  document.querySelectorAll('.auth-tab').forEach((btn) => {
    const active = btn.dataset.authTab === mode;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  const formMap = { login: loginForm, register: registerForm, mfa: mfaForm };
  for (const [key, form] of Object.entries(formMap)) {
    const show = key === mode;
    form.hidden = !show;
    if (show) {
      form.classList.remove('auth-form-anim');
      void form.offsetWidth;
      form.classList.add('auth-form-anim');
    }
  }
  showInlineError(document.getElementById('login-error'), '');
  showInlineError(document.getElementById('register-error'), '');
  showInlineError(document.getElementById('mfa-error'), '');
}

document.querySelectorAll('[data-pw-toggle]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const input = btn.parentElement.querySelector('input');
    const showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    btn.textContent = showing ? 'Show' : 'Hide';
    btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
  });
});

document.querySelectorAll('.auth-tab').forEach((btn) => {
  btn.addEventListener('click', () => setAuthMode(btn.dataset.authTab));
});

attachPasswordMeter(
  document.getElementById('reg-password'),
  document.getElementById('reg-pw-bar'),
  document.getElementById('reg-pw-hint'),
);

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('login-error');
  showInlineError(errEl, '');
  const btn = loginForm.querySelector('button[type="submit"]');
  btn.disabled = true;
  btn.classList.add('loading');
  try {
    const fd = new FormData(loginForm);
    const data = await apiFetch('/api/auth/login', {
      method: 'POST',
      body: { email: fd.get('email'), password: fd.get('password') },
    });
    if (data.mfaRequired) {
      setAuthMode('mfa');
      mfaForm.querySelector('input[name="code"]').focus();
    } else {
      enterApp(data.user);
    }
  } catch (err) {
    showInlineError(errEl, err.message);
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});

registerForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('register-error');
  showInlineError(errEl, '');
  const btn = registerForm.querySelector('button[type="submit"]');
  btn.disabled = true;
  btn.classList.add('loading');
  try {
    const fd = new FormData(registerForm);
    const data = await apiFetch('/api/auth/register', {
      method: 'POST',
      body: { fullName: fd.get('fullName'), email: fd.get('email'), password: fd.get('password') },
    });
    toast('Welcome to Elite Bank! Your checking account is ready.');
    enterApp(data.user);
  } catch (err) {
    showInlineError(errEl, err.message);
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});

mfaForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('mfa-error');
  showInlineError(errEl, '');
  const btn = mfaForm.querySelector('button[type="submit"]');
  btn.disabled = true;
  btn.classList.add('loading');
  try {
    const fd = new FormData(mfaForm);
    const data = await apiFetch('/api/auth/mfa/verify', {
      method: 'POST',
      body: { code: fd.get('code') },
    });
    if (data.usedRecovery) {
      toast('Signed in using a backup code.');
    }
    mfaForm.reset();
    enterApp(data.user);
  } catch (err) {
    showInlineError(errEl, err.message);
  } finally {
    btn.disabled = false;
    btn.classList.remove('loading');
  }
});

document.getElementById('mfa-cancel-btn').addEventListener('click', async () => {
  try {
    await apiFetch('/api/auth/logout', { method: 'POST' });
  } catch {
    // Ignore
  }
  setCsrfToken(null);
  setAuthMode('login');
});

async function handleLogout() {
  try {
    await apiFetch('/api/auth/logout', { method: 'POST' });
  } catch {
    // Ignore
  }
  state.user = null;
  state.dashboard = null;
  setCsrfToken(null);
  appShell.hidden = true;
  authScreen.hidden = false;
  loginForm.reset();
  setAuthMode('login');
}

document.getElementById('logout-btn').addEventListener('click', handleLogout);

function syncHeaderUser() {
  if (!state.user) return;
  document.getElementById('user-avatar').textContent = initials(state.user.fullName);
  document.getElementById('user-name').textContent = state.user.fullName;
  document.getElementById('user-role').textContent = state.user.role === 'admin' ? 'Compliance Admin' : 'Personal Member';
  document.getElementById('nav-admin').hidden = state.user.role !== 'admin';

  const mfaPill = document.getElementById('mfa-status-pill');
  if (state.user.totpEnabled) {
    mfaPill.className = 'status-pill status-ok';
    mfaPill.textContent = '2FA Active';
  } else {
    mfaPill.className = 'status-pill status-warn';
    mfaPill.textContent = '2FA Off';
  }
}

async function enterApp(user) {
  state.user = user;
  authScreen.hidden = true;
  appShell.hidden = false;
  syncHeaderUser();
  await navigate('overview');
}

/* ---------- Navigation ---------- */

const sidebar = document.getElementById('sidebar');
document.getElementById('menu-toggle').addEventListener('click', () => sidebar.classList.add('open'));
document.getElementById('sidebar-close').addEventListener('click', () => sidebar.classList.remove('open'));
document.getElementById('quick-transfer-btn').addEventListener('click', () => {
  state.transferTab = 'peer';
  navigate('transfers');
});

document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => {
    sidebar.classList.remove('open');
    navigate(btn.dataset.view);
  });
});

async function navigate(view) {
  if (view === 'admin' && state.user?.role !== 'admin') {
    toast('Administrator access required.', 'error');
    return;
  }
  state.view = view;
  const [title, subtitle] = VIEW_META[view] || VIEW_META.overview;
  document.getElementById('page-title').textContent = title;
  document.getElementById('page-subtitle').textContent = subtitle;
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });

  const root = document.getElementById('view-root');
  clearNode(root);
  root.appendChild(el('div', { className: 'card muted' }, 'Loading secure view…'));

  try {
    if (view === 'overview') await renderOverview(root);
    else if (view === 'accounts') await renderAccounts(root);
    else if (view === 'transfers') await renderTransfers(root);
    else if (view === 'transactions') await renderTransactions(root);
    else if (view === 'cards') await renderCards(root);
    else if (view === 'goals') await renderGoals(root);
    else if (view === 'security') await renderSecurity(root);
    else if (view === 'admin') await renderAdmin(root);
  } catch (err) {
    if (err.status === 401) {
      toast('Your session expired. Please sign in again.', 'error');
      await handleLogout();
      return;
    }
    clearNode(root);
    root.appendChild(el('div', { className: 'card form-error' }, err.message));
  }
}

/* ---------- Shared Render Components ---------- */

function buildTxTable(transactions, { showAccount = true } = {}) {
  if (!transactions.length) {
    return el('div', { className: 'empty-state' }, 'No transactions match this view yet.');
  }

  const headerCells = [
    el('th', {}, 'Date'),
    el('th', {}, 'Description'),
    showAccount ? el('th', {}, 'Account') : null,
    el('th', {}, 'Category'),
    el('th', { className: 'right' }, 'Amount'),
    el('th', { className: 'right' }, 'Balance'),
  ].filter(Boolean);

  const bodyRows = transactions.map((tx) => {
    const isPos = tx.amountCents > 0;
    return el(
      'tr',
      {},
      el('td', { className: 'soft', style: 'white-space:nowrap' }, fmtDate(tx.createdAt)),
      el(
        'td',
        {},
        el('div', { className: 'tx-title' }, tx.counterparty || tx.description),
        el('div', { className: 'tx-sub mono' }, `${tx.memo} · ${tx.reference}`),
      ),
      showAccount ? el('td', { className: 'soft' }, `${tx.accountNickname} ••${tx.accountLast4}`) : null,
      el('td', {}, el('span', { className: 'status-pill status-info' }, tx.category)),
      el('td', { className: `right num ${isPos ? 'text-pos' : 'text-neg'}`, style: 'font-weight:700;white-space:nowrap' }, fmtMoney(tx.amountCents, { signed: true })),
      el('td', { className: 'right num soft', style: 'white-space:nowrap' }, fmtMoney(tx.balanceAfterCents)),
    );
  });

  return el(
    'div',
    { className: 'table-wrap' },
    el('table', {}, el('thead', {}, el('tr', {}, ...headerCells)), el('tbody', {}, ...bodyRows)),
  );
}

/* ---------- 1. Overview View ---------- */

async function renderOverview(root) {
  const data = await apiFetch('/api/dashboard');
  state.dashboard = data;
  state.accounts = data.accounts;
  state.user = data.user;
  syncHeaderUser();

  clearNode(root);

  const hero = el(
    'section',
    { className: 'card hero-balance' },
    el(
      'div',
      {},
      el('div', { className: 'hero-balance-label' }, 'Total Available Balance'),
      el('div', { className: 'hero-balance-amount num' }, fmtMoney(data.summary.totalBalanceCents)),
      el('p', { style: 'color:#d1fae5;font-size:13px;margin-top:6px' }, `${data.summary.accountCount} active deposit account(s) · ${data.summary.activeCards} active virtual card(s)`),
    ),
    el(
      'div',
      { className: 'hero-actions' },
      el('button', { type: 'button', className: 'btn btn-hero-primary', onClick: () => { state.transferTab = 'peer'; navigate('transfers'); } }, '⇄ Send Money'),
      el('button', { type: 'button', className: 'btn', onClick: () => { state.transferTab = 'deposit'; navigate('transfers'); } }, '+ Deposit'),
      el('button', { type: 'button', className: 'btn', onClick: () => { state.transferTab = 'bill'; navigate('transfers'); } }, 'Pay Bill'),
      el('button', { type: 'button', className: 'btn', onClick: () => navigate('cards') }, 'Cards'),
    ),
  );

  const kpis = el(
    'section',
    { className: 'grid-3' },
    el(
      'div',
      { className: 'card' },
      el('div', { className: 'kpi-label' }, '30-Day Inflow'),
      el('div', { className: 'kpi-value num text-pos' }, fmtMoney(data.summary.inflow30dCents, { signed: true })),
      el('div', { className: 'kpi-sub' }, 'Deposits, payroll & APY interest'),
    ),
    el(
      'div',
      { className: 'card' },
      el('div', { className: 'kpi-label' }, '30-Day Outflow'),
      el('div', { className: 'kpi-value num' }, fmtMoney(data.summary.outflow30dCents)),
      el('div', { className: 'kpi-sub' }, 'Bill payments & withdrawals'),
    ),
    el(
      'div',
      { className: 'card' },
      el('div', { className: 'kpi-label' }, 'Account Protection'),
      el('div', { className: 'kpi-value', style: 'font-size:21px;margin-top:4px' }, data.user.totpEnabled ? '2FA Verified' : 'Enable 2FA'),
      el(
        'div',
        { className: 'kpi-sub' },
        data.user.totpEnabled ? 'TOTP & recovery codes active' : 'Recommended in Security Center',
      ),
    ),
  );

  // Accounts Row + Spending Breakdown
  const acctCards = data.accounts.map((a) =>
    el(
      'div',
      { className: 'card account-tile' },
      el(
        'div',
        { className: 'account-tile-top' },
        el('div', {}, el('div', { className: 'account-kind' }, `${a.kind} · ${a.apyLabel} APY`), el('h3', {}, a.nickname)),
        el('span', { className: `status-pill ${a.status === 'active' ? 'status-ok' : 'status-danger'}` }, a.status),
      ),
      el('div', { className: 'account-balance num' }, fmtMoney(a.balanceCents)),
      el('div', { className: 'soft mono', style: 'font-size:12.5px' }, `Acct ${a.accountNumberMasked} · Routing ${a.routingNumber}`),
    ),
  );

  const maxSpend = Math.max(1, ...data.spendingByCategory.map((s) => s.totalCents));
  const spendList = data.spendingByCategory.length
    ? el(
        'div',
        { className: 'spend-list' },
        ...data.spendingByCategory.map((s) =>
          el(
            'div',
            {},
            el('div', { className: 'spend-row-top' }, el('span', {}, s.category), el('strong', { className: 'num' }, fmtMoney(s.totalCents))),
            el('div', { className: 'progress-track' }, el('div', { className: 'progress-fill', style: `width:${Math.max(4, Math.round((s.totalCents / maxSpend) * 100))}%` })),
          ),
        ),
      )
    : el('div', { className: 'empty-state' }, 'No spending recorded in the past 30 days.');

  const middle = el(
    'section',
    { className: 'grid-main-side' },
    el('div', { className: 'card' }, el('div', { className: 'card-head' }, el('h2', { className: 'card-title' }, 'Your Accounts'), el('button', { type: 'button', className: 'btn btn-ghost btn-sm', onClick: () => navigate('accounts') }, 'Manage →')), el('div', { className: 'grid-2' }, ...acctCards)),
    el('div', { className: 'card' }, el('div', { className: 'card-head' }, el('h2', { className: 'card-title' }, 'Spending by Category (30d)')), spendList),
  );

  const recentCard = el(
    'section',
    { className: 'card' },
    el('div', { className: 'card-head' }, el('h2', { className: 'card-title' }, 'Recent Ledger Activity'), el('button', { type: 'button', className: 'btn btn-ghost btn-sm', onClick: () => navigate('transactions') }, 'View all →')),
    buildTxTable(data.recentTransactions),
  );

  root.append(hero, kpis, middle, recentCard);
}

/* ---------- 2. Accounts View ---------- */

async function renderAccounts(root) {
  const { accounts } = await apiFetch('/api/accounts');
  state.accounts = accounts;
  clearNode(root);

  const header = el(
    'div',
    { className: 'card-head', style: 'margin-bottom:0' },
    el('p', { className: 'muted' }, 'Account numbers are encrypted at rest with AES-256-GCM. Password verification is required to reveal full details.'),
    el('button', { type: 'button', className: 'btn btn-primary btn-sm', onClick: openNewAccountModal }, '+ Open Account'),
  );

  const grid = el(
    'div',
    { className: 'grid-2' },
    ...accounts.map((a) => {
      const pct = Math.min(100, Math.round((a.dailyUsedCents / Math.max(1, a.dailyLimitCents)) * 100));
      return el(
        'div',
        { className: 'card account-tile' },
        el(
          'div',
          { className: 'account-tile-top' },
          el('div', {}, el('div', { className: 'account-kind' }, `${a.kind} · ${a.apyLabel} APY`), el('h3', { style: 'font-size:18px' }, a.nickname)),
          el('span', { className: `status-pill ${a.status === 'active' ? 'status-ok' : 'status-danger'}` }, a.status),
        ),
        el('div', { className: 'account-balance num' }, fmtMoney(a.balanceCents)),
        el('div', { className: 'mono soft', style: 'font-size:13px' }, `Account: ${a.accountNumberMasked}   |   Routing: ${a.routingNumber}`),
        el(
          'div',
          {},
          el(
            'div',
            { className: 'spend-row-top soft' },
            el('span', {}, 'Daily outbound limit used'),
            el('span', { className: 'num' }, `${fmtMoney(a.dailyUsedCents)} / ${fmtMoney(a.dailyLimitCents)}`),
          ),
          el('div', { className: 'progress-track' }, el('div', { className: 'progress-fill', style: `width:${pct}%` })),
        ),
        el(
          'div',
          { className: 'account-actions' },
          el('button', {
            type: 'button',
            className: 'btn btn-secondary btn-sm',
            onClick: () =>
              openStepUpPasswordModal({
                title: `Reveal ${a.nickname}`,
                description: 'Confirm your password to decrypt and display the full routing & account number. This action is recorded in your audit log.',
                onConfirm: async (password) => {
                  const res = await apiFetch(`/api/accounts/${a.id}/reveal`, { method: 'POST', body: { password } });
                  openDialog(
                    `${a.nickname} Details`,
                    el(
                      'div',
                      { className: 'form-stack' },
                      el('p', { className: 'muted' }, 'Keep your routing and account numbers confidential.'),
                      el('div', {}, el('div', { className: 'kpi-label' }, 'Routing Number'), el('div', { className: 'secret-box' }, res.routingNumber)),
                      el('div', {}, el('div', { className: 'kpi-label' }, 'Full Account Number'), el('div', { className: 'secret-box' }, res.accountNumber)),
                      el('button', { type: 'button', className: 'btn btn-primary btn-block', onClick: closeDialog }, 'Done'),
                    ),
                  );
                },
              }),
          }, 'Reveal Number'),
          el('button', { type: 'button', className: 'btn btn-secondary btn-sm', onClick: () => openLimitModal(a) }, 'Daily Limit'),
          el('button', { type: 'button', className: 'btn btn-ghost btn-sm', onClick: () => { state.txFilters.accountId = a.id; navigate('transactions'); } }, 'Activity →'),
        ),
      );
    }),
  );

  root.append(header, grid);
}

function openNewAccountModal() {
  const errBox = el('div', { className: 'form-error', hidden: true });
  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        showInlineError(errBox, '');
        const fd = new FormData(form);
        try {
          await apiFetch('/api/accounts', {
            method: 'POST',
            body: { nickname: fd.get('nickname'), kind: fd.get('kind') },
          });
          closeDialog();
          toast('New account opened successfully.');
          navigate('accounts');
        } catch (err) {
          showInlineError(errBox, err.message);
        }
      },
    },
    el('label', { className: 'field' }, el('span', {}, 'Account nickname'), el('input', { type: 'text', name: 'nickname', placeholder: 'e.g., Tax Reserve', required: true, minlength: 2 })),
    el(
      'label',
      { className: 'field' },
      el('span', {}, 'Account type'),
      el('select', { name: 'kind' }, el('option', { value: 'savings' }, 'High-Yield Savings (4.65% APY)'), el('option', { value: 'checking' }, 'Checking (0.45% APY)')),
    ),
    errBox,
    el('button', { type: 'submit', className: 'btn btn-primary btn-block' }, 'Open Account'),
  );
  openDialog('Open a New Account', form);
}

function openLimitModal(account) {
  const errBox = el('div', { className: 'form-error', hidden: true });
  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        showInlineError(errBox, '');
        const fd = new FormData(form);
        try {
          await apiFetch(`/api/accounts/${account.id}/limit`, {
            method: 'PATCH',
            body: { dailyLimit: fd.get('dailyLimit') },
          });
          closeDialog();
          toast('Daily outbound transfer limit updated.');
          navigate('accounts');
        } catch (err) {
          showInlineError(errBox, err.message);
        }
      },
    },
    el('p', { className: 'muted' }, `Set the maximum 24-hour outbound transfer limit for ${account.nickname} ($100.00 to $25,000.00).`),
    el('label', { className: 'field' }, el('span', {}, 'Daily limit (USD)'), el('input', { type: 'number', step: '0.01', min: '100', max: '25000', name: 'dailyLimit', value: (account.dailyLimitCents / 100).toFixed(2), required: true })),
    errBox,
    el('button', { type: 'submit', className: 'btn btn-primary btn-block' }, 'Save Limit'),
  );
  openDialog('Adjust Daily Limit', form);
}

/* ---------- 3. Transfers & Move Money View ---------- */

async function renderTransfers(root) {
  const [acctData, benData] = await Promise.all([apiFetch('/api/accounts'), apiFetch('/api/beneficiaries')]);
  state.accounts = acctData.accounts;
  state.beneficiaries = benData.beneficiaries;
  clearNode(root);

  const tabs = [
    ['peer', 'Send to Person'],
    ['own', 'Between My Accounts'],
    ['bill', 'Pay a Bill'],
    ['deposit', 'ACH Deposit'],
    ['withdraw', 'Withdraw'],
  ];

  const tabBar = el(
    'div',
    { className: 'tabs' },
    ...tabs.map(([id, label]) =>
      el(
        'button',
        {
          type: 'button',
          className: `tab-btn${state.transferTab === id ? ' active' : ''}`,
          onClick: () => {
            state.transferTab = id;
            renderTransfers(root);
          },
        },
        label,
      ),
    ),
  );

  const activeAccounts = state.accounts.filter((a) => a.status === 'active');
  const buildAccountOptions = (name, selectedId = null) =>
    el(
      'select',
      { name, required: true },
      ...activeAccounts.map((a) =>
        el('option', { value: a.id, selected: selectedId ? a.id === selectedId : false }, `${a.nickname} (${a.accountNumberMasked}) — ${fmtMoney(a.balanceCents)}`),
      ),
    );

  const card = el('div', { className: 'card' });
  card.appendChild(tabBar);

  if (!activeAccounts.length) {
    card.appendChild(el('div', { className: 'form-error' }, 'You have no active accounts available for transactions.'));
    root.appendChild(card);
    return;
  }

  const errBox = el('div', { className: 'form-error', hidden: true });
  const idemKey = newIdempotencyKey(state.transferTab);

  if (state.transferTab === 'peer') {
    const emailInput = el('input', { type: 'email', name: 'recipientEmail', placeholder: 'marcus.chen@meridian.test', required: true });
    const benPills = state.beneficiaries.length
      ? el(
          'div',
          { className: 'form-stack', style: 'gap:8px' },
          el('span', { className: 'kpi-label', style: 'margin:0' }, 'Saved beneficiaries'),
          el(
            'div',
            { className: 'pill-row' },
            ...state.beneficiaries.map((b) =>
              el('button', { type: 'button', className: 'chip-btn', onClick: () => { emailInput.value = b.recipientEmail; } }, `${b.displayName} (••${b.accountLast4})`),
            ),
          ),
        )
      : null;

    const form = el(
      'form',
      {
        className: 'form-stack',
        style: 'max-width:560px',
        onSubmit: async (e) => {
          e.preventDefault();
          showInlineError(errBox, '');
          const fd = new FormData(form);
          const btn = form.querySelector('button[type="submit"]');
          btn.disabled = true;
          try {
            const res = await apiFetch('/api/transfers', {
              method: 'POST',
              idempotencyKey: idemKey,
              body: {
                mode: 'peer',
                fromAccountId: fd.get('fromAccountId'),
                recipientEmail: fd.get('recipientEmail'),
                amount: fd.get('amount'),
                memo: fd.get('memo'),
                saveBeneficiary: form.querySelector('input[name="saveBeneficiary"]').checked,
              },
            });
            toast(`Sent ${fmtMoney(res.transfer.amountCents)} to ${res.transfer.recipient} (${res.transfer.reference})`);
            await renderTransfers(root);
          } catch (err) {
            showInlineError(errBox, err.message);
          } finally {
            btn.disabled = false;
          }
        },
      },
      el('label', { className: 'field' }, el('span', {}, 'From account'), buildAccountOptions('fromAccountId')),
      benPills,
      el('label', { className: 'field' }, el('span', {}, 'Recipient email'), emailInput),
      el(
        'div',
        { className: 'form-grid' },
        el('label', { className: 'field' }, el('span', {}, 'Amount (USD)'), el('input', { type: 'number', name: 'amount', step: '0.01', min: '0.01', max: '25000', placeholder: '100.00', required: true })),
        el('label', { className: 'field' }, el('span', {}, 'Memo'), el('input', { type: 'text', name: 'memo', maxlength: 140, placeholder: 'Dinner split, invoice, etc.' })),
      ),
      el('label', { className: 'checkbox-row' }, el('input', { type: 'checkbox', name: 'saveBeneficiary' }), 'Save recipient as a beneficiary'),
      errBox,
      el('button', { type: 'submit', className: 'btn btn-primary' }, 'Send Instant Transfer'),
      el('p', { className: 'soft', style: 'font-size:12px' }, `Protected by idempotency key (${idemKey.slice(0, 18)}…) to prevent duplicate charges.`),
    );
    card.appendChild(form);
  } else if (state.transferTab === 'own') {
    if (activeAccounts.length < 2) {
      card.appendChild(el('div', { className: 'empty-state' }, 'Open a second account in the Accounts tab to transfer between your own accounts.'));
    } else {
      const form = el(
        'form',
        {
          className: 'form-stack',
          style: 'max-width:560px',
          onSubmit: async (e) => {
            e.preventDefault();
            showInlineError(errBox, '');
            const fd = new FormData(form);
            const btn = form.querySelector('button[type="submit"]');
            btn.disabled = true;
            try {
              const res = await apiFetch('/api/transfers', {
                method: 'POST',
                idempotencyKey: idemKey,
                body: {
                  mode: 'own',
                  fromAccountId: fd.get('fromAccountId'),
                  toAccountId: fd.get('toAccountId'),
                  amount: fd.get('amount'),
                  memo: fd.get('memo'),
                },
              });
              toast(`Moved ${fmtMoney(res.transfer.amountCents)} to ${res.transfer.recipient}.`);
              await renderTransfers(root);
            } catch (err) {
              showInlineError(errBox, err.message);
            } finally {
              btn.disabled = false;
            }
          },
        },
        el('label', { className: 'field' }, el('span', {}, 'From account'), buildAccountOptions('fromAccountId', activeAccounts[0].id)),
        el('label', { className: 'field' }, el('span', {}, 'To account'), buildAccountOptions('toAccountId', activeAccounts[1].id)),
        el(
          'div',
          { className: 'form-grid' },
          el('label', { className: 'field' }, el('span', {}, 'Amount (USD)'), el('input', { type: 'number', name: 'amount', step: '0.01', min: '0.01', max: '25000', placeholder: '250.00', required: true })),
          el('label', { className: 'field' }, el('span', {}, 'Memo'), el('input', { type: 'text', name: 'memo', maxlength: 140, placeholder: 'Savings allocation' })),
        ),
        errBox,
        el('button', { type: 'submit', className: 'btn btn-primary' }, 'Transfer Between Accounts'),
      );
      card.appendChild(form);
    }
  } else if (state.transferTab === 'bill') {
    const form = el(
      'form',
      {
        className: 'form-stack',
        style: 'max-width:560px',
        onSubmit: async (e) => {
          e.preventDefault();
          showInlineError(errBox, '');
          const fd = new FormData(form);
          const btn = form.querySelector('button[type="submit"]');
          btn.disabled = true;
          try {
            const res = await apiFetch('/api/bill-pay', {
              method: 'POST',
              idempotencyKey: idemKey,
              body: {
                accountId: fd.get('accountId'),
                payee: fd.get('payee'),
                category: fd.get('category'),
                amount: fd.get('amount'),
                memo: fd.get('memo'),
              },
            });
            toast(`Paid ${fmtMoney(res.amountCents)} to ${res.payee} (${res.reference}).`);
            await renderTransfers(root);
          } catch (err) {
            showInlineError(errBox, err.message);
          } finally {
            btn.disabled = false;
          }
        },
      },
      el('label', { className: 'field' }, el('span', {}, 'Pay from'), buildAccountOptions('accountId')),
      el(
        'div',
        { className: 'form-grid' },
        el('label', { className: 'field' }, el('span', {}, 'Payee / Biller'), el('input', { type: 'text', name: 'payee', placeholder: 'Pacific Grid Electric', required: true })),
        el(
          'label',
          { className: 'field' },
          el('span', {}, 'Category'),
          el(
            'select',
            { name: 'category' },
            ...['Utilities', 'Housing', 'Groceries', 'Dining', 'Software', 'Wellness', 'Insurance', 'Other'].map((c) => el('option', { value: c }, c)),
          ),
        ),
      ),
      el(
        'div',
        { className: 'form-grid' },
        el('label', { className: 'field' }, el('span', {}, 'Amount (USD)'), el('input', { type: 'number', name: 'amount', step: '0.01', min: '0.01', max: '25000', placeholder: '85.00', required: true })),
        el('label', { className: 'field' }, el('span', {}, 'Memo / Invoice #'), el('input', { type: 'text', name: 'memo', maxlength: 120, placeholder: 'Optional reference' })),
      ),
      errBox,
      el('button', { type: 'submit', className: 'btn btn-primary' }, 'Submit Bill Payment'),
    );
    card.appendChild(form);
  } else if (state.transferTab === 'deposit') {
    const form = el(
      'form',
      {
        className: 'form-stack',
        style: 'max-width:560px',
        onSubmit: async (e) => {
          e.preventDefault();
          showInlineError(errBox, '');
          const fd = new FormData(form);
          const btn = form.querySelector('button[type="submit"]');
          btn.disabled = true;
          try {
            const res = await apiFetch('/api/deposits', {
              method: 'POST',
              idempotencyKey: idemKey,
              body: { accountId: fd.get('accountId'), source: fd.get('source'), amount: fd.get('amount') },
            });
            toast(`Deposited ${fmtMoney(res.amountCents)} (${res.reference}).`);
            await renderTransfers(root);
          } catch (err) {
            showInlineError(errBox, err.message);
          } finally {
            btn.disabled = false;
          }
        },
      },
      el('p', { className: 'muted' }, 'Simulates an external bank deposit settled through Elite Bank Clearing (max $10,000 per deposit).'),
      el('label', { className: 'field' }, el('span', {}, 'Deposit into'), buildAccountOptions('accountId')),
      el('label', { className: 'field' }, el('span', {}, 'Funding source'), el('input', { type: 'text', name: 'source', value: 'External Bank ACH', required: true })),
      el('label', { className: 'field' }, el('span', {}, 'Amount (USD)'), el('input', { type: 'number', name: 'amount', step: '0.01', min: '0.01', max: '10000', placeholder: '500.00', required: true })),
      errBox,
      el('button', { type: 'submit', className: 'btn btn-primary' }, 'Initiate ACH Deposit'),
    );
    card.appendChild(form);
  } else if (state.transferTab === 'withdraw') {
    const form = el(
      'form',
      {
        className: 'form-stack',
        style: 'max-width:560px',
        onSubmit: async (e) => {
          e.preventDefault();
          showInlineError(errBox, '');
          const fd = new FormData(form);
          const btn = form.querySelector('button[type="submit"]');
          btn.disabled = true;
          try {
            const res = await apiFetch('/api/withdrawals', {
              method: 'POST',
              idempotencyKey: idemKey,
              body: { accountId: fd.get('accountId'), memo: fd.get('memo'), amount: fd.get('amount') },
            });
            toast(`Withdrew ${fmtMoney(res.amountCents)} (${res.reference}).`);
            await renderTransfers(root);
          } catch (err) {
            showInlineError(errBox, err.message);
          } finally {
            btn.disabled = false;
          }
        },
      },
      el('p', { className: 'muted' }, 'Withdraw funds via simulated ACH / ATM clearing. Subject to available balance and daily outbound limits.'),
      el('label', { className: 'field' }, el('span', {}, 'Withdraw from'), buildAccountOptions('accountId')),
      el('label', { className: 'field' }, el('span', {}, 'Amount (USD)'), el('input', { type: 'number', name: 'amount', step: '0.01', min: '0.01', max: '5000', placeholder: '200.00', required: true })),
      el('label', { className: 'field' }, el('span', {}, 'Note'), el('input', { type: 'text', name: 'memo', placeholder: 'ATM / External withdrawal' })),
      errBox,
      el('button', { type: 'submit', className: 'btn btn-primary' }, 'Complete Withdrawal'),
    );
    card.appendChild(form);
  }

  root.appendChild(card);

  // Saved Beneficiaries Management
  if (state.beneficiaries.length) {
    const benCard = el(
      'section',
      { className: 'card' },
      el('div', { className: 'card-head' }, el('h2', { className: 'card-title' }, 'Saved Beneficiaries')),
      el(
        'div',
        { className: 'table-wrap' },
        el(
          'table',
          {},
          el('thead', {}, el('tr', {}, el('th', {}, 'Name'), el('th', {}, 'Email'), el('th', {}, 'Bank'), el('th', { className: 'right' }, 'Action'))),
          el(
            'tbody',
            {},
            ...state.beneficiaries.map((b) =>
              el(
                'tr',
                {},
                el('td', { style: 'font-weight:600' }, b.displayName),
                el('td', { className: 'mono soft' }, b.recipientEmail),
                el('td', { className: 'soft' }, `${b.bankName} ••${b.accountLast4}`),
                el(
                  'td',
                  { className: 'right' },
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'btn btn-ghost btn-sm text-neg',
                      onClick: async () => {
                        await apiFetch(`/api/beneficiaries/${b.id}`, { method: 'DELETE' });
                        toast('Beneficiary removed.');
                        renderTransfers(root);
                      },
                    },
                    'Remove',
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
    root.appendChild(benCard);
  }
}

/* ---------- 4. Transactions / Activity View ---------- */

async function renderTransactions(root) {
  if (!state.accounts.length) {
    const d = await apiFetch('/api/accounts');
    state.accounts = d.accounts;
  }

  const params = new URLSearchParams();
  if (state.txFilters.accountId) params.set('accountId', state.txFilters.accountId);
  if (state.txFilters.kind) params.set('kind', state.txFilters.kind);
  if (state.txFilters.category) params.set('category', state.txFilters.category);
  if (state.txFilters.search) params.set('search', state.txFilters.search);
  params.set('limit', '100');

  const data = await apiFetch(`/api/transactions?${params.toString()}`);
  clearNode(root);

  const searchInput = el('input', { type: 'search', placeholder: 'Search merchant, memo, or reference…', value: state.txFilters.search });
  const acctSelect = el(
    'select',
    {},
    el('option', { value: '' }, 'All accounts'),
    ...state.accounts.map((a) => el('option', { value: a.id, selected: state.txFilters.accountId === a.id }, a.nickname)),
  );
  const kindSelect = el(
    'select',
    {},
    el('option', { value: '' }, 'All types'),
    ...['transfer', 'deposit', 'withdrawal', 'bill_pay', 'goal_contribution', 'interest'].map((k) =>
      el('option', { value: k, selected: state.txFilters.kind === k }, k.replace(/_/g, ' ')),
    ),
  );

  const applyFilters = () => {
    state.txFilters.search = searchInput.value.trim();
    state.txFilters.accountId = acctSelect.value;
    state.txFilters.kind = kindSelect.value;
    renderTransactions(root);
  };

  searchInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') applyFilters();
  });
  acctSelect.addEventListener('change', applyFilters);
  kindSelect.addEventListener('change', applyFilters);

  const exportUrl = `/api/transactions/export?${params.toString()}`;
  const card = el(
    'section',
    { className: 'card' },
    el(
      'div',
      { className: 'card-head' },
      el('h2', { className: 'card-title' }, `Ledger Statements (${data.total})`),
      el('a', { className: 'btn btn-secondary btn-sm', href: exportUrl, download: 'elite-bank-statement.csv' }, '↓ Export Safe CSV'),
    ),
    el(
      'div',
      { className: 'filter-bar' },
      searchInput,
      acctSelect,
      kindSelect,
      el('button', { type: 'button', className: 'btn btn-primary btn-sm', onClick: applyFilters }, 'Filter'),
      el('button', { type: 'button', className: 'btn btn-ghost btn-sm', onClick: () => { state.txFilters = { accountId: '', kind: '', category: '', search: '' }; renderTransactions(root); } }, 'Reset'),
    ),
    buildTxTable(data.transactions),
  );

  root.appendChild(card);
}

/* ---------- 5. Virtual Cards View ---------- */

async function renderCards(root) {
  const { cards } = await apiFetch('/api/cards');
  state.cards = cards;
  clearNode(root);

  if (!cards.length) {
    root.appendChild(el('div', { className: 'card empty-state' }, 'No virtual cards issued yet.'));
    return;
  }

  for (const card of cards) {
    const isFrozen = card.status === 'frozen';
    const visual = el(
      'div',
      { className: `bank-card${isFrozen ? ' frozen' : ''}` },
      el('div', { className: 'bank-card-top' }, el('span', { style: 'font-weight:700;letter-spacing:-0.01em' }, 'Elite Bank'), el('span', { className: `status-pill ${isFrozen ? 'status-warn' : 'status-ok'}` }, isFrozen ? 'Frozen' : 'Active')),
      el('div', { className: 'bank-card-chip' }),
      el('div', { className: 'bank-card-number' }, card.panMasked),
      el(
        'div',
        { className: 'bank-card-bottom' },
        el('div', {}, el('div', { className: 'bank-card-meta-label' }, 'Cardholder'), el('div', { className: 'bank-card-meta-val' }, state.user.fullName)),
        el('div', {}, el('div', { className: 'bank-card-meta-label' }, 'Expires'), el('div', { className: 'bank-card-meta-val num' }, `${card.expMonth}/${String(card.expYear).slice(-2)}`)),
        el('div', { style: 'font-size:18px;font-weight:800;letter-spacing:0.06em' }, card.brand),
      ),
    );

    const makeToggle = (label, desc, checked, key) => {
      const input = el('input', {
        type: 'checkbox',
        checked,
        onChange: async () => {
          try {
            await apiFetch(`/api/cards/${card.id}`, { method: 'PATCH', body: { [key]: input.checked } });
            toast(`${label} ${input.checked ? 'enabled' : 'disabled'}.`);
          } catch (err) {
            input.checked = !input.checked;
            toast(err.message, 'error');
          }
        },
      });
      return el(
        'div',
        { className: 'toggle-row' },
        el('div', {}, el('div', { style: 'font-weight:600;font-size:14px' }, label), el('div', { className: 'soft', style: 'font-size:12.5px' }, desc)),
        el('label', { className: 'switch' }, input, el('span', { className: 'slider' })),
      );
    };

    const controls = el(
      'div',
      { className: 'card' },
      el('div', { className: 'card-head' }, el('h3', { className: 'card-title' }, `${card.label} Controls`), el('span', { className: 'num soft', style: 'font-size:13px' }, `Limit ${fmtMoney(card.cardLimitCents)}`)),
      makeToggle('Contactless (Tap to Pay)', 'NFC payments at physical terminals', card.contactlessEnabled, 'contactlessEnabled'),
      makeToggle('Online & App Payments', 'E-commerce and recurring card-not-present charges', card.onlineEnabled, 'onlineEnabled'),
      makeToggle('International Spending', 'Foreign currency merchant authorizations', card.internationalEnabled, 'internationalEnabled'),
      el(
        'div',
        { className: 'account-actions', style: 'margin-top:16px' },
        el('button', {
          type: 'button',
          className: `btn ${isFrozen ? 'btn-primary' : 'btn-secondary'} btn-sm`,
          onClick: async () => {
            await apiFetch(`/api/cards/${card.id}`, { method: 'PATCH', body: { status: isFrozen ? 'active' : 'frozen' } });
            toast(isFrozen ? 'Card unfrozen and ready for use.' : 'Card frozen immediately.');
            renderCards(root);
          },
        }, isFrozen ? 'Unfreeze Card' : 'Freeze Card'),
        el('button', {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: () =>
            openStepUpPasswordModal({
              title: 'Reveal Virtual Card Details',
              description: 'Confirm your password to decrypt the full PAN and CVV. This event is logged in your audit history.',
              onConfirm: async (password) => {
                const res = await apiFetch(`/api/cards/${card.id}/reveal`, { method: 'POST', body: { password } });
                const grouped = res.pan.replace(/(.{4})/g, '$1 ').trim();
                openDialog(
                  'Decrypted Card Details',
                  el(
                    'div',
                    { className: 'form-stack' },
                    el('div', {}, el('div', { className: 'kpi-label' }, 'Card Number (Synthetic Test PAN)'), el('div', { className: 'secret-box' }, grouped)),
                    el(
                      'div',
                      { className: 'grid-2' },
                      el('div', {}, el('div', { className: 'kpi-label' }, 'Expiration'), el('div', { className: 'secret-box' }, `${res.expMonth}/${res.expYear}`)),
                      el('div', {}, el('div', { className: 'kpi-label' }, 'CVV'), el('div', { className: 'secret-box' }, res.cvv)),
                    ),
                    el('button', { type: 'button', className: 'btn btn-primary btn-block', onClick: closeDialog }, 'Hide & Close'),
                  ),
                );
              },
            }),
        }, 'Reveal PAN / CVV'),
        el('button', {
          type: 'button',
          className: 'btn btn-danger-outline btn-sm',
          onClick: () =>
            openDialog(
              'Replace Compromised Card?',
              el(
                'div',
                { className: 'form-stack' },
                el('p', { className: 'muted' }, 'This permanently retires card ending in ' + card.last4 + ' and immediately issues a new encrypted virtual card number and CVV.'),
                el(
                  'div',
                  { className: 'account-actions' },
                  el('button', {
                    type: 'button',
                    className: 'btn btn-danger',
                    onClick: async () => {
                      const res = await apiFetch(`/api/cards/${card.id}/replace`, { method: 'POST' });
                      closeDialog();
                      toast(`Card rotated. New card ends in ${res.card.last4}.`);
                      renderCards(root);
                    },
                  }, 'Rotate Card Now'),
                  el('button', { type: 'button', className: 'btn btn-ghost', onClick: closeDialog }, 'Cancel'),
                ),
              ),
            ),
        }, 'Replace Card'),
      ),
    );

    root.appendChild(el('section', { className: 'grid-main-side', style: 'align-items:start' }, visual, controls));
  }
}

/* ---------- 6. Savings Goals View ---------- */

async function renderGoals(root) {
  const [goalsRes, acctRes] = await Promise.all([apiFetch('/api/goals'), apiFetch('/api/accounts')]);
  state.goals = goalsRes.goals;
  state.accounts = acctRes.accounts;
  clearNode(root);

  root.appendChild(
    el(
      'div',
      { className: 'card-head', style: 'margin-bottom:0' },
      el('p', { className: 'muted' }, 'Set savings goals and move money from any active Elite Bank account.'),
      el('button', { type: 'button', className: 'btn btn-primary btn-sm', onClick: () => openNewGoalModal(root) }, '+ New Goal'),
    ),
  );

  if (!state.goals.length) {
    root.appendChild(el('div', { className: 'card empty-state' }, 'No savings goals yet. Create one to start tracking progress!'));
    return;
  }

  const grid = el(
    'div',
    { className: 'grid-2' },
    ...state.goals.map((g) => {
      const pct = Math.min(100, Math.round((g.savedCents / Math.max(1, g.targetCents)) * 100));
      return el(
        'div',
        { className: 'card account-tile' },
        el(
          'div',
          { className: 'account-tile-top' },
          el('div', {}, el('div', { className: 'account-kind' }, `${g.category}${g.targetDate ? ` · Target ${g.targetDate}` : ''}`), el('h3', {}, g.title)),
          el('span', { className: `status-pill ${pct >= 100 ? 'status-ok' : 'status-info'}` }, `${pct}%`),
        ),
        el('div', { className: 'num', style: 'font-size:22px;font-weight:700' }, `${fmtMoney(g.savedCents)} `, el('span', { className: 'soft', style: 'font-size:14px;font-weight:500' }, `of ${fmtMoney(g.targetCents)}`)),
        el('div', { className: 'progress-track' }, el('div', { className: 'progress-fill', style: `width:${pct}%` })),
        el(
          'div',
          { className: 'account-actions' },
          el('button', { type: 'button', className: 'btn btn-primary btn-sm', onClick: () => openContributeGoalModal(g, root) }, '+ Contribute'),
          el('button', {
            type: 'button',
            className: 'btn btn-ghost btn-sm text-neg',
            onClick: async () => {
              await apiFetch(`/api/goals/${g.id}`, { method: 'DELETE' });
              toast('Savings goal removed.');
              renderGoals(root);
            },
          }, 'Delete'),
        ),
      );
    }),
  );

  root.appendChild(grid);
}

function openNewGoalModal(root) {
  const errBox = el('div', { className: 'form-error', hidden: true });
  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        showInlineError(errBox, '');
        const fd = new FormData(form);
        try {
          await apiFetch('/api/goals', {
            method: 'POST',
            body: {
              title: fd.get('title'),
              category: fd.get('category'),
              targetAmount: fd.get('targetAmount'),
              targetDate: fd.get('targetDate'),
              linkedAccountId: fd.get('linkedAccountId'),
            },
          });
          closeDialog();
          toast('Savings goal created.');
          renderGoals(root);
        } catch (err) {
          showInlineError(errBox, err.message);
        }
      },
    },
    el('label', { className: 'field' }, el('span', {}, 'Goal title'), el('input', { type: 'text', name: 'title', placeholder: 'Home Down Payment', required: true })),
    el(
      'div',
      { className: 'form-grid' },
      el('label', { className: 'field' }, el('span', {}, 'Category'), el('select', { name: 'category' }, ...['Safety', 'Travel', 'Home', 'Education', 'Equipment', 'Savings'].map((c) => el('option', { value: c }, c)))),
      el('label', { className: 'field' }, el('span', {}, 'Target amount (USD)'), el('input', { type: 'number', name: 'targetAmount', step: '0.01', min: '10', required: true })),
    ),
    el('label', { className: 'field' }, el('span', {}, 'Linked account'), el('select', { name: 'linkedAccountId' }, ...state.accounts.map((a) => el('option', { value: a.id }, a.nickname)))),
    el('label', { className: 'field' }, el('span', {}, 'Target date (optional)'), el('input', { type: 'date', name: 'targetDate' })),
    errBox,
    el('button', { type: 'submit', className: 'btn btn-primary btn-block' }, 'Create Goal'),
  );
  openDialog('New Savings Goal', form);
}

function openContributeGoalModal(goal, root) {
  const errBox = el('div', { className: 'form-error', hidden: true });
  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        showInlineError(errBox, '');
        const fd = new FormData(form);
        try {
          await apiFetch(`/api/goals/${goal.id}/contribute`, {
            method: 'POST',
            body: { fromAccountId: fd.get('fromAccountId'), amount: fd.get('amount') },
          });
          closeDialog();
          toast(`Allocated funds toward "${goal.title}".`);
          renderGoals(root);
        } catch (err) {
          showInlineError(errBox, err.message);
        }
      },
    },
    el('label', { className: 'field' }, el('span', {}, 'Fund from account'), el('select', { name: 'fromAccountId' }, ...state.accounts.filter((a) => a.status === 'active').map((a) => el('option', { value: a.id }, `${a.nickname} — ${fmtMoney(a.balanceCents)}`)))),
    el('label', { className: 'field' }, el('span', {}, 'Amount (USD)'), el('input', { type: 'number', name: 'amount', step: '0.01', min: '0.01', required: true })),
    errBox,
    el('button', { type: 'submit', className: 'btn btn-primary btn-block' }, 'Contribute'),
  );
  openDialog(`Contribute to ${goal.title}`, form);
}

/* ---------- 7. Security Center View ---------- */

async function renderSecurity(root) {
  const [sesRes, audRes] = await Promise.all([apiFetch('/api/security/sessions'), apiFetch('/api/security/audit')]);
  clearNode(root);

  // TOTP Card
  const mfaCard = el(
    'section',
    { className: 'card form-stack' },
    el(
      'div',
      { className: 'card-head', style: 'margin-bottom:0' },
      el('h2', { className: 'card-title' }, 'Two-Factor Authentication (TOTP)'),
      el('span', { className: `status-pill ${state.user.totpEnabled ? 'status-ok' : 'status-warn'}` }, state.user.totpEnabled ? 'Enabled' : 'Disabled'),
    ),
    el('p', { className: 'muted', style: 'font-size:13.5px' }, 'Protect sign-ins with RFC 6238 time-based one-time passwords (Google Authenticator, 1Password, Authy). Secrets are encrypted at rest with AES-256-GCM.'),
    state.user.totpEnabled
      ? el(
          'button',
          {
            type: 'button',
            className: 'btn btn-danger-outline btn-sm',
            style: 'align-self:flex-start',
            onClick: () => openDisableMfaModal(root),
          },
          'Disable 2FA',
        )
      : el(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            style: 'align-self:flex-start',
            onClick: async () => {
              const setup = await apiFetch('/api/auth/mfa/setup', { method: 'POST' });
              openEnableMfaModal(setup, root);
            },
          },
          'Set up Authenticator App',
        ),
  );

  // Password Change Card
  const pwErr = el('div', { className: 'form-error', hidden: true });
  const newPwInput = el('input', { type: 'password', name: 'newPassword', required: true, minlength: 12, autocomplete: 'new-password' });
  const pwBar = el('div', { className: 'pw-meter-bar' });
  const pwHint = el('small', { className: 'muted' }, 'Use 12+ characters with upper, lower, digit, and symbol.');
  attachPasswordMeter(newPwInput, pwBar, pwHint);

  const pwForm = el(
    'form',
    {
      className: 'card form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        showInlineError(pwErr, '');
        const fd = new FormData(pwForm);
        try {
          await apiFetch('/api/auth/password', {
            method: 'POST',
            body: { currentPassword: fd.get('currentPassword'), newPassword: fd.get('newPassword') },
          });
          pwForm.reset();
          pwBar.style.width = '0%';
          toast('Password updated and all other device sessions revoked.');
        } catch (err) {
          showInlineError(pwErr, err.message);
        }
      },
    },
    el('h2', { className: 'card-title' }, 'Change Password'),
    el('label', { className: 'field' }, el('span', {}, 'Current password'), el('input', { type: 'password', name: 'currentPassword', required: true, autocomplete: 'current-password' })),
    el('label', { className: 'field' }, el('span', {}, 'New password'), newPwInput, el('div', { className: 'pw-meter' }, pwBar), pwHint),
    pwErr,
    el('button', { type: 'submit', className: 'btn btn-secondary', style: 'align-self:flex-start' }, 'Update Password & Rotate Session'),
  );

  // Active Sessions
  const sesCard = el(
    'section',
    { className: 'card' },
    el(
      'div',
      { className: 'card-head' },
      el('h2', { className: 'card-title' }, `Active Sessions (${sesRes.sessions.length})`),
      el('button', {
        type: 'button',
        className: 'btn btn-danger-outline btn-sm',
        onClick: async () => {
          await apiFetch('/api/auth/logout-all', { method: 'POST' });
          toast('All device sessions revoked.');
          handleLogout();
        },
      }, 'Sign out everywhere'),
    ),
    el(
      'div',
      { className: 'table-wrap' },
      el(
        'table',
        {},
        el('thead', {}, el('tr', {}, el('th', {}, 'Device / User-Agent'), el('th', {}, 'IP'), el('th', {}, 'Last Active'), el('th', { className: 'right' }, 'Action'))),
        el(
          'tbody',
          {},
          ...sesRes.sessions.map((s) =>
            el(
              'tr',
              {},
              el('td', {}, s.userAgent.slice(0, 64), s.current ? el('span', { className: 'status-pill status-ok', style: 'margin-left:8px' }, 'Current') : null),
              el('td', { className: 'mono soft' }, s.ip),
              el('td', { className: 'soft' }, fmtDateTime(s.lastActiveAt)),
              el(
                'td',
                { className: 'right' },
                el('button', {
                  type: 'button',
                  className: 'btn btn-ghost btn-sm text-neg',
                  onClick: async () => {
                    const r = await apiFetch(`/api/security/sessions/${s.id}`, { method: 'DELETE' });
                    if (r.revokedCurrent) handleLogout();
                    else {
                      toast('Session revoked.');
                      renderSecurity(root);
                    }
                  },
                }, 'Revoke'),
              ),
            ),
          ),
        ),
      ),
    ),
  );

  // Personal Audit Log
  const auditCard = el(
    'section',
    { className: 'card' },
    el('div', { className: 'card-head' }, el('h2', { className: 'card-title' }, 'Personal Security Audit Log')),
    el(
      'div',
      { className: 'table-wrap' },
      el(
        'table',
        {},
        el('thead', {}, el('tr', {}, el('th', {}, 'Time'), el('th', {}, 'Event'), el('th', {}, 'Outcome'), el('th', {}, 'IP'), el('th', {}, 'Hash'))),
        el(
          'tbody',
          {},
          ...audRes.events.map((ev) =>
            el(
              'tr',
              {},
              el('td', { className: 'soft', style: 'white-space:nowrap' }, fmtDateTime(ev.createdAt)),
              el('td', { className: 'mono', style: 'font-size:12.5px' }, ev.action),
              el('td', {}, el('span', { className: `status-pill ${ev.outcome === 'success' ? 'status-ok' : ev.outcome === 'info' ? 'status-info' : 'status-danger'}` }, ev.outcome)),
              el('td', { className: 'mono soft' }, ev.ip),
              el('td', { className: 'mono soft' }, ev.hashPreview),
            ),
          ),
        ),
      ),
    ),
  );

  root.append(el('section', { className: 'grid-2' }, mfaCard, pwForm), sesCard, auditCard);
}

function openEnableMfaModal(setup, root) {
  const errBox = el('div', { className: 'form-error', hidden: true });
  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        showInlineError(errBox, '');
        const fd = new FormData(form);
        try {
          const res = await apiFetch('/api/auth/mfa/enable', { method: 'POST', body: { code: fd.get('code') } });
          state.user.totpEnabled = true;
          syncHeaderUser();
          openDialog(
            'Save Your Recovery Codes',
            el(
              'div',
              { className: 'form-stack' },
              el('p', { className: 'muted' }, 'Store these one-time recovery codes in a safe place. Each code is hashed with scrypt and can only be used once.'),
              el('div', { className: 'recovery-grid' }, ...res.recoveryCodes.map((c) => el('div', { className: 'recovery-code' }, c))),
              el('button', { type: 'button', className: 'btn btn-primary btn-block', onClick: () => { closeDialog(); renderSecurity(root); } }, 'I have saved these codes'),
            ),
          );
          toast('Two-factor authentication enabled!');
        } catch (err) {
          showInlineError(errBox, err.message);
        }
      },
    },
    el('p', { className: 'muted' }, 'Add this Base32 secret manually to your authenticator app (SHA-1, 6 digits, 30s period), then enter the generated code to confirm.'),
    el('div', {}, el('div', { className: 'kpi-label' }, 'Manual Setup Key'), el('div', { className: 'secret-box' }, setup.secret)),
    el('label', { className: 'field' }, el('span', {}, '6-digit verification code'), el('input', { type: 'text', name: 'code', className: 'code-input', placeholder: '000000', maxlength: 6, required: true })),
    errBox,
    el('button', { type: 'submit', className: 'btn btn-primary btn-block' }, 'Verify & Enable 2FA'),
  );
  openDialog('Enable Authenticator 2FA', form);
}

function openDisableMfaModal(root) {
  const errBox = el('div', { className: 'form-error', hidden: true });
  const form = el(
    'form',
    {
      className: 'form-stack',
      onSubmit: async (e) => {
        e.preventDefault();
        showInlineError(errBox, '');
        const fd = new FormData(form);
        try {
          await apiFetch('/api/auth/mfa/disable', { method: 'POST', body: { password: fd.get('password'), code: fd.get('code') } });
          state.user.totpEnabled = false;
          syncHeaderUser();
          closeDialog();
          toast('Two-factor authentication disabled.');
          renderSecurity(root);
        } catch (err) {
          showInlineError(errBox, err.message);
        }
      },
    },
    el('p', { className: 'muted' }, 'Confirm your password and a valid authenticator (or recovery) code to disable 2FA.'),
    el('label', { className: 'field' }, el('span', {}, 'Password'), el('input', { type: 'password', name: 'password', required: true })),
    el('label', { className: 'field' }, el('span', {}, '6-digit code or recovery code'), el('input', { type: 'text', name: 'code', required: true })),
    errBox,
    el('button', { type: 'submit', className: 'btn btn-danger btn-block' }, 'Disable 2FA'),
  );
  openDialog('Disable Two-Factor Auth', form);
}

/* ---------- 8. Admin & Compliance Console ---------- */

async function renderAdmin(root) {
  const [ov, usr, aud] = await Promise.all([apiFetch('/api/admin/overview'), apiFetch('/api/admin/users'), apiFetch('/api/admin/audit')]);
  clearNode(root);

  const integrityCard = el(
    'section',
    { className: 'grid-2' },
    el(
      'div',
      { className: 'card form-stack', style: 'gap:8px' },
      el('div', { className: 'card-head', style: 'margin-bottom:0' }, el('h3', { className: 'card-title' }, 'Double-Entry Ledger Invariant'), el('span', { className: `status-pill ${ov.ledgerIntegrity.valid ? 'status-ok' : 'status-danger'}` }, ov.ledgerIntegrity.valid ? 'VERIFIED' : 'ALERT')),
      el('div', { className: 'mono', style: 'font-size:13px' }, `Global sum: ${fmtMoney(ov.ledgerIntegrity.globalSumCents)} · ${ov.ledgerIntegrity.journalCount} journals · ${ov.ledgerIntegrity.entryCount} postings`),
      el('div', { className: 'soft', style: 'font-size:12.5px' }, `Unbalanced: ${ov.ledgerIntegrity.unbalancedJournals} · Drift: ${ov.ledgerIntegrity.driftAccounts} · Negative customer: ${ov.ledgerIntegrity.negativeCustomerAccounts}`),
    ),
    el(
      'div',
      { className: 'card form-stack', style: 'gap:8px' },
      el('div', { className: 'card-head', style: 'margin-bottom:0' }, el('h3', { className: 'card-title' }, 'SHA-256 Audit Chain Integrity'), el('span', { className: `status-pill ${ov.auditIntegrity.valid ? 'status-ok' : 'status-danger'}` }, ov.auditIntegrity.valid ? 'INTACT' : 'TAMPERED')),
      el('div', { className: 'mono', style: 'font-size:13px' }, `Verified ${ov.auditIntegrity.totalEntries} sequential entries`),
      el('div', { className: 'soft mono', style: 'font-size:12px' }, `Head: ${(ov.auditIntegrity.headHash || '').slice(0, 28)}…`),
    ),
  );

  const kpis = el(
    'section',
    { className: 'grid-3' },
    el('div', { className: 'card' }, el('div', { className: 'kpi-label' }, 'Total Customer Deposits'), el('div', { className: 'kpi-value num' }, fmtMoney(ov.metrics.totalDepositsCents))),
    el('div', { className: 'card' }, el('div', { className: 'kpi-label' }, 'Registered Profiles'), el('div', { className: 'kpi-value num' }, String(ov.metrics.totalUsers)), el('div', { className: 'kpi-sub' }, `${ov.metrics.mfaUsers} with 2FA · ${ov.metrics.frozenUsers} frozen`)),
    el('div', { className: 'card' }, el('div', { className: 'kpi-label' }, 'Security Alerts (24h)'), el('div', { className: 'kpi-value num' }, String(ov.metrics.securityAlerts24h)), el('div', { className: 'kpi-sub' }, 'Denied & failed auth/access events')),
  );

  const usersCard = el(
    'section',
    { className: 'card' },
    el('div', { className: 'card-head' }, el('h2', { className: 'card-title' }, 'Customer Directory & Controls')),
    el(
      'div',
      { className: 'table-wrap' },
      el(
        'table',
        {},
        el('thead', {}, el('tr', {}, el('th', {}, 'Customer'), el('th', {}, 'Role'), el('th', {}, '2FA'), el('th', {}, 'Accounts'), el('th', {}, 'Status'), el('th', { className: 'right' }, 'Control'))),
        el(
          'tbody',
          {},
          ...usr.users.map((u) => {
            const isSelf = u.id === state.user.id;
            const totalBal = u.accounts.reduce((s, a) => s + a.balanceCents, 0);
            return el(
              'tr',
              {},
              el('td', {}, el('div', { className: 'tx-title' }, u.fullName), el('div', { className: 'tx-sub mono' }, u.email)),
              el('td', {}, el('span', { className: `status-pill ${u.role === 'admin' ? 'status-info' : 'status-ok'}` }, u.role)),
              el('td', {}, u.totpEnabled ? 'On' : 'Off'),
              el('td', { className: 'num' }, `${u.accounts.length} (${fmtMoney(totalBal)})`),
              el('td', {}, el('span', { className: `status-pill ${u.status === 'active' ? 'status-ok' : 'status-danger'}` }, u.status)),
              el(
                'td',
                { className: 'right' },
                isSelf
                  ? el('span', { className: 'soft', style: 'font-size:12px' }, 'You')
                  : el('button', {
                      type: 'button',
                      className: `btn btn-sm ${u.status === 'active' ? 'btn-danger-outline' : 'btn-primary'}`,
                      onClick: async () => {
                        const next = u.status === 'active' ? 'frozen' : 'active';
                        await apiFetch(`/api/admin/users/${u.id}/status`, { method: 'PATCH', body: { status: next } });
                        toast(`${u.fullName} is now ${next}.`);
                        renderAdmin(root);
                      },
                    }, u.status === 'active' ? 'Freeze' : 'Unfreeze'),
              ),
            );
          }),
        ),
      ),
    ),
  );

  const auditCard = el(
    'section',
    { className: 'card' },
    el('div', { className: 'card-head' }, el('h2', { className: 'card-title' }, 'Global Tamper-Evident Audit Log')),
    el(
      'div',
      { className: 'table-wrap' },
      el(
        'table',
        {},
        el('thead', {}, el('tr', {}, el('th', {}, '#'), el('th', {}, 'Time'), el('th', {}, 'Actor'), el('th', {}, 'Action'), el('th', {}, 'Outcome'), el('th', {}, 'Chain Hash'))),
        el(
          'tbody',
          {},
          ...aud.events.map((ev) =>
            el(
              'tr',
              {},
              el('td', { className: 'mono soft' }, String(ev.seq)),
              el('td', { className: 'soft', style: 'white-space:nowrap' }, fmtDateTime(ev.createdAt)),
              el('td', { className: 'mono', style: 'font-size:12px' }, ev.actorEmail),
              el('td', { className: 'mono', style: 'font-size:12px' }, ev.action),
              el('td', {}, el('span', { className: `status-pill ${ev.outcome === 'success' ? 'status-ok' : ev.outcome === 'info' ? 'status-info' : 'status-danger'}` }, ev.outcome)),
              el('td', { className: 'mono soft', style: 'font-size:11.5px' }, `${ev.prevHashPreview} → ${ev.entryHashPreview}`),
            ),
          ),
        ),
      ),
    ),
  );

  root.append(integrityCard, kpis, usersCard, auditCard);
}

/* ---------- Bootstrap ---------- */

async function bootstrap() {
  try {
    const me = await apiFetch('/api/auth/me');
    if (me.authenticated && me.mfaRequired) {
      authScreen.hidden = false;
      appShell.hidden = true;
      setAuthMode('mfa');
    } else if (me.authenticated && me.user) {
      await enterApp(me.user);
    } else {
      authScreen.hidden = false;
      appShell.hidden = true;
    }
  } catch {
    authScreen.hidden = false;
    appShell.hidden = true;
  }
}

initAuthEffects();
bootstrap();
