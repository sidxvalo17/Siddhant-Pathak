import {
  collection,
  doc,
  getDoc,
  getDocs,
  setDoc,
  updateDoc,
  deleteDoc,
  query,
  orderBy,
  limit,
  serverTimestamp,
  type Timestamp,
} from 'firebase/firestore';
import type { User } from 'firebase/auth';
import {
  db,
  auth,
  GMAIL_SCOPES,
  OperationType,
  handleFirestoreError,
  testConnection,
  initAuth,
  googleSignIn,
  googleLogout,
  getCachedAccessToken,
  setCachedAccessToken,
} from './firebase';

interface ContactRecord {
  id: string;
  name: string;
  email: string;
  subject: string;
  message: string;
  status: 'new' | 'reviewed' | 'resolved';
  emailStatus: 'pending' | 'sent' | 'not_connected' | 'failed';
  createdAt?: Timestamp | null;
  updatedAt?: Timestamp | null;
}

// Strict in-memory admin session state (never persisted to Web Storage)
let adminToken: string | null = null;
let googleUser: User | null = null;
let records: ContactRecord[] = [];
let dbOnline = false;
let confirmAction: (() => Promise<void>) | null = null;
let editingRecordId: string | null = null;

function byId<T extends HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}

function formatDate(ts?: Timestamp | null): string {
  if (!ts || typeof ts.toDate !== 'function') return 'Just now';
  return ts.toDate().toLocaleString();
}

function setBanner(el: HTMLElement | null, text: string, tone: 'ok' | 'err' | 'muted' = 'muted') {
  if (!el) return;
  el.textContent = text;
  el.className = `admin-status-note ${tone}`;
}

async function apiFetch<T = unknown>(
  url: string,
  options: RequestInit = {},
  extraHeaders: Record<string, string> = {}
): Promise<{ ok: boolean; status: number; data: T }> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...extraHeaders,
  };
  if (adminToken) {
    headers.Authorization = `Bearer ${adminToken}`;
  }
  const token = getCachedAccessToken();
  if (token) {
    headers['X-Google-Access-Token'] = token;
  }
  const res = await fetch(url, { ...options, headers });
  const data = (await res.json().catch(() => ({}))) as T;
  return { ok: res.ok, status: res.status, data };
}

async function checkDatabaseHealth() {
  const badge = byId('db-health-badge');
  const detail = byId('db-health-detail');
  const clientRes = await testConnection();
  const serverRes = await apiFetch<{ ok: boolean; databaseId?: string; checkedAt?: string; error?: string }>(
    '/api/health/db',
    { method: 'GET' }
  );
  dbOnline = Boolean(clientRes.ok && serverRes.ok && serverRes.data?.ok);
  if (badge) {
    badge.textContent = dbOnline ? 'Connected' : 'Offline';
    badge.className = `adm-pill ${dbOnline ? 'ok' : 'err'}`;
  }
  if (detail) {
    detail.textContent = dbOnline
      ? `Firestore verified (${serverRes.data?.databaseId || 'active'}) at ${new Date().toLocaleTimeString()}`
      : `Database check failed: ${serverRes.data?.error || clientRes.error || 'Unavailable'}`;
  }
}

async function syncAdminAuthRecord(passwordHash: string) {
  if (!googleUser) return;
  const authDocRef = doc(db, 'admin_settings', 'auth');
  const badge = byId('auth-db-badge');
  try {
    const snap = await getDoc(authDocRef);
    if (snap.exists()) {
      const existing = snap.data() as { passwordHash?: string };
      if (existing.passwordHash) {
        await apiFetch('/api/admin/sync-auth', {
          method: 'POST',
          body: JSON.stringify({ dbPasswordHash: existing.passwordHash }),
        });
      }
      if (badge) {
        badge.textContent = 'Synced in DB';
        badge.className = 'adm-pill ok';
      }
      return;
    }
    await setDoc(authDocRef, {
      passwordHash,
      algorithm: 'scrypt',
      updatedBy: googleUser.uid,
      updatedAt: serverTimestamp(),
    });
    if (badge) {
      badge.textContent = 'Stored in DB';
      badge.className = 'adm-pill ok';
    }
  } catch (err) {
    if (badge) {
      badge.textContent = 'Pending Google Admin';
      badge.className = 'adm-pill warn';
    }
    console.warn('Admin auth DB sync skipped or denied:', err);
  }
}

async function loadSavedGmailIntegration(): Promise<string | null> {
  if (!googleUser) return getCachedAccessToken();
  const ref = doc(db, 'gmail_integration', 'current');
  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      const data = snap.data() as { accessToken?: string; connected?: boolean };
      if (data.connected && data.accessToken && !getCachedAccessToken()) {
        setCachedAccessToken(data.accessToken);
      }
      return getCachedAccessToken() || data.accessToken || null;
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, 'gmail_integration/current');
  }
  return getCachedAccessToken();
}

async function persistGmailIntegrationToDb(payload: {
  email: string;
  accessToken: string;
  connected: boolean;
  lastStatus: string;
}) {
  if (!googleUser) return;
  const ref = doc(db, 'gmail_integration', 'current');
  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      await updateDoc(ref, {
        email: payload.email,
        accessToken: payload.accessToken,
        accessType: 'oauth2_client_popup',
        scopes: GMAIL_SCOPES.join(' '),
        connected: payload.connected,
        lastStatus: payload.lastStatus,
        updatedAt: serverTimestamp(),
      });
    } else {
      await setDoc(ref, {
        email: payload.email,
        accessToken: payload.accessToken,
        accessType: 'oauth2_client_popup',
        scopes: GMAIL_SCOPES.join(' '),
        connected: payload.connected,
        lastStatus: payload.lastStatus,
        connectedAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, 'gmail_integration/current');
  }
}

async function refreshGmailLiveStatus() {
  if (!adminToken) return;
  const badge = byId('gmail-live-badge');
  const detail = byId('gmail-live-detail');
  const testEmailBtn = byId<HTMLButtonElement>('gmail-test-email-btn');
  const disconnectBtn = byId<HTMLButtonElement>('gmail-disconnect-btn');

  if (badge) {
    badge.textContent = 'Checking Live...';
    badge.className = 'adm-pill warn';
  }

  let candidateToken = getCachedAccessToken();
  if (!candidateToken && googleUser) {
    try {
      candidateToken = await loadSavedGmailIntegration();
    } catch {
      // handled gracefully in status check
    }
  }

  const res = await apiFetch<{
    connected: boolean;
    state: string;
    emailAddress?: string;
    messagesTotal?: number | null;
    message?: string;
    checkedAt?: string;
  }>(
    '/api/gmail/status',
    {
      method: 'POST',
      body: JSON.stringify({ accessToken: candidateToken || '' }),
    },
    candidateToken ? { 'X-Google-Access-Token': candidateToken } : {}
  );

  const d = res.data;
  if (d?.connected) {
    if (badge) {
      badge.textContent = 'Live Connected';
      badge.className = 'adm-pill ok';
    }
    if (detail) {
      const msgCount =
        typeof d.messagesTotal === 'number' ? ` · ${d.messagesTotal} messages` : '';
      detail.textContent = `${d.emailAddress}${msgCount} · Live verified at ${new Date(
        d.checkedAt || Date.now()
      ).toLocaleTimeString()}`;
    }
    if (testEmailBtn) testEmailBtn.disabled = false;
    if (disconnectBtn) disconnectBtn.disabled = false;
  } else {
    setCachedAccessToken(null);
    if (badge) {
      badge.textContent = d?.state === 'expired' ? 'Token Expired' : 'Not Connected';
      badge.className = 'adm-pill err';
    }
    if (detail) {
      detail.textContent = `${d?.message || 'Sign in with Google to authorize Gmail.'} (Checked ${new Date(
        d?.checkedAt || Date.now()
      ).toLocaleTimeString()})`;
    }
    if (testEmailBtn) testEmailBtn.disabled = true;
    if (disconnectBtn) disconnectBtn.disabled = !googleUser;
  }
}

async function fetchContactRecords() {
  const listEl = byId('records-list');
  const authGateEl = byId('records-auth-gate');
  const countEl = byId('records-count');
  if (!listEl) return;

  if (!googleUser || !googleUser.emailVerified) {
    listEl.replaceChildren();
    if (authGateEl) authGateEl.hidden = false;
    if (countEl) countEl.textContent = 'Google Sign-In required';
    return;
  }

  if (authGateEl) authGateEl.hidden = true;
  if (countEl) countEl.textContent = 'Loading...';

  const colRef = collection(db, 'contact_messages');
  try {
    const q = query(colRef, orderBy('createdAt', 'desc'), limit(50));
    const snap = await getDocs(q);
    records = snap.docs.map((d) => {
      const val = d.data();
      return {
        id: d.id,
        name: String(val.name || ''),
        email: String(val.email || ''),
        subject: String(val.subject || ''),
        message: String(val.message || ''),
        status: (val.status as ContactRecord['status']) || 'new',
        emailStatus: (val.emailStatus as ContactRecord['emailStatus']) || 'not_connected',
        createdAt: val.createdAt as Timestamp | null,
        updatedAt: val.updatedAt as Timestamp | null,
      };
    });
    renderRecords();
  } catch (err) {
    if (countEl) countEl.textContent = 'Access denied or error';
    setBanner(
      byId('console-feedback'),
      'Unable to read database records. Ensure you are signed in with the authorized admin Google account.',
      'err'
    );
    handleFirestoreError(err, OperationType.LIST, 'contact_messages');
  }
}

function renderRecords() {
  const listEl = byId('records-list');
  const countEl = byId('records-count');
  if (!listEl) return;

  listEl.replaceChildren();
  if (countEl) {
    countEl.textContent = `${records.length} record${records.length === 1 ? '' : 's'}`;
  }

  if (records.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'adm-empty';
    empty.textContent = 'No contact submissions stored in the database yet.';
    listEl.appendChild(empty);
    return;
  }

  for (const rec of records) {
    const card = document.createElement('div');
    card.className = 'adm-record';

    const top = document.createElement('div');
    top.className = 'adm-record-top';

    const titleWrap = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = rec.subject;
    const meta = document.createElement('div');
    meta.className = 'adm-record-meta';
    meta.textContent = `${rec.name} (${rec.email}) · ${formatDate(rec.createdAt)}`;
    titleWrap.append(title, meta);

    const badges = document.createElement('div');
    badges.className = 'adm-record-badges';

    const statusBadge = document.createElement('span');
    statusBadge.className = `adm-pill ${rec.status === 'resolved' ? 'ok' : rec.status === 'reviewed' ? 'warn' : 'muted'}`;
    statusBadge.textContent = rec.status;

    const mailBadge = document.createElement('span');
    mailBadge.className = `adm-pill ${rec.emailStatus === 'sent' ? 'ok' : rec.emailStatus === 'failed' ? 'err' : 'muted'}`;
    mailBadge.textContent = `email: ${rec.emailStatus}`;

    badges.append(statusBadge, mailBadge);
    top.append(titleWrap, badges);

    const preview = document.createElement('p');
    preview.className = 'adm-record-msg';
    preview.textContent =
      rec.message.length > 180 ? `${rec.message.slice(0, 180)}...` : rec.message;

    const actions = document.createElement('div');
    actions.className = 'adm-record-actions';

    const viewBtn = document.createElement('button');
    viewBtn.type = 'button';
    viewBtn.className = 'adm-btn-sm';
    viewBtn.textContent = 'View';
    viewBtn.addEventListener('click', () => openRecordDetail(rec));

    const editBtn = document.createElement('button');
    editBtn.type = 'button';
    editBtn.className = 'adm-btn-sm';
    editBtn.textContent = 'Edit';
    editBtn.addEventListener('click', () => openRecordEdit(rec));

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'adm-btn-sm danger';
    delBtn.textContent = 'Delete';
    delBtn.addEventListener('click', () => {
      openConfirmDialog(
        'Delete Contact Record',
        `Permanently delete the message from ${rec.name} ("${rec.subject}") from the database?`,
        async () => {
          const docPath = `contact_messages/${rec.id}`;
          try {
            await deleteDoc(doc(db, 'contact_messages', rec.id));
            records = records.filter((r) => r.id !== rec.id);
            renderRecords();
            setBanner(byId('console-feedback'), 'Record deleted from database.', 'ok');
          } catch (err) {
            handleFirestoreError(err, OperationType.DELETE, docPath);
          }
        }
      );
    });

    actions.append(viewBtn, editBtn, delBtn);
    card.append(top, preview, actions);
    listEl.appendChild(card);
  }
}

function openRecordDetail(rec: ContactRecord) {
  const box = byId('record-detail-box');
  const editBox = byId('record-edit-box');
  if (!box) return;
  if (editBox) editBox.hidden = true;
  box.hidden = false;

  const fields: Array<[string, string]> = [
    ['detail-id', rec.id],
    ['detail-name', rec.name],
    ['detail-email', rec.email],
    ['detail-subject', rec.subject],
    ['detail-status', `${rec.status} · email: ${rec.emailStatus}`],
    ['detail-created', formatDate(rec.createdAt)],
    ['detail-message', rec.message],
  ];
  for (const [id, val] of fields) {
    const el = byId(id);
    if (el) el.textContent = val;
  }
}

function openRecordEdit(rec: ContactRecord) {
  const detailBox = byId('record-detail-box');
  const editBox = byId('record-edit-box');
  if (!editBox) return;
  if (detailBox) detailBox.hidden = true;
  editBox.hidden = false;
  editingRecordId = rec.id;

  const nameIn = byId<HTMLInputElement>('edit-name');
  const emailIn = byId<HTMLInputElement>('edit-email');
  const subjectIn = byId<HTMLInputElement>('edit-subject');
  const msgIn = byId<HTMLTextAreaElement>('edit-message');
  const statusSel = byId<HTMLSelectElement>('edit-status');

  if (nameIn) nameIn.value = rec.name;
  if (emailIn) emailIn.value = rec.email;
  if (subjectIn) subjectIn.value = rec.subject;
  if (msgIn) msgIn.value = rec.message;
  if (statusSel) statusSel.value = rec.status;
}

function openConfirmDialog(title: string, message: string, onConfirm: () => Promise<void>) {
  const dialog = byId('adm-confirm-dialog');
  const titleEl = byId('adm-confirm-title');
  const msgEl = byId('adm-confirm-msg');
  if (!dialog) return;
  if (titleEl) titleEl.textContent = title;
  if (msgEl) msgEl.textContent = message;
  confirmAction = onConfirm;
  dialog.hidden = false;
}

function openAdminModal() {
  const modal = byId('admin-modal');
  if (!modal) return;
  modal.hidden = false;
  document.body.style.overflow = 'hidden';
  if (adminToken) {
    showConsoleView();
  } else {
    showLoginView();
  }
}

function closeAdminModal() {
  const modal = byId('admin-modal');
  if (!modal) return;
  modal.hidden = true;
  document.body.style.overflow = '';
}

function showLoginView() {
  const loginView = byId('admin-login-view');
  const consoleView = byId('admin-console-view');
  if (loginView) loginView.hidden = false;
  if (consoleView) consoleView.hidden = true;
  const passInput = byId<HTMLInputElement>('admin-password-input');
  if (passInput) {
    passInput.value = '';
    setTimeout(() => passInput.focus(), 40);
  }
}

async function showConsoleView() {
  const loginView = byId('admin-login-view');
  const consoleView = byId('admin-console-view');
  if (loginView) loginView.hidden = true;
  if (consoleView) consoleView.hidden = false;

  await Promise.all([
    checkDatabaseHealth(),
    refreshGmailLiveStatus(),
    fetchContactRecords(),
  ]);
}

function updateGoogleUserUi() {
  const userInfoEl = byId('google-user-label');
  const signInBtns = document.querySelectorAll<HTMLButtonElement>('.js-google-signin');
  const disconnectBtn = byId<HTMLButtonElement>('gmail-disconnect-btn');
  if (googleUser) {
    if (userInfoEl) {
      userInfoEl.textContent = `Signed in as ${googleUser.email || 'Google Account'}`;
    }
    signInBtns.forEach((b) => {
      const label = b.querySelector('.gsi-material-button-contents');
      if (label) label.textContent = 'Reconnect Google / Gmail';
    });
    if (disconnectBtn) disconnectBtn.disabled = false;
  } else {
    if (userInfoEl) {
      userInfoEl.textContent = 'Not signed in with Google';
    }
    signInBtns.forEach((b) => {
      const label = b.querySelector('.gsi-material-button-contents');
      if (label) label.textContent = 'Sign in with Google';
    });
    if (disconnectBtn) disconnectBtn.disabled = true;
  }
}

function wireEvents() {
  // Public Contact Form
  const contactForm = byId<HTMLFormElement>('contact-form');
  const contactNote = byId('note');
  if (contactForm) {
    contactForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!contactForm.checkValidity()) {
        if (contactNote) {
          contactNote.className = 'note';
          contactNote.textContent = 'Please fill in every field with a valid email address.';
        }
        contactForm.reportValidity();
        return;
      }

      const fd = new FormData(contactForm);
      const payload = {
        name: String(fd.get('name') || '').trim(),
        email: String(fd.get('email') || '').trim(),
        subject: String(fd.get('subject') || '').trim(),
        message: String(fd.get('message') || '').trim(),
      };

      const submitBtn = contactForm.querySelector<HTMLButtonElement>('button[type="submit"]');
      if (submitBtn) submitBtn.disabled = true;
      if (contactNote) {
        contactNote.className = 'note';
        contactNote.textContent = 'Saving your message...';
      }

      try {
        const res = await apiFetch<{ ok?: boolean; message?: string; error?: string }>(
          '/api/contact',
          {
            method: 'POST',
            body: JSON.stringify(payload),
          }
        );
        if (!res.ok) {
          if (contactNote) {
            contactNote.className = 'note';
            contactNote.textContent = res.data?.error || 'Unable to submit message.';
          }
          return;
        }
        if (contactNote) {
          contactNote.className = 'note ok';
          contactNote.textContent =
            res.data?.message || 'Thank you! Your message has been saved.';
        }
        contactForm.reset();
      } catch {
        if (contactNote) {
          contactNote.className = 'note';
          contactNote.textContent = 'Network error while saving your message.';
        }
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  // Open / Close Admin Modal
  byId('open-admin-btn')?.addEventListener('click', (e) => {
    e.preventDefault();
    const menu = byId('menu');
    const menuBtn = document.querySelector('.menu-btn');
    menu?.classList.remove('open');
    menuBtn?.setAttribute('aria-expanded', 'false');
    openAdminModal();
  });

  byId('close-admin-btn')?.addEventListener('click', closeAdminModal);
  byId('admin-modal')?.addEventListener('click', (e) => {
    if (e.target === byId('admin-modal')) closeAdminModal();
  });
  document.addEventListener('keydown', (e) => {
    const modal = byId('admin-modal');
    if (e.key === 'Escape' && modal && !modal.hidden) {
      closeAdminModal();
    }
  });

  // Admin Password Login Form
  const loginForm = byId<HTMLFormElement>('admin-login-form');
  loginForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = byId<HTMLInputElement>('admin-password-input');
    const feedback = byId('admin-login-feedback');
    const password = input?.value || '';
    if (!password) {
      setBanner(feedback, 'Please enter the admin password.', 'err');
      return;
    }

    const res = await apiFetch<{
      ok?: boolean;
      token?: string;
      passwordHash?: string;
      error?: string;
    }>('/api/admin/login', {
      method: 'POST',
      body: JSON.stringify({ password }),
    });

    if (!res.ok || !res.data?.token) {
      setBanner(feedback, res.data?.error || 'Authentication failed.', 'err');
      return;
    }

    adminToken = res.data.token;
    setBanner(feedback, '', 'muted');
    await showConsoleView();
    if (res.data.passwordHash && googleUser) {
      await syncAdminAuthRecord(res.data.passwordHash);
    }
  });

  // Admin Logout
  byId('admin-logout-btn')?.addEventListener('click', async () => {
    await apiFetch('/api/admin/logout', { method: 'POST' });
    adminToken = null;
    records = [];
    showLoginView();
  });

  // Refresh Gmail Live Status
  byId('gmail-refresh-btn')?.addEventListener('click', async () => {
    await refreshGmailLiveStatus();
  });

  // Google Sign-In buttons (Authorize Firebase Admin + Gmail OAuth)
  document.querySelectorAll('.js-google-signin').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const feedback = byId('console-feedback');
      try {
        const { user, accessToken } = await googleSignIn();
        googleUser = user;
        updateGoogleUserUi();

        const res = await apiFetch<{
          connected?: boolean;
          emailAddress?: string;
          error?: string;
        }>(
          '/api/gmail/connect',
          {
            method: 'POST',
            body: JSON.stringify({ accessToken }),
          },
          { 'X-Google-Access-Token': accessToken }
        );

        if (res.ok && res.data?.connected) {
          const email = res.data.emailAddress || user.email || 'steamerisback2@gmail.com';
          await persistGmailIntegrationToDb({
            email,
            accessToken,
            connected: true,
            lastStatus: `Live verified for ${email}`,
          });
          const sessRes = await apiFetch<{ passwordHash?: string }>('/api/admin/session', {
            method: 'GET',
          });
          if (sessRes.ok && sessRes.data?.passwordHash) {
            await syncAdminAuthRecord(sessRes.data.passwordHash);
          }
          setBanner(feedback, `Gmail connected and saved to database (${email}).`, 'ok');
        } else {
          setBanner(feedback, res.data?.error || 'Gmail verification failed.', 'err');
        }

        await refreshGmailLiveStatus();
        await fetchContactRecords();
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Google sign-in cancelled or failed.';
        setBanner(feedback, msg, 'err');
      }
    });
  });

  // Send Test Email (with explicit confirmation modal)
  byId('gmail-test-email-btn')?.addEventListener('click', () => {
    const targetEmail = googleUser?.email || 'your connected Gmail account';
    openConfirmDialog(
      'Send Verification Test Email',
      `Send a live test email to ${targetEmail} via Gmail API?`,
      async () => {
        const res = await apiFetch<{ ok?: boolean; messageId?: string; recipient?: string; error?: string }>(
          '/api/gmail/test-email',
          { method: 'POST' }
        );
        if (res.ok && res.data?.ok) {
          setBanner(
            byId('console-feedback'),
            `Test email sent to ${res.data.recipient} (Message ID: ${res.data.messageId}).`,
            'ok'
          );
        } else {
          setBanner(
            byId('console-feedback'),
            res.data?.error || 'Failed to send test email.',
            'err'
          );
        }
      }
    );
  });

  // Disconnect Gmail
  byId('gmail-disconnect-btn')?.addEventListener('click', () => {
    openConfirmDialog(
      'Disconnect Gmail Integration',
      'Clear the active Gmail session token and sign out of Google in this browser?',
      async () => {
        await apiFetch('/api/gmail/disconnect', { method: 'POST' });
        if (googleUser) {
          try {
            await deleteDoc(doc(db, 'gmail_integration', 'current'));
          } catch {
            // ignore if doc didn't exist
          }
        }
        await googleLogout();
        googleUser = null;
        updateGoogleUserUi();
        await refreshGmailLiveStatus();
        await fetchContactRecords();
        setBanner(byId('console-feedback'), 'Gmail integration disconnected.', 'muted');
      }
    );
  });

  // Update Admin Password (persists salted scrypt hash to server & Firestore)
  byId<HTMLFormElement>('admin-update-password-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = byId<HTMLInputElement>('new-admin-password');
    const feedback = byId('console-feedback');
    const newPassword = input?.value.trim() || '';
    if (newPassword.length < 4) {
      setBanner(feedback, 'New password must be at least 4 characters.', 'err');
      return;
    }
    const res = await apiFetch<{ ok?: boolean; passwordHash?: string; error?: string }>(
      '/api/admin/password',
      {
        method: 'POST',
        body: JSON.stringify({ newPassword }),
      }
    );
    if (!res.ok || !res.data?.passwordHash) {
      setBanner(feedback, res.data?.error || 'Failed to update password.', 'err');
      return;
    }
    if (googleUser) {
      await syncAdminAuthRecord(res.data.passwordHash);
    }
    if (input) input.value = '';
    setBanner(feedback, 'Admin password hash updated.', 'ok');
  });

  // Refresh Records
  byId('records-refresh-btn')?.addEventListener('click', fetchContactRecords);

  // Close Detail / Edit drawers
  byId('close-detail-btn')?.addEventListener('click', () => {
    const box = byId('record-detail-box');
    if (box) box.hidden = true;
  });
  byId('cancel-edit-btn')?.addEventListener('click', () => {
    const box = byId('record-edit-box');
    if (box) box.hidden = true;
    editingRecordId = null;
  });

  // Save Edited Record to Firestore
  byId<HTMLFormElement>('record-edit-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!editingRecordId) return;
    const nameIn = byId<HTMLInputElement>('edit-name');
    const emailIn = byId<HTMLInputElement>('edit-email');
    const subjectIn = byId<HTMLInputElement>('edit-subject');
    const msgIn = byId<HTMLTextAreaElement>('edit-message');
    const statusSel = byId<HTMLSelectElement>('edit-status');

    const updates = {
      name: (nameIn?.value || '').trim(),
      email: (emailIn?.value || '').trim(),
      subject: (subjectIn?.value || '').trim(),
      message: (msgIn?.value || '').trim(),
      status: (statusSel?.value || 'new') as ContactRecord['status'],
      updatedAt: serverTimestamp(),
    };

    const docPath = `contact_messages/${editingRecordId}`;
    try {
      await updateDoc(doc(db, 'contact_messages', editingRecordId), updates);
      const editBox = byId('record-edit-box');
      if (editBox) editBox.hidden = true;
      editingRecordId = null;
      await fetchContactRecords();
      setBanner(byId('console-feedback'), 'Record updated in database.', 'ok');
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, docPath);
    }
  });

  // Confirm Dialog actions
  byId('adm-confirm-cancel')?.addEventListener('click', () => {
    const dialog = byId('adm-confirm-dialog');
    if (dialog) dialog.hidden = true;
    confirmAction = null;
  });
  byId('adm-confirm-proceed')?.addEventListener('click', async () => {
    const dialog = byId('adm-confirm-dialog');
    const btn = byId<HTMLButtonElement>('adm-confirm-proceed');
    if (btn) btn.disabled = true;
    try {
      if (confirmAction) await confirmAction();
    } finally {
      if (btn) btn.disabled = false;
      if (dialog) dialog.hidden = true;
      confirmAction = null;
    }
  });
}

// Initialize on DOMContentLoaded
document.addEventListener('DOMContentLoaded', () => {
  testConnection();
  initAuth(async (user) => {
    googleUser = user;
    updateGoogleUserUi();
    if (adminToken && !byId('admin-modal')?.hidden) {
      await refreshGmailLiveStatus();
      await fetchContactRecords();
    }
  });
  wireEvents();
});
