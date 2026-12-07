import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { initializeApp } from 'firebase/app';
import {
  getFirestore,
  doc,
  setDoc,
  getDocFromServer,
  serverTimestamp,
} from 'firebase/firestore';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const firebaseConfig = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'firebase-applet-config.json'), 'utf8')
);

const firebaseApp = initializeApp(firebaseConfig);
const db = firebaseConfig.firestoreDatabaseId
  ? getFirestore(firebaseApp, firebaseConfig.firestoreDatabaseId)
  : getFirestore(firebaseApp);

const app = express();
const PORT = 3000;
const HOST = '0.0.0.0';

app.use(express.json({ limit: '64kb' }));

// Ephemeral in-memory HMAC signing secret (or env override)
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// Initial salted scrypt hash (synced to Firestore admin_settings/auth once admin signs in)
const INITIAL_PASSWORD_HASH =
  '89c4bcc0b073ab79dee193083d7085a1:871d8c552c9af2c98b6445de4c0700dc06f09ae7462e7965392003567c16e22346506a8a7b03e357f04de0ebc5b33641150026cbac5e69f1e95b9b33d51ba895';

let currentPasswordHash = INITIAL_PASSWORD_HASH;
const revokedTokens = new Set();

// In-memory Gmail integration state populated when admin connects Gmail
const gmailState = {
  accessToken: null,
  email: null,
  connectedAt: null,
  lastVerifiedAt: null,
  scopes:
    'https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/gmail.readonly',
};

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordHash(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (derivedBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, expectedBuf);
}

function verifyAdminPasscode(password) {
  if (typeof password !== 'string' || password.length === 0 || password.length > 200) {
    return false;
  }
  const envPass = process.env.ADMIN_PASSCODE;
  if (envPass && envPass.length > 0) {
    const a = crypto.createHash('sha256').update(password).digest();
    const b = crypto.createHash('sha256').update(envPass).digest();
    return crypto.timingSafeEqual(a, b);
  }
  return verifyPasswordHash(password, currentPasswordHash);
}

function signSessionToken() {
  const payload = {
    role: 'admin',
    jti: crypto.randomBytes(16).toString('hex'),
    iat: Date.now(),
    exp: Date.now() + 4 * 60 * 60 * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  return { token: `${encoded}.${sig}`, expiresAt: payload.exp };
}

function verifySessionToken(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload || payload.role !== 'admin' || Date.now() > payload.exp) {
      return null;
    }
    if (revokedTokens.has(payload.jti)) return null;
    return payload;
  } catch {
    return null;
  }
}

function requireAdminSession(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Admin authentication required.' });
  }
  const token = authHeader.slice(7).trim();
  const payload = verifySessionToken(token);
  if (!payload) {
    return res.status(401).json({ error: 'Invalid or expired admin session.' });
  }
  req.adminSession = payload;
  next();
}

function encodeBase64Url(str) {
  return Buffer.from(str, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function sanitizeHeaderValue(val) {
  return String(val || '').replace(/[\r\n]+/g, ' ').trim();
}

async function fetchLiveGmailProfile(accessToken) {
  const res = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/profile', {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

async function sendGmailRawMessage(accessToken, { to, subject, body, replyTo }) {
  const headers = [
    `To: ${sanitizeHeaderValue(to)}`,
    `Subject: ${sanitizeHeaderValue(subject)}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset="UTF-8"',
  ];
  if (replyTo) {
    headers.push(`Reply-To: ${sanitizeHeaderValue(replyTo)}`);
  }
  const rawMessage = `${headers.join('\r\n')}\r\n\r\n${body}`;
  const res = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ raw: encodeBase64Url(rawMessage) }),
  });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

// 1. Live Database Health Check
app.get('/api/health/db', async (req, res) => {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
    res.json({
      ok: true,
      projectId: firebaseConfig.projectId,
      databaseId: firebaseConfig.firestoreDatabaseId || '(default)',
      checkedAt: new Date().toISOString(),
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    res.status(503).json({
      ok: false,
      error: message,
      checkedAt: new Date().toISOString(),
    });
  }
});

// 2. Admin Password Authentication
app.post('/api/admin/login', (req, res) => {
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!verifyAdminPasscode(password)) {
    return res.status(401).json({ error: 'Incorrect admin password.' });
  }
  const { token, expiresAt } = signSessionToken();
  res.json({
    ok: true,
    token,
    expiresAt,
    passwordHash: currentPasswordHash,
    algorithm: 'scrypt',
  });
});

app.post('/api/admin/logout', requireAdminSession, (req, res) => {
  if (req.adminSession?.jti) {
    revokedTokens.add(req.adminSession.jti);
  }
  res.json({ ok: true });
});

app.get('/api/admin/session', requireAdminSession, (req, res) => {
  res.json({
    ok: true,
    expiresAt: req.adminSession.exp,
    passwordHash: currentPasswordHash,
    algorithm: 'scrypt',
  });
});

// Sync server password hash with Firestore admin_settings/auth record
app.post('/api/admin/sync-auth', requireAdminSession, (req, res) => {
  const dbHash = req.body?.dbPasswordHash;
  if (typeof dbHash === 'string' && dbHash.includes(':') && dbHash.length >= 16 && dbHash.length <= 300) {
    currentPasswordHash = dbHash;
  }
  res.json({
    ok: true,
    passwordHash: currentPasswordHash,
    algorithm: 'scrypt',
  });
});

// Update admin password (returns new scrypt hash for Firestore persistence)
app.post('/api/admin/password', requireAdminSession, (req, res) => {
  const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword.trim() : '';
  if (newPassword.length < 4 || newPassword.length > 128) {
    return res.status(400).json({ error: 'Password must be between 4 and 128 characters.' });
  }
  currentPasswordHash = hashPassword(newPassword);
  res.json({
    ok: true,
    passwordHash: currentPasswordHash,
    algorithm: 'scrypt',
  });
});

// 3. Public Contact Form Submission -> Save to Firestore + Send Gmail notification if connected
app.post('/api/contact', async (req, res) => {
  const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
  const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';
  const subject = typeof req.body?.subject === 'string' ? req.body.subject.trim() : '';
  const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!name || name.length > 120) {
    return res.status(400).json({ error: 'Please provide a valid full name (max 120 characters).' });
  }
  if (!email || email.length > 160 || !emailRegex.test(email)) {
    return res.status(400).json({ error: 'Please provide a valid email address.' });
  }
  if (!subject || subject.length > 200) {
    return res.status(400).json({ error: 'Please provide a valid subject (max 200 characters).' });
  }
  if (!message || message.length > 4000) {
    return res.status(400).json({ error: 'Please provide a valid message (max 4000 characters).' });
  }

  let emailStatus = 'not_connected';
  let emailNote = 'Saved to database. Gmail is not currently authorized.';

  if (gmailState.accessToken) {
    const profileCheck = await fetchLiveGmailProfile(gmailState.accessToken);
    if (profileCheck.ok && profileCheck.data?.emailAddress) {
      const targetEmail = profileCheck.data.emailAddress;
      const sendRes = await sendGmailRawMessage(gmailState.accessToken, {
        to: targetEmail,
        replyTo: email,
        subject: `[Portfolio Contact] ${subject}`,
        body: [
          'New Contact Inquiry — Siddhant Pathak Portfolio',
          '--------------------------------------------------',
          `Name: ${name}`,
          `Email: ${email}`,
          `Subject: ${subject}`,
          '',
          'Message:',
          message,
          '',
          `Submitted at: ${new Date().toISOString()}`,
        ].join('\n'),
      });
      if (sendRes.ok) {
        emailStatus = 'sent';
        emailNote = `Saved to database and sent to ${targetEmail}.`;
      } else {
        emailStatus = 'failed';
        emailNote = `Saved to database, but Gmail delivery failed (HTTP ${sendRes.status}).`;
      }
    } else {
      gmailState.accessToken = null;
      emailStatus = 'failed';
      emailNote = 'Saved to database. Gmail token expired; reconnect in Admin Console.';
    }
  }

  const docId = `msg_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
  try {
    await setDoc(doc(db, 'contact_messages', docId), {
      name,
      email,
      subject,
      message,
      status: 'new',
      emailStatus,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });
    res.status(201).json({
      ok: true,
      id: docId,
      emailStatus,
      message: emailNote,
    });
  } catch (error) {
    const errMsg = error instanceof Error ? error.message : String(error);
    console.error('Firestore contact write failed:', errMsg);
    res.status(500).json({ error: 'Failed to store contact message in database.' });
  }
});

// 4. Gmail Integration Live Endpoints (Admin Protected)
app.post('/api/gmail/connect', requireAdminSession, async (req, res) => {
  const tokenHeader = req.headers['x-google-access-token'];
  const accessToken =
    (typeof tokenHeader === 'string' && tokenHeader.trim()) ||
    (typeof req.body?.accessToken === 'string' && req.body.accessToken.trim()) ||
    '';

  if (!accessToken) {
    return res.status(400).json({ error: 'Missing Google OAuth access token.' });
  }

  const profile = await fetchLiveGmailProfile(accessToken);
  const checkedAt = new Date().toISOString();

  if (!profile.ok || !profile.data?.emailAddress) {
    return res.status(401).json({
      connected: false,
      state: 'invalid_token',
      error: profile.data?.error?.message || 'Unable to verify Gmail profile with token.',
      checkedAt,
    });
  }

  gmailState.accessToken = accessToken;
  gmailState.email = profile.data.emailAddress;
  gmailState.connectedAt = gmailState.connectedAt || checkedAt;
  gmailState.lastVerifiedAt = checkedAt;

  res.json({
    connected: true,
    state: 'connected',
    emailAddress: profile.data.emailAddress,
    messagesTotal: profile.data.messagesTotal ?? null,
    threadsTotal: profile.data.threadsTotal ?? null,
    accessType: 'oauth2_client_popup',
    checkedAt,
  });
});

app.post('/api/gmail/status', requireAdminSession, async (req, res) => {
  const tokenHeader = req.headers['x-google-access-token'];
  const candidateToken =
    (typeof tokenHeader === 'string' && tokenHeader.trim()) ||
    (typeof req.body?.accessToken === 'string' && req.body.accessToken.trim()) ||
    gmailState.accessToken;

  const checkedAt = new Date().toISOString();

  if (!candidateToken) {
    return res.json({
      connected: false,
      state: 'not_connected',
      message: 'Not connected. Sign in with Google to authorize Gmail.',
      checkedAt,
    });
  }

  const profile = await fetchLiveGmailProfile(candidateToken);
  if (profile.ok && profile.data?.emailAddress) {
    gmailState.accessToken = candidateToken;
    gmailState.email = profile.data.emailAddress;
    gmailState.lastVerifiedAt = checkedAt;
    return res.json({
      connected: true,
      state: 'connected',
      emailAddress: profile.data.emailAddress,
      messagesTotal: profile.data.messagesTotal ?? null,
      threadsTotal: profile.data.threadsTotal ?? null,
      message: `Live Gmail API verified for ${profile.data.emailAddress}`,
      checkedAt,
    });
  }

  gmailState.accessToken = null;
  return res.json({
    connected: false,
    state: 'expired',
    statusCode: profile.status,
    message:
      profile.data?.error?.message ||
      'Gmail access token expired or unauthorized. Please sign in with Google again.',
    checkedAt,
  });
});

app.post('/api/gmail/test-email', requireAdminSession, async (req, res) => {
  const tokenHeader = req.headers['x-google-access-token'];
  const accessToken =
    (typeof tokenHeader === 'string' && tokenHeader.trim()) ||
    gmailState.accessToken;

  if (!accessToken) {
    return res.status(401).json({
      ok: false,
      error: 'Gmail is not connected. Sign in with Google first.',
    });
  }

  const profile = await fetchLiveGmailProfile(accessToken);
  if (!profile.ok || !profile.data?.emailAddress) {
    gmailState.accessToken = null;
    return res.status(401).json({
      ok: false,
      error: 'Gmail token is invalid or expired. Please reconnect Gmail.',
    });
  }

  const recipient = profile.data.emailAddress;
  const sentAt = new Date().toISOString();
  const sendRes = await sendGmailRawMessage(accessToken, {
    to: recipient,
    subject: 'Live Gmail Verification — Siddhant Pathak Portfolio',
    body: [
      'This is a live verification email from your Siddhant Pathak Portfolio Admin Console.',
      '',
      `Integrated Account: ${recipient}`,
      `Verified At: ${sentAt}`,
      'Status: Gmail API send and Firestore database integration verified.',
    ].join('\n'),
  });

  if (!sendRes.ok) {
    return res.status(sendRes.status || 500).json({
      ok: false,
      error: sendRes.data?.error?.message || 'Failed to send test email via Gmail API.',
    });
  }

  res.json({
    ok: true,
    messageId: sendRes.data.id,
    recipient,
    sentAt,
  });
});

app.post('/api/gmail/disconnect', requireAdminSession, (req, res) => {
  gmailState.accessToken = null;
  gmailState.email = null;
  gmailState.lastVerifiedAt = null;
  res.json({ ok: true });
});

// Static assets & HTML
app.use('/public', express.static(path.join(__dirname, 'public')));
app.use(express.static(__dirname));

app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`Server listening on http://${HOST}:${PORT}`);
});
