require('dotenv').config();
const express = require('express');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── Storage abstraction ─────────────────────────────
// On Vercel we use Upstash Redis (provisioned via the Storage tab).
// Locally we fall back to an in-memory map so `node server.js` still works.
const TOKEN_TTL_SEC = 5 * 60;   // 5 minutes
const SESSION_TTL_SEC = 5 * 60; // 5 minutes — matches magic-link TTL

const redisUrl = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const redisToken = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

let store;
let storeBackend;
if (redisUrl && redisToken) {
  const { Redis } = require('@upstash/redis');
  const redis = new Redis({ url: redisUrl, token: redisToken });
  storeBackend = 'redis';
  store = {
    async put(key, ttlSec) {
      try {
        await redis.set(key, '1', { ex: ttlSec });
      } catch (e) {
        console.error('[store] redis.set failed:', e.message);
        throw e;
      }
    },
    async has(key) {
      try {
        return (await redis.get(key)) !== null;
      } catch (e) {
        console.error('[store] redis.get failed:', e.message);
        return false;
      }
    },
    async del(key) {
      try {
        await redis.del(key);
      } catch (e) {
        console.error('[store] redis.del failed:', e.message);
      }
    },
  };
  console.log('[store] using Upstash Redis');
} else {
  const map = new Map();
  storeBackend = 'memory';
  store = {
    async put(key, ttlSec) { map.set(key, Date.now() + ttlSec * 1000); },
    async has(key) {
      const exp = map.get(key);
      if (!exp) return false;
      if (Date.now() > exp) { map.delete(key); return false; }
      return true;
    },
    async del(key) { map.delete(key); },
  };
  if (process.env.VERCEL) {
    console.error('[store] WARNING: running on Vercel without Redis env vars — tokens will be lost between function instances.');
  } else {
    console.log('[store] using in-memory map (no Redis env vars detected)');
  }
}

// ─── Session helpers ─────────────────────────────────
function parseSid(req) {
  const raw = req.headers.cookie;
  if (!raw) return null;
  for (const part of raw.split(';')) {
    const [k, v] = part.trim().split('=');
    if (k === 'sid') return v;
  }
  return null;
}

async function requireSession(req, res, next) {
  const sid = parseSid(req);
  if (!sid || !(await store.has(`session:${sid}`))) {
    return res.redirect('/');
  }
  next();
}

function getBaseUrl(req) {
  if (process.env.BASE_URL) return process.env.BASE_URL;
  const proto = req.get('x-forwarded-proto') || req.protocol;
  return `${proto}://${req.get('host')}`;
}

// ─── Email transporter ───────────────────────────────
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

// ─── Route 1: Send magic link ─────────────────────────
app.post('/send-link', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email required' });

  const token = crypto.randomBytes(32).toString('hex');
  await store.put(`token:${token}`, TOKEN_TTL_SEC);

  const magicLink = `${getBaseUrl(req)}/verify?token=${token}`;

  try {
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: email,
      subject: '🔗 Your Magic Login Link',
      html: `
        <h2>Your Magic Link</h2>
        <p>Click the button below to log in. This link expires in <strong>5 minutes</strong>.</p>
        <a href="${magicLink}" style="padding:12px 24px;background:#4f46e5;color:white;border-radius:8px;text-decoration:none;">
          Log In Now
        </a>
        <p style="color:#888;font-size:12px;margin-top:16px;">If you didn't request this, ignore this email.</p>
      `,
    });
    res.json({ message: 'Magic link sent! Check your email.' });
  } catch (err) {
    await store.del(`token:${token}`);
    console.error('sendMail failed:', err.message);
    res.status(500).json({ error: 'Could not send email. Check server logs.' });
  }
});

// ─── Route 2: Verify token (two-step to defeat email prefetchers) ─────
app.get('/verify', async (req, res) => {
  // If already logged in, skip the token dance — they're authenticated.
  const sid = parseSid(req);
  if (sid && (await store.has(`session:${sid}`))) {
    return res.redirect('/app');
  }

  const { token } = req.query;
  if (!token || !(await store.has(`token:${token}`))) {
    return res.redirect('/expired.html');
  }

  const safe = String(token).replace(/[^a-f0-9]/gi, '');
  res.send(`<!doctype html>
<html><head>
<meta charset="utf-8">
<title>Continue sign-in</title>
<style>
  body{font-family:system-ui,sans-serif;background:#fef2f2;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
  .card{background:#fff;padding:48px;border-radius:12px;text-align:center;box-shadow:0 4px 20px rgba(0,0,0,0.08);max-width:360px}
  button{padding:12px 28px;background:#4f46e5;color:#fff;border:0;border-radius:8px;font-size:16px;cursor:pointer}
  button:hover{background:#4338ca}
</style>
</head><body>
<div class="card">
  <h2>One more click</h2>
  <p>Click below to finish signing in.</p>
  <form method="POST" action="/verify">
    <input type="hidden" name="token" value="${safe}">
    <button type="submit">Continue &rarr;</button>
  </form>
</div>
</body></html>`);
});

app.post('/verify', async (req, res) => {
  const { token } = req.body;
  if (!token || !(await store.has(`token:${token}`))) {
    return res.redirect('/expired.html');
  }

  await store.del(`token:${token}`);
  const sid = crypto.randomBytes(32).toString('hex');
  await store.put(`session:${sid}`, SESSION_TTL_SEC);
  res.setHeader('Set-Cookie', `sid=${sid}; HttpOnly; Path=/; Max-Age=${SESSION_TTL_SEC}; SameSite=Lax`);
  res.redirect('/app');
});

// ─── Diagnostic: visit /healthz to verify env wiring ─────
app.get('/healthz', (req, res) => {
  res.json({
    storeBackend,
    env: {
      hasEmailUser: !!process.env.EMAIL_USER,
      hasEmailPass: !!process.env.EMAIL_PASS,
      hasKvUrl: !!process.env.KV_REST_API_URL,
      hasKvToken: !!process.env.KV_REST_API_TOKEN,
      hasUpstashUrl: !!process.env.UPSTASH_REDIS_REST_URL,
      hasUpstashToken: !!process.env.UPSTASH_REDIS_REST_TOKEN,
      vercelEnv: process.env.VERCEL_ENV || null,
    },
  });
});

// ─── Route 3: Protected app page ──────────────────────
app.get('/app', requireSession, (req, res) => {
  res.sendFile(path.join(__dirname, 'protected', 'app.html'));
});

app.get('/app.html', requireSession, (req, res) => {
  res.sendFile(path.join(__dirname, 'protected', 'app.html'));
});

// ─── Local dev server (skipped on Vercel) ────────────
if (require.main === module) {
  app.listen(3000, () => console.log('Server running at http://localhost:3000'));
  transporter.verify((err) => {
    if (err) {
      console.error('\n[email] SMTP login failed:', err.message);
      console.error('[email] Gmail requires an App Password (not your normal password).');
      console.error('[email] Create one at https://myaccount.google.com/apppasswords and put it in EMAIL_PASS.\n');
    } else {
      console.log('[email] SMTP ready');
    }
  });
}

module.exports = app;
