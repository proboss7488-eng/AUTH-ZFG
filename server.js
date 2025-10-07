// server.js
const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bodyParser = require('body-parser');
const crypto = require('crypto');

const DB_PATH = './keyauth.db';
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret_in_prod';

// init
const db = new Database(DB_PATH);
const app = express();
app.use(helmet());
app.use(bodyParser.json());

app.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200
}));

// create tables
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE,
  password_hash TEXT,
  created_at INTEGER
);

CREATE TABLE IF NOT EXISTS licenses (
  id TEXT PRIMARY KEY,
  key TEXT UNIQUE,
  user_id TEXT,
  hwid TEXT,
  expires_at INTEGER,
  is_revoked INTEGER DEFAULT 0,
  created_at INTEGER,
  FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS logs (
  id TEXT PRIMARY KEY,
  license_id TEXT,
  endpoint TEXT,
  ip TEXT,
  hwid TEXT,
  timestamp INTEGER
);

CREATE TABLE IF NOT EXISTS admins (
  id TEXT PRIMARY KEY,
  name TEXT,
  api_key_hash TEXT
);
`);

// helper to create admin key if none exists
function createAdminApiKey(name) {
  const apiKey = crypto.randomBytes(30).toString('hex');
  const hash = bcrypt.hashSync(apiKey, 10);
  const id = uuidv4();
  const stmt = db.prepare('INSERT INTO admins (id, name, api_key_hash) VALUES (?, ?, ?)');
  stmt.run(id, name, hash);
  return { id, apiKey };
}

const adminCount = db.prepare('SELECT COUNT(*) as c FROM admins').get().c;
if (adminCount === 0) {
  const { id, apiKey } = createAdminApiKey('initial-admin');
  console.log('Admin created. Save this API key securely (shown once):', apiKey);
}

function verifyAdminApiKey(apiKey) {
  const admins = db.prepare('SELECT * FROM admins').all();
  for (const a of admins) {
    if (bcrypt.compareSync(apiKey, a.api_key_hash)) return a;
  }
  return null;
}

// user register
app.post('/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });
  const id = uuidv4();
  const pwd = bcrypt.hashSync(password, 10);
  try {
    const stmt = db.prepare('INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)');
    stmt.run(id, username, pwd, Date.now());
    return res.json({ ok: true, userId: id });
  } catch (err) {
    if (err.message.includes('UNIQUE')) return res.status(409).json({ error: 'username taken' });
    return res.status(500).json({ error: 'db error' });
  }
});

// user login
app.post('/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user) return res.status(401).json({ error: 'invalid' });
  if (!bcrypt.compareSync(password, user.password_hash)) return res.status(401).json({ error: 'invalid' });
  const token = jwt.sign({ uid: user.id, username: user.username }, JWT_SECRET, { expiresIn: '12h' });
  res.json({ ok: true, token });
});

// admin: create license
app.post('/admin/create-license', (req, res) => {
  const apiKey = req.header('x-admin-key');
  if (!apiKey) return res.status(401).json({ error: 'admin api key required' });
  const admin = verifyAdminApiKey(apiKey);
  if (!admin) return res.status(401).json({ error: 'invalid admin key' });

  const { userId = null, days = 30, bindHWID = false } = req.body;
  const key = crypto.randomBytes(16).toString('hex');
  const id = uuidv4();
  const expires_at = days > 0 ? Date.now() + days * 24 * 60 * 60 * 1000 : null;
  db.prepare('INSERT INTO licenses (id, key, user_id, hwid, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(id, key, userId, bindHWID ? '' : null, expires_at, Date.now());
  res.json({ ok: true, licenseKey: key, expires_at });
});

// admin: revoke license
app.post('/admin/revoke', (req, res) => {
  const apiKey = req.header('x-admin-key');
  if (!apiKey) return res.status(401).json({ error: 'admin api key required' });
  const admin = verifyAdminApiKey(apiKey);
  if (!admin) return res.status(401).json({ error: 'invalid admin key' });
  const { key } = req.body;
  if (!key) return res.status(400).json({ error: 'key required' });
  const stmt = db.prepare('UPDATE licenses SET is_revoked = 1 WHERE key = ?');
  const info = stmt.run(key);
  res.json({ ok: true, changed: info.changes });
});

// validate license endpoint
app.post('/validate', (req, res) => {
  const ip = req.ip;
  const { licenseKey, hwid } = req.body;
  if (!licenseKey) return res.status(400).json({ error: 'licenseKey required' });
  const license = db.prepare('SELECT * FROM licenses WHERE key = ?').get(licenseKey);
  if (!license) return res.status(404).json({ ok: false, msg: 'invalid key' });

  if (license.is_revoked) {
    db.prepare('INSERT INTO logs (id, license_id, endpoint, ip, hwid, timestamp) VALUES (?, ?, ?, ?, ?, ?)')
      .run(uuidv4(), license.id, '/validate', ip, hwid || '', Date.now());
    return res.status(403).json({ ok: false, msg: 'revoked' });
  }

  if (license.expires_at && Date.now() > license.expires_at) {
    db.prepare('INSERT INTO logs (id, license_id, endpoint, ip, hwid, timestamp) VALUES (?, ?, ?, ?, ?, ?)')
      .run(uuidv4(), license.id, '/validate', ip, hwid || '', Date.now());
    return res.status(403).json({ ok: false, msg: 'expired' });
  }

  if (license.hwid === null) {
    // no binding
  } else if (license.hwid === '') {
    if (hwid) {
      db.prepare('UPDATE licenses SET hwid = ? WHERE id = ?').run(hwid, license.id);
    } else {
      return res.status(400).json({ ok: false, msg: 'hwid required to bind' });
    }
  } else {
    if (hwid && hwid !== license.hwid) {
      db.prepare('INSERT INTO logs (id, license_id, endpoint, ip, hwid, timestamp) VALUES (?, ?, ?, ?, ?, ?)')
        .run(uuidv4(), license.id, '/validate', ip, hwid || '', Date.now());
      return res.status(403).json({ ok: false, msg: 'hwid_mismatch' });
    }
  }

  db.prepare('INSERT INTO logs (id, license_id, endpoint, ip, hwid, timestamp) VALUES (?, ?, ?, ?, ?, ?)')
    .run(uuidv4(), license.id, '/validate', ip, hwid || '', Date.now());

  res.json({
    ok: true,
    msg: 'valid',
    license: {
      id: license.id,
      expires_at: license.expires_at,
      hwid: license.hwid === '' ? null : license.hwid
    },
    serverTimestamp: Date.now()
  });
});

// admin fetch license info
app.get('/admin/license/:key', (req, res) => {
  const apiKey = req.header('x-admin-key');
  if (!apiKey) return res.status(401).json({ error: 'admin api key required' });
  const admin = verifyAdminApiKey(apiKey);
  if (!admin) return res.status(401).json({ error: 'invalid admin key' });
  const key = req.params.key;
  const license = db.prepare('SELECT * FROM licenses WHERE key = ?').get(key);
  if (!license) return res.status(404).json({ error: 'not found' });
  res.json({ ok: true, license });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`KeyAuth-like server running on port ${PORT}`);
});
