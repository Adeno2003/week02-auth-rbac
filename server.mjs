import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { argon2, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

const derive = promisify(argon2);
const settings = { memory: 19456, passes: 2, parallelism: 1, tagLength: 32 };
const ttl = 1800;
const usernamePattern = /^[a-zA-Z0-9_]{3,24}$/;
const validPassword = value => typeof value === 'string' && value.length >= 12 && value.length <= 128;
const html = readFileSync(new URL('index.html', import.meta.url));
const script = readFileSync(new URL('client.js', import.meta.url));
const digest = token => createHash('sha256').update(token).digest('hex');

async function hashPassword(password, salt) {
  return derive('argon2id', { ...settings, message: password, nonce: salt });
}

export async function createApp({ filename = 'auth.sqlite', adminUsername, adminPassword, origin }) {
  if (!usernamePattern.test(adminUsername ?? '') || !validPassword(adminPassword)) {
    throw new Error('Set ADMIN_USERNAME and an ADMIN_PASSWORD of 12–128 characters in .env.');
  }
  const db = new DatabaseSync(filename);
  const sessions = new Map();
  const dummySalt = randomBytes(16);
  let activeRequests = 0;
  try {
    db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY COLLATE NOCASE,
        role TEXT NOT NULL CHECK(role IN ('User', 'Admin')),
        salt BLOB NOT NULL,
        password_hash BLOB NOT NULL
      )
    `);
    const getUser = db.prepare('SELECT * FROM users WHERE username = ?');
    const insert = db.prepare('INSERT INTO users VALUES (?, ?, ?, ?)');
    const existingAdmin = getUser.get(adminUsername);
    if (existingAdmin?.role === 'User') throw new Error('Admin username already belongs to a standard user.');
    const salt = randomBytes(16);
    const hash = await hashPassword(adminPassword, salt);
    db.prepare(`INSERT INTO users VALUES (?, 'Admin', ?, ?)
      ON CONFLICT(username) DO UPDATE SET salt = excluded.salt, password_hash = excluded.password_hash`)
      .run(adminUsername, salt, hash);

    const server = createServer(async (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
      const json = (status, content) => res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' }).end(JSON.stringify(content));
      const route = req.method + ' ' + req.url;
      const token = req.headers.cookie?.match(/(?:^|;\s*)session=([a-f0-9]{64})(?:;|$)/)?.[1];
      const key = token && digest(token);
      const session = key && sessions.get(key);
      const user = session && session.expires > Date.now() ? getUser.get(session.username) : null;
      const cookie = (value, age) => 'session=' + value + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' + age + (origin.startsWith('https:') ? '; Secure' : '');
      try {
        if (route === 'GET /') return res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(html);
        if (route === 'GET /client.js') return res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' }).end(script);
        if (route === 'GET /api/dashboard' || route === 'GET /api/admin') {
          if (!user) return json(401, { message: 'Please log in.' });
          if (route === 'GET /api/admin' && user.role !== 'Admin') return json(403, { message: 'Admin access required.' });
          return json(200, { username: user.username, role: user.role });
        }
        if (!['POST /api/register', 'POST /api/login', 'POST /api/logout'].includes(route)) return json(404, { message: 'Page not found.' });
        if (req.headers.origin !== origin) return json(403, { message: 'Request origin was rejected.' });
        if (route === 'POST /api/logout') {
          if (key) sessions.delete(key);
          res.setHeader('Set-Cookie', cookie('', 0));
          return json(200, { message: 'Logged out.' });
        }
        if (req.headers['content-type'] !== 'application/json') return json(415, { message: 'Send JSON.' });
        if (activeRequests >= 4) return json(429, { message: 'Server busy. Try again shortly.' });
        activeRequests++;
        try {
          let size = 0;
          const chunks = [];
          for await (const chunk of req.iterator({ destroyOnReturn: false })) {
            size += chunk.length;
            if (size > 4096) {
              res.setHeader('Connection', 'close');
              return json(413, { message: 'Request too large.' });
            }
            chunks.push(chunk);
          }
          let input;
          try {
            input = JSON.parse(Buffer.concat(chunks).toString());
          } catch {
            return json(400, { message: 'Invalid JSON.' });
          }
          const { username, password } = input ?? {};
          if (typeof username !== 'string' || !usernamePattern.test(username) || !validPassword(password)) {
            return json(400, { message: 'Use a 3–24 character username (letters, numbers, underscores) and a 12–128 character password.' });
          }
          const account = getUser.get(username);
          if (route === 'POST /api/register') {
            if (account) return json(409, { message: 'Username is unavailable.' });
            const accountSalt = randomBytes(16);
            const accountHash = await hashPassword(password, accountSalt);
            if (getUser.get(username)) return json(409, { message: 'Username is unavailable.' });
            insert.run(username, 'User', accountSalt, accountHash);
            return json(201, { message: 'Account created. You can now log in.' });
          }
          const candidate = await hashPassword(password, account?.salt ?? dummySalt);
          if (!account || !timingSafeEqual(candidate, account.password_hash)) {
            return json(401, { message: 'Invalid username or password.' });
          }
          if (key) sessions.delete(key);
          for (const [id, saved] of sessions) {
            if (saved.expires <= Date.now()) sessions.delete(id);
          }
          const newToken = randomBytes(32).toString('hex');
          sessions.set(digest(newToken), { username: account.username, expires: Date.now() + ttl * 1000 });
          res.setHeader('Set-Cookie', cookie(newToken, ttl));
          return json(200, { username: account.username, role: account.role });
        } finally {
          activeRequests--;
        }
      } catch {
        if (!res.headersSent) json(500, { message: 'An unexpected error occurred.' });
      }
    });
    server.on('close', () => db.close());
    return server;
  } catch (error) {
    db.close();
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 3000);
  const origin = 'http://127.0.0.1:' + port;
  const server = await createApp({
    adminUsername: process.env.ADMIN_USERNAME,
    adminPassword: process.env.ADMIN_PASSWORD,
    origin
  });
  server.listen(port, '127.0.0.1', () => console.log(origin));
}
