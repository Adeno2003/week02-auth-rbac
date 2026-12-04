import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { createApp } from './server.mjs';

test('Week 02 HTTP and storage QA', async t => {
  const folder = await mkdtemp(join(tmpdir(), 'rbac-'));
  const filename = join(folder, 'auth.sqlite');
  const origin = 'http://127.0.0.1:3000';
  const password = 'Local-demo-pass-2026!';
  const adminPassword = 'Local-admin-pass-2026!';
  const server = await createApp({ filename, origin, adminUsername: 'admin', adminPassword });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    const closed = once(server, 'close');
    server.close();
    await closed;
    await rm(folder, { recursive: true, force: true });
  });
  const call = (path, { data, cookie, method = data ? 'POST' : 'GET' } = {}) => fetch('http://127.0.0.1:' + server.address().port + path, {
    method,
    headers: { Origin: origin, ...(data && { 'Content-Type': 'application/json' }), ...(cookie && { Cookie: cookie }) },
    body: data && JSON.stringify(data)
  });
  const credentials = { username: 'student', password };
  let userCookie;
  let adminCookie;
  await t.test('public page and assets load, both protected routes require login', async () => {
    const page = await call('/');
    assert.equal(page.status, 200);
    assert.match(await page.text(), /required minlength="12"/);
    assert.equal((await call('/client.js')).status, 200);
    assert.equal((await call('/api/dashboard')).status, 401);
    assert.equal((await call('/api/admin')).status, 401);
  });
  await t.test('register, reject empty or punctuation-only username, and handle punctuation in passwords', async () => {
    assert.equal((await call('/api/register', { data: credentials })).status, 201);
    assert.equal((await call('/api/register', { data: { username: '', password: '' } })).status, 400);
    assert.equal((await call('/api/register', { data: { ...credentials, username: "bad'--name" } })).status, 400);
    assert.equal((await call('/api/register', { data: { username: 'punctuation', password: "Demo'quote;!2026" } })).status, 201);
    assert.equal((await call('/')).status, 200);
  });
  await t.test('bad password and unknown user return the same generic message', async () => {
    const wrong = await call('/api/login', { data: { ...credentials, password: 'An-invalid-password!' } });
    const missing = await call('/api/login', { data: { ...credentials, username: 'missing' } });
    assert.equal(wrong.status, 401);
    assert.equal(missing.status, 401);
    assert.deepEqual(await wrong.json(), await missing.json());
  });
  await t.test('User logs in, dashboard returns 200, Admin API returns 403', async () => {
    const login = await call('/api/login', { data: credentials });
    assert.equal(login.status, 200);
    assert.deepEqual(await login.json(), { username: 'student', role: 'User' });
    const setCookie = login.headers.get('set-cookie');
    assert.match(setCookie, /HttpOnly; SameSite=Strict; Max-Age=1800/);
    userCookie = setCookie.split(';')[0];
    assert.equal((await call('/api/dashboard', { cookie: userCookie })).status, 200);
    assert.equal((await call('/api/admin', { cookie: userCookie })).status, 403);
  });
  await t.test('Admin can open both protected endpoints', async () => {
    const login = await call('/api/login', { data: { username: 'admin', password: adminPassword } });
    assert.equal(login.status, 200);
    adminCookie = login.headers.get('set-cookie').split(';')[0];
    assert.equal((await call('/api/dashboard', { cookie: adminCookie })).status, 200);
    const admin = await call('/api/admin', { cookie: adminCookie });
    assert.equal(admin.status, 200);
    assert.deepEqual(await admin.json(), { username: 'admin', role: 'Admin' });
  });
  await t.test('logout expires cookie and invalidates previously issued session', async () => {
    const logout = await call('/api/logout', { method: 'POST', cookie: userCookie });
    assert.equal(logout.status, 200);
    assert.match(logout.headers.get('set-cookie'), /Max-Age=0/);
    assert.equal((await call('/api/dashboard', { cookie: userCookie })).status, 401);
  });
  await t.test('SQLite stores unique salts and 32-byte password hashes', async () => {
    assert.equal((await call('/api/register', { data: { username: 'student2', password } })).status, 201);
    const db = new DatabaseSync(filename, { readOnly: true });
    try {
      const rows = db.prepare("SELECT * FROM users WHERE username IN ('student', 'student2') ORDER BY username").all();
      assert.equal(rows.length, 2);
      for (const row of rows) {
        assert.equal(row.salt.length, 16);
        assert.equal(row.password_hash.length, 32);
        assert.notEqual(Buffer.from(row.password_hash).toString(), password);
      }
      assert.notDeepEqual(rows[0].salt, rows[1].salt);
      assert.notDeepEqual(rows[0].password_hash, rows[1].password_hash);
    } finally {
      db.close();
    }
  });
});
