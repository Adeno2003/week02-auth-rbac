import { DatabaseSync } from 'node:sqlite';
const db = new DatabaseSync('auth.sqlite', { readOnly: true });
console.table(db.prepare(`
  SELECT username, role, length(salt) AS salt_bytes, length(password_hash) AS hash_bytes,
         'argon2id:' || substr(hex(password_hash), 1, 12) || '…' AS stored_hash_preview
  FROM users ORDER BY username
`).all());
db.close();
