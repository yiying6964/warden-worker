import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';

// Exercise the exact production compare-and-swap against SQLite, not a copy.
const source = readFileSync(new URL('../src/handlers/email_change.rs', import.meta.url), 'utf8');
const sql = source.match(/"(UPDATE users SET email = .*? RETURNING id)"/s)[1];
function fixture() {
  const db = new DatabaseSync(':memory:');
  db.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, email_verified INTEGER,
    master_password_hash TEXT, password_salt TEXT, password_iterations INTEGER, key TEXT,
    security_stamp TEXT, updated_at TEXT, private_key TEXT);
    CREATE TABLE ciphers (id TEXT, user_id TEXT, data TEXT);
    INSERT INTO users VALUES ('u','old@example.com',1,'oldhash','oldsalt',600000,'oldkey','stamp','oldtime','privatecipher');
    INSERT INTO ciphers VALUES ('c','u','encrypted-password-and-totp');`);
  const args = {1:'new@example.com',2:'newhash',3:'newsalt',4:600000,5:'newwrappedkey',
    6:'newstamp',7:'newtime',8:'u',9:'stamp',10:'old@example.com'};
  return {db, args};
}
test('atomic rename preserves vault data and rejects replay', () => {
  const {db,args} = fixture();
  const before = db.prepare('SELECT * FROM ciphers').all();
  assert.equal(db.prepare(sql).get(args).id, 'u');
  assert.deepEqual(db.prepare('SELECT * FROM ciphers').all(), before);
  const user = db.prepare('SELECT * FROM users').get();
  assert.equal(user.email, 'new@example.com');
  assert.equal(user.key, 'newwrappedkey');
  assert.equal(user.private_key, 'privatecipher');
  assert.equal(user.email_verified, 0);
  assert.equal(db.prepare(sql).get(args), undefined);
  db.close();
});
test('concurrent password change or duplicate destination leaves everything unchanged', () => {
  for (const conflict of ['stamp', 'email']) {
    const {db,args} = fixture();
    if (conflict === 'stamp') db.exec("UPDATE users SET security_stamp='changed'");
    else db.exec("INSERT INTO users (id,email) VALUES ('other','new@example.com')");
    const before = db.prepare('SELECT * FROM users').all();
    assert.equal(db.prepare(sql).get(args), undefined);
    assert.deepEqual(db.prepare('SELECT * FROM users').all(), before);
    db.close();
  }
});
