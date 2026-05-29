const sqlite3 = require("sqlite3").verbose();

const db = new sqlite3.Database("./chat.db", (err) => {
  if (err) console.error("❌ DB Error:", err.message);
  else console.log("✅ Connected to SQLite");
});

db.serialize(() => {
  db.run("PRAGMA journal_mode=WAL");
  db.run("PRAGMA foreign_keys=ON");

  // USERS - added avatar, bio
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      username   TEXT UNIQUE NOT NULL,
      phone      TEXT UNIQUE NOT NULL,
      password   TEXT NOT NULL,
      avatar     TEXT DEFAULT NULL,
      bio        TEXT DEFAULT 'أهلاً بالجميع! أنا أستخدم WhatsApp Clone',
      created_at TEXT DEFAULT (datetime('now'))
    )
  `);

  // CONVERSATIONS
  db.run(`
    CREATE TABLE IF NOT EXISTS conversations (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      user1      TEXT NOT NULL,
      user2      TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(user1, user2)
    )
  `);

  // MESSAGES - added type, file_url, deleted_for, deleted_for_all
  db.run(`
    CREATE TABLE IF NOT EXISTS messages (
      id              INTEGER PRIMARY KEY AUTOINCREMENT,
      conversation_id INTEGER NOT NULL,
      sender          TEXT NOT NULL,
      message         TEXT NOT NULL,
      type            TEXT DEFAULT 'text',
      file_url        TEXT DEFAULT NULL,
      file_name       TEXT DEFAULT NULL,
      file_size       TEXT DEFAULT NULL,
      time            TEXT NOT NULL,
      status          TEXT DEFAULT 'sent',
      deleted_for_all INTEGER DEFAULT 0,
      created_at      TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (conversation_id) REFERENCES conversations(id)
    )
  `);

  // BLOCKS
  db.run(`
    CREATE TABLE IF NOT EXISTS blocks (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      blocker    TEXT NOT NULL,
      blocked    TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(blocker, blocked)
    )
  `);

  // DELETED MESSAGES (per user)
  db.run(`
    CREATE TABLE IF NOT EXISTS deleted_messages (
      user     TEXT NOT NULL,
      msg_id   INTEGER NOT NULL,
      PRIMARY KEY(user, msg_id)
    )
  `);

  console.log("✅ Tables ready");
});

module.exports = db;