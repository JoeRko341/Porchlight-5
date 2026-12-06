const Database = require("better-sqlite3");
const path = require("path");
const db = new Database(path.join(__dirname, "porchlight.sqlite"));

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`CREATE TABLE IF NOT EXISTS collections (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
)`);

const read = db.prepare("SELECT value FROM collections WHERE name = ?");
const write = db.prepare(`INSERT INTO collections(name, value, updated_at)
  VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET
  value = excluded.value, updated_at = excluded.updated_at`);
const saveTransaction = db.transaction((name, value) => {
  write.run(name, JSON.stringify(value), new Date().toISOString());
});

function loadCollection(name, fallback) {
  const row = read.get(name);
  return row ? JSON.parse(row.value) : fallback;
}
function saveCollection(name, value) {
  saveTransaction(name, value);
}

module.exports = { loadCollection, saveCollection };