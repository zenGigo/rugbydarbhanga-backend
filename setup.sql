-- Rugby Association of Darbhanga — D1 schema (free tier)
CREATE TABLE IF NOT EXISTS site_content (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS items (
  id TEXT PRIMARY KEY, category TEXT NOT NULL, title TEXT NOT NULL,
  subtitle TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  image_url TEXT NOT NULL DEFAULT '', link TEXT NOT NULL DEFAULT '',
  sort_order INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
  phone TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));

-- Setup code ka hash (code khud yahan nahi hai)
INSERT INTO site_content (key, value) VALUES ('admin_setup_hash', '87873c3e087e5fa8c807ed45549370261b5e1d9103b9260f82169630b7d54062')
ON CONFLICT(key) DO UPDATE SET value = excluded.value;
