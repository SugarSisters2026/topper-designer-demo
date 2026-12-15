CREATE TABLE IF NOT EXISTS bakeries (
  slug TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  pw_hash TEXT NOT NULL,
  pw_salt TEXT NOT NULL,
  config TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  stripe_customer TEXT,
  stripe_sub TEXT,
  created_at TEXT NOT NULL,
  live_at TEXT,
  checked_at TEXT,
  setup_fee INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL,
  no INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  customer TEXT NOT NULL,
  items TEXT NOT NULL,
  total REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS orders_slug ON orders (slug, id);
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS setup_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  data TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  slug TEXT
);
