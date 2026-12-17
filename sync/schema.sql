-- D1 schema for exam-app accounts and progress sync.
-- Multi-tenant: every exam product is a row in apps; progress is stored per (user, app).

CREATE TABLE IF NOT EXISTS apps (
  id         TEXT PRIMARY KEY,            -- e.g. 'kar-1puc'
  name       TEXT NOT NULL,
  active     INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id          TEXT PRIMARY KEY,           -- random UUID
  email       TEXT NOT NULL UNIQUE,       -- lower-cased; the user ID (not verified)
  signup_app  TEXT NOT NULL REFERENCES apps(id),
  consent_at  INTEGER,                    -- parent/guardian consent ticked at sign-up
  created_at  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS users_seen ON users(last_seen);

-- Only a SHA-256 hash of the sync code is stored. Lost code = no way back in.
CREATE TABLE IF NOT EXISTS sync_codes (
  code_hash    TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS sync_codes_user ON sync_codes(user_id);

CREATE TABLE IF NOT EXISTS progress (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id  TEXT NOT NULL REFERENCES apps(id),
  data    TEXT NOT NULL,                  -- the app's own JSON blob
  upd     INTEGER NOT NULL,
  PRIMARY KEY (user_id, app_id)
);

-- Fixed-window rate-limit counters (key = purpose:subject:window).
CREATE TABLE IF NOT EXISTS rate (
  k          TEXT PRIMARY KEY,
  n          INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO apps (id, name, created_at)
VALUES ('kar-1puc', 'Karnataka First PU exam bank', strftime('%s','now') * 1000);
