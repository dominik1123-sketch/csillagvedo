-- A Vercel Function automatikusan létrehozza ezeket a táblákat.
-- Ez a fájl csak referencia / kézi ellenőrzés céljára van.
CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  name_key TEXT NOT NULL UNIQUE,
  device_label TEXT NOT NULL DEFAULT 'Ismeretlen eszköz',
  best_wave INTEGER NOT NULL DEFAULT 1,
  best_score BIGINT NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accounts_rank ON accounts(best_wave DESC, best_score DESC, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions(account_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
