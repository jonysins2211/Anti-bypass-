CREATE TABLE IF NOT EXISTS links (
  sid TEXT PRIMARY KEY,
  slug TEXT UNIQUE,
  target_url TEXT NOT NULL,
  short_link TEXT,
  nonce TEXT NOT NULL,
  min_wait INTEGER NOT NULL DEFAULT 10,
  entry_required INTEGER NOT NULL DEFAULT 0,
  one_time INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  used_at INTEGER,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_links_created ON links (created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_links_slug ON links (slug);

CREATE TABLE IF NOT EXISTS used_jtis (
  jti TEXT PRIMARY KEY,
  sid TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_used_jtis_exp ON used_jtis (expires_at);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_limits_reset ON rate_limits (reset_at);
