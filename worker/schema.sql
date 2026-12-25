CREATE TABLE IF NOT EXISTS links (
  sid TEXT PRIMARY KEY,
  target_url TEXT NOT NULL,
  short_link TEXT,
  nonce TEXT NOT NULL,
  min_wait INTEGER NOT NULL DEFAULT 10,
  one_time INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_links_created ON links (created_at);
