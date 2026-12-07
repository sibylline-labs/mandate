CREATE TABLE IF NOT EXISTS mandate_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  authority_url TEXT,
  expected_rp_id TEXT NOT NULL,
  expected_origin TEXT,
  allow_insecure_http INTEGER NOT NULL DEFAULT 0,
  default_session TEXT NOT NULL,
  sign_url_template TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mandate_decisions (
  id TEXT PRIMARY KEY,
  tool_name TEXT NOT NULL,
  decision TEXT NOT NULL,
  tier TEXT,
  code TEXT,
  scope TEXT,
  description TEXT,
  sign_url TEXT,
  request_id TEXT,
  detail TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mandate_decisions_created_at
  ON mandate_decisions (created_at DESC);

CREATE TABLE IF NOT EXISTS demo_refunds (
  id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL,
  amount_cents INTEGER NOT NULL,
  currency TEXT NOT NULL,
  reason TEXT NOT NULL,
  mandate_tier TEXT NOT NULL,
  chain_digest TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_demo_refunds_created_at
  ON demo_refunds (created_at DESC);

CREATE TABLE IF NOT EXISTS demo_merges (
  id TEXT PRIMARY KEY,
  repo TEXT NOT NULL,
  pr_number INTEGER NOT NULL,
  branch TEXT NOT NULL,
  labels_json TEXT NOT NULL,
  mandate_tier TEXT NOT NULL,
  chain_digest TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_demo_merges_created_at
  ON demo_merges (created_at DESC);
