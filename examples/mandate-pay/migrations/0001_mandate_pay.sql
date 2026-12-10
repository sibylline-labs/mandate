-- Mandate Pay schema: durable configuration, passkey roots/children, brief records,
-- Crossmint/AgentCard checkout runs, SQLite PaymentStateStore & IdempotencyStore, and audit log.

CREATE TABLE IF NOT EXISTS mandate_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  expected_rp_id TEXT NOT NULL,
  expected_origin TEXT,
  authority_url TEXT,
  active_buyer_id TEXT NOT NULL DEFAULT 'buyer-1',
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS active_mandates (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  root_digest TEXT NOT NULL,
  chain_digest TEXT NOT NULL,
  scope_summary TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('root', 'child')),
  proof_json TEXT NOT NULL,
  buyer_id TEXT NOT NULL,
  max_cents INTEGER NOT NULL DEFAULT 0,
  currency TEXT NOT NULL DEFAULT 'GBP',
  spent_cents INTEGER NOT NULL DEFAULT 0,
  max_uses INTEGER NOT NULL DEFAULT 1,
  uses_count INTEGER NOT NULL DEFAULT 0,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_active_mandates_root
  ON active_mandates (root_digest, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_active_mandates_buyer
  ON active_mandates (buyer_id, created_at DESC);

CREATE TABLE IF NOT EXISTS brief_records (
  id TEXT PRIMARY KEY,
  topic TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  classification TEXT NOT NULL CHECK (classification IN ('travel', 'finance', 'confidential')),
  body TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO brief_records (id, topic, title, classification, body, created_at) VALUES
  (
    'travel-london-dec',
    'topic:travel/london-dec',
    'London Dec 12 — LHR Arrival & Curzon Victoria Cinema',
    'travel',
    'Arrival: LHR Terminal 5 at 14:20 GMT (BA 117). Hotel: The Goring, Beeston Place. Evening plan: 19:45 screening at Curzon Victoria (1x standard seat, budget cap GBP 20.00). Preferred checkout rail: Crossmint Agent Checkout.',
    1765324800
  ),
  (
    'payroll-q4',
    'topic:finance/payroll-q4',
    'Q4 Executive Payroll & Compensation Schedule',
    'finance',
    'RESTRICTED FINANCE BRIEF: Q4 compensation runs, bonus pool allocations, and wire settlement accounts. Requires explicit topic:finance Mandate.',
    1765324800
  ),
  (
    'board-deck',
    'topic:confidential/board-deck',
    'Q4 Investor Board Memo & Term Sheet Notes',
    'confidential',
    'RESTRICTED CONFIDENTIAL BRIEF: Unannounced M&A pipeline, reserve ratios, and cap-table projections. Requires explicit topic:confidential Mandate.',
    1765324800
  );

CREATE TABLE IF NOT EXISTS checkout_runs (
  run_id TEXT PRIMARY KEY,
  rail TEXT NOT NULL CHECK (rail IN ('crossmint', 'agentcard')),
  buyer_id TEXT NOT NULL,
  mandate_digest TEXT NOT NULL,
  root_digest TEXT NOT NULL,
  merchant_url TEXT NOT NULL,
  task TEXT NOT NULL DEFAULT '',
  max_cents INTEGER NOT NULL,
  currency TEXT NOT NULL,
  status TEXT NOT NULL,
  order_intent_id TEXT,
  card_id TEXT,
  last_payload_json TEXT,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checkout_runs_updated
  ON checkout_runs (updated_at DESC);

CREATE TABLE IF NOT EXISTS audit_decisions (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  tool_name TEXT NOT NULL,
  scope TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('allowed', 'blocked', 'revoked')),
  code TEXT,
  reason TEXT NOT NULL,
  amount_cents INTEGER,
  currency TEXT,
  upstream_calls INTEGER NOT NULL DEFAULT 0,
  mandate_digest TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_decisions_ts
  ON audit_decisions (ts DESC);

CREATE TABLE IF NOT EXISTS spend_buckets (
  hop_id TEXT NOT NULL,
  scope_key TEXT NOT NULL,
  spent_cents INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hop_id, scope_key)
);

CREATE TABLE IF NOT EXISTS spend_reservations (
  reservation_id TEXT PRIMARY KEY,
  entries_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mandate_uses (
  hop_id TEXT PRIMARY KEY,
  uses INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rail_resources (
  resource_id TEXT PRIMARY KEY,
  rail TEXT NOT NULL,
  kind TEXT NOT NULL,
  root_id TEXT NOT NULL,
  chain_digest TEXT NOT NULL,
  handler_key TEXT,
  amount_cents INTEGER,
  currency TEXT,
  closed_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rail_resources_root
  ON rail_resources (root_id, closed_at);

CREATE TABLE IF NOT EXISTS payment_idempotency (
  key TEXT PRIMARY KEY,
  rail TEXT NOT NULL,
  operation TEXT NOT NULL,
  amount_cents INTEGER NOT NULL,
  currency TEXT NOT NULL,
  root_id TEXT NOT NULL,
  chain_digest TEXT NOT NULL,
  status TEXT NOT NULL,
  resource_id TEXT,
  error_code TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
