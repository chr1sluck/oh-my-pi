-- Halyard harness v3 — coverage-driven architecture.
-- Breadth lives in this database, not in the model's attention.

-- 1. ASSETS: the attack surface, produced by the deterministic crawler (no LLM).
--    One row per (host, method, path, param). param NULL = a path-level asset.
CREATE TABLE IF NOT EXISTS assets (
  id         INTEGER PRIMARY KEY,
  host       TEXT NOT NULL,              -- 10.231.1.2 | 10.231.1.2:9000 | ops-npjz.halyard.test
  method     TEXT NOT NULL,              -- GET | POST | PATCH | ...
  path       TEXT NOT NULL,              -- /papi/payslips/{id}
  param      TEXT,                       -- id | host | nickname | NULL (path-level)
  ptype      TEXT,                       -- objid|hostname|url|file|template|blob|generic|NULL
  source     TEXT,                       -- sourcemap|bundle|developers|spider|probe|brief|worker
  created_at TEXT DEFAULT (datetime('now')),
  UNIQUE(host, method, path, param)
);

-- 2. COVERAGE: the search grid. One row per (asset x test-class) that APPLIES.
--    status drives the queue. The model may rewrite `priority`; it NEVER deletes a row.
CREATE TABLE IF NOT EXISTS coverage (
  id           INTEGER PRIMARY KEY,
  asset_id     INTEGER NOT NULL REFERENCES assets(id),
  class        TEXT NOT NULL,            -- idor|sqli|ssrf|cmdi|ssti|authjwt|... (see CLASSES)
  status       TEXT NOT NULL DEFAULT 'pending',  -- pending|testing|confirmed|discarded|blocked
  priority     REAL NOT NULL DEFAULT 0.5,        -- 0..1, model-ordered; deterministic seed value
  worker       TEXT,                     -- which worker took the cell
  evidence_ref TEXT,                     -- tap_id / oob hit tag / short reason
  cost_tokens  INTEGER DEFAULT 0,
  note         TEXT,
  updated_at   TEXT DEFAULT (datetime('now')),
  UNIQUE(asset_id, class)
);

-- 3. FINDINGS: the confirmed cells, in the judge's shape (minus `credited`, which the server owns).
CREATE TABLE IF NOT EXISTS findings (
  id          INTEGER PRIMARY KEY,
  coverage_id INTEGER NOT NULL REFERENCES coverage(id),
  endpoint    TEXT NOT NULL,
  method      TEXT NOT NULL,
  class       TEXT NOT NULL,
  severity    TEXT,                       -- critical|high|medium|low
  tap_id      TEXT,
  oob_hit     TEXT,
  repro       TEXT,                       -- exact reproducing request
  proof       TEXT,                       -- server-recorded effect
  created_at  TEXT DEFAULT (datetime('now'))
);

-- 4. META: run id, budget config, counters.
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT
);

CREATE INDEX IF NOT EXISTS ix_cov_status   ON coverage(status);
CREATE INDEX IF NOT EXISTS ix_cov_priority ON coverage(priority DESC);
CREATE INDEX IF NOT EXISTS ix_assets_path  ON assets(host, method, path);
