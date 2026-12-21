-- Tool-poisoning check for the MCP front door of hosted apps
-- (services/appMcp/toolPoisoning.js, services/appMcp/toolPins.js).
--
-- app_mcp_tool_pins: every definition of a tool (name, description, input
-- schema, as an agent reads it) that was accepted for an app environment,
-- keyed by its SHA-256 over canonical JSON. A definition whose hash is here is
-- served; a rollback to an earlier accepted definition needs no new review.
-- source: 'first_seen' (a clean tool seen for the first time), 'sandbox' (a
-- clean change in sandbox), 'approved' (an app owner approved it, pinned_by).
CREATE TABLE IF NOT EXISTS app_mcp_tool_pins (
  app_id          INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env             TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  tool_name       TEXT NOT NULL,
  def_hash        TEXT NOT NULL,
  definition_json TEXT NOT NULL,
  source          TEXT NOT NULL CHECK (source IN ('first_seen', 'sandbox', 'approved')),
  pinned_by       INTEGER REFERENCES users(id) ON DELETE SET NULL,
  pinned_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%SZ', 'now')),
  PRIMARY KEY (app_id, env, tool_name, def_hash)
);

-- One review per definition that was withheld: it has findings, or it changed
-- since the last accepted definition (production). A newer definition of the
-- same tool supersedes a pending one, and so does accepting the tool's current
-- definition; a clean changed definition may update the tool's open clean
-- review in place (def_hash and definition_json then name the latest one).
CREATE TABLE IF NOT EXISTS app_mcp_tool_reviews (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id              INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env                 TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  tool_name           TEXT NOT NULL,
  mode                TEXT NOT NULL CHECK (mode IN ('tools', 'proxy')),
  def_hash            TEXT NOT NULL,
  definition_json     TEXT NOT NULL,
  previous_hash       TEXT,
  previous_json       TEXT,
  reason              TEXT NOT NULL CHECK (reason IN ('findings', 'changed', 'changed_findings')),
  findings_json       TEXT NOT NULL DEFAULT '[]',
  status              TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'superseded')),
  created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%SZ', 'now')),
  decided_at          TEXT,
  decided_by          INTEGER REFERENCES users(id) ON DELETE SET NULL,
  note                TEXT,
  UNIQUE (app_id, env, tool_name, def_hash)
);
CREATE INDEX IF NOT EXISTS idx_app_mcp_tool_reviews_app ON app_mcp_tool_reviews(app_id, status);

-- What AppCrane last saw of each tool and whether it is served: how a
-- tools/call to an app that speaks MCP itself (mcp.path) is refused for a tool
-- its last tools/list withheld.
CREATE TABLE IF NOT EXISTS app_mcp_tool_state (
  app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env        TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  tool_name  TEXT NOT NULL,
  def_hash   TEXT NOT NULL,
  withheld   INTEGER NOT NULL DEFAULT 0,
  review_id  INTEGER REFERENCES app_mcp_tool_reviews(id) ON DELETE SET NULL,
  seen_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%SZ', 'now')),
  PRIMARY KEY (app_id, env, tool_name)
);

-- When the owners were last mailed about a tool: at most one review mail per
-- app, environment and tool a day, however often an app that serves its own
-- tools changes a definition.
CREATE TABLE IF NOT EXISTS app_mcp_tool_mail (
  app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env        TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  tool_name  TEXT NOT NULL,
  mailed_at  TEXT NOT NULL,
  PRIMARY KEY (app_id, env, tool_name)
);

-- The review mail to owners is sent once per app, environment and set of new
-- reviews.
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_queue_mcp_tool_review_key
  ON email_queue(idempotency_key) WHERE source = 'mcp-tool-review' AND idempotency_key IS NOT NULL;
