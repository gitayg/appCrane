-- Crew automatic registration (v2.185.0): when a person's agent connects to
-- AppCrane over MCP (the `initialize` request), AppCrane registers a Crew agent
-- for it, "<person>-<client>". Rules live in server/services/crewAutoRegister.js;
-- this file is only the shape.
--
-- Two ADD COLUMNs, no CHECK: changing a CHECK on crew_agents would be a table
-- rebuild under every table whose foreign keys cascade from it (see 163).
--
-- auto_client  the normalised MCP client name ("claude-code") this row was
--              registered for, set when AppCrane created the row or adopted a
--              same-named agent the person already had. NULL for agents the
--              person registered only by hand. Kept for the row's life: it is
--              how the next connect from that client finds its agent, whatever
--              suffix the name got.
-- auto_card    1 while the description and knows_about are AppCrane's own and
--              may be refreshed on connect; 0 once the person registered the
--              name by hand (appcrane_crew_register or the dashboard), so a
--              description or skills they set are never overwritten.
ALTER TABLE crew_agents ADD COLUMN auto_client TEXT;
ALTER TABLE crew_agents ADD COLUMN auto_card INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_crew_agents_auto ON crew_agents(owner_user_id, auto_client) WHERE auto_client IS NOT NULL;

-- A person removed the agent AppCrane registered for one of their clients:
-- that is an opt-out, and the next connect from that client registers nothing.
-- Registering any agent by hand is unaffected.
CREATE TABLE IF NOT EXISTS crew_auto_register_optouts (
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client      TEXT    NOT NULL,
  created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (user_id, client)
);
