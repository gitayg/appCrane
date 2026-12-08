-- llm_gateway_usage.user_id: the AppCrane user a gateway call was made for,
-- when the app passed on the signed X-AppCrane-* identity headers AppCrane gave
-- it on that user's request (services/llmGateway/proxy.js). NULL when the app
-- passed none. Tracking only: no budget or limit reads it.
--
-- No foreign key on purpose: deleting a user must neither fail on these rows
-- nor rewrite who past calls were made for (users.id is AUTOINCREMENT, so an
-- id is never reused).
ALTER TABLE llm_gateway_usage ADD COLUMN user_id INTEGER;
CREATE INDEX IF NOT EXISTS idx_llm_gateway_usage_user ON llm_gateway_usage (user_id, created_at);
