-- metrics_history.mem_mb held bytes: the sampler stored docker stats' parsed
-- byte count since v2.21.8, so the 24h memory chart read hundreds of millions
-- of "MB". The sampler now stores MiB; convert the rows already kept (7 days).
UPDATE metrics_history SET mem_mb = ROUND(mem_mb / 1048576.0, 1);
