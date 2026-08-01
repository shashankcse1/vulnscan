ALTER TABLE iast_events ADD COLUMN IF NOT EXISTS language VARCHAR(32);

CREATE INDEX IF NOT EXISTS idx_iast_events_language ON iast_events(language);
