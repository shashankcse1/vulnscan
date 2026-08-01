-- Wave 32 — Dependency-Track project version lite on applications
ALTER TABLE applications ADD COLUMN IF NOT EXISTS version VARCHAR(128);
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS project_version VARCHAR(128);
CREATE INDEX IF NOT EXISTS idx_applications_name_version ON applications (name, version);
