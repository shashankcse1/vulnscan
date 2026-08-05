-- Wave 162: CVD reporter intake triage / abuse cues lite
-- (not captcha SaaS / not HackerOne / not email MTA)

ALTER TABLE cvd_intake_submissions ADD COLUMN IF NOT EXISTS triage_status VARCHAR(32) DEFAULT 'PENDING';
ALTER TABLE cvd_intake_submissions ADD COLUMN IF NOT EXISTS triage_cue VARCHAR(512);
CREATE INDEX IF NOT EXISTS idx_cvd_intake_submissions_triage_status ON cvd_intake_submissions (triage_status);
