-- Wiz competitive depth: SBOM image lineage columns
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS image_digest VARCHAR(128);
ALTER TABLE sboms ADD COLUMN IF NOT EXISTS linked_asset_id UUID;

CREATE INDEX IF NOT EXISTS idx_sboms_image_digest ON sboms(image_digest);
CREATE INDEX IF NOT EXISTS idx_cloud_assets_tags ON cloud_assets(id);
