-- Compat only: rename legacy table if present and new name not already taken.
-- H2/Postgres: RENAME fails if target exists — guarded via information_schema in app docs;
-- for H2 file DBs that never had edr_falcon_assets this is a no-op.
ALTER TABLE IF EXISTS edr_falcon_assets RENAME TO edr_synced_assets;
