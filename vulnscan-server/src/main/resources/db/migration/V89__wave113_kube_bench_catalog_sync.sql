-- Wave 113: kube-bench CIS benchmark / control catalog sync lite
-- (not Aqua Enterprise / kube-bench SaaS)

CREATE TABLE IF NOT EXISTS kube_bench_benchmarks (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(255),
    benchmark_type VARCHAR(32) NOT NULL,
    benchmark_url VARCHAR(512),
    benchmark_version VARCHAR(64),
    description VARCHAR(1024),
    control_count INT NOT NULL DEFAULT 0,
    application_id UUID,
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(4096),
    synced_at TIMESTAMP,
    last_pulled_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kube_bench_benchmarks_tenant_remote
    ON kube_bench_benchmarks (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kube_bench_benchmarks_type ON kube_bench_benchmarks (benchmark_type);
CREATE INDEX IF NOT EXISTS idx_kube_bench_benchmarks_app ON kube_bench_benchmarks (application_id);

CREATE TABLE IF NOT EXISTS kube_bench_controls (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    benchmark_id UUID,
    remote_id VARCHAR(128) NOT NULL,
    control_id VARCHAR(128) NOT NULL,
    section VARCHAR(512),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    raw_json VARCHAR(8192),
    synced_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kube_bench_controls_tenant_remote
    ON kube_bench_controls (tenant_id, remote_id);
CREATE INDEX IF NOT EXISTS idx_kube_bench_controls_control ON kube_bench_controls (control_id);
CREATE INDEX IF NOT EXISTS idx_kube_bench_controls_benchmark ON kube_bench_controls (benchmark_id);
CREATE INDEX IF NOT EXISTS idx_kube_bench_controls_tags ON kube_bench_controls (tags);

CREATE TABLE IF NOT EXISTS kube_bench_control_cache (
    id UUID PRIMARY KEY,
    control_id VARCHAR(128) NOT NULL,
    section VARCHAR(512),
    tags VARCHAR(64),
    severity VARCHAR(32),
    version VARCHAR(128),
    title VARCHAR(512),
    benchmark_version VARCHAR(64),
    source VARCHAR(32) NOT NULL DEFAULT 'SEED',
    fetched_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_kube_bench_control_cache_ctrl_sec
    ON kube_bench_control_cache (control_id, section);
CREATE INDEX IF NOT EXISTS idx_kube_bench_control_cache_control ON kube_bench_control_cache (control_id);
CREATE INDEX IF NOT EXISTS idx_kube_bench_control_cache_expires ON kube_bench_control_cache (expires_at);

CREATE TABLE IF NOT EXISTS kube_bench_sync_runs (
    id UUID PRIMARY KEY,
    tenant_id UUID,
    mode VARCHAR(64) NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    upserted INT NOT NULL DEFAULT 0,
    pulled INT NOT NULL DEFAULT 0,
    bound INT NOT NULL DEFAULT 0,
    detail VARCHAR(1024),
    actor VARCHAR(255),
    created_at TIMESTAMP NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kube_bench_sync_runs_created ON kube_bench_sync_runs (created_at);
