package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 98 — point-in-time Security Dashboard rollup snapshot. */
@Entity
@Table(name = "gitlab_sd_rollup_snapshots")
public class GitlabSdRollupSnapshotEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 512)
    private String scopeKey;
    @Column(nullable = false, length = 64)
    private String dimension;
    @Column(nullable = false, length = 128)
    private String bucket;
    @Column(nullable = false)
    private int count;
    private UUID syncRunId;
    @Column(nullable = false)
    private Instant capturedAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getScopeKey() { return scopeKey; }
    public void setScopeKey(String scopeKey) { this.scopeKey = scopeKey; }
    public String getDimension() { return dimension; }
    public void setDimension(String dimension) { this.dimension = dimension; }
    public String getBucket() { return bucket; }
    public void setBucket(String bucket) { this.bucket = bucket; }
    public int getCount() { return count; }
    public void setCount(int count) { this.count = count; }
    public UUID getSyncRunId() { return syncRunId; }
    public void setSyncRunId(UUID syncRunId) { this.syncRunId = syncRunId; }
    public Instant getCapturedAt() { return capturedAt; }
    public void setCapturedAt(Instant capturedAt) { this.capturedAt = capturedAt; }
}
