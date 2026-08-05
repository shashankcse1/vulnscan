package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 174 — EU readiness grade/score/module-gap trend snapshot. */
@Entity
@Table(name = "eu_readiness_trend_snapshots")
public class EuReadinessTrendSnapshotEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private int snapshotCount = 0;
    @Column(length = 4096)
    private String gradeSeriesJson;
    @Column(length = 4096)
    private String scoreSeriesJson;
    @Column(length = 8192)
    private String moduleGapSeriesJson;
    @Column(length = 16384)
    private String detailJson;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public int getSnapshotCount() { return snapshotCount; }
    public void setSnapshotCount(int snapshotCount) { this.snapshotCount = snapshotCount; }
    public String getGradeSeriesJson() { return gradeSeriesJson; }
    public void setGradeSeriesJson(String gradeSeriesJson) { this.gradeSeriesJson = gradeSeriesJson; }
    public String getScoreSeriesJson() { return scoreSeriesJson; }
    public void setScoreSeriesJson(String scoreSeriesJson) { this.scoreSeriesJson = scoreSeriesJson; }
    public String getModuleGapSeriesJson() { return moduleGapSeriesJson; }
    public void setModuleGapSeriesJson(String moduleGapSeriesJson) { this.moduleGapSeriesJson = moduleGapSeriesJson; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
