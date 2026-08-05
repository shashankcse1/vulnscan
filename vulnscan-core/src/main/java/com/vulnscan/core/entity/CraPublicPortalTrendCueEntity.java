package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 178 — CRA public portal readiness trend cue snapshot. */
@Entity
@Table(name = "cra_public_portal_trend_cues")
public class CraPublicPortalTrendCueEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 16)
    private String trendDirection;
    private Double scoreDelta;
    @Column(length = 8192)
    private String sparklinePointsJson;
    @Column(length = 4096)
    private String detailJson;
    @Column(nullable = false, length = 32)
    private String source = "SYNC";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getTrendDirection() { return trendDirection; }
    public void setTrendDirection(String trendDirection) { this.trendDirection = trendDirection; }
    public Double getScoreDelta() { return scoreDelta; }
    public void setScoreDelta(Double scoreDelta) { this.scoreDelta = scoreDelta; }
    public String getSparklinePointsJson() { return sparklinePointsJson; }
    public void setSparklinePointsJson(String sparklinePointsJson) { this.sparklinePointsJson = sparklinePointsJson; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
