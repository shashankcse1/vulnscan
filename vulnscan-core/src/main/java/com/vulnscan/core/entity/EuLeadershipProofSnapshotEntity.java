package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 204 — persisted EU leadership proof dashboard snapshot. */
@Entity
@Table(name = "eu_leadership_proof_snapshots")
public class EuLeadershipProofSnapshotEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 32)
    private String roleCue;
    @Column(nullable = false)
    private double compositeScorePercent;
    @Column(length = 8)
    private String grade;
    @Column(nullable = false)
    private double pathCompletionPercent;
    @Column(nullable = false)
    private double articleCoveragePercent;
    @Column(nullable = false)
    private double airGapFreshnessPercent;
    @Column(length = 16)
    private String airGapFreshnessStatus;
    @Column(nullable = false)
    private boolean msspIsolationPass;
    @Column(nullable = false)
    private int gapCount;
    @Column(length = 16384)
    private String detailJson;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getRoleCue() { return roleCue; }
    public void setRoleCue(String roleCue) { this.roleCue = roleCue; }
    public double getCompositeScorePercent() { return compositeScorePercent; }
    public void setCompositeScorePercent(double compositeScorePercent) { this.compositeScorePercent = compositeScorePercent; }
    public String getGrade() { return grade; }
    public void setGrade(String grade) { this.grade = grade; }
    public double getPathCompletionPercent() { return pathCompletionPercent; }
    public void setPathCompletionPercent(double pathCompletionPercent) { this.pathCompletionPercent = pathCompletionPercent; }
    public double getArticleCoveragePercent() { return articleCoveragePercent; }
    public void setArticleCoveragePercent(double articleCoveragePercent) { this.articleCoveragePercent = articleCoveragePercent; }
    public double getAirGapFreshnessPercent() { return airGapFreshnessPercent; }
    public void setAirGapFreshnessPercent(double airGapFreshnessPercent) { this.airGapFreshnessPercent = airGapFreshnessPercent; }
    public String getAirGapFreshnessStatus() { return airGapFreshnessStatus; }
    public void setAirGapFreshnessStatus(String airGapFreshnessStatus) { this.airGapFreshnessStatus = airGapFreshnessStatus; }
    public boolean isMsspIsolationPass() { return msspIsolationPass; }
    public void setMsspIsolationPass(boolean msspIsolationPass) { this.msspIsolationPass = msspIsolationPass; }
    public int getGapCount() { return gapCount; }
    public void setGapCount(int gapCount) { this.gapCount = gapCount; }
    public String getDetailJson() { return detailJson; }
    public void setDetailJson(String detailJson) { this.detailJson = detailJson; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
