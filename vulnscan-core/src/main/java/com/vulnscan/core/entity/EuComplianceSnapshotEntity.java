package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 135 — unified EU compliance readiness snapshot. */
@Entity
@Table(name = "eu_compliance_snapshots")
public class EuComplianceSnapshotEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false)
    private double scorePercent;
    @Column(nullable = false, length = 2)
    private String grade;
    private Double craScore;
    private Double csafScore;
    private Double cvdScore;
    private Double doraScore;
    private Double msspScore;
    private Double blindSpotScore;
    @Column(length = 8192)
    private String gapsJson;
    @Column(length = 16384)
    private String summaryJson;
    @Column(nullable = false, length = 32)
    private String source = "LIVE";
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public double getScorePercent() { return scorePercent; }
    public void setScorePercent(double scorePercent) { this.scorePercent = scorePercent; }
    public String getGrade() { return grade; }
    public void setGrade(String grade) { this.grade = grade; }
    public Double getCraScore() { return craScore; }
    public void setCraScore(Double craScore) { this.craScore = craScore; }
    public Double getCsafScore() { return csafScore; }
    public void setCsafScore(Double csafScore) { this.csafScore = csafScore; }
    public Double getCvdScore() { return cvdScore; }
    public void setCvdScore(Double cvdScore) { this.cvdScore = cvdScore; }
    public Double getDoraScore() { return doraScore; }
    public void setDoraScore(Double doraScore) { this.doraScore = doraScore; }
    public Double getMsspScore() { return msspScore; }
    public void setMsspScore(Double msspScore) { this.msspScore = msspScore; }
    public Double getBlindSpotScore() { return blindSpotScore; }
    public void setBlindSpotScore(Double blindSpotScore) { this.blindSpotScore = blindSpotScore; }
    public String getGapsJson() { return gapsJson; }
    public void setGapsJson(String gapsJson) { this.gapsJson = gapsJson; }
    public String getSummaryJson() { return summaryJson; }
    public void setSummaryJson(String summaryJson) { this.summaryJson = summaryJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
