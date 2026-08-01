package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 28 — persisted Leadership Scorecard samples for maturity trends. */
@Entity
@Table(name = "leadership_scorecard_snapshots")
public class LeadershipScorecardSnapshotEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    private Instant capturedAt = Instant.now();
    private int compositeScore;
    @Column(length = 8)
    private String grade;
    @Lob
    private String dimensionsJson;
    @Lob
    private String driversJson;
    private Integer postureScore;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public Instant getCapturedAt() { return capturedAt; }
    public void setCapturedAt(Instant capturedAt) { this.capturedAt = capturedAt; }
    public int getCompositeScore() { return compositeScore; }
    public void setCompositeScore(int compositeScore) { this.compositeScore = compositeScore; }
    public String getGrade() { return grade; }
    public void setGrade(String grade) { this.grade = grade; }
    public String getDimensionsJson() { return dimensionsJson; }
    public void setDimensionsJson(String dimensionsJson) { this.dimensionsJson = dimensionsJson; }
    public String getDriversJson() { return driversJson; }
    public void setDriversJson(String driversJson) { this.driversJson = driversJson; }
    public Integer getPostureScore() { return postureScore; }
    public void setPostureScore(Integer postureScore) { this.postureScore = postureScore; }
}
