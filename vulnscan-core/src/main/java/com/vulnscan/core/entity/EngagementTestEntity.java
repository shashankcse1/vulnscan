package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 31 — DefectDojo Test lite under an engagement (campaign). */
@Entity
@Table(name = "engagement_tests")
public class EngagementTestEntity {
    @Id
    private UUID id;
    @Column(nullable = false)
    private UUID engagementId;
    private UUID scanId;
    @Column(nullable = false)
    private String name;
    @Column(length = 64)
    private String testType;
    @Column(length = 128)
    private String tool;
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getEngagementId() { return engagementId; }
    public void setEngagementId(UUID engagementId) { this.engagementId = engagementId; }
    public UUID getScanId() { return scanId; }
    public void setScanId(UUID scanId) { this.scanId = scanId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getTestType() { return testType; }
    public void setTestType(String testType) { this.testType = testType; }
    public String getTool() { return tool; }
    public void setTool(String tool) { this.tool = tool; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
