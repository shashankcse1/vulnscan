package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 102 — Sonar Hotspots+Issues Security Dashboard project rollup row. */
@Entity
@Table(name = "sonar_sd_projects")
public class SonarSdProjectEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 255)
    private String projectKey;
    private UUID applicationId;
    @Column(nullable = false)
    private int hotspotToReview;
    @Column(nullable = false)
    private int hotspotReviewed;
    @Column(nullable = false)
    private int issueOpen;
    @Column(nullable = false)
    private int issueResolved;
    @Column(nullable = false)
    private int blockerCount;
    @Column(nullable = false)
    private int criticalCount;
    @Column(nullable = false)
    private int majorCount;
    @Column(length = 2048)
    private String byHotspotStatusJson;
    @Column(length = 2048)
    private String byCategoryJson;
    @Column(length = 2048)
    private String byProbabilityJson;
    @Column(length = 2048)
    private String byIssueTypeJson;
    @Column(length = 2048)
    private String bySeverityJson;
    @Column(length = 2048)
    private String byIssueStatusJson;
    @Column(nullable = false, length = 32)
    private String source = "SEED";
    private Instant lastSyncedAt;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();
    private Instant updatedAt;

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getProjectKey() { return projectKey; }
    public void setProjectKey(String projectKey) { this.projectKey = projectKey; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public int getHotspotToReview() { return hotspotToReview; }
    public void setHotspotToReview(int hotspotToReview) { this.hotspotToReview = hotspotToReview; }
    public int getHotspotReviewed() { return hotspotReviewed; }
    public void setHotspotReviewed(int hotspotReviewed) { this.hotspotReviewed = hotspotReviewed; }
    public int getIssueOpen() { return issueOpen; }
    public void setIssueOpen(int issueOpen) { this.issueOpen = issueOpen; }
    public int getIssueResolved() { return issueResolved; }
    public void setIssueResolved(int issueResolved) { this.issueResolved = issueResolved; }
    public int getBlockerCount() { return blockerCount; }
    public void setBlockerCount(int blockerCount) { this.blockerCount = blockerCount; }
    public int getCriticalCount() { return criticalCount; }
    public void setCriticalCount(int criticalCount) { this.criticalCount = criticalCount; }
    public int getMajorCount() { return majorCount; }
    public void setMajorCount(int majorCount) { this.majorCount = majorCount; }
    public String getByHotspotStatusJson() { return byHotspotStatusJson; }
    public void setByHotspotStatusJson(String byHotspotStatusJson) { this.byHotspotStatusJson = byHotspotStatusJson; }
    public String getByCategoryJson() { return byCategoryJson; }
    public void setByCategoryJson(String byCategoryJson) { this.byCategoryJson = byCategoryJson; }
    public String getByProbabilityJson() { return byProbabilityJson; }
    public void setByProbabilityJson(String byProbabilityJson) { this.byProbabilityJson = byProbabilityJson; }
    public String getByIssueTypeJson() { return byIssueTypeJson; }
    public void setByIssueTypeJson(String byIssueTypeJson) { this.byIssueTypeJson = byIssueTypeJson; }
    public String getBySeverityJson() { return bySeverityJson; }
    public void setBySeverityJson(String bySeverityJson) { this.bySeverityJson = bySeverityJson; }
    public String getByIssueStatusJson() { return byIssueStatusJson; }
    public void setByIssueStatusJson(String byIssueStatusJson) { this.byIssueStatusJson = byIssueStatusJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
