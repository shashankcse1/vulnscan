package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 98 — GitLab Security Dashboard project rollup row. */
@Entity
@Table(name = "gitlab_sd_projects")
public class GitlabSdProjectEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(length = 512)
    private String groupPath;
    @Column(nullable = false, length = 512)
    private String projectPath;
    private Long projectId;
    private UUID applicationId;
    @Column(nullable = false)
    private int openCount;
    @Column(nullable = false)
    private int criticalCount;
    @Column(nullable = false)
    private int highCount;
    @Column(nullable = false)
    private int mediumCount;
    @Column(nullable = false)
    private int lowCount;
    @Column(length = 2048)
    private String bySeverityJson;
    @Column(length = 2048)
    private String byReportTypeJson;
    @Column(length = 2048)
    private String byStateJson;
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
    public String getGroupPath() { return groupPath; }
    public void setGroupPath(String groupPath) { this.groupPath = groupPath; }
    public String getProjectPath() { return projectPath; }
    public void setProjectPath(String projectPath) { this.projectPath = projectPath; }
    public Long getProjectId() { return projectId; }
    public void setProjectId(Long projectId) { this.projectId = projectId; }
    public UUID getApplicationId() { return applicationId; }
    public void setApplicationId(UUID applicationId) { this.applicationId = applicationId; }
    public int getOpenCount() { return openCount; }
    public void setOpenCount(int openCount) { this.openCount = openCount; }
    public int getCriticalCount() { return criticalCount; }
    public void setCriticalCount(int criticalCount) { this.criticalCount = criticalCount; }
    public int getHighCount() { return highCount; }
    public void setHighCount(int highCount) { this.highCount = highCount; }
    public int getMediumCount() { return mediumCount; }
    public void setMediumCount(int mediumCount) { this.mediumCount = mediumCount; }
    public int getLowCount() { return lowCount; }
    public void setLowCount(int lowCount) { this.lowCount = lowCount; }
    public String getBySeverityJson() { return bySeverityJson; }
    public void setBySeverityJson(String bySeverityJson) { this.bySeverityJson = bySeverityJson; }
    public String getByReportTypeJson() { return byReportTypeJson; }
    public void setByReportTypeJson(String byReportTypeJson) { this.byReportTypeJson = byReportTypeJson; }
    public String getByStateJson() { return byStateJson; }
    public void setByStateJson(String byStateJson) { this.byStateJson = byStateJson; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public Instant getLastSyncedAt() { return lastSyncedAt; }
    public void setLastSyncedAt(Instant lastSyncedAt) { this.lastSyncedAt = lastSyncedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
