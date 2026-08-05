package com.vulnscan.core.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/** Wave 98 — GitLab Security Dashboard sync run audit. */
@Entity
@Table(name = "gitlab_sd_sync_runs")
public class GitlabSdSyncRunEntity {
    @Id
    private UUID id;
    private UUID tenantId;
    @Column(nullable = false, length = 64)
    private String mode;
    @Column(length = 512)
    private String groupPath;
    @Column(nullable = false)
    private boolean dryRun = true;
    @Column(nullable = false)
    private int upserted;
    @Column(nullable = false)
    private int projectsSeen;
    @Column(nullable = false)
    private int snapshots;
    @Column(length = 1024)
    private String detail;
    @Column(length = 255)
    private String actor;
    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getMode() { return mode; }
    public void setMode(String mode) { this.mode = mode; }
    public String getGroupPath() { return groupPath; }
    public void setGroupPath(String groupPath) { this.groupPath = groupPath; }
    public boolean isDryRun() { return dryRun; }
    public void setDryRun(boolean dryRun) { this.dryRun = dryRun; }
    public int getUpserted() { return upserted; }
    public void setUpserted(int upserted) { this.upserted = upserted; }
    public int getProjectsSeen() { return projectsSeen; }
    public void setProjectsSeen(int projectsSeen) { this.projectsSeen = projectsSeen; }
    public int getSnapshots() { return snapshots; }
    public void setSnapshots(int snapshots) { this.snapshots = snapshots; }
    public String getDetail() { return detail; }
    public void setDetail(String detail) { this.detail = detail; }
    public String getActor() { return actor; }
    public void setActor(String actor) { this.actor = actor; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
